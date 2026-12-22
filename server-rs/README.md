# server-rs — native Rust rework of `vendor/bridge/server.js`

Blocked unit (ADR-008), ported under ADR-015. Design:
`rust/research/blocked-units.md` §1.4. Crate name `server-rs` follows the
existing `rust/<unit>-rs/` convention (proxy-rs, panel-rs, …).

## Why native, not bridged

```
$ rust-anything bridge . original/vendor/bridge/server.js --end-state scaffold --out rust/server-rs
error: unit `original/vendor/bridge/server.js` is blocked: Uses dynamic code
(eval, code built at runtime or computed imports). Pass --force to bridge it anyway.
(exit 2, nothing generated)
```

`--force` (probed, then deleted) bridges 30 pure exports and keeps
`handleRequest`, `discoverModels`, `checkAndApplyUpdate`, `resolveEndpoints`,
`gateSafeUserAgent`, `consumeSseLines`, `readRequestBody`'s callers etc. in
JS — i.e. it cannot cover routing, the chat retry state machine, discovery,
or the updater, which are the unit. So: native implementation +
characterization tests, per task instruction for a blocked unit.

Gate tooling therefore cannot verify this crate: `rust-anything gate
rust/server-rs` has no bridged recording/diff/held-out for it (see
"Verification" below for exact output). What stands in its place:
`cases.jsonl` recorded offline from the original + Rust tests replaying it.

## Recording (offline, deterministic)

`record.mjs` starts a local mock upstream, points
`OPENCODE_{CHAT,RESPONSES,MODELS}_URL` at it, identity/catalog/update
endpoints at `127.0.0.1:9`, `OPENCODE_CACHE_DIR=off`, `AUTO_UPDATE=0`,
then exercises pure exports and HTTP routes (panel, proxy API, models,
chat/responses × streaming/non-streaming, protocol-lane retry, 5xx retry,
gate 403 + retry, IP-abuse, in-stream error, truncated stream, validation
errors). No live endpoints or accounts.

```sh
bun rust/server-rs/record.mjs 2>/dev/null | grep '^{' > rust/server-rs/cases.jsonl
```

107 cases; two consecutive recordings byte-identical. Normalisations:
completion id/created, panel body truncated to 400 chars, proxy
`configPath` (machine path). Upstream call log + retry counters recorded.

## Registry design implemented

- **Routes**: `Route` enum + exhaustive `match` on `(method, path)`
  (`route()` in lib.rs), incl. trailing-slash normalisation, OPTIONS/CORS
  before routing, admin gate on panel + `/api/proxy*`.
- **Modules**: `ModuleSet::{Full, Degraded}` — closed 2-module set
  (proxy, panel) as trait objects (`EgressProxy`, `AdminPanel`) with
  verbatim fallbacks `DirectEgress` / `NotInstalledPanel`
  (PROXY_FALLBACK/PANEL_FALLBACK strings unchanged).
- **Update files**: `UPDATE_FILES` compile-time constant (11 files,
  verbatim). `localRequires` self-scan deleted — the registry is complete
  by construction; an unlisted file is refused, not staged.
- **Syntax gate → hash/signature manifest**: all three `new Function`
  sites (repair, update, newly-required module) replaced by
  `validate_download`: SHA-256 must match the release manifest, then the
  original JSON-parse / shell-shebang structural checks. Downloaded bytes
  are never executed or parsed as code. `bash -n` not reproduced (hash
  supersedes it). A signed manifest with no verifier fails closed:
  signing/key custody is Bob's pending decision, not assumed. This
  requires the release process to publish hashes — a behaviour change
  from "parses" to "exactly the published bytes", per research §1.5.
- **Update decision ladder** (disabled/fresh/git-checkout/invalid/
  up-to-date/apply) and atomic stage-temp-then-rename apply, without the
  original `process.exit(0)` restart (caller/service manager owns it).

## Covered

Routing + CORS + admin gate (host/origin/sec-fetch-site, PANEL_ALLOWED_HOSTS,
wildcard interface addrs injected); panel via panel-rs; `/api/proxy` +
`/api/proxy/test` logic; `/health` payload shape; `/v1/models` discovery
merge (catalog free models + `-free`/`-contributor`/`big-pickle` heuristic,
jev- exclusion, dedupe); chat completions both lanes, streaming +
non-streaming, tool fingerprint merge/aliasing, chatToolGuard,
Responses tool binding, harness `<env>` block, session affinity
(header/conv-signature, LRU+TTL), upstream headers (gate headers via
identity-rs, trace headers), relay header contract, retries:
protocol-lane 400, endpoint-move 404/410, transient 5xx, transient 429,
gate rejection with cooldown + shape audit + ip-throttle headers,
IP-abuse terminal branch, in-stream/truncated-stream 502s, validation
errors, body-size limits.

Integration adapters (`src/adapters.rs`) to identity-rs / proxy-rs /
panel-rs / token-budget-rs (path deps, `default-features = false` to avoid
duplicate mimalloc global allocators).

## Stubbed / kept / gaps (honest list)

- **Not wired into the front door** — fallback stays 100%, replay
  unaffected. No async HTTP server in this crate: handler is a synchronous
  core over a buffered transport trait. Cutover needs an axum adapter with
  incremental SSE streaming, first-byte/idle/1h-ceiling timers, and
  client-disconnect abort (here: `TransportError::timeout` seam only).
- **Identity**: refresh/ensureFresh/onGateRejection/extractCatalog/
  createSessionId stayed JS in identity-rs (env/clock/network/CSPRNG).
  Adapter stubs: gate verdict `retry:false` (server still retries once,
  as original), strict discovery errors, session/completion/trace ids are
  deterministic counter-shaped, **not CSPRNG** — inject one at cutover.
  `getToolList` composed from ported parts; dynamic tool descriptions
  (`withDynamicDescription`) not reproduced.
- **Proxy transport**: proxy-rs `netFetch` recorded port discards the
  Response; adapter uses a new blocking reqwest client honouring the
  configured proxy. `testProxy` is a real probe, beyond the recorded
  Bun-only slice. Transport fingerprint (Bun TLS ClientHello) is **not**
  reproduced by reqwest/rustls — the gate may refuse it exactly as it
  refuses Node; this is the known cutover risk, unmeasured here.
- **Discovery side effects**: refreshCliVersion + checkAndApplyUpdate
  fire-and-forget and the hourly timer are the caller's; stale-models
  refresh is synchronous here (original: background).
- **Env re-reads**: original re-reads `CORS_ORIGIN`/`OPENCODE_USER_AGENT`/
  endpoints per request; here `Config` is a boot snapshot (endpoint
  env-pin detection approximates pinned-vs-derived by non-default value).
- **JS semantics**: string slices by char, not UTF-16 code units (astral
  chars at cut points differ); JSON error message wording is serde's, not
  Bun's (`chat-badjson` case: status/code match, message differs);
  `__localRequires` intentionally not ported (registry replaces it).
- **Updater**: no download loop wired to a timer/route, no restart/exit,
  no manifest publishing — hash manifest must exist in the release
  process before this can replace the syntax gate in production.
- Obligations: nothing waived; this unit's exports/env/error paths remain
  part of the 2,778 uncovered until Bob's item-by-item decision.

## Verification

- `cargo test`: 5/5 characterization tests pass (69 pure cases exact,
  tool/payload cases, guard sequence, 23 HTTP route cases vs mock,
  registry/manifest). Recorded exceptions: panel body shape-only,
  bad-JSON message wording, `__localRequires` not ported.
- `cargo clippy --all-targets`: clean after two `#[expect(too_many_arguments)]`.
- Bench (release, this VM, shared CPU): `buildUpstreamPayload`
  Rust 98µs/call vs Bun 30µs/call — slower, dominated by identity-rs
  tool-profile cloning per call; payload bytes identical modulo cwd
  length. `consumeNonStream` (50 chunks) 326µs/call. Do not ship for
  speed; value is migration/cutover.
- `rust-anything gate rust/server-rs` → exit 2: `error: no
  rust-anything.json in .../rust/server-rs (run \`rust-anything bridge\`
  first)` — gate/diff/held-out cannot verify a native blocked-unit crate.
- App replay after this unit: 136/136, fallback still 100% (not wired).
