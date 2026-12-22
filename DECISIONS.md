# Polygate — whole-app port to Rust + Tauri: DECISIONS

> Format follows `whole-app.md` §1. Each ADR is numbered, never renumbered;
> a changed decision gets a new ADR superseding the old one. Status
> **proposed** = awaiting Bob's answer; **accepted** = Bob confirmed.
> Every recommendation below is worded so "yes" accepts it.
>
> Frontier round 1 (answered 2026-12-12): ADR-001, -002, -005, -006, -007, -008
> are accepted. ADR-003, -004, -010, -011, -012, -013, -014 follow once the shape is set.

## ADR-001: "turi" means Tauri

Status: **accepted** (2026-12-12 — Bob confirmed in chat)

Context: Bob wrote "use turi for gui". No project, crate, or file named
"turi" exists in the repo or in the Rust ecosystem as a GUI framework.
Tauri is the Rust desktop framework that hosts a web frontend in a
webview — the natural reading, and the one Bob confirmed.

Decision: The desktop shell is **Tauri 2**. The React/Vite dashboard is
the frontend; a Rust binary is the backend.

Consequences: Electron (`desktop/`, electron-builder) is replaced, not
ported. The preload IPC bridge (`polygateUpdates`, `polygateDesktop`)
becomes Tauri commands/events. Tauri CLI and Linux system libs
(webkit2gtk, etc.) are build prerequisites.

## ADR-002: Shape — one Tauri binary, axum gateway inside

Status: **accepted (2026-12-12 — Bob approved the recommended answer)**

Context: The original is two processes: Electron (`desktop/main.cjs`)
spawns Bun (`backend/main.ts`, the gateway on port 4317) as a child and
shows its UI in a window. `rust-anything analyze` calls the shape
"server" and recommends an axum front door. A Tauri app can host the
gateway in-process (same binary) or keep spawning it as a child.

❓ **Q2** — **Shape**: one Tauri binary that runs the axum gateway
in-process on 127.0.0.1:4317 and serves the Vite build in its webview,
instead of two processes?

➡️ Recommended answer: **yes** — one binary, gateway in-process, no
Bun runtime shipped, no child-process supervision. The gateway keeps
its port, routes, and admin-token behaviour; the Tauri window is just
another client of it.

Consequences: Simpler packaging and updates (one binary, Tauri updater);
the gateway must be async Rust (tokio) from the start, and a gateway
crash takes the window with it (Tauri can restart it in-process, unlike
a child process that Electron could respawn — decide the restart policy
in the front-door work).

## ADR-003: Scope — port everything, drop nothing yet

Status: proposed

Context: The app has features whose value is unclear without Bob:
the Python claim-generator, edge relays, the Cloudflare mail worker,
the "mini" compact view, and several provider workspaces. `analyze`
lists no dead units explicitly, but `scripts/` and `relays/` are
build/deploy tooling, not shipped behaviour.

❓ **Q3** — **Scope**: port every user-facing feature of v0.7.2 and drop
nothing without a separate decision?

➡️ Recommended answer: **yes** — full scope; anything dropped later gets
its own ADR naming the feature and the reason.

Consequences: The blocked units (ADR-008) and the Python generator
(ADR-010) must be resolved rather than silently dropped.

## ADR-004: Equivalence bar — byte-for-byte wire behaviour

Status: proposed

Context: Clients (Cursor, Claude Code, Codex, OpenCode, scripts) talk to
`/v1/*`, `/admin/*`, and `/mcp` over HTTP/SSE. `app replay` compares
status, headers that matter, and bodies. `analyze` D2 asks whether exact
error wording is part of the contract.

❓ **Q4** — **Equivalence bar**: the Rust gateway must answer every
recorded HTTP case byte-for-byte (status, headers, body, SSE event
shape, error text), with differences only where a case normalises noise
(timestamps, ids, token counts)?

➡️ Recommended answer: **yes** — byte-for-byte on the wire; normalise
only timestamps/ids in the cases, never in the port. Float formatting
and JSON key order follow the original exactly where user-visible.

Consequences: The port must reproduce JS number formatting, JSON key
order (`indexmap` / `serde_json` preserve_order), and exact error
strings. Anything that cannot match gets a `known-diffs.jsonl` entry
only with Bob's yes, per SKILL.md §3.

## ADR-005: Compatibility — vault, SQLite, routes, env vars stay

Status: **accepted (2026-12-12 — Bob approved the recommended answer)**

Context: Users have on-disk state: `settings.vault` (AES-256-GCM,
key in `vault.key`), `activity.sqlite` (usage_hourly, user_version=1),
backup files (scrypt + AES-256-GCM), plus `POLYGATE_*` env vars,
`pg_` client keys, and the `/v1`, `/admin`, `/mcp` route surface.
A Rust port that cannot read the existing vault strands every user.

❓ **Q5** — **Compatibility**: the Rust app must open the existing
`settings.vault`, `activity.sqlite`, and backup files byte-for-byte
(same ciphers, KDF params, and SQLite schema), and keep every
`/v1`, `/admin`, `/mcp` route, status code, and `POLYGATE_*` env var
working as-is?

➡️ Recommended answer: **yes** — full on-disk and wire compatibility;
no migration step, no new vault format. The first thing the port does
with a fresh install is write files the original could also open.

Consequences: `rusqlite` + `aes-gcm` + `scrypt` must reproduce the
exact formats (verify against fixtures from the original before any
unit is wired). Any format change needs a new ADR and a migration path.

## ADR-006: Async runtime + HTTP framework — tokio + axum

Status: **accepted (2026-12-12 — Bob approved the recommended answer)**

Context: The gateway is a long-lived async HTTP server with SSE
streaming, request cancellation on disconnect, SOCKS bridging, and many
concurrent upstream calls. `analyze` D1 recommends an axum front door.

❓ **Q6** — **Runtime**: tokio as the async runtime and axum as the HTTP
framework for the gateway, with `reqwest` for upstream HTTP?

➡️ Recommended answer: **yes** — tokio + axum + reqwest; SSE via
axum's streaming bodies; disconnect cancellation via axum's
`tokio::select!` on the request's abort signal (mirroring what
`backend/serve.ts` does over `Bun.serve`).

Consequences: All gateway units are async Rust. The `Bun.serve`
adapter (`backend/serve.ts`) is deleted, not ported — axum replaces it
— but its observable behaviour (disconnect cancels upstream work,
`request.signal`) is a recorded case.

## ADR-007: React UI stays; Tauri hosts the Vite build

Status: **accepted (2026-12-12 — Bob approved the recommended answer)**

Context: 51 `src/*.tsx` files are the dashboard. `analyze` marks them
"keep". Rewriting them in Rust (Dioxus/Leptos) was not requested and
would dwarf the backend port.

❓ **Q7** — **UI**: keep the React dashboard exactly as it is (same Vite
build, same `dist/`), served by Tauri's webview, with only the IPC
bridge changed from Electron's `preload.cjs` to Tauri commands?

➡️ Recommended answer: **yes** — React stays; Tauri serves the
unchanged Vite build. The only UI-side change is replacing
`window.polygateUpdates` / `window.polygateDesktop` calls with Tauri
`invoke()` / event listeners of the same shape.

Consequences: The frontend build stays `vite build`. Tauri's
`tauri.conf.json` must allow the same localhost gateway origin and the
same window/tray behaviour (close-to-tray, compact view, pinned).

## ADR-008: Blocked units — server.js + captcha-happy.ts

Status: **accepted (2026-12-12 — Bob approved the recommended answer)**

Context: `analyze` blocks two units for dynamic code (eval / computed
imports), which has no Rust equivalent:
- `vendor/bridge/server.js` (~2,691–3,442 lines) — the OpenCode→API
  bridge; **core** to the agent/free-provider path.
- `vendor/captcha-mint/captcha-happy.ts` (~1,982–2,471 lines) —
  happy-dom browser emulation for CAPTCHA flows.

❓ **Q8** — **Blocked units**: research each blocker first, then port
each with the piece that uses it — replacing the dynamic dispatch with
an explicit registry in Rust — rather than keeping the unit in JS?

➡️ Recommended answer: **yes** — research first
(`rust/research/server-js.md`, `rust/research/captcha-happy.md`),
then rework with an explicit registry. Keeping them in JS behind the
front door is the fallback if the registry proves infeasible, and that
fallback needs its own ADR.

Consequences: These two units are the highest-risk part of the port
and should be researched before wave 3, not during it. No hand-rolled
JS interpreter in Rust.

## ADR-009: Sidecars stay external binaries

Status: proposed

Context: WARP (usque MASQUE helper), Psiphon tunnel core, wireproxy
(Surfshark WireGuard), and the pinned OpenCode CLI (2.3.0, ~250 MB,
downloaded from npm) are separate programs the gateway spawns and
supervises. Reimplementing any of them in Rust is a different project.

❓ **Q9** — **Sidecars**: keep WARP/Psiphon/wireproxy/OpenCode as
external binaries managed as child processes (Tauri sidecars), with
the same discovery paths, health checks, and restart behaviour?

➡️ Recommended answer: **yes** — sidecars stay; Rust only owns
spawning, supervision, and the SOCKS/proxy plumbing around them.

Consequences: The Tauri bundle must still ship/find these binaries
(same folders as today: `resources/psiphon/`, `resources/surfshark/`,
`resources/warp/`, the OpenCode download cache). Windows x64 and
Linux x64/arm64 binaries must exist for each target (ADR-011).

## ADR-010: Python generator, relays, mail worker — out of the Rust port

Status: proposed

Context: `resources/generator/` is Python (Playwright + ddddocr +
opencv) for Z.ai claim automation; `relays/` are edge deployments
(Vercel/Netlify/Cloudflare/Deno); `resources/mail-worker/` is a
Cloudflare Worker. None of them is the desktop app, and none is Rust.

❓ **Q10** — **Out of scope**: keep the Python generator, the edge
relays, and the mail worker exactly as they are (unported, still
invoked where the app invokes them today), and exclude them from the
Rust lift?

➡️ Recommended answer: **yes** — leave them alone; the Rust app calls
the Python generator the same way the original does (same scripts,
same working directory), and the relays/mail worker are deployment
artefacts, not app code.

Consequences: The lift cannot delete the Python runtime dependency
for the generator path. If Bob later wants the generator in Rust,
that is a separate port with its own plan.

## ADR-011: Targets — Windows x64 first, Linux x64/arm64 second

Status: proposed

Context: The original ships Windows and Linux (and Docker), but the
desktop experience — portable updater, `taskkill`, LOCALAPPDATA cache,
`.exe` handling, PowerShell update helper — is Windows-first. Tauri
targets differ per platform (WebKitGTK on Linux, WebView2 on Windows).

❓ **Q11** — **Targets**: build and verify Windows x64 first, then
Linux x64, then Linux arm64; Docker/server mode after the desktop
cutover?

➡️ Recommended answer: **yes** — Windows x64 first (it is where the
desktop users and the trickiest code are), Linux x64 second, arm64
third, Docker last.

Consequences: Windows-only code paths (updater, portable cache,
Psiphon i686 exe) need explicit Tauri/Linux equivalents or a
documented "not on this platform" behaviour. CI must build all three
desktop targets before the lift.

## ADR-012: Checkpoints — after each wave

Status: proposed

Context: `whole-app.md` §5 defaults to stopping after each wave of the
plan for the user's go-ahead, with a replay report, fallback rate, and
updated MAP.md + HANDOFF.md.

❓ **Q12** — **Checkpoints**: stop for Bob's go-ahead after each wave
(0, 1–2, 3, 4, 5–7), reporting gate results, replay results, fallback
rate, and blockers?

➡️ Recommended answer: **yes** — a checkpoint after every wave, no
wave started before the previous one is reported.

Consequences: Waves are the unit of progress reporting; a wave that
goes red stops the port until Bob decides.

## ADR-013: Cutover — shadow beside the original, then switch

Status: proposed

Context: The gateway serves live clients; a wrong cutover breaks
Cursor/Claude Code sessions mid-work. `whole-app.md` §7 offers a
shadow run (`app shadow`) in front of the original before cutover.

❓ **Q13** — **Cutover**: run the Rust build as a shadow beside the
original (original answers, Rust mismatches logged) on real traffic
first, and only switch when replay is 100% and Bob says so, keeping
the original beside the new app with a way back?

➡️ Recommended answer: **yes** — shadow first, switch only on Bob's
say-so, original kept as reference/fallback until Bob says otherwise.

Consequences: A `rust/cutover.sh` interactive script is written for
the steps only Bob can do (install, switch traffic, retire the
original). No automatic cutover.

## ADR-014: Dependency crate set

Status: proposed

Context: The plan's dependency table (`plan.md`) only resolves
`undici` → `reqwest` (good); everything else is `unknown` — mostly
because the app has **zero runtime npm dependencies** and leans on
Node/Bun stdlib instead. The Rust equivalents must be chosen
deliberately, not hand-rolled.

❓ **Q14** — **Crates**: use this set unless research says otherwise —
tokio, axum, reqwest, serde/serde_json, rusqlite, aes-gcm, scrypt,
tokio-tungstenite (WebSocket), rustls (TLS), acme via `acme-lib` or
equivalent (research first), `rmcp` or hand-rolled JSON-RPC for MCP
(research first), fancy-regex where JS regex needs it, indexmap,
chrono/time?

➡️ Recommended answer: **yes** — adopt that set as the default; any
crate that research shows unfit gets replaced by a researched
alternative, never by a hand-written copy of the stdlib routine it
replaces (SKILL.md §3).

Consequences: Each crate choice is validated by a research file in
`rust/research/` before the units that use it are ported. `Cargo.toml`
workspace versions are pinned and recorded in the wave reports.

## ADR-015: Scope — port everything, including proxy size and api.ts

Status: **accepted** (2026-12-12 — Bob: "port everything to rust even
proxy.ts and api.ts")

Context: Wave 1 left `original/vendor/bridge/proxy.js` (no `proxy.ts` exists in the
tree — Bob's "proxy.ts" is that unit) gate-failed on size only (1,237 Rust
vs 200 JS lines, hand-written V8 JSON error reporter), and `src/api.ts`
keep-in-TS (browser globals at module load).

Decision: Port both fully. The V8 JSON error reporter stays for fidelity;
Bob's instruction is approval to proceed despite the size gate, recorded
as the `[[size]]` allowance for proxy.js citing this ADR — the reporter is
not dropped to shrink the port. `src/api.ts` is ported with an adapter
API (`adapter/api.ts`, bridged to `rust/api-rs` + `rust/api-rs-napi`): browser globals (`location`, `sessionStorage`, `history`, `fetch`)
are injected from a thin TS shim (minimal glue only, documented as such),
all logic in Rust; `rust/api-rs/` is enabled once it passes
record/diff/gate with the adapter. Remaining units continue wave by wave
in MAP.md order with record/diff/bench/gate + replay 136/136 after each.
Obligations (2,778 uncovered) are worked through as units port, never
blanket-waived.

## ADR-016: captcha-happy and sidecar binaries are ported too

Status: **accepted** (2026-12-12 — Bob: "Yes, captcha-happy and sidecars
too — port those as well"). Supersedes the sidecar recommendations in
`rust/research/blocked-units.md`, `happy-dom.md`, and
`tauri-sidecars-updater.md`, and ADR-009's proposed "sidecars stay
external" for these components.

Decision: `vendor/captcha-mint/captcha-happy.ts` + happy-dom get a Rust
replacement (chromiumoxide/CDP or a purpose-built DOM/script shim for
exactly what captcha-happy uses), behaviour recorded first, fidelity
gaps reported honestly. External sidecars — usque (WARP/MASQUE),
psiphon-tunnel-core, wireproxy (WireGuard), OpenCode 2.3.0 — are ported
to Rust as well: feasibility/research per sidecar in `rust/research/`
(protocol actually used, existing Rust crates, licences, effort), then
the subset Polygate actually depends on implemented behind the same
interfaces with record/replay tests. No claim of full reimplementation
where only a subset is done; scope/gaps/blockers stated in MAP.md,
HANDOFF.md, and checkpoint reports.

Order: identity.js, then proxy + api.ts, checkpoint, then next waves;
captcha-happy and sidecar feasibility after that checkpoint unless a
dependency forces earlier work.

## ADR-017: Final gaps list ported under ADR-015/016 (ADR-010 superseded for these items)

Status: **accepted** (2026-12-13 — Bob: "Yes, continue with the final
gaps list", after being told relays, mail-worker, generator, scripts,
and `src/agent-logic.ts` were in that list under the ADR-010 vs
ADR-015/016 conflict)

Decision: Bob's approval to continue with the final gaps list is
approval to port those items under ADR-015/016 (port everything).
ADR-010's proposed out-of-scope for relays, mail-worker, generator,
scripts, and agent-logic is superseded for these items. Edge/Worker
artefacts that must run on a JS edge runtime (relay templates,
mail-worker) are embedded verbatim and deployed by Rust code; the
deploy/manage APIs, state machines, and build tooling are ported to
Rust. Real-platform deploys remain mandatory live tests. Pending
decisions (captcha backend, updater signing, Psiphon/OpenCode
funding, gotatun licence, identity/token-budget size, MCP strict,
obligations) are not assumed by this ADR.

## ADR-018: Psiphon — bundle the official sidecar (ADR-016 exception)

Status: **accepted** (2026-12-19 — Bob: "Bundle official Psiphon
sidecar with the Rust build"). Supersedes the Psiphon part of
ADR-016 only; WARP/OpenCode/captcha-happy remain under ADR-015/016
and their own pending decisions.

Context: `rust/research/psiphon.md` verdict was do-not-reimplement
(no Rust Psiphon client exists; transport parity is person-years,
GPL-3.0 upstream). The original already bundles Psiphon Inc.'s
official builds (`original/resources/psiphon/`, Psiphon-Labs/
psiphon-tunnel-core-binaries commit
`c49818e8b2fe7b64657aea27b53f12d1374d21eb`) and supervises one
client per region from `backend/psiphon.ts`.

Decision: the Rust build bundles the same official sidecar,
unchanged, from `rust/resources/psiphon/` (Windows i686 exe +
Linux x86-64 binary, `psiphon.json`, `server-list.dat`, GPL-3.0
`LICENSE`, `README.md`, `sha256.txt`; hashes verified against
`sha256.txt`). Rust owns discovery (`POLYGATE_PSIPHON_DIR`,
exe/resource-anchored `psiphon/` folders), per-region config emit,
spawn/argv, notice parsing (`Tunnels` = ready), restart backoff,
renew/update-nodes, exit-IP learning, and dialling the client's
local SOCKS port — the `psiphon.ts` supervision layer, ported in
`rust/psiphon-rs` (`Supervisor`) and wired through backend-rs
engines/sidecars/background. The tunnel core is **not**
reimplemented and no such claim is made.

Consequences: Psiphon runs on Windows (i686 build) and Linux
x86-64 only; Linux arm64 (and other platforms) get the original's
explicit "no official client" error, fail closed. Distribution
carries GPL-3.0 obligations for the bundled binary (licence +
source pointer ship in `psiphon/README.md`/`LICENSE`, as in the
original). Release artifacts grow by the platform binary
(~27 MB Windows, ~11 MB Linux); the source archive decision
(include the ~38 MB of binaries or fetch them at packaging time)
is the coordinator's, with an explicit note either way. A live
tunnel test on Windows/Linux is mandatory before any cutover
claim (LIVE-TEST-PLAN B3); offline fake-sidecar tests prove
supervision wiring only.

## ADR-019: OpenCode — bundle the pinned sidecar (ADR-016 exception)

Status: **accepted** (2026-12-19 — Bob: "Bundle pinned OpenCode
sidecar like Psiphon", after being shown the `agent_unsupported`
error). Supersedes the OpenCode part of ADR-016 only; the native
Rust agent core (4–8 month estimate, `research/opencode.md`) is
not funded.

Context: the original's agent is Windows-desktop-only and already
runs the pinned OpenCode 2.3.0 engine as a separate child process
(`@opencode/cli-windows-x64`/`-arm64`, npm SHA-512 pinned, runtime
download or bundled in the Full build at `agent/2.3.0/`). The Rust
port had the full `/admin/agent/*` surface but execution returned
`agent_unsupported`.

Decision: bundle the official pinned Windows x64 engine
(SHA-512-verified against the npm integrity pin, exe SHA-256 in
`manifest.json`, MIT licence + notices in
`rust/resources/opencode/`) at `agent/2.3.0/` beside the exe in
the Windows portable zip and NSIS install; keep the original
runtime-download install path (pinned SHA-512, tar-pick, atomic
stage, user-installed engine wins over bundled) for arm64/repair.
Linux artifacts do not carry the Windows exe: the agent stays
Windows-desktop-only exactly as the original, explicit
`agent_desktop_only` elsewhere, fail closed. Rust owns discovery
(exe/resource-anchored), hash verification before every start,
spawn/supervision (password, health, self-test, config tamper
watch, crash restart/backoff), config/permissions emit, and the
full controller (sessions, prompt, approvals, forms, events).
The model/tool execution loop is OpenCode's, not reimplemented.

Consequences: Windows zip/NSIS grow by ~246 MB (exe) before
compression. Source archive excludes the exe (fetch/verify
instructions + manifest + licence ship instead). Live agent
execution on Windows is mandatory before any cutover claim
(LIVE-TEST-PLAN B4).

## ADR-020: WARP — replace usque with the Aether sidecar (ADR-016 exception)

Status: **accepted** (2026-12-19 — Bob: "Cloudflare WARP Not
installed — Replace 'usque' with 'aether'
https://github.com/CluvexStudio/Aether"). Supersedes the WARP/
usque part of ADR-016; the native MASQUE data plane (6–11 week
estimate) is not funded, and `usque-rs` is superseded (kept in
tree, no longer wired).

Context: `rust/research/aether.md` — Aether v2.5.0 is a Rust
userspace WARP client implementing Cloudflare-dialect CONNECT-IP
over HTTP/2 and HTTP/3 with mTLS enrolment and a no-auth SOCKS5
front-end: exactly the data plane usque-rs lacks, including all
three Polygate usque-patch behaviours upstream. AGPL-3.0-only;
separate-process bundling from AGPL Polygate is aggregation with
licence/notices + source pointer shipped. Aether's trademark
policy means the route stays labelled "WARP" with factual
attribution in notices only.

Decision: bundle pinned official Aether v2.5.0 binaries
(Windows x86_64, Linux x86_64 musl, Linux arm64 musl; upstream
SHA-256 verified at packaging, pinned hashes verified before
spawn, fail closed on mismatch/missing) at `aether/<platform>/`
beside the exe / in resources, like Psiphon. Rust owns discovery,
per-slot registration (fresh Aether TOML identities; usque JSON
identities are not importable), spawn/argv (`--masque --h2`,
SOCKS5 bind per pool slot), trace `warp=on` readiness gate,
rotate, restart/backoff, shutdown. Windows arm64 has no upstream
binary: explicit unsupported, fail closed.

Consequences: WARP identities are re-registered once per slot on
first connect (paced). Live WARP tunnel test mandatory before
cutover claim (LIVE-TEST-PLAN B2). If Aether qualification fails
live, usque-rs remains in tree as the rollback seam.

## ADR-021: Captcha backend — chromiumoxide (turbo-dom rejected for now)

Status: **accepted** (2026-12-19 — Bob: "Proceed with
chromiumoxide as captcha backend", after both spikes).

Context: chromiumoxide spike (`spikes/chromiumoxide/SPIKE-REPORT.md`):
0.7.0 builds, Aliyun SDK loads offline, live solve sandbox-blocked,
Chrome-for-Testing headless-shell ~125 MB zip / ~301 MB extracted
on Windows with **no redistribution grant**, est. 2–4 weeks to
production. Turbo-dom spike (`spikes/turbo-dom/SPIKE-REPORT.md`):
no-go as primary — MSVC-only SDK (Windows-gnu cross-build
blocker) and Aliyun init fails offline. Happy-dom JS sidecar
rejected (ADR-015/016 port-everything; Bob chose chromiumoxide).

Decision: implement `ChromiumBackend` in captcha-happy-rs over
CDP (fingerprint re-pin, Fetch funnel, trusted-input priming,
reuse/crash handling, deadline/lease integration, PoolDriver
wiring). Chromium is **not bundled** in artifacts: pinned
Chrome-for-Testing headless-shell is runtime-downloaded with
SHA-256 verification into the state dir on explicit install,
with truthful not-installed/installing/ready status. No silent
use of system browsers. Turbo-dom revisited only if a
Windows-gnu SDK appears or the build moves to MSVC.

Consequences: first captcha use needs a ~125 MB download;
artifacts unchanged in size. Live solve on Windows with a real
SceneId is the deciding test (LIVE-TEST-PLAN B1); sandbox live
solve remains unproven.

## ADR-022: Deliberate deviations from upstream for issues #13/#15/#16

Status: **accepted** (2026-12-19 — Bob: "Fold all three fixes into
the upgrade in progress"). The 0.8.0-beta.3 port is otherwise a
faithful port of upstream ea0ef58; these three items deliberately
deviate because upstream itself is defective/stale. Issue claims
are third-party reports, NOT independently live-verified in the
sandbox; port-side literals were verified in-tree.

1. **Issue #13 WorkBuddy catalog:** upstream `rpc()` sends no
   User-Agent; `GET /v3/config` rejects it (HTTP 400, code 12403,
   "check ua, get coding copilot version error"). Fix:
   `providers_workbuddy::user_agent_for(url)` sends the official
   three-segment desktop RPC UA on rpc/catalog/inference —
   GL `workbuddy-ai/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0`,
   CN `WorkBuddy/5.13.1 WorkBuddy/5.13.1 CLI/2.185.0`
   (official-client evidence: magpie-community/plugins#2732,
   vendor update feed + installer `app.asar` interceptor,
   2026-12-18); intl codebuddy.ai derived by the same pattern
   (`CodeBuddy/4.12.2 CodeBuddy/4.12.2 CLI/2.96.0`, not directly
   observed). Regression tests assert the UA header on the
   `/v3/config` fixture and chat. Live catalog unproven.
2. **Issue #15 DeepAI fingerprint:** APP_VERSION 0.3.54 → 0.3.60,
   DEFAULT_LANE 9 → 10, fallback glm-5.3-flash contextWindow
   320000 → 1048576 (incl. effective-context cap). Remaining #15
   items folded in 2026-12-20 (Bob queued them for the next
   rebuild): strict Linux machine-id guard (32-hex, non-zero) and
   `gpt-oss-120b` catalog filter.
3. **Issue #16 Z.ai fingerprint:** APP_VERSION 4.2.0 → 4.2.1, UA
   gains `ai-sdk/anthropic/3.0.81` segment. Header alignment
   beyond version+UA was initially NOT folded in (unknown upstream
   tolerance, per the issue's own caution).
   **Amendment 2026-12-20 (later): header alignment DONE** —
   drop `accept-language`/`sec-fetch-mode`, conditional
   `anthropic-beta`, `x-api-key` on billing only, UA
   `node.js/24` unpinned (do not pin a patch version). Tests 4/4
   + free_zai_admin 8/8 offline; live Z.ai chat/billing still to
   prove (LIVE-TEST-PLAN A31).

Consequences: future upstream syncs must not silently revert
these literals; re-check against official client versions when
upstream fixes the issues.

## ADR-019 amendment 2026-12-21: OpenCode 2.6.6
Bob: "upgrade opencode client to 2.6.6 (latest)". Verified npm
`latest` + GitHub releases/latest = 2.6.6 (2026-12-20), ahead of
upstream Polygate's 2.3.0 pin. Bundled `agent/2.6.6/`, SHA-512
pins updated both arches, exe 273,736,584 B SHA-256
0288c42b…cb9b. Serve API probed with Linux 2.6.6 binary vs 2.3.0:
auth/info/config/skill/model/agent/session shapes unchanged; one
race found — 2.6.6 answers /api/info before location config is
applied (~5-10 s), so supervisor self-test now retries until the
health deadline instead of failing on first query. Identity
presented version (free bridge recipe) unchanged, separate
decision. Live Windows agent execution still to prove.

## ADR-020 amendment 2026-12-21: Aether flags, sidecar kept
Bob asked to upgrade Aether to latest with his exact flag set,
asked whether Aether (Rust) can be embedded, then decided
"keep it as sidecar". v2.5.0 is still latest upstream
(2026-12-21 check), so binaries/pins unchanged. Tunnel argv now
starts with Bob's exact 27 args verbatim (`AETHER_BOB_ARGS` in
warp_aether.rs: --protocol masque --scan balanced --ip v4
--masque-sni www.grok.com, TLS ciphers/groups/sigalgs/cert
compression/ALPS/trust anchors/server padding/GREASE, --opener
stun --quick-reconnect), then supervisor args
--bind/--config/--masque-config/--dns/--tls-verify/--log-level
(+ --peer/--fragment when configured). Previous --masque --h2 -4
dropped as duplicates/conflicts: MASQUE carrier is now HTTP/3
per Bob's flags. Flags verified present in v2.5.0 --help and a
sandbox start parsed them (registration failed on sandbox
network, tunnel live-unproven).

## Tray 2026-12-21: frontend only, upstream menu
Bob: "keep updated menu of trayicon only for frontend". Backend
stays headless (no backend tray). Desktop tray updated to latest
upstream (ea0ef58, unchanged): Gateway · health status item,
Open Polygate, Pause/Resume gateway, Compact/Full view, Exit;
tooltip Polygate · health · 127.0.0.1:port, refreshed 5 s from
in-process readiness. Architecture: desktop embeds the same
backend in-process (ADR-002) and needs no separate backend exe;
backend alone serves gateway+dashboard+settings via admin API,
desktop adds window/tray/notifications/autostart and the
Windows-desktop-only agent execution gate.

## Surfshark 2026-12-21: no WireGuard executable
Bob: "where is wireguard executable of surfshark?" There is
none by design: native Rust wireproxy-rs (boringtun + smoltcp
netstack) in backend. Dashboard/guide wording corrected (was
"wireproxy (ISC licence)"), Doctor gained a non-blocking
surfshark-wireguard native check. Live tunnel unproven.

## State location unification 2026-12-21
Verified split: standalone backend Windows
`%LOCALAPPDATA%\Polygate\state` (state.ts default), original
Electron desktop `%APPDATA%\Polygate\state` (userData/state,
POLYGATE_STATE forced), port desktop
`%APPDATA%\dev.polygate.desktop\state` (Tauri app_config_dir).
Desktop now uses the backend default (single location);
POLYGATE_STATE wins, POLYGATE_USER_DATA/state preserves original
behaviour. Legacy port + Electron folders migrate
copy-if-absent on first run, never overwritten/deleted.
Linux: unified `$XDG_STATE_HOME/polygate` or
`~/.local/state/polygate`; legacy `~/.config/dev.polygate.desktop/state`
and `~/.config/Polygate/state`.

## ADR-020 amendment 2026-12-21: Aether v2.5.4 (patterniha fork)
Bundled Aether upgraded from CluvexStudio/Aether v2.5.0 to
patterniha/Aether v2.5.4 (fork of CluvexStudio/Aether,
AGPL-3.0-only, release 2026-12-20, commit 84b2eb3c…). Official
unmodified archives (Windows x86_64 zip, Linux x86_64/aarch64
musl tar.gz) verified against per-archive `.sha256` +
`SHA256SUMS.txt`; binaries + `LICENSES/` extracted to
`resources/aether/`, pins + `AETHER_VERSION=2.5.4` updated in
`warp_aether.rs` (archive/binary hashes in
`resources/aether/README.md`). Bob's exact 27 tunnel flags
unchanged; every flag re-verified present in v2.5.4 `--help`,
Linux binary reports `aether 2.5.4`. Sidecar model, WARP
labelling, fail-closed pin check unchanged; no Windows arm64
build in the fork either. Live tunnel still to prove
(LIVE-TEST-PLAN B2). This supersedes the "v2.5.0 still latest
upstream" note in the earlier 2026-12-21 amendment above.

## ADR-018 amendment 2026-12-21: Psiphon sidecar upgraded to 2026-12-04 build
Bundled official `psiphon-tunnel-core` upgraded from
psiphon-tunnel-core-binaries commit
`c49818e8b2fe7b64657aea27b53f12d1374d21eb` (2026-11-10,
tunnel-core `59c68e0e05`) to latest upstream commit
`5ef8dc79dc7cb19b0db998bbe6c595e856f49439` (2026-12-04,
tunnel-core `f58f61c2c1`; windows commit `5a650eb2…` and linux
commit `5ef8dc79…` same day/core). Windows i686 + Linux x86-64
binaries replaced unchanged in `resources/psiphon/` (hashes in
its `sha256.txt`/`README.md`); still no official Linux arm64
build. `psiphon.json` (incl. `ClientVersion` 189 — host-app
version supplied by the Psiphon Network, not the core revision)
and `server-list.dat` kept: every config field Polygate emits
keeps its name/type upstream, ConsoleClient `-config`/
`-serverList` flags and notice format unchanged, GPL-3.0
`LICENSE` byte-identical. No version/commit pin exists in code,
Doctor, or status. Live tunnel still to prove (LIVE-TEST-PLAN
B3); shipped artifacts still carry the 2026-11-10 build until
the next rebuild.

## Tor exit prototype 2026-12-22 (Bob: opt-in, both modes A/B)
Bundled Aether v2.5.4 embeds arti; re-verified 2026-12-22:
patterniha v2.5.4 still latest release, fork HEAD = release
commit 84b2eb3c…, official CluvexStudio v2.5.0, PattN pins same
v2.5.4 — no upgrade. `pt/lyrebird[.exe]` now shipped for
win/linux-x64/linux-arm64 from the same verified archives,
SHA-256 pinned in `backend-rs/src/tor.rs`, verified before spawn
(licences already shipped). Modes: A `tor-only` plain Tor SOCKS;
B `warp-tor` Bob's current WARP flags verbatim (grok SNI, no
--tls-server-padding) + `--tor --tor-bind` allocated, supervisor
appends bind/own identity/dns/tls-verify/log-level/tor-dir/
tor-pt. `--tor-reverse` not offered. Settings `tor{enabled:false,
mode,bridges:auto|always|off|custom+lines,autoStart:false}`;
`/admin/tor/status|connect|disconnect|settings` mirror Psiphon
shapes; managed route `tor` socks5://127.0.0.1:<port> ensured on
connect/status-heal, Routing toggle delegates connect/disconnect,
explicit stop disables row + falls back. Tor is excluded from
auto-rotation spread and failover candidates (transport.rs) —
manual selection only; panel warns slow/poor exit reputation/
rotating IP/no country/no renew. Doctor `tor-exit` check;
Job Object/pid-record/bounded shutdown like WARP (tray Exit
leaves no tor aether). Unix child umask 077 + owner-only tor
state (arti fs-mistrust). Linux smoke: bootstrap reached 8%
(handshaking) then sandbox egress blocked circuits; lyrebird
speaks obfs4/snowflake/meek_lite. Live Tor/WARP-Tor unproven —
Bob A/B decides.
