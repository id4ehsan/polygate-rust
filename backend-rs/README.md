# backend-rs — Polygate backend core + MCP/agent/HTTPS integration

Native Rust crate (axum + tokio + reqwest), **wired into the Tauri
shell** (`rust/desktop-tauri`, in-process per ADR-002) and integrating
the sibling `mcp-rs` / `agent-rs` / `acme-rs` crates
(`src/integration.rs`). The front door (`rust/app`) is untouched and
still proxies 100% to the original; the wired builds serve the
recorded surface themselves (see "Replay / fallback" below).
No rust-anything
bridge/gate applies (native crate, like `server-rs`); equivalence
evidence is the Bun-generated fixtures + characterization tests below,
derived offline from `original/backend/*.ts`. **This is not the full
backend** — see "501 / not ported" for the explicit remainder. Nothing
here fakes success: unported subsystems answer 501 after their gates.

## Scope (ported)

1. **Vault + backup** (`src/vault.rs`, ADR-005,
   `rust/research/vault-compat.md`)
   - `settings.vault`: IV(12)‖tag(16)‖ciphertext, AES-256-GCM, no AAD,
     fresh CSPRNG IV per write, atomic temp+fsync+rename, mode 0600.
   - `vault.key`: raw 32 bytes, `create_new` (original `'wx'`), race
     re-read; read-only mode = ephemeral key, nothing created.
   - Unreadable vault: read-write renames to
     `settings.vault.unreadable-<ms>` and loads defaults; read-only
     throws and changes nothing; rename failure throws.
   - Settings kept as raw `serde_json::Value` with `preserve_order`, so
     unknown fields round-trip (trap T7).
   - Admin password: scrypt N=16384 r=8 p=1, salt = the 32-char **hex
     string** bytes (T5), password UTF-8 (T6 proven by fixture).
   - Session cookie: HMAC-SHA256 `deriveKey('polygate-session')`,
     epoch + expiry validation, cookie string shape.
   - Backup v1: create/open, scrypt N=32768 writer, reader N allow-list
     16384/32768/65536 + r=8/p=1 checked before KDF, `admin` stripped,
     ≥8-char passphrase (UTF-16 length, as JS).
   - **Backup validation + restore merge** (`validateBackupSettings` /
     `openBackup` / `restoreBackup`): rejects non-object/`__proto__`,
     missing/non-array providers/routes/keys, empty keys, malformed or
     duplicate provider/route/key ids, queue settings outside
     maxConcurrent 0–64 / maxQueue 0–512 / timeoutMs 1000–600000 /
     retries 0–2, malformed MCP servers and duplicate MCP id/name —
     with the original's error messages. Plain merge over initial
     settings (**no** `noLimitDefaults`, matching the original),
     built-ins re-added, `direct` route guaranteed. Restore preserves
     the current admin password and HTTPS settings; a non-local session
     cannot import local-program paths (WARP helper, Z.ai generator
     `pythonExe`/`zcodeautoDir`, DeepAI proof helper) or stdio MCP
     servers (current local stdio servers are retained). Restore side
     effects (closing DeepAI proof helpers, Psiphon/Surfshark
     reconcile, queue drain, MCP sync) are **not** ported.
2. **Settings merge** (`src/settings.rs`, state.ts):
   `initialSettings` (built-in order OpenCode Free, Kilo, Z.ai, DeepAI,
   NexaModel; one enabled local key `pg_` + 48 hex), `withBuiltIns`
   (adds missing built-ins, stable-sorts built-ins first, keeps saved
   built-ins as-is), `noLimitDefaults` (one-time migration of the old
   default 4 → 0 for gateway + keys), load merge
   `{...initial, ...noLimitDefaults(parsed)}` + built-ins,
   `publicSettings` masking (drops `admin`/`zai`/`deepai`/`surfshark`,
   masks deploy tokens, notify webhook, provider keys, route
   tokens/URLs, MCP header/env/query secrets), `redactError` secret
   scrubbing incl. Bearer tokens. URL normalisation approximates
   WHATWG URL (e.g. bare-origin trailing slash may differ).
3. **activity.sqlite** (`src/activity.rs`): schema DDL replayed
   verbatim (models/requests + fault/detail/session/accountId ALTERs,
   partial indexes, usage_daily/keys/accounts/hourly, route_outcomes),
   WAL with the returned journal mode checked, rollup backfills only
   when empty, `migrateHourly` gated on `user_version` in one
   transaction (T10), `record()` rollups + prune (7 d/100 k requests,
   400 d daily, 72 h hourly, 90 d outcomes), `tallyRoute`, model
   save/load. Read-only snapshot: serialize → patch header bytes 18/19
   to 1 → deserialize in memory (T9); the file is never modified.
   Query helpers: `logs`, `stats`, `session_usage`, `request_detail`,
   recent failure/baseline details, `usage_penalties`, `remove_model`,
   `clear_requests`.
4. **Metrics** (`src/metrics.rs`, metrics.ts): 1h/6h/24h windows
   (complete-hour rollups + edge detail), success rate, tokens,
   avg/p50/p95/p99, rpm/tpm, tokens/sec, byModel/byRoute/byStatus/
   byProvider/byLink/byKey/byAccount, previous-period requests, top
   failures (digit-masked grouping, 499 excluded, top 5), key
   summaries; Prometheus exposition (`/metrics`, original metric
   names/labels); daily usage (7/30/90/365, zero-filled series,
   model/route/key/account groups, totals/activeDays/busiest); relay
   report (outcome counts, active days, region extraction, tone/advice).
5. **Gateway + inference** (`src/gateway.rs`, `src/config.rs`,
   `src/providers.rs`): host pinning, dashboard-path prefix/redirects,
   /v1 + /mcp CORS (incl. on errors), cross-origin refusal,
   `GET /health` + `/healthz` exact shape, computed `/readyz`
   (paused/starting/attention/ready with blocking issues),
   `/metrics` gate, `/admin/whoami|login|logout|session` (login gate
   5/10 min), password change, manager-only password reset,
   signout-all, admin gate (Bearer admin token = manager, or session
   cookie → 401 `Sign in required`), client-key gate (Bearer/x-api-key;
   invalid-key gate 30/5 min, disabled/expired 403, budget 429
   `insufficient_quota`, rpm/tpm windows, model grants), static UI
   serving with the original CSP / 503 `UI is not built` shape, 404
   `Endpoint not found` shape. **There is no 405 in the original** —
   wrong methods fall through the if-chain; tests pin this.
   - `GET /v1/models`: `auto`, enabled chains, enabled-provider
     models, key filtering.
   - Inference: `POST /v1/chat/completions`, `/v1/completions`,
     `/v1/responses`, `/v1/messages`, `/v1/messages/count_tokens`.
     Candidate selection (exact id/upstream id, auto/smart/fast,
     chains incl. auto steps, capability filtering with fallback,
     cooldown/unknown/disabled/permission errors), admission queue
     (global + per-key concurrency, bounded waiting room, 429
     `queue_full`/`queue_timeout` + retry-after 3), retries (0–2),
     upstream timeout, output-limit clamp + Kilo 4096 retry + named
     output-limit retry, Kilo paid-model 401→404, fallback on
     429/5xx/501/503 and chain/multi-candidate 401/403/404/410, model
     health/cooldown classification, activity + key-usage recording,
     `x-polygate-model/route/chain/skipped` headers, anthropic-shaped
     errors on the anthropic protocol.
   - Protocol conversion (`toChat`/`fromChat` subset): anthropic
     system/messages/text/image/tool_use/tool_result/tools, responses
     instructions/input/function calls/outputs/tools, completions
     prompt; streaming reframe incremental for every protocol (chat
     passthrough, completions/anthropic/responses transformed event by
     event — see Incremental streaming below; buffered synthesis only
     for non-SSE upstream bodies); truncated stream → in-band protocol
     error + `[DONE]`, recorded 502; non-stream → 502. **Partial** vs
     the full `adapters.mjs` / `rust/protocols-rs` surface.
   - Providers via an injectable `Upstream` trait (+ deterministic
     `MockUpstream` for tests): **openai** and **kilo** kinds are real
     (reqwest, direct routes only, `{base}/chat/completions` with
     `stream:true` forced and upstream model id substituted, bearer
     only when a key is saved, catalog `GET {base}/models`, Kilo free
     filter `isFree === true` minus content-safety/guard/moderation,
     redirects disabled). **zai** (`src/providers_zai.rs` +
     `providers_zai_harness.rs`): pooled/single account selection
     (round_robin/lru/least_in_flight/quota_aware/drain_first),
     Anthropic-shaped upstream with ZCode system envelope, SSE →
     chat conversion (reasoning/tool calls/usage), quota/block/auth/
     overload classification with pool rotation, edge-block breaker,
     static GLM-5.4/GLM-5.3-Flash catalog (empty with no enabled
     account). **deepai** (`src/providers_deepai.rs`): pooled
     accounts, lane/machine-fingerprint/proof(off|random|helper)
     headers,
     check-in/theos probe, catalog from `/deepai_code/models` with
     fallback model, chat + responses lanes, shape-400 fallback,
     error classification/rotation. **opencode**
     (`src/providers_opencode.rs`): typed catalog, throwaway
     session/message/delete inference. Provider traffic rides the
     resolved exit plan (`RouteClient` in providers.rs: relay rewrite,
     proxy/bridge client, WARP/Psiphon fail closed Unsupported).
     **free** kind is integrated via the server-rs bridge (Task A
     below; TLS-fingerprint + buffered-bridge gaps documented there).
     Inference-path account mutations land in shared in-memory
     settings and persist on the next settings save; admin routes
     persist immediately. Zai overload backoff is capped at 2s
     (original 2s–60s, up to 11 tries kept); zai token refresh on
     401, pacing, affinity and in-flight slots are not ported;
     deepai oversized-body compaction, sticky affinity/in-flight
     slots and in-chat lane auto-detection are not ported. Proof
     helper mode is real (Task B below).
   - **Incremental streaming** (`src/streaming.rs`): client-streaming
     over an SSE upstream forwards chunk-by-chunk through a raw
     streaming `Body` (one upstream chunk per downstream poll once
     the bounded output queue drains, idle wall = timeoutMs, 1 h
     ceiling): chat verbatim after CRLF→LF (`relay_stream`),
     anthropic/responses/completions re-framed event by event
     (`transform_stream`; envelope first, live text/thinking/reasoning
     deltas, tool blocks buffered for contiguity as in adapters.mjs,
     protocol closing sequence + usage; anthropic/completions end
     with `[DONE]`, responses at `response.completed`/`incomplete`).
     Truncated/stalled/errored → in-band protocol error frame
     (`event: error` anthropic/responses, `data: {"error":…}`
     chat/completions) + `[DONE]`, recorded 502; client disconnect
     (incl. real TCP hangup) drops upstream, recorded 499; settle
     callback records/classifies/charges usage exactly once and holds
     the admission guard for the stream's life. Buffered collection
     remains only for non-streaming clients and non-SSE upstream
     bodies.
     Token reservation holds are not ported; concurrent budget/tpm
     enforcement is simplified.
   - Env (ADR-005 preserved): `POLYGATE_PORT` (4317),
     `POLYGATE_HOST` (127.0.0.1), `POLYGATE_STATE`,
     `POLYGATE_ADMIN_TOKEN`, `POLYGATE_ADMIN_PASSWORD`,
     `POLYGATE_DESKTOP`, `POLYGATE_READ_ONLY_STATE`,
     `POLYGATE_TEST_MODE`, `POLYGATE_NO_DISCOVERY`,
     `POLYGATE_ALLOWED_HOSTS`, `POLYGATE_TRUST_PROXY` (hops capped 10),
     `POLYGATE_DASHBOARD_PATH` (validated), `POLYGATE_COOKIE_SECURE`,
     `POLYGATE_UI_DIST`, `POLYGATE_DEV`, `POLYGATE_PUBLIC_IP`,
     `POLYGATE_ACME_DIRECTORY`. Binary merges loaded settings,
     persists at startup (unless read-only), wires vault + activity,
     writes `admin-token` (0600) when no env token, prints a
     `polygateReady` JSON line (plus `backendRs:true`).
6. **Admin surface** (`src/admin.rs` + `src/integration.rs`): 39 routes
   in admin.rs, plus MCP admin (10), HTTPS admin (4) and the agent
   interface (45, execution 501) from integration.rs —
   `GET /admin/state|metrics|usage|relays/report|events|events/export|
   request|diagnostics|notifications|proxies/sources`;
   `POST /admin/settings|checklist/ack|chains/save|chains/delete|
   route-preview|discover|probe|model|providers|providers/delete|
   providers/detect|routes|routes/toggle|routes/resume|routes/delete|
   relays/token/forget|keys|keys/update|keys/delete|logs/clear|
   events/clear|notifications/read|notifications/clear|notify/settings|
   notify/test|pool/settings|proxies/sources|backup/export|
   backup/restore`.
   Settings mutations persist through the vault (candidate written
   before the in-memory swap). Discover uses the upstream catalog for
   openai/kilo (selected-model filtering, catalog retirement rules,
   single-provider error vs full-refresh collected 502
   `catalog_error`); opencode typed models are added directly;
   zai/deepai catalogs are real (free-catalog retirement rules for
   free/kilo/zai/deepai). Zai/DeepAI admin
   (`src/admin_providers.rs` + `src/admin_zai.rs` +
   `src/admin_deepai.rs`): state/availability/settings, account
   CRUD, zai import/import-bulk (balance-checked)/refresh/
   refresh-all/export/export-all/purge-drained/breaker-reset/
   account-password + remaining zai surfaces (Task A), deepai
   add/probe/probe-all/usage/detect-lane + OAuth login/import-app/
   app-status/routing (Task B); login status/cancel report the real
   runtime session. Password disclosure gates
   on desktop/local-manager trust with no forwarded headers
   (original: loopback IP; no ConnectInfo in the admin path).
   DeepAI extensions are real: `POST /v1/audio/transcriptions`,
   `POST /v1/deepai/web_search|find_service`,
   `GET /v1/deepai/theos|usage` (client-key gate first).
   Notify test does a real webhook POST (Discord/Slack/generic
   payloads). Known simplifications: `/admin/state` reports
   `identity: null`, `checks: {}`, `runtime: "rust"` (original reports
   the Bun version), simplified readiness checklist / routeInfo /
   backup chain; event log and notifications are **in-memory only**
   (original persists `notifications.json` + logbook); key expiry
   accepts epoch ms or ISO date/datetime (other `Date.parse` formats
   rejected).
7. **Integrated subsystems** (`src/integration.rs`):
   - **MCP hub** (mcp-rs): `/mcp` + `/mcp/<scope>` delegated to the hub
     router (OPTIONS, hub-disabled 404 before auth, client-key gate
     with the gateway's recorded error types, GET 405 / DELETE 204,
     batch, lax sessions); `/admin/mcp` state/settings/servers CRUD/
     toggle/tools/reconnect/test/call/import per original `mcpAdmin`,
     persisted through the vault with hub sync on every settings
     change; agent catalog/selection at `/admin/agent/mcp`.
     Built-in tools execute over real gateway state
     (`src/builtins.rs`): gateway_status/list_models/list_routes/
     recent_errors/read_logs/list_mcp_servers from settings/models/
     event log/hub; test_route really tests the direct route via the
     upstream (catalog + small chat check) and answers a tool error
     for non-direct routes (exit transport not ported), never a
     reroute. Downstream HTTP is direct-only
     (`ReqwestTransport` refuses non-`direct` routes instead of
     rerouting; routed fetcher not ported). Stdio/HTTP/SSE downstream
     servers are mcp-rs's real channels.
   - **Agent interface** (agent-rs): `/admin/agent/*` behind the admin
     gate (401 first, then the desktop-only 404 off-desktop), backed
     by `NativeAgentService`: every execution operation (44 routes
     plus `engine/stop`, which agent-rs's table omits and this crate
     answers itself) is **501 `agent_unsupported`** — no fake
     sessions/events. Only the MCP catalog/selection above is real.
     Native core funding is Bob's pending decision.
   - **HTTPS/ACME** (acme-rs): `/admin/https` status/apply/renew/
     disable (desktop installs get the original 404), settings
     persisted through the vault, host-header allowance for the
     configured domain/IP, port-80 challenge/redirect listener
     (started at boot by the binary for configured domain/ip modes,
     lazily on apply), renewal scheduler (+30 s, then 6 h, server
     installs). **Listener rebinding is wired** for hosts that
     attach the acme-rs `ListenerController` (the backend binary
     does; Tauri does not yet, and HTTPS admin is a desktop 404
     there): candidate-bind first on address change, same-address
     plain<->TLS swap with rollback to the previous listener on
     failure, TLS renewal hot-reloads the cert, loopback recovery
     never serves public plaintext. Boot applies the configured
     listener plan. Public-IP detection is the
     `POLYGATE_PUBLIC_IP` override only (trace/ipify chain not
     ported). No live ACME test has been run.
   - **Shutdown:** `POST /admin/shutdown` answers `{ok:true}` and
     fires the host hook after 100 ms when one is wired (backend
     binary: graceful close; Tauri: app exit); without a hook it
     stays 501.
8. **SSE proxy primitive** (`src/sse.rs`, `rust/research/axum-sse.md`):
   raw streaming `Body::from_stream`, **not** `Sse<Event>`; verbatim
   forwarding after stateful CRLF→LF normalisation; `data:` observer
   ([DONE]/finish_reason/message_stop); one upstream chunk per
   downstream poll (backpressure by construction); truncated/stalled/
   error stream → in-band `data: {"error":{"type":"upstream_error",…}}`
   + `[DONE]`, outcome 502; client disconnect (stream drop, incl. real
   TCP hangup through hyper) → cancel token tripped, outcome 499.
   Wired into inference via `src/streaming.rs` (above).


9. **Non-direct transport + exit engines** (`src/transport.rs`,
   `src/engines.rs`; tests `tests/transport_engines.rs`, offline mocks):
   route selection (`routeFor`/`routeForProvider`/`routeAfter`/
   `exhaustedRouteAfter`/failover order/spread strategies/provider
   lists/paused/backups/Z.ai steady exit), health (circuit breaker
   3 failures → 30 s doubling to 5 min, exhausted/Kilo marks, plain
   error wording), relay request shaping + redirect/platform-off
   detection + reroll gate, proxy/SOCKS exit plans with a loopback
   CONNECT bridge (SOCKS4/4a/5 client dialer, domain targets resolved
   by the proxy). Provider HTTP (`providers.rs`) resolves a plan per
   request: **proxy and relay routes carry traffic; the proxy pool
   picks a verified proxy; Surfshark uses wireproxy-rs netstack
   tunnels (boringtun + smoltcp, gotatun not adopted) behind the
   bridge once connected and handshake-ready; WARP (usque MASQUE
   Unsupported) and Psiphon (tunnel Unsupported) fail closed with
   explicit errors — never a silent direct dial.** Engines: generic
   exit-group selection/health (per-scope spent/Kilo marks, renew
   budget 3/h), WARP status/settings over usque-rs (connect/rotate/
   install 501), Psiphon status/settings over psiphon-rs Manager
   (connect/renew/update 501), Surfshark server-list parsing, key
   validation, netstack connect/disconnect/renew/status, proxy-pool
   entries/health/pick/report/exhausted/summary + stored-pool and
   pool-health persistence, proxy candidate parsing (text/HTML/JSON,
   public-host guard, https-proxy warning), alive/API verification
   through each proxy, list download with public-host/redirect guard,
   probe provider check runs (429 halt, model-scope limits, auto-check
   due/backoff), relay deploy/inspect/update/remove in `src/relays.rs` (templates embedded byte-identical under `resources/relays/`, mock-platform tested; real deploy is a mandatory live test).
   Admin routes added via `engines::admin_engines` hook in admin.rs:
   `GET /admin/pool`, `POST /admin/pool/test` (quick only; deep =
   501), `pool/stop|role`, `proxy/attach`, `proxies/scan|import|stop|
   remove`, `proxies/sources/test`, `probe/provider`, `routes/test`
   (catalog reachability; chat canary not ported), `relays/deploy|
   inspect|update|remove` (relays.rs). WARP/Psiphon/
   Surfshark admin control is `src/sidecars.rs`, wired to
   `engines::SurfsharkEngine` connect/disconnect/renew (501 only on
   an Unsupported transport error). Exhaustion judging/canary (`judgeExhaustion`, `checkChat`),
   deep pool model tests and exit-IP learning remain unported. Surfshark netstack is offline-tested only; a live
   Surfshark test is mandatory before cutover.

## 501 / not ported (explicit, after gates)

Final-gaps checkpoint 2026-12-13: relay deploy/inspect/update/remove,
Z.ai captcha-cards, generator open-log, MCP routed fetcher, and the
shutdown host hook are ported (offline/mock-tested; live tests below).
`UNSUPPORTED_ADMIN_PREFIXES` is empty; unknown admin paths answer the
original 404 `Admin endpoint not found`. Remaining explicit
501/Unsupported, all decision-blocked: captcha mint while the
captcha-happy shim cannot solve (Bob backend decision), WARP
connect/rotate (MASQUE data plane 6-11wk) + Psiphon
connect/renew/update (do-not-reimplement verdict), any exit resolving
to WARP/Psiphon (fail closed, never silent direct), agent execution
501 `agent_unsupported` (native OpenCode core 4-8mo), updates
`canInstall:false` (updater signing/flavour), Windows portable exe +
PowerShell swap (no Tauri equivalent), deep pool tests
(`pool/find`, `pool/test` deep), socket peer IP (login gate keys on
trusted-proxy XFF or `"unknown"` until ConnectInfo is wired), free
provider true upstream-incremental SSE emission (server-rs sync core;
egress chunked + disconnect-abort adapter done), relay
request-cancellation cleanup (no cancel signal in Rust admin).

## Crates (pinned, Cargo.lock committed)

Sibling path deps: `mcp-rs` (rmcp 3.13.0), `agent-rs` (opencode-rs),
`acme-rs` (instant-acme 0.8.6), plus `async-trait` 0.1.92 and
`tower` 0.5.3 (`util`, for delegating to the sibling routers).

Network was available and the reqwest 0.12.28 crate was already in the
local registry cache; no substitutions. Direct deps exact-pinned:
axum 0.8.9, tokio 1.54.2, **reqwest 0.12.28** (new;
`default-features = false`, `rustls-tls` + `stream` + `json`), aes-gcm
0.10.3, scrypt 0.11.0 (Params 4-arg shape, T4), hmac 0.12.1, sha2
0.10.9, rusqlite 0.37.0 (`bundled` = SQLite 3.50.2 via libsqlite3-sys
0.35.0, `serialize`), serde_json 1.0.157 (`preserve_order`), base64
0.22.1, bytes 1.12.2, futures 0.3.34, getrandom 0.3.4. Adding reqwest
locked 81 additional transitive packages. No async-stream /
tokio-util: `unfold` + a small local cancel token instead.

## Fixtures

`fixtures/` generated by running the **original** Bun code offline
(`fixtures/generate.ts` imports `original/backend/{state,backup,auth}.ts`,
state under `$HOME/workspace/.cache/`, test-mode env; original verified
clean after). Contains `vault.key`, `settings.vault`, `activity.sqlite`,
`backup-{ascii,unicode}.pgbackup`, `manifest.json` (known passphrases /
admin hash; all secrets fixture-only). Note the generator uses
today-01:00-UTC request times because the original `record()` prunes
requests older than 7 days against the wall clock.
Reverse direction verified manually: `examples/write_fixture_state.rs`
writes a state dir, then the original under
`POLYGATE_READ_ONLY_STATE=1 bun fixtures/verify-rust-vault.ts` opens it
(marker `written-by-rust-✓`, built-ins re-added by the original).

## Tests / bench (offline only)

```
PATH=$HOME/.cargo/bin:$PATH TMPDIR=$HOME/.tmp \
  CARGO_BUILD_BUILD_DIR=$HOME/workspace/.cache/cargo-build/backend-rs-a \
  cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

- cargo test: **101 passed, 0 failed** (2026-12-13 Task B checkpoint:
  92 baseline + 3 admin_deepai unit + 1 deepai OAuth/import/routing/
  proof integration + 5 streaming-transform; earlier 84 at the
  providers/transport/streaming checkpoint — vault fixtures 8, activity 4, gateway
  recorded-surface 7, SSE 9, integration 6, backend-core characterization 18:
  settings merge/masking/redaction, backup validation/restore merge,
  metrics/usage/relay report on seeded activity, admin surface incl.
  vault persistence, inference chat/stream/protocols/errors/output-
  limit retry against `MockUpstream` — no live endpoints, no real
  credentials). Debug suite is slow (scrypt in backup/vault tests).
- clippy `--all-targets -D warnings`: clean. `cargo fmt --check`: clean.
- Bench: not re-run for part A. Prior numbers (release, this VM):
  vault encrypt 18.2 µs/op, decrypt 104.7 µs/op (~4.5 KiB file,
  includes JSON), admin scrypt 56.2 ms, SSE proxy 10 000×1 KiB chunks
  = 10.3 MB in 35.5 ms (~278 MiB/s).

Gate/replay (2026-12-12): no rust-anything gate for this native
crate. Front-door replay 136/136, fallback 100.0% (136/136 answered
by the original; it still proxies everything). Wired backend binary
(server mode, `POLYGATE_UI_DIST` pointing nowhere, fresh state):
**136/136** exact. Wired Tauri build: **132/136**, the 4 differences
being intended desktop behaviour (UI served 200 vs recorded 503
no-dist ×3, whoami `mode:"desktop"` vs `"server"`). For both wired
builds every recorded case is served by Rust with no original
process — fallback 0% on the recorded surface — with the 501/gap
routes above outside that surface. The 2,778 uncovered obligations
are not waived. Coordinator owns MAP/HANDOFF updates.

## Task A — free provider + remaining Z.ai admin (2026-12-13)

Offline mocks only; no live endpoints/credentials/logins/claims.
backend-rs **92/92 tests** (84 baseline + 8 new in
`tests/free_zai_admin.rs`), clippy `--all-targets -D warnings`
clean, `cargo fmt --check` clean. Wired replay not re-run: HANDOFF
records the coordinator's wired-backend replay (136/136, fresh
state, `POLYGATE_UI_DIST=/nonexistent`) but not its exact command.

### Free provider (`src/providers_free.rs`)
server-rs bridge integrated in-process (replaces loopback bridge
server + shared secret): identity/session via identity-rs cutover
(refresh/ensure-fresh/gate-rejection/strict catalog + recipe,
CSPRNG session ids, tool list), chat + strict catalog behind the
gateway gates, SSE adapter re-emitting buffered bridge output at
event boundaries, egress riding the resolved exit plan
(direct/proxy/relay/pool/Surfshark carry; WARP/Psiphon fail closed
501 before any dial). `POST /admin/identity/refresh` implemented
(free route when enabled, else direct, as `syncIdentity()`);
`/admin/state` identity is the real `identityState()` shape.
Honest gaps, no parity claim: **TLS fingerprint** — reqwest/rustls
does not reproduce Bun's ClientHello; the upstream gate may refuse
it as it refuses Node, unmeasured without a live test. Bridge core
is synchronous/buffered (free SSE not incremental, disconnect does
not abort upstream, requests serialised through one gate);
ensure-fresh is synchronous TTL-gated so its fetch cannot outlive
the request's exit plan; bridge panel/proxy/self-update admin not
exposed (`AUTO_UPDATE` forced off, as `providers.ts`).

### Remaining Z.ai admin (`src/admin_zai.rs`)
Native state machines/admin shapes over `settings.zai.*` +
process runtime; upstream calls ride the zai exit plan (WARP/
Psiphon fail closed), Cloudflare/mail direct as in the original
(mock seams `POLYGATE_CF_API_BASE`, `POLYGATE_MAIL_WORKER_ORIGIN`).
Implemented: device login (init/poll/import, authorize-host
allowlist), import-app + zcode-status (AES-256-GCM credential
decrypt; running-process detection not reproduced, `running:false`),
captcha status/config/mint via `captcha-happy-rs` trait — shim
backend cannot solve, mint is explicit 501, no fake tickets,
`ZAI_CAPTCHA_PARAM` forced param preserved; claims (balance/
preview/marketing offers, claim codes incl. 3007 needs-captcha,
batch + schedule + weekend window, chat-token OAuth exchange);
mail (settings/masking, delivery verification, preflight, deploy
with embedded `resources/mail-worker.js` ported verbatim from
`original/resources/mail-worker/`, route with confirmation
fingerprint, inbox test, block/clear + ledger); generator/
autogen (settings validation/masking, worker spawn of configured
Python `main.py` only when mail ready + scripts/Python exist —
explicit errors otherwise, log capture/redaction, stop/remove/
clear/logs/password/log/open-log gates, import-results balance-
checked; autogen config validation + goal/attempts controller);
doctor report + repair state machine (venv/deps/chromium, no fake
success; captcha check honestly not-ok/optional); client-sync
(JSONC inspect/dry-run/sync with backup, custom-path local gate;
sync rewrites pretty JSON rather than textual patching); proxies
(status/mark/clear ledgers, verify job probing pool.json entries,
empty pool explicit 400).
Captcha-cards ported 2026-12-13 (publish/list/solve/refresh/abandon/
resolve/wait/images, stale pruning); unknown `/admin/zai/*` answers
the original 404. Remaining 501 in this scope: captcha mint while
shim-only. Generator open-log: non-Windows original 400, Windows
cfg-gated `os.startfile` (live Windows test mandatory).
Pending Bob decisions not assumed: captcha backend, updater
signing, Psiphon/OpenCode, gotatun, identity size, MCP strict,
2,778 obligations.

## Task B — DeepAI OAuth/import/routing/proof + incremental transforms (2026-12-13)

Offline mocks only; no live endpoints/credentials/logins. backend-rs
**101/101 tests** (92 baseline + 9 new: 3 unit in
`src/admin_deepai.rs`, `tests/deepai_admin_routing.rs` 1 sequential
integration, `tests/streaming_transforms.rs` 5), clippy
`--all-targets -D warnings` clean, `cargo fmt --check` clean. Wired
replay not re-run (exact command not recorded; coordinator's
136/136 stands). `original/` verified clean.

### DeepAI remaining surfaces (`src/admin_deepai.rs`, proof in `src/providers_deepai.rs`)
- **OAuth login**: `login/start|status|cancel|callback` — PKCE S256,
  64-hex state (constant-time compare), real 127.0.0.1 loopback
  callback listener (ephemeral port; bind failure → random fallback
  port + `callbackListening:false`, manual callback still works),
  10 min TTL/expiry, consumed/exchanging 409s, original validation
  messages. Exchange rides the deepai exit plan (WARP/Psiphon fail
  closed 501), v2 endpoint with 404 → v1 fallback, retryable
  409/5xx + transport retries with capped backoff, 25 s timeout,
  redirect → 401 shape, typed `oauth_exchange_failed`, secrets
  redacted. Enrolls source `oauth`; verifier/code/API key never in
  any public shape (status carries the public account only).
- **Import-app/app-status**: candidate credential paths (explicit,
  `T3CODE_HOME`, `DEEPAI_CODE_HOME`, `~/.deepai-code` + subpaths),
  JSON `apiKey`/`api_key` parse, app-status returns found/path/
  username/isPro only. Import is local-direct gated (desktop or
  manager token AND no forwarded headers, else 403), enrolls source
  `app`, 404 when no credentials exist.
- **Fix Routing** (`routing`, `routing/fix|stop|clear|retest|test|
  remove`): native job/state machine, 17 curated proxy sources,
  download via the public-host-guarded fetcher, candidate check
  through each candidate proxy itself (reqwest over the transport
  exit plan — HTTP proxy, SOCKS4/4a/5 bridge — instead of the
  original raw tunnel+TLS socket), original clean/dirty/non-proxy
  classification, chat verification, health cooldowns (2/5/15 min),
  stored clean file `{state}/proxies/deepai_clean_proxies.json`,
  managed `deepai-proxy-pool` route sync + provider attach/detach.
  Inference through that route picks one stored clean proxy per
  request (`engines::resolve_plan`, `poolUrls` fallback, fail-closed
  when empty); the original's 4-try WAF retry/report loop inside
  transport is **not** reproduced — health is driven by routing
  probes/retests/test. Download mode is not exercised in tests
  (explicit-candidate seam + mock proxies only).
- **Proof helper**: fully ported, not a 501. `proofMode` off/random/
  helper all real; helper = long-lived `<helper> --attest`
  subprocess per path, one JSON line in / one 24–64 hex line out,
  serial queue, 5 s timeout, dead reused worker retried once,
  settings change closes helpers. Check-in payload `n/a/m/i/v`
  (apiKey SHA-256), per-call tag `n/b` (body SHA-256, valid 32-hex
  nonce required in every mode). Missing/invalid/failing helper →
  no proof header, request proceeds, exactly as the original.
  Catalog + DeepAI extensions send no proof (original behaviour;
  previously random proof was sent there and helper mode 501'd).
- Unknown `/admin/deepai/*` → original 404 `Endpoint not found`.
  No DeepAI surface remains 501 (WARP/Psiphon exit fail-closed
  aside, as everywhere).

### Incremental streaming transforms (`src/streaming.rs`)
Anthropic/responses/completions client-streaming over SSE upstreams
now transform event-by-event instead of collecting first (envelope
before first upstream poll, split-event/CRLF safe, backpressure via
bounded pending queue, tool blocks buffered for contiguity). Same
contract as chat relay: truncated/stalled/errored → in-band protocol
error + `[DONE]` + recorded 502 (upstream `{"error":…}` surfaced
once), disconnect/cancel → upstream dropped + recorded 499, settle
exactly once with collected upstream text for accounting. Tests
cover incrementality (first delta before upstream completion),
thinking/tool/usage closing sequences, truncation, upstream error,
drop-disconnect, gateway integration for all three protocols, and a
real TCP hangup on `/v1/messages` (499 recorded).

Remaining 501s are listed under "501 / not ported" above; none are
DeepAI or streaming-transform surfaces. Pending Bob decisions not
assumed: captcha backend, updater signing, Psiphon/OpenCode,
gotatun, identity/token-budget size, MCP strict, 2,778 obligations.
