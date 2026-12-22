# Polygate — whole-app port to Rust + Tauri: MAP

> Status: **Wave 1 + identity + proxy size + api adapter complete, all
> gate-passed** (2026-12-12 ~06:09 +0330 checkpoint; header reconciled 08:21).
> Research done (7 files in `rust/research/`), whole-app recording done
> (136 HTTP cases, replay 136/136), front door built (`rust/app`, fallback
> 100% — no unit wired into the live path). Identity is 30/45 exports in Rust
> (15 env/clock/network/CSPRNG exports still JS until cutover). Bob approved
> porting everything incl. proxy/`api.ts` (ADR-015) and captcha-happy +
> sidecars (ADR-016), superseding the earlier proxy-size / keep-in-TS /
> sidecars-stay-external notes below. Tauri CLI 2.13.0 installed (verified
> 2026-12-12 08:21). Nothing in `original/` modified (verified clean on
> `main` 08:21). Next wave approved by Bob 2026-12-12 09:02; steps 1–3 checkpointed same day (see HANDOFF). See the
> "Current state" section at the top of HANDOFF.md.

> **Update 2026-12-17 — Windows black-window fix (source only, retest
> pending):** Bob's first Windows run of the portable-zip desktop exe
> showed a silent black window: gateway CSP `script-src 'self'`
> (inherited) blocked the dashboard's inlined-wasm compilation
> (`initSync`) in WebView2, killing the module graph before React
> rendered. Fixed in source: CSP adds `'wasm-unsafe-eval'`, missing
> asset-like paths 404 (gateway_cases 8/8); desktop embeds
> `frontend/dist` (`build.rs` `include_bytes`, extracted to config
> `ui-embedded-<fingerprint>`, exe/resource/config-anchored UI
> resolution, never cwd; desktop 10/10) so Windows needs only
> `WebView2Loader.dll` + WebView2 runtime (`ui/` in zip = fallback);
> boot placeholder/watchdog surfaces script errors visibly;
> `polygate-desktop.log` diagnostics (no token). Not Windows-tested
> yet — retest LIVE-TEST-PLAN §B6; rebuilt artifact sizes/hashes TBD.
> See HANDOFF 2026-12-17 checkpoint.

> **Update 2026-12-19 — startup loops wired (source + tests; rebuild
> pending):** Bob's empty model list traced to discovery's missing
> startup/periodic trigger; audit found the same class for
> auto-checks, notifier/webhooks, exit recheck, pool maintenance,
> Z.ai/DeepAI maintenance, claim scheduler, Surfshark
> auto-start/monitor, generated-account boot import, desktop
> prunes, and boot cooldown release. All now start from
> `AppState::start_background` in both binaries (new
> `backend-rs/src/background.rs`; tick bodies ported where missing,
> incl. Z.ai WorkOS token refresh). Offline: discovery_background
> 6/6, background_loops 17/17, full backend-rs 140/140, clippy/fmt
> clean backend+desktop (desktop test binary still unlinkable here:
> missing webkit2gtk system libs). Known deviations (429 model-scope
> backoff, relay rotate/learnExit not wired, pool warm ordering)
> and live item LIVE-TEST-PLAN §A25 in HANDOFF 2026-12-19
> checkpoint. WARP auto-start + captcha pool remain
> decision-blocked. Psiphon: ADR-018 (2026-12-19) bundles the
> official sidecar; supervision wired, live tunnel unproven. Rebuilt 2026-12-19b with
> catalog env-proxy fix + dashboard payload parity (HANDOFF
> 2026-12-19b checkpoint); zip fed7ca53….

## Goal

A standalone Rust app that does what Polygate v0.7.2 does, with the original
kept only as reference:

- **Backend:** the local AI gateway (OpenAI / Anthropic / MCP over
  `http://127.0.0.1:4317`) rewritten in Rust (axum front door, tokio).
- **GUI:** the React dashboard stays as-is (Vite build) and is hosted in a
  **Tauri** desktop shell instead of Electron. The user wrote "turi" — read
  as **Tauri** (the Rust desktop/webview framework). See ADR-001: if "turi"
  meant something else, that decision is wrong and must be corrected first.
- **Sidecars are ported too (ADR-016, supersedes the original plan):** WARP
  helper (usque), wireproxy (Surfshark), and the pinned OpenCode CLI get
  Rust replacements for the subset Polygate uses, after a per-sidecar
  feasibility pass; gaps reported honestly. **Psiphon is the ADR-018
  exception (2026-12-19):** the official `psiphon-tunnel-core` sidecar is
  bundled unchanged (`rust/resources/psiphon/`) and supervised from Rust;
  the tunnel core is not reimplemented.

## Status update — 2026-12-12

Bob approved ADR-002, ADR-005, ADR-006, ADR-007, ADR-008 (all recommended answers) on 2026-12-12.
ADR-001 was already accepted. Port work is now in progress: research, app recording,
front door, Wave 1 (start-here units). Checkpoint 2026-12-12 ~03:00 +0330: research
7/7 files, app record/replay 136/136, front door built + replay 136/136 (fallback
100%), Wave 1: 1/10 units gated (`src/appearance.ts`). See HANDOFF.md.

## Source of truth

- `../plan.md` — `rust-anything analyze --whole-app` output (577 lines):
  4 packages, 83 units, 16 ready / 14 caution / 2 blocked / 51 keep.
  Note: analyze's counts differ from a manual count (see ANALYSIS.md §1);
  the manual count is 318 code files / 74,372 lines including tests.
- `../ANALYSIS.md` — architecture, inventory, risks, wave order.
- `DECISIONS.md` — numbered ADRs; ADR-001, -002, -005, -006, -007, -008 are **accepted**
  (2026-12-12). Porting may proceed on those decisions; ADR-003, -004, -009 to -014 remain proposed.

## ADR index (DECISIONS.md)

| ADR | Title | Status |
| --- | ------ | ------ |
| ADR-001 | "turi" means Tauri | **accepted** (Bob confirmed 2026-12-12) |
| ADR-002 | Shape: one Tauri binary, axum gateway inside | **accepted (2026-12-12)** |
| ADR-003 | Scope: port everything, drop nothing yet | proposed |
| ADR-004 | Equivalence bar: byte-for-byte wire behaviour | proposed |
| ADR-005 | Compatibility: vault, SQLite, routes, env vars stay | **accepted (2026-12-12)** |
| ADR-006 | Async runtime + HTTP framework: tokio + axum | **accepted (2026-12-12)** |
| ADR-007 | React UI stays; Tauri hosts the Vite build | **accepted (2026-12-12)** |
| ADR-008 | Blocked units: server.js + captcha-happy.ts | **accepted (2026-12-12)** |
| ADR-009 | Sidecars stay external binaries | superseded by ADR-016 |
| ADR-010 | Python generator + relays + mail worker: out of the Rust port | superseded by ADR-017 for final-gaps items |
| ADR-011 | Targets: Windows x64 first, Linux x64/arm64 second | proposed |
| ADR-012 | Checkpoints: after each wave | proposed |
| ADR-013 | Cutover: shadow beside the original, then switch | proposed |
| ADR-014 | Dependency crate set (rusqlite, reqwest, …) | proposed |
| ADR-015 | Scope: port everything, incl. proxy size and api.ts | **accepted (2026-12-12)** |
| ADR-016 | captcha-happy and sidecar binaries are ported too | **accepted (2026-12-12)** |

## Units (from plan.md, condensed)

State: all `open` unless noted. No unit is claimed — this session did
analysis only.

### Wave 0 — leaves / first ports (start here)

| Unit | Lines | Status (analyze) | Notes |
| --- | ---: | --- | --- |
| `src/appearance.ts` | 71 | **ported, gate passed 2026-12-12** | leaf, 1 test; 619 cases, diff 619/619, held-out 74 fresh + 50 perturbed pass; NOT wired into front door (browser unit, answers no route — see HANDOFF.md); `rust/appearance-rs/` |
| `src/mini-logic.ts` | 134 | **ported, gate passed 2026-12-12** | 12/12 exports; 1,815 cases, diff 1815/1815, held-out 251+433; bench 4.7x slower overall, clock 51.5x faster; NOT wired (UI unit); `rust/mini-logic-rs/` |
| `vendor/bridge/proxy.js` | 200 | **ported, gate passed 2026-12-12** | 9/10 exports (`__reload` kept JS); 1,237 Rust lines (6.2x) — hand-written V8 JSON error reporter kept; Bob-approved `[[size]]` max 7x (ADR-015, `rust/obligations-decisions.toml`); diff 278/278; backs `/api/proxy` routes, NOT wired; `rust/proxy-rs/` |
| `vendor/bridge/panel.js` | 269 | **ported, gate passed 2026-12-12** | `renderPanel` only export; 188 cases, diff 188/188; bench 34.5x slower; NOT wired; `rust/panel-rs/` |
| `vendor/bridge/token-budget.js` | 107 | **ported, gate passed 2026-12-12** | identity `getModelFacts` ported as bounded catalog-cache slice (~150 lines, delete when identity unit lands); 386 cases, diff 386/386; recording env-sensitive (`OPENCODE_CACHE_DIR=off`); NOT wired; `rust/token-budget-rs/` |
| `vendor/bridge/transport-fingerprint.js` | 167 | **ported, gate passed 2026-12-12** | only `parseClientHello` ported; `capture`/`describe` kept JS (host TLS/runtime measurement); 69 cases, diff 69/69; NOT wired; `rust/transport-fingerprint-rs/` |
| `vendor/captcha-mint/captcha.ts` | 116 | **ported, gate passed 2026-12-12** | 1/4 exports (`getCaptchaToken`), 3 kept TS; 216 cases all `Captcha config unavailable`, diff 216/216; success path returns not-ported error (pool/happy blocked); gate needs `RUST_ANYTHING_RESOLVE_FROM=…/rust/captcha-rs/deps`; NOT wired; `rust/captcha-rs/` |
| `vendor/captcha-mint/captcha-token.ts` | 32 | **ported, gate passed 2026-12-12** | 3/3 exports; 873 cases, diff 873/873, held-out 81+150; bench 2.2x slower overall; NOT wired; `rust/captcha-token-rs/` |
| `vendor/captcha-mint/captcha-transport.ts` | 81 | **ported, gate passed 2026-12-12** | 1/6 exports (`validateCaptchaProxy`), 5 kept TS; 360 cases, diff 360/360; NOT wired; `rust/captcha-transport-rs/` |
| `src/api.ts` | 27 | **ported via adapter, gate passed 2026-12-12** | Bob overrode keep-in-TS (ADR-015): `adapter/api.ts` injects browser globals, logic in Rust `rust/api-rs/` (wasm) + `rust/api-rs-napi/` (same port.rs, Node measure); 1,590 cases diff exact, held-out pass, size 5.9x Bob-approved `[[size]]`; thin shim `rust/api-rs/shim/api.ts`; NOT yet swapped into the React build (original/ clean) |
| `desktop/` | 689 | **Tauri shell wired to backend-rs, HTTPS listener attach Task C, test 8/8** | `rust/desktop-tauri/`; cargo check clean, test 7/7, `cargo tauri build --no-bundle --debug` OK, Xvfb smoke OK; gateway stub (axum serves dist/health, proxy or 502), update install stub; api.ts web-wasm enabled in copy; see HANDOFF checkpoint |
| `vendor/protocols/` (adapters.mjs) | 3,868 | **slice ported, gate passed 2026-12-12** | 35/73 exports (pure transforms), 38 kept JS (async handlers/streams/network/fs/CSPRNG/non-function); 2,096 cases diff exact, held-out 224+0, size 0.9x, bench 7.3x slower; config=shipped defaults only, NOT wired; `rust/protocols-rs/` |
| `relays/`, `relays/vercel-bun/api/` | 273 | **audited Task D: not ported, deploy 501** | 4 edge relay scripts (CF 47/Deno 79/Netlify 68/Vercel-Bun 79 lines) are deployment artefacts for edge runtimes, not app code; relay *client* shaping/report/reroll is in backend-rs transport/engines/metrics, but relay deploy/inspect/update/remove platform APIs are explicit 501 and relay templates are NOT embedded. ADR-010 (proposed) would leave them as-is; ADR-015/016 port-everything may supersede — **flagged for Bob, not assumed** (effort: embed templates ~0.5d; 4 platform deploy APIs ~1-2wk + live platform accounts) |
| `resources/mail-worker/src/index.js` | 193 | **covered verbatim Task D audit** | embedded byte-identical (plus 2-line header) at `rust/backend-rs/resources/mail-worker.js`, deployed to Cloudflare by admin_zai mail deploy; it is a CF Worker artefact, not Rust-portable app code. ADR-010 proposed / ADR-015-016 flag as above |
| `public/`, `assets/banners/` | — | **covered / marketing assets** | `public/` (favicon.svg, theme-boot.js) copied identical into `rust/desktop-tauri/frontend/public/`; `assets/` icons/banners/screenshots are static/marketing files, icons in desktop-tauri bundle; nothing to port |

### Wave 1–2

| Unit | Lines | Status | Notes |
| --- | --- | --- | --- |
| `vendor/bridge/identity.js` | 2,743 | **ported, gate passed 2026-12-12** | 30/45 exports in Rust (15 kept JS: env/clock/network/CSPRNG/void — see HANDOFF); 1,092 cases diff exact, held-out 91+50, size 2.4x; `rust/identity-rs/` slices versions/schema/recipe; NOT wired (library unit, no route) |
| `vendor/captcha-mint/captcha-deadline.ts` | 75 | **native Rust port 2026-12-12** | `rust/captcha-deadline-rs/` tokio, tests 15/15 (http feature), race tests; divergences in README; NOT wired |
| `vendor/captcha-mint/captcha-lease.ts` | 36 | **native Rust port 2026-12-12** | `rust/captcha-lease-rs/` FIFO/timeout/idempotent release, tests 8/8; NOT wired |

### Wave 3 — blocked (see ADR-008)

| Unit | Lines | Status | Notes |
| --- | --- | --- | --- |
| `vendor/bridge/server.js` | 3,442 | **native Rust crate 2026-12-12, no gate** | `rust/server-rs/` registry design, 107 recorded cases, 69 pure + 23 HTTP replayed, test 5/5; sync buffered core, no async SSE/disconnect, identity/TLS gaps; NOT wired, fallback 100% |
| `vendor/captcha-mint/captcha-happy.ts` | 2,471 | **shim only 2026-12-12, cannot solve** | `rust/captcha-happy-rs/` pure logic/state/fingerprint data, 13 cases, tests 22/22; no JS engine/Chromium, solve unproven; Bob decision: bundle Chromium+live test / JS engine / keep sidecar |

### Wave 4 — the tangled core (take as one large piece, per whole-app.md §5)

| Unit | Lines | Status | Notes |
| --- | --- | --- | --- |
| `backend/` (77 files) | 21,163–23,564 | **ported in backend-rs (+mcp/agent/acme crates), 101/101 tests** | gateway, providers (zai/deepai/opencode/free/openai/kilo), admin, transport/exits/engines, MCP builtins, HTTPS/ACME + listener rebinding, vault/SQLite byte-compat, incremental streaming all protocols. Remaining 501s: see final gaps list below |
| `vendor/captcha-mint/captcha-worker-dispatch.ts` | 236 | **decision logic ported Task D** | entry-unavailable classification + mode announcer in `rust/captcha-pool-rs/`; worker-thread spawning itself is host glue for a solve backend that does not exist yet (captcha-happy shim) |

### Wave 5–7

| Unit | Lines | Status | Notes |
| --- | --- | --- | --- |
| `scripts/` | 1,280 | **audited Task D: not ported (build tooling)** | build-desktop(-full)/build-linux/build-warp-helper/fetch-*/bundle-bun are Electron/Bun packaging replaced by cargo+Tauri build; ui-crawl/navigation/scenarios/verify-ui are Playwright-style UI checks; verify-acme/installer/pool/windows-report are release checks. None shipped in app. ADR-010 proposed covers relays/mail/generator, scripts were 'out of scope except Tauri build needs' in MAP; ADR-015 flag for Bob. Effort if demanded: verify-* equivalents ~2-4d, UI crawl needs a webdriver harness ~1wk |
| `src/agent-logic.ts` | 445 | **not Rust-ported; copied identical into desktop frontend** | UI transcript/approval/model-picker logic, imported by agent*.tsx; identical copy at `rust/desktop-tauri/frontend/src/agent-logic.ts` (ADR-007 React UI stays). Unlike appearance/mini-logic it was never scaffold-ported; full Rust port + wasm wiring ~1-2d and would duplicate UI logic the backend never calls — **Bob decision under ADR-015**, not assumed |
| `vendor/captcha-mint/captcha-solver.ts` | 28 | **ported Task D** | backend validation + concurrency in `rust/captcha-pool-rs/` |
| `vendor/captcha-mint/captcha-pool.ts` | 706 | **state machine ported Task D, not wired** | `rust/captcha-pool-rs/` (8/8 tests): opts/env, certifyId registry, bank/pop/prune/trim, demand sizing, idle decay, mint-storm, refill decision. Async refill timers + solving are host glue; backend-rs admin_zai pool is only a ticket list until a solve backend exists |
| `vendor/captcha-mint/captcha-cpu-governor.ts` | 243 | **state machine ported Task D** | ramp/throttle + /proc/stat parse in captcha-pool-rs; sampling loop is host glue. (Unit was missing from earlier MAP waves) |
| `vendor/captcha-mint/captcha-cookies.ts` | 17 | **not ported (happy-dom types)** | thin happy-dom CookieContainer wrapper; belongs with captcha backend decision. (Missing from earlier MAP) |
| `vendor/captcha-mint/captcha-sync-worker.ts` | 78 | **not ported (sync-XHR worker)** | SharedArrayBuffer sync-fetch worker for happy-dom solver; belongs with captcha backend decision. (Missing from earlier MAP) |
| `vendor/captcha-mint/mint.ts` | 71 | **pure parts ported Task D** | env/remote config + stdout protocol validation in captcha-pool-rs; CLI main needs a solver |
| `vendor/captcha-mint/captcha.ts` | 116 | ported Wave 1 (see above) | duplicate row from analyze; gate-passed, success path explicit not-ported until pool+solver wired |

### Keep in the source language (51 units — the React dashboard)

All `src/*.tsx` UI files (52 files incl. `src/main.tsx`, `src/App.tsx`,
`src/panels.tsx`, `src/agent.tsx`, `src/zai-*.tsx`, `src/deepai-*.tsx`,
etc.) stay as React/TypeScript and are served by Tauri as the Vite build.
See ADR-007. They are **not** ported to Rust; the Tauri shell replaces
only the Electron main process and its IPC bridge.

## Final remaining gaps (Task D sweep, 2026-12-13)

Wired backend replay re-run Task D: **136/136 exact**, fresh state,
`POLYGATE_UI_DIST=/nonexistent`, no original process (command in
HANDOFF Task D checkpoint). Backend 101/101, desktop 8/8, acme 11/11,
captcha-pool-rs 8/8. `original/` clean. Obligations 2,778 uncovered,
not waived.

### Explicit 501 / Unsupported (full list)
- Z.ai captcha-cards/* + unknown `/admin/zai/*`; captcha mint while
  captcha-happy shim cannot solve (no JS engine/Chromium — Bob decision).
- WARP connect/rotate (usque MASQUE data plane Unsupported, 6-11wk);
  any exit resolving to WARP fails closed 501. Psiphon connect/renew/
  update are wired to the bundled official sidecar (ADR-018); missing
  binary / Linux arm64 fail closed with the original's wording.
- Relay deploy/inspect/update/remove (platform APIs; templates not
  embedded), deep pool tests (`pool/find`, `pool/test` deep).
- Agent execution 501 `agent_unsupported` (native OpenCode core
  4-8mo; pinned sidecar meanwhile — Bob funding/exception decision).
- Generator open-log on Windows; shutdown without host hook;
  unknown provider kinds; MCP routed fetcher (direct-only downstream);
  socket peer IP (login gate on XFF/"unknown" until ConnectInfo).
- Updates `canInstall:false` (updater signing/flavour — Bob decision);
  Windows portable exe + PowerShell swap has no Tauri equivalent yet.

### Genuinely remaining units (not 501 surfaces)
- `src/agent-logic.ts` Rust port (UI logic, identical TS copy in
  frontend; ~1-2d + wasm wiring decision).
- captcha-cookies / captcha-sync-worker / worker spawning / pool
  async refill wiring — all blocked on captcha backend decision.
- relays/ edge scripts + deploy templates (~0.5d embed, 1-2wk APIs),
  scripts/ build+verify tooling, resources/generator Python
  (Playwright/OCR, invoked as-is by admin_zai) — ADR-010 proposed
  says out of scope; ADR-015/016 port-everything may supersede.
  **Flagged for Bob; neither assumed.**
- identity/token-budget gate size-only blocker (Bob [[size]]),
  MCP strict StreamableHttpService vs batch/lax (Bob decision).

### Live tests mandatory before cutover (none run; offline mocks only)
Captcha solve (any backend), Surfshark/WireGuard tunnel, Psiphon
live tunnel (bundled sidecar, ADR-018), WARP (if funded), ACME staging + real domain, provider inference/catalog/
login/OAuth/claims/mail against real Z.ai/DeepAI/OpenCode/Kilo
accounts, TLS-fingerprint acceptance of free/zai egress (reqwest vs
Bun ClientHello), relay deploy on real platform accounts, Tauri
webview api.ts wasm init, Windows build/updater, deep pool/route
tests against real proxies.

## Open questions

1. "turi" = Tauri? (ADR-001 — blocks everything downstream.)
2. Vault/SQLite compatibility: read `settings.vault` / `activity.sqlite`
   byte-for-byte, or migrate on first run? (ADR-005.)
3. Blocked units: rework `server.js` / `captcha-happy.ts` in Rust, keep
   them in JS behind the front door, or drop the features they serve?
   (ADR-008.)
4. Python generator (Playwright + OCR claim scripts): keep as-is, drop,
   or reimplement? (ADR-010.)
5. Windows-first or Linux-first build/test target? (ADR-011.)
6. What is the equivalence bar for SSE streaming, error bodies, and
   provider-API quirks — byte-for-byte or normalized? (ADR-004.)
7. Which Rust toolchain / MSRV, and where is it installed? Cargo is
   **not installed** on this VM (see "Blockers" below).

## Out of scope (for now)

- `resources/generator/` Python Playwright/OCR claim scripts (see ADR-010).
- `relays/` edge deployments (Vercel/Netlify/Cloudflare/Deno) and
  `resources/mail-worker/` — deployment targets, not the desktop app.
- `scripts/` build/verify tooling, except what the Tauri build needs.
- Rewriting the React dashboard in Rust (e.g. Dioxus/Leptos) — explicitly
  not requested; the UI stays React in a Tauri webview.
- Any change to the original in `original/` — reference only.

## Blockers to starting the port

1. ~~No Rust toolchain on this VM~~ — **resolved 2026-12-12**: cargo /
   rustc 1.100.1 via rustup (`$HOME/.cargo/bin` on PATH). Tauri CLI and
   Linux system libs (webkit2gtk, etc.) are still to be installed — Bob
   said "install everything you need"; install them after this plan is
   reported to him, before porting starts.
2. ~~No Bun on this VM either~~ — **not a blocker: Bun 1.4.4 is
   installed** (`/opt/hatch-image/bin/bun`). The original can be run
   here for `app record` / `app replay`; provider flows additionally
   need real Z.ai / DeepAI accounts and network access.
3. **Decisions unanswered.** ADR-003, -004, -009 to -014 remain proposed; ADR-001, -002, -005, -006, -007, -008 accepted 2026-12-12.
4. **Research in progress (2026-12-12).** `rust/research/` is being filled; see HANDOFF.md. Per whole-app.md
   §2, each high-risk dependency needs a primary-source research file
   before the units that use it are ported (notably: Tauri sidecars +
   updater, rusqlite vault compat, axum SSE/backpressure, ACME, MCP
   protocol, happy-dom replacement).

## Claims

- `src/appearance.ts` — **ported and gate-passed by port session 2026-12-12** (Wave 1, unit 1 of 10 start-here). Cases: `record` generated (619) + `tests/appearance.test.ts` calls (6 captured). Paths: `rust/appearance-rs/` (napi-rs, `--end-state scaffold`). Claim closed at checkpoint 2026-12-12 ~03:00 +0330; not wired into the front door — it is a browser unit with no HTTP route (see HANDOFF.md).
- Wave 1 units 2–10 — **done 2026-12-12 ~04:03 +0330, claims closed**:
  mini-logic, panel, token-budget, transport-fingerprint, captcha,
  captcha-token, captcha-transport gate-passed; proxy diff 278/278,
  gate failed size-only (`[[size]]` decision pending Bob); api.ts
  keep-in-TS. Front-door replay after Wave 1: 136/136, fallback 100%.
  See HANDOFF.md Wave 1 checkpoint. Next wave's first unit is Bob's
  checkpoint decision (ADR-012 proposed): candidates are `desktop/`
  (Electron → Tauri), `vendor/bridge/identity.js` (gates token-budget
  slice removal), or Wave 3 blocked-unit rework per ADR-008.
- `vendor/bridge/identity.js` — **claimed 2026-12-12 ~05:36 +0330**
  (Bob chose it as next unit; pending decisions on proxy `[[size]]`,
  api.ts keep-in-TS, proxy wiring, and 2,778 obligations are NOT
  assumed). Paths: `rust/identity-rs/`, `rust/MAP.md`, `rust/HANDOFF.md`,
  and token-budget placeholder reconciliation in `rust/token-budget-rs/`
  if feasible. Claim closes at this unit's checkpoint.
- Next wave steps 1–3 — **claimed 2026-12-12 ~09:02 +0330** (Bob approved
  continuing): `vendor/captcha-mint/captcha-deadline.ts` +
  `captcha-lease.ts`, `desktop/` Electron→Tauri, `vendor/protocols/`
  (`adapters.mjs`). Checkpoint after steps 1–3 done 2026-12-12: deadline/lease bridge-blocked, desktop Tauri built, protocols slice gate-passed, replay 136/136 fallback 100%. Claim closed; next server.js rework.

- Steps 4–5 — **claimed/done 2026-12-12** (Bob approved server.js and rest): server.js native crate, deadline/lease native, captcha-happy shim; replay 136/136 fallback 100%, original clean. Claim closed at checkpoint; next sidecar feasibility + backend core.
- Steps 6-7 — **claimed 2026-12-12** (Bob approved sidecars + backend core): sidecar feasibility (usque/psiphon/wireproxy/OpenCode) + subset crates, backend core first units (vault/state/gateway). Checkpoint after feasibility + first backend units. Captcha backend, updater signing/flavour, 2,778 obligations NOT assumed.
- Steps 6-7 — **checkpointed 2026-12-12**: sidecar feasibility 4 files in rust/research/ + subset crates usque-rs (31/31, transport Unsupported, 6-11wk remainder), psiphon-rs (14/14, verdict do-not-reimplement, ADR-016 unsatisfiable as scoped), wireproxy-rs (19/19, boringtun transport, netstack dialer Unsupported), opencode-rs (12/12, core Unsupported, 4-8mo parity); backend-rs first units 28/28 (vault/SQLite byte-compat fixtures both directions, gateway skeleton, SSE disconnect). Replay 136/136 fallback 100%, original clean, obligations 2,778. Claim closed at checkpoint.
- Backend continuation + Tauri wiring — **claimed 2026-12-12 19:08 +0330** (Bob approved): providers/inference, full admin, MCP, metrics, agent interface, HTTPS/ACME, settings merge, backup restore; identity 15 JS exports natively + token-budget placeholder removal; wire backend-rs into desktop-tauri replacing stub, smoke + replay 136/136, fallback re-measured; wireproxy netstack if time (no gotatun without Bob licence approval). Pending Bob decisions not assumed: captcha backend, updater signing/flavour, Psiphon/OpenCode exceptions, gotatun MPL, 2,778 obligations.
- Backend continuation + Tauri wiring — **checkpointed 2026-12-12**: backend-rs 52/52 (settings/backup/metrics/providers/39 admin + mcp/agent/https integration), mcp-rs 11/11, acme-rs 6/6, agent-rs 5/5, identity 45/45 (gate size-only, Bob [[size]] pending), token-budget placeholder deleted, desktop-tauri wired to backend-rs (test 7/7, tauri debug build OK, Xvfb smoke OK), wireproxy netstack 28/28 offline (UDP EPERM caveat, live test needed). Replay: front door 136/136 fallback 100%; wired backend 136/136 fallback 0% recorded surface; wired Tauri 132/136 (4 intended desktop diffs). Original clean, obligations 2,778. Claim closed.
- Providers + transport + streaming — **checkpointed 2026-12-13**: zai/deepai/opencode inference+catalog+admin, DeepAI extensions, transport/exits+engines (WARP/Psiphon fail-closed Unsupported, Surfshark netstack admin wired, live test pending), incremental chat SSE + disconnect 499, MCP builtins wired, HTTPS rebinding w/ rollback (no live ACME), sidecar control + updates (canInstall:false). backend-rs 84/84, acme-rs 10/10, clippy/fmt clean, wired replay 136/136 fallback 0% recorded surface, original clean, obligations 2,778. Still 501: free inference/catalog, zai/deepai login/captcha/claims/OAuth surfaces, deepai proof helper, WARP/Psiphon data planes. Claim closed.
- Task A free+zai-admin — **claimed 2026-12-13** (Bob approved continuation): free provider integration into backend-rs (server-rs bridge logic, identity/session, SSE adapter, catalog+inference, fail-closed exits, TLS gap honest) + remaining zai admin 501s (device-login, import-app, captcha/*, claims/*, mail/*, generator, doctor, client-sync, proxies) with offline mocks only, captcha via captcha-happy-rs trait explicit unsupported, no fake solves/claims. Do not touch deepai/streaming-transform/tauri (other worker). Pending Bob decisions not assumed: captcha backend, updater signing, Psiphon/OpenCode, gotatun, identity size, MCP strict, obligations 2778.
- Task A free+zai-admin — **checkpointed 2026-12-13**: free bridge integrated in backend-rs (identity/session/SSE/catalog+inference, fail-closed exits, TLS gap honest), zai device-login/import-app/captcha/claims/mail/generator/autogen/doctor/client-sync/proxies native with mock upstreams, captcha shim explicit 501 no fake solves. backend-rs 92/92 (8 new), clippy/fmt clean, original clean, obligations 2,778. Remaining 501: captcha-cards/*, unknown zai subroutes, captcha mint (shim), Windows open-log. Wired replay not re-run (command not recorded). Claim closed.
- Task C Tauri HTTPS attach — **done 2026-12-13**: acme-rs ListenerController owns desktop-tauri gateway listener (adopted pre-bound saved/free-port socket via new `serve_initial_listener`; no backend-rs change), port/token/desktop.json preserved, desktop `/admin/https/*` stays original truthful 404 (desktop never serves HTTPS; no challenge/renewal/live ACME in host, staging pending server-side), rebind/rollback proven offline in-host. desktop test 8/8, acme-rs 11/11, tauri debug build + Xvfb smoke OK, original clean.
- Task B deepai+transforms — **checkpointed 2026-12-13**: DeepAI OAuth login/import-app/app-status/Fix Routing native (`admin_deepai.rs`, mock upstream/proxies, secrets never public; clean-route inference single-pick, no WAF retry/report loop), proofMode helper fully ported (subprocess protocol, failing helper → no header), anthropic/responses/completions transforms incremental (error+[DONE]+502, disconnect 499, settle once, TCP hangup). backend-rs 101/101 (92+9), clippy/fmt clean, original clean, obligations 2,778. No DeepAI/streaming 501s remain. Wired replay not re-run (command not recorded). Claim closed.
- Task D final sweep — **done 2026-12-13**: audit of relays/mail-worker/public/assets/worker-dispatch/scripts/agent-logic/captcha solver/pool/mint (+cpu-governor/cookies/sync-worker found missing from MAP); new `rust/captcha-pool-rs/` state machine 8/8; wired backend replay re-run 136/136 fresh-state no-original; desktop clippy rerun (see HANDOFF); final remaining-gaps list above. ADR-010 vs ADR-015/016 scope conflict flagged for Bob, not assumed. Claim closed.
- Final gaps list — **claimed 2026-12-13** (Bob approved continuing;
  ADR-017 recorded: ADR-010 superseded for relays/mail-worker/
  generator/scripts/agent-logic under ADR-015/016): relays embed +
  deploy APIs (mock platforms), agent-logic Rust+wasm, captcha-cookies/
  sync-worker + pool wiring behind trait, zai captcha-cards, generator
  open-log, shutdown host hook, MCP routed fetcher, scripts xtask,
  free SSE incremental. Offline mocks only. Pending Bob decisions not
  assumed: captcha backend, updater signing, Psiphon/OpenCode,
  gotatun, identity size, MCP strict, obligations 2,778.
- Final gaps list — **checkpointed 2026-12-13** (ADR-017): relays
  embed+deploy APIs mock-tested, captcha-cards ported, open-log
  aligned, agent-logic Rust+wasm (4,893 diff exact, gate size-only
  7.7x Bob decision), captcha-cookies/sync-worker + pool driver
  behind trait (shim banks 0), xtask 8/8, MCP routed fetcher
  fail-closed, shutdown host hook, free SSE chunked+disconnect-abort
  (true incremental needs server-rs streaming). backend-rs 116/116,
  captcha-pool 21/21, captcha-happy 36/36, replay 136/136 fallback
  0% recorded surface, original clean, obligations 2,778.
  Remaining unsupported = decision-blocked: captcha solve, WARP
  data plane, Psiphon, OpenCode core, updater install, Windows
  portable swap (+ small documented gaps in HANDOFF). Claim closed.
- Release build + live-test plan — **done 2026-12-13** (Bob approved):
  Linux release artifacts in `rust/release/` (backend 31,385,872 B,
  desktop 47,550,040 B, deb 18,089,284 B, AppImage 95,386,104 B via
  manual linuxdeploy workaround for sandbox 2770 perms, tarball
  27,270,179 B; SHA256SUMS + README with commands/errors/smoke).
  Headless smoke backend+desktop Xvfb passed (/healthz, /, admin
  auth, /v1/models gate, MCP initialize, vault/activity creation).
  `rust/LIVE-TEST-PLAN.md`: 24 runnable-now + 8 decision-blocked.
  `rust/DECISIONS-QUEUE.md`: 7 decision groups, recommended
  defaults, nothing assumed. No live tests run; obligations 2,778.
- Windows executables — **done 2026-12-13** (Bob asked + "sign it
  as well"; LE not usable for code signing, documented):
  windows-gnu/MinGW cross-compile, backend exe 49,031,392 B,
  desktop exe 66,062,464 B, NSIS setup 16,167,800 B, zip
  57,020,493 B in `rust/release/`; all 3 exe self-signed
  Authenticode + DigiCert timestamp, verify ok vs shipped public
  cert, NOT CA-trusted (SmartScreen warns); private key in
  `rust/release-signing/` (700/600). napi optional in
  panel/proxy/token-budget, proxy cfg(unix) fix. PE/DLL verified
  only, not run on Windows/Wine; original clean.

## Update 2026-12-19c (supersedes agent/WARP/captcha gaps above)

- **Agent:** ADR-019 pinned OpenCode 2.6.6 sidecar bundled
  `agent/2.6.6/` (Windows zip/NSIS; Windows-desktop-only as
  original). `agent_engine.rs` + `agent_local.rs` +
  `agent_service.rs` drive sessions/prompt/approvals/events;
  `agent_unsupported` gone for supported ops. Live execution
  unproven (B4).
- **WARP:** ADR-020 Aether v2.5.4 sidecar (patterniha/Aether
  fork of CluvexStudio/Aether, upgraded 2026-12-21) replaces usque
  (usque-rs kept unwired as rollback). Bundled `aether/<platform>/`,
  trace-verified readiness, fail-closed 503 when missing/not
  connected. Live tunnel unproven (B2).
- **Captcha:** ADR-021 chromiumoxide backend; CfT headless-shell
  159.0.8154.112 runtime-downloaded pinned+verified on explicit
  install, never bundled. Mint/pool attempt real solves; live
  solve unproven (B1).
- Still open: updater `canInstall:false`, Windows portable swap,
  size gates, gotatun licence, MCP strict-vs-lax, 2,778
  obligations, upstream 0.8.0-beta.3 decision.

## Update 2026-12-19 beta.3 (supersedes upstream-decision gap above)

- **Upstream 0.8.0-beta.3 (ea0ef58) ported:** WorkBuddy,
  QwenWork, Freebuff providers (disabled by default) + admin
  surfaces + Windows startup preference; backend 227/227 offline.
  `original-latest/` is the beta.3 reference tree; `original/`
  stays 0.7.2. Live new-provider behaviour unproven (A26–A29);
  generation-accounting settlement hook missing (§9 queue).
- **ADR-022 deviations:** issues #13 WorkBuddy UA, #15 DeepAI
  0.3.60/lane 10/context 1048576, #16 Z.ai 4.2.1 +
  ai-sdk/anthropic/3.0.81 — Bob-approved, third-party reports,
  not live-verified; do not silently revert on upstream sync.
- **Release:** 10 artifacts named 0.8.0-beta.3 + SHA256SUMS in
  `rust/release/` (see HANDOFF beta.3 checkpoint). Still open:
  updater `canInstall:false`, Windows portable swap, size gates,
  gotatun licence, MCP strict-vs-lax, 2,778 obligations,
  tracking further upstream betas vs freezing (Bob's call).

## Update 2026-12-20 (later) — relay canary, agent lifecycle, Z.ai headers

- **Relay canary:** RelayDiagnostics plumbing; trusted
  bun/node-bun-ciphers relay => used-up, untrusted/missing/
  no-retry => refused with detail summary; session minting via
  identity recipe; derived `x-opencode-project`.
  route_canary tests 12/12.
- **OpenCode lifecycle:** `terminate_blocking` on all quit
  paths, Windows Job Object, pid-file orphan cleanup
  (`agent_lifecycle.rs`). lifecycle 10/10, agent_engine 15/15,
  desktop 17/17, windows-gnu check pass. Live Windows quit
  behaviour still to prove (A31/B6).
- **Z.ai headers (ADR-022 amendment):** drop
  accept-language/sec-fetch-mode, conditional anthropic-beta,
  x-api-key billing-only, UA node.js/24 unpinned. Tests 4/4 +
  free_zai_admin 8/8; live chat/billing unproven.
- **Upstream:** no new commits; main ea0ef58 0.8.0-beta.3,
  release v0.7.2, PR#17 unmerged and NOT ported.

## Update 2026-12-21 — Psiphon sidecar upgraded (source only)
- **Psiphon:** ADR-018 amendment: bundled official
  `psiphon-tunnel-core` upgraded binaries-repo `c49818e8…`
  (2026-11-10, core `59c68e0e05`) → `5ef8dc79…` (2026-12-04,
  core `f58f61c2c1`, latest upstream), Windows i686 + Linux
  x86-64 in `resources/psiphon/`; `psiphon.json`/
  `server-list.dat`/GPL-3.0 LICENSE unchanged, config/notice
  surface unchanged, no code/Doctor/status pin. Shipped
  artifacts still carry the old build until rebuild; live
  tunnel unproven (B3).

## Update 2026-12-22c — Tor exit prototype (opt-in A/B)
- **Tor:** `backend-rs/src/tor.rs` supervisor over bundled Aether
  v2.5.4 (latest re-verified, HEAD 84b2eb3c, PattN same pin):
  A `--tor-only`, B Bob WARP flags verbatim + `--tor --tor-bind`
  allocated; `pt/lyrebird` shipped win/linux-x64/arm64 pinned.
  Settings default disabled/autoStart off; bridges
  auto/always/off/custom; `/admin/tor/*` mirror Psiphon; managed
  `tor` route, toggle delegates, excluded from spread/failover
  (manual only). Panel Routing→Tor with warnings; Doctor
  `tor-exit`. Smoke bootstrap 8% then sandbox-blocked; live
  unproven.
