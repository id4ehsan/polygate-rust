# Frontend sync to upstream 0.8.0-beta.3 (ea0ef58) — 2026-12-19

`frontend/` synced from `original-latest/` (src/, index.html, public/).
Upstream 0.7.2 → 0.8.0-beta.3 frontend delta: 21 files modified, 19 added,
0 deleted, 34 unchanged.

- Updated (21): App.tsx, appearance-panel.tsx, deepai-accounts.tsx,
  deepai-area.tsx, desktop.tsx, doctor.tsx, logs.tsx, mini-logic.ts,
  mini.tsx, overview-parts.tsx, panels.tsx, playground.tsx,
  provider-routes.tsx, routing-map.tsx, styles.css, ui.tsx, usage.tsx,
  zai-accounts.tsx, zai-area.tsx, zai-generator.tsx, zai-mail.tsx
- Added (19): account-import.ts, account-search.tsx, client-connect.tsx,
  freebuff-accounts.tsx, freebuff-area.tsx, freebuff-tools.tsx,
  performance-charts.css, performance-charts.tsx, pool-controls.tsx,
  pool-navigation.tsx, qwenwork-accounts.tsx, qwenwork-controls.tsx,
  qwenwork-signup.tsx, sidebar.css, sidebar.tsx, workbuddy-accounts.tsx,
  workbuddy-area.tsx, workbuddy.css, workspace.tsx
- `frontend/backend/types.ts` re-copied from `original-latest/backend/types.ts`
  (new Provider kinds `workbuddy|qwenwork|freebuff`, BuddyAccount/QwenAccount/
  Freebuff* types, Settings.qwenwork/workbuddy/freebuff, Route.ephemeral).
- New type-only extracts in `frontend/backend/` (upstream modules are backend
  runtime code and must not bundle; only shapes cross, each file says so):
  qwenwork-options.ts (QOptions), qwenwork-generator.ts (SignupState/Job),
  qwenwork-autogen.ts (QwenAutoGenSnapshot etc.), workbuddy-accounts.ts
  (WorkbuddyAccount), workbuddy.ts (`declare inspectWorkbuddy`).
- `package.json`: version 0.7.2 → 0.8.0-beta.3. No dependency changes:
  upstream devDependencies are identical 0.7.2 → 0.8.0-beta.3, and every
  shared frontend dep already matches; frontend-only `@tauri-apps/api` kept,
  upstream-only electron/playwright/@types/bun not adopted.

## Shims preserved (the only remaining diff vs original-latest)

Verified by `diff -qr original-latest/src frontend/src`: remaining diffs are
exactly the port shims. Upstream did not change api.ts, agent-logic.ts,
main.tsx or updates.tsx in this release, so no shim merge was needed.

- `src/api.ts` + `src/api-wasm/` (api-rs wasm shim) — untouched.
  api.ts upstream unchanged ⇒ **api-rs needs no new exports**; the set of
  `./api` imports across the new frontend is the same as before.
- `src/agent-logic.ts` + `src/agent-logic-wasm/` — untouched;
  agent-logic imports unchanged.
- `src/main.tsx` (installTauriBridge), `src/tauri-bridge.ts`,
  `src/update-state.ts`, `src/updates.tsx` (update-state import) — kept.
  One addition to tauri-bridge.ts: `setStartup(enabled, minimized)` →
  `invoke('desktop_set_startup', …)` for the new desktop.tsx "Start with
  Windows" toggle. **Gap for backend/src-tauri wave:** that command does not
  exist yet and `desktop_prefs` does not return
  `startup:{available,enabled,minimized}`; the toggle renders only when
  `startup.available`, so it stays hidden (and setStartup uncalled) until
  then.
- `index.html`: upstream unchanged; boot placeholder (`#polygate-boot`)
  kept. `public/theme-boot.js`: upstream density lines
  (`polygate-density` → `data-density`) merged into the port version,
  boot watchdog kept. `public/favicon.svg` re-copied (identical).
- `vite.config.ts` / `tsconfig.json`: port versions kept (wasm inline etc.).

## mini-logic-rs

Upstream mini-logic.ts delta is only: type-only `FreebuffMiniAvail` (no
runtime export) and `MiniTargetPage`/`MINI_TARGET_PAGES` gaining
`QwenWork`, `WorkBuddy`, `Freebuff`. Implemented in
`rust/mini-logic-rs/src/port.rs` TARGET_PAGES (+comment); no new exports.
`cargo test --lib`: 4 passed. Note the frontend still uses the plain TS
mini-logic.ts copy (no wasm shim for it), now the 0.8 version.

## Build

- `bun run build` (vite): **passes**, 1671 modules, dist JS 2,822.89 kB
  (gzip 908.25 kB), CSS 247.93 kB, dist total ~3.7 MB. Chunk-size warning
  only (pre-existing pattern). dist/index.html carries the boot placeholder;
  dist/theme-boot.js carries density + watchdog.
- `tsc --noEmit`: same 4 pre-existing errors as before the sync, all in the
  copied `frontend/backend/` type sources (Buffer/process names,
  `./state`, `./zai-mail` missing) — no new errors from the sync. The new
  type-only extracts are what keep it at 4.

## New API endpoints the frontend now calls (backend waves)

`api(path)` = GET when no body, POST with JSON body otherwise.
None removed. `/admin/zai/doctor{,/repair}` already existed (poll) — not new.

Freebuff (all new):
- GET `/admin/freebuff/availability` (poll 8s; FreebuffMiniAvail shape)
- GET `/admin/freebuff`
- POST `/admin/freebuff/settings`, `/admin/freebuff/catalog/refresh`
- POST `/admin/freebuff/add`, `/import`, `/export`, `/remove`, `/probe`,
  `/probe-all`, `/account`, `/account/session`, `/account/logout`,
  `/login/start`, `/login/status`, `/login/cancel`
- POST `/admin/freebuff/threads`, `/threads/delete`
- POST `/admin/freebuff/ad-refresh`, `/ads/policy`, `/proposals`,
  `/tools/run`
- POST `/admin/freebuff/device-key/rotate`, `/device-worker/derive`,
  `/device-worker/start`, `/device-worker/stop`,
  `/workspace/reconcile`, `/workspace/clear-pending`
- Displayed (copyable, not fetched by the dashboard itself):
  `/v1/agent/turns`, `/v1/freebuff/tools/{web-search,web-fetch,docs-search,generate-image}`,
  `/v1/freebuff/title`, `/v1/freebuff/quick-status`

QwenWork / WorkBuddy (all new):
- POST `/admin/qwenwork/accounts` and `/admin/workbuddy/accounts`
  (`{action, …}` discriminator; pool-controls also sends
  action `balance|pause|resume|remove` here for both kinds)
- POST `/admin/{qwenwork,workbuddy}/inspect` (dynamic `'/admin/'+p.kind+'/inspect'`;
  response = catalog rows + health, see frontend/backend/workbuddy.ts)
- POST `/admin/{qwenwork,workbuddy}/capacity` (`{id}` → `{available,total}`)
- GET `/admin/qwenwork/signup`; POST same with action
  `start|cancel|remove|clear|autogen-config|autogen-start|autogen-pause|autogen-resume|autogen-stop`
- GET `/admin/browser`; POST `/admin/browser/install`
- POST `/admin/qwenwork/mail`, `/mail/preflight`, `/mail/deploy`,
  `/mail/delivery`, `/mail/route`, `/mail/test`, `/mail/blocked/clear`
  (zai-mail.tsx now parameterised for QwenWork)

Other new calls on existing families:
- GET `/admin/metrics?view=overview` (poll 10s, OverviewMetrics)
- POST `/admin/notifications/dismiss` (`{ids:[…]}`)

Changed payload expectations on existing endpoints:
- Snapshot (`/admin/state` family): optional `inboxWarnings?: string[]`,
  `poolCounts?: {qwenwork, workbuddy, qwenTotal?, workbuddyTotal?}`;
  Settings gains `qwenwork/workbuddy/freebuff` (see types.ts);
  Provider.kind gains `workbuddy|qwenwork|freebuff`.
- Client-connect test now also POSTs `{base}/messages|responses|chat/completions`
  with a real key (existing /v1 surface, new caller).
- pool-controls bulk actions for non-qwen/workbuddy pools POST
  `/admin/{provider}/account|probe|remove` dynamically (provider =
  zai/deepai/freebuff/… as wired by callers).

## Gaps / not done

- No backend routes implemented here (by design); every endpoint above will
  404/error against the current Rust backend until backend waves land.
  Pages degrade via their own error states; not live-tested.
- `desktop_set_startup` Tauri command + `desktop_prefs.startup` missing
  (see shims above).
- tsc still not clean (4 pre-existing backend-copy errors, unchanged).
- Frontend not run in Tauri/browser; build-only verification.
