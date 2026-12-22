# desktop/ Electron → Tauri shell (step 2 shell 2026-12-12; backend wired in-process 2026-12-12; HTTPS listener attach 2026-12-13; Windows black-window fix 2026-12-17)

Chosen location: `rust/desktop-tauri/` (next to the other port crates;
`original/` untouched). Layout:

- `src-tauri/` — Tauri 2 app (`polygate-desktop`, identifier
  `dev.polygate.desktop`, version 0.8.0-beta.3). `src/lib.rs` shell + commands,
  `src/window_mode.rs` port of `window-mode.cjs`, `src/updater.rs` port of
  the release *check*, `src/gateway.rs` builds the in-process Rust
  backend (`rust/backend-rs`, path dependency) and serves it through
  the backend's acme-rs `ListenerController` — the gateway stub and
  its `POLYGATE_GATEWAY_UPSTREAM` proxy mode are gone.
- `frontend/` — copy of the React app (`original/src`, `public`,
  `index.html`, plus the 5 `backend/*.ts` modules the UI imports:
  types/plain-error/agent-attachments/zai-reasoning/logbook). ADR-007:
  UI hosted unchanged. Only edits vs the original: `src/api.ts` is the
  wasm shim, `src/main.tsx` installs `src/tauri-bridge.ts`,
  `src/updates.tsx` imports the update-state type locally,
  `vite.config.ts` inlines the api wasm. `frontend/dist` is the Vite
  build (`tauri.conf.json` `frontendDist`); since 2026-12-17 it is
  also embedded into the desktop binary (see "Windows black-window
  fix" below) and served by the axum listener. A bundled/`ui/` copy
  is a fallback only — the desktop does not need `ui/` beside the exe.

## Version format (0.8.0-beta.3)

`src-tauri/Cargo.toml` and `tauri.conf.json` carry the upstream
semver `0.8.0-beta.3` verbatim. That is valid for Cargo/Tauri, the
NSIS installer (numeric `VIProductVersion` becomes `0.8.0.0`; the
installer file name keeps `0.8.0-beta.3`), the `.deb` (Debian
revision `beta.3`) and the AppImage. It is **not** valid for the
MSI/WiX target, whose pre-release identifier must be numeric-only
(tauri-bundler `convert_version`); the release flow builds
`nsis`/`deb`/`appimage` explicitly and no MSI, so no format
compromise was needed. Do not add `msi` to the bundle targets
without dropping the `-beta.3` suffix first.

## Why the window loads http://127.0.0.1:<port>/ (not tauri://)

Electron loaded the dashboard from the gateway origin; the React app
derives `BASE`, cookies and the `#token=` exchange from that origin.
Keeping the same origin means zero UI changes. Tauri IPC from that remote
loopback origin is scoped in `src-tauri/capabilities/default.json`
(`remote.urls: ["http://127.0.0.1:*"]`, window `main`, only the 11 app
commands + `core:default` + `dialog:default`) — the equivalent of
main.cjs `fromDashboard` origin pinning. Navigation is pinned to the
gateway origin in `on_navigation`.

## Windows black-window fix (2026-12-17)

Bob's first Windows run of the portable-zip desktop exe showed a
silent black window. Root cause: the backend gateway CSP was
`script-src 'self'` (inherited from the original), but the ported
dashboard compiles inlined WebAssembly at import time (api /
agent-logic `initSync`); Chromium/WebView2 blocks wasm compilation
without `'wasm-unsafe-eval'`, so the module graph died before React
rendered and the dark theme showed as plain black.

Fixes in source (rebuilt artifact sizes/hashes TBD; **not
Windows-tested yet** — retest is `rust/LIVE-TEST-PLAN.md` §B6):

- **CSP:** the backend-rs gateway CSP adds `'wasm-unsafe-eval'` to
  `script-src` — do not remove it, the dashboard will not boot in
  WebView2/Chromium without it. (Tauri's own CSP stays `null` in
  `tauri.conf.json`; the policy that governs the loopback dashboard
  origin is the gateway's HTTP CSP header.) Missing asset-like paths
  now 404 instead of falling back to `index.html`. Regression test
  `ui_csp_allows_wasm_and_missing_assets_404`; gateway_cases 8/8.
- **Embedded UI:** `frontend/dist` is embedded into the desktop
  binary via a `build.rs` `include_bytes` table and extracted at
  runtime to `ui-embedded-<fingerprint>` under the config dir. UI
  resolution is exe/resource/config-anchored, never cwd-dependent
  (launching via shortcut or from another working directory works);
  the env override still wins first. Tests
  `ui_candidates_are_exe_anchored_not_cwd` and
  `embedded_ui_extracts_and_is_reused`; desktop 10/10.
- **Windows requirements:** only `WebView2Loader.dll` beside the exe
  plus the WebView2 Evergreen runtime. Any `ui/` folder shipped in
  the portable zip is a fallback, not a requirement.
- **Boot fallback:** the frontend shows a boot placeholder, and a
  theme-boot watchdog surfaces script errors / boot timeout visibly
  instead of leaving a silent black window.
- **Diagnostics:** the desktop writes `polygate-desktop.log` to the
  config dir and beside the exe (no token in it), recording startup,
  UI candidates, gateway and page_load events. If a Windows launch
  sticks, that log plus a screenshot is the report to send (§B6).

## Inventory of the Electron shell (original/desktop/)

| File | Lines | What it does |
| --- | ---: | --- |
| `main.cjs` | 279 | Single-instance lock; Windows portable relocation to `%LOCALAPPDATA%\Polygate\app\<version>`; spawns Bun gateway (`POLYGATE_DESKTOP=1`, host 127.0.0.1, saved port default 4317, random admin token, state under userData), waits ≤25 s for `{"polygateReady":true,"port":…}`; `desktop.json` prefs (port, closeToTray, compact/pinned, compact/full bounds, fullMaximized, appearance, trayHintShown); BrowserWindow full 1430×970 (min 880×650) / compact 380×720 (320×460…560 wide, pinned always-on-top), bounds remembered per view, Ctrl+Shift+M; tray Open / Compact↔Full / Exit, click restores, close hides to tray (default) with one-time balloon; origin-pinned IPC; navigation pin, https window-open → external browser; clipboard-only permissions; renderer-crash reload once; update-started confirmation; quit = POST `/admin/shutdown`, ≤10 s, `taskkill /T /F`, 12 s force. |
| `preload.cjs` | 30 | `window.polygateUpdates` {getState, check, install, cancel, onState} and `window.polygateDesktop` {getPrefs, setCloseToTray, setAppearance, getView, setCompact, setPinned, pickFolder, onView}. |
| `releases.cjs` | 72 | Stable-only GitHub latest-release check, asset URL/size validation, 6 h / 15 min retry, state machine. Shared with the gateway. |
| `updater.cjs` | 149 | Windows-portable-only install: download exe + `.sha256`, verify hash/digest/size/`MZ`, stage `apply-update.ps1`, handshake, quit; stale staging cleanup. |
| `window-mode.cjs` | 47 | Pure bounds placement (compact/full). Ported to `window_mode.rs` with tests. |
| `apply-update.ps1` | 112 | Waits for old exe, swaps portable exe (backup/rollback), relaunches. |

Tests read: `tests/desktop-port.test.ts` (desktop gateway falls back to a
free port when the requested one is held, server refuses; ready line
reports the actual port) and `tests/desktop-cleanup.test.ts` (portable
cache ownership/pruning, update staging cleanup, update acknowledgement
requires rendered workspace + desktop-mode session of the new version).
The cleanup/relocation tests cover behaviour that **does not exist in
Tauri** (no self-extracting portable exe) and is deliberately not ported.

## Reproduced vs stubbed/missing

Reproduced: single instance + show on second launch; saved port
(1024–65535 else 4317) with free-port fallback, actual port persisted;
random 32-byte hex token in `#token=` (or `POLYGATE_ADMIN_TOKEN`);
`desktop.json` same fields
(location differs: Tauri `app_config_dir`, or `POLYGATE_USER_DATA` if set,
as Electron honoured); gateway state under `<userData>/state`
(vault/activity, as Electron's child env forced), server-only
`POLYGATE_*` env stripped exactly as main.cjs stripped it,
`POLYGATE_DESKTOP=1` + loopback host + UI dist forced; the backend
serves the dashboard, admin/provider/MCP/agent routes in-process
(agent execution 501 — see `rust/backend-rs/README.md`); the gateway
listener is owned by the backend's acme-rs `ListenerController`
(HTTPS attach 2026-12-13: host pre-binds saved/free port as before,
then `gateway::serve` adopts that socket + router factory into the
controller, so plain↔TLS rebinding with candidate-bind/rollback is
wired in this host; port/token/`desktop.json` behaviour unchanged).
Desktop mode still never serves HTTPS — that is the original's
explicit rule (main.ts; HTTPS would bind every interface on 443/80
and break the loopback `#token=` origin), so `/admin/https/*`
returns the truthful original 404 "HTTPS is configured on a server
install, not in the desktop app", a saved HTTPS setting is ignored,
and the port-80 challenge listener / renewal scheduler / live ACME
do not run in this host (live ACME staging remains pending on a
server install — see `rust/acme-rs/README.md`); `POST
/admin/shutdown` exits the app via the backend shutdown hook; close-to-tray default on, tray menu
Open/Compact↔Full/Exit, tray click restore (not on Linux — upstream
limitation, menu Open is the path); compact/full placement, min/max,
pin, remembered bounds/maximized; Ctrl+Shift+M; appearance validation
(`system|light|dark` + `#rrggbb`) + theme + persistence; folder picker
(tauri-plugin-dialog, `''` on cancel); update check (stable-only, retry
windows, exact error wording, `polygate:updates:changed` events);
navigation pin to the gateway origin; smoke env `POLYGATE_DESKTOP_SMOKE=1`
keeps the window hidden (but writes no smoke JSON — see below).

Stubbed / missing, honestly:
- **Backend gaps remain backend gaps** (documented in
  `rust/backend-rs/README.md`): agent execution 501
  `agent_unsupported`, built-in MCP tools list but error when called,
  non-direct route transport / sidecar control / zai/deepai admin
  501. HTTPS in desktop is deliberately the original behaviour, not
  a gap to fake: listener controller attached (above), admin routes
  truthful 404, no challenge/renewal/live ACME in this host. The
  front door (`rust/app`) still proxies
  100% to the original; this wired build does not use it.
- **Update install not ported.** `canInstall:false`; install returns
  Electron's not-installable message. The Windows portable exe +
  PowerShell swap has no Tauri equivalent; the replacement
  (tauri-plugin-updater, signed NSIS/AppImage, flavour via custom target)
  needs Bob's signing-key custody + distribution decision first
  (`rust/research/tauri-sidecars-updater.md` §4–5).
- Windows portable relocation/pruning, update-started confirmation,
  stale-backup cleanup: not applicable to an installed Tauri app, not
  ported.
- Tray balloon hint, renderer-crash reload-once,
  clipboard permission shaping, gateway.log rotation, shutdown handshake
  (no child gateway), desktop-smoke.json: not ported.
- Https window-open requests (`target=_blank` / `window.open`) open in
  the system browser via `on_new_window` (Electron `shell.openExternal`
  parity, ported 2026-12-17; dependency-free per-OS opener, https-only,
  whitespace/control/quote-bearing URLs denied, host-only logging).
  Non-https schemes are denied in-app; in-window navigation stays
  pinned to the dashboard origin. No `on_download` handler is
  registered, so blob downloads (usage CSV, backup export) keep
  WebView2's default download UI.
- CSP is `null` in tauri.conf.json; the governing policy for the
  loopback dashboard is the backend gateway's HTTP CSP, which since
  2026-12-17 includes `'wasm-unsafe-eval'` (required for the inlined
  api/agent-logic wasm — see "Windows black-window fix" above).
  Window background colour from appearance is persisted but not
  applied to the native window (theme is).

## api.ts wasm (web target)

`wasm-pack` is not installed; `wasm-bindgen` CLI 0.2.130 is, and the
`wasm32-unknown-unknown` target was already installed. Rebuild:

```sh
export PATH="$HOME/.cargo/bin:$PATH" TMPDIR="$HOME/.tmp"
export CARGO_TARGET_DIR="$HOME/workspace/.cache/cargo-build/desktop-tauri-target"
cargo build --release --target wasm32-unknown-unknown --manifest-path rust/api-rs/Cargo.toml
wasm-bindgen --target web --out-dir rust/desktop-tauri/frontend/src/api-wasm \
  --out-name api_rs "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/api_rs.wasm"
```

`frontend/src/api.ts` is `rust/api-rs/shim/api.ts` adapted: Vite inlines
the 523 KiB wasm as a data URL (`assetsInclude` + `assetsInlineLimit` in
`vite.config.ts`) so `initSync()` preserves api.ts's synchronous
BASE/token exports; the marker encode/decode subset from
`rust/api-rs/index.cjs` is included. Verified: `bun install && bun run
build` in `frontend/` succeeds (dist JS 1.68 MB incl. inlined wasm,
gzip 533 KiB). `bun run check` (tsc) still reports errors only in the
copied `backend/*.ts` modules (they reference gateway-only files/types);
the Vite build is unaffected. Runtime in a webview: the first Windows
WebView2 attempt (2026-12-17) failed before render — gateway CSP
blocked wasm compilation (silent black window); the CSP/embedded-UI
fix is in source but a passing in-webview run is not yet verified
(retest §B6).

## Build

```sh
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH" TMPDIR="$HOME/.tmp"
export CARGO_BUILD_BUILD_DIR="$HOME/workspace/.cache/cargo-build/desktop-tauri"
export CARGO_TARGET_DIR="$HOME/workspace/.cache/cargo-build/desktop-tauri-target"
cd rust/desktop-tauri/frontend && bun install && bun run build
cd ../src-tauri && cargo check        # and: cargo test
cargo tauri build --no-bundle        # binary; full bundle needs dist + icons
```

Linux system libs (Ubuntu 24.04): `libwebkit2gtk-4.1-dev libgtk-3-dev
libsoup-3.0-dev librsvg2-dev libayatana-appindicator3-dev libxdo-dev
libssl-dev build-essential file patchelf`. None were installed at start
(pkg-config found only openssl/glib); installed as root 2026-12-12
(webkit2gtk-4.1 2.52.6, gtk+-3.0 3.24.41, libsoup-3.0 3.4.4,
librsvg-2.0 2.58.0, ayatana-appindicator3-0.1 0.5.90).

Verified 2026-12-12 (shell): `cargo check` clean, `cargo test` 7/7,
`cargo tauri build --no-bundle --debug` succeeds, Xvfb smoke OK.
Verified 2026-12-12 (wired backend): `cargo check` + clippy clean,
`cargo test` 7/7, `cargo tauri build --no-bundle --debug` succeeds
(after reinstalling the Linux dev libs above — the VM had lost them;
same versions). Xvfb smoke with temp `POLYGATE_USER_DATA` under
`~/workspace/.cache`: `/healthz` 200, `GET /` 200 dashboard HTML,
`/admin/state` 401 unauthenticated, bearer `/admin/whoami`
`{authenticated:true,mode:"desktop"}` + `/admin/state` 200,
`/v1/models` 401 without key / 200 with a smoke key created via
`/admin/keys`, `GET /mcp` 401 without key (MCP CORS) / 405 with key,
`POST /mcp` initialize + tools/list 200 (built-in tools listed),
`/admin/mcp` 200, `/admin/agent/engine` 501 `agent_unsupported`,
`/admin/https` 404 desktop message, `desktop.json` `{"port":4317}`,
state dir with `settings.vault`/`vault.key`/`activity.sqlite`.
136-case replay against this build: **132/136** — the 4 differences
are intended desktop behaviour vs the server-mode recording (3× UI
served 200 where the recording had no dist and recorded 503, 1×
whoami `mode:"desktop"` vs `"server"`); all 136 were served by Rust
with no original process (fallback 0% on the recorded surface; the
front door still reports 136/136 at 100% fallback). The backend
binary alone replays **136/136** in server mode with no UI dist.
Webview: with the window shown under Xvfb, WebKitWebProcess/
WebKitNetworkProcess loaded the dashboard from the in-process
gateway (3 established connections to the gateway port, WebKitCache
resource records written). No webdriver exists here
(tauri-driver/WebKitWebDriver absent, bundled Chromium
policy-blocked), so in-webview JS evaluation — including the api.ts
wasm `initSync` — was not directly observed; the dashboard HTML/JS
is served by the wired gateway and every API it calls is
smoke-tested over HTTP.
Verified 2026-12-13 (HTTPS attach): `cargo test` 8/8 (new
`gateway::tests::listener_controller_owns_desktop_gateway`: taken
saved port falls back, controller adopts the pre-bound loopback
socket on exactly the persisted port, `/healthz` 200,
`/admin/https` truthful desktop 404, candidate-bind failure keeps
the plain listener serving, same-port plain→TLS→plain with an
offline self-signed cert), acme-rs 11/11 (new adopted-socket test),
`cargo tauri build --no-bundle --debug` succeeds (491 MB debug
binary in the cache target; Linux dev libs had again been lost by
the VM and were restored by the OS package replay mid-run). Xvfb
smoke (`POLYGATE_DESKTOP_SMOKE=1`, temp `POLYGATE_USER_DATA`,
`desktop.json` preset `{"port":4319}`): `/healthz` 200 on 4319,
`GET /` 200, bearer `/admin/whoami` `{authenticated:true,
mode:"desktop"}`, `GET /admin/https` and `POST /admin/https/apply`
both 404 "HTTPS is configured on a server install, not in the
desktop app", `desktop.json` port preserved, state files created,
`POST /admin/shutdown` 200 and the app exited. No live ACME was run
(pending staging on a server install); updater `canInstall:false`
unchanged (signing decision still Bob's).
