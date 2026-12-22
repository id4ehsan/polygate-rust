# Tauri 2 sidecars + updater — research for the Polygate Rust port

Checked 2026-12-12 (Tauri v2 docs and docs.rs pages crawled 2026-12-11 23:16–23:17 UTC).
Primary sources only: Tauri official docs (`v2.tauri.app`), docs.rs crate pages/source,
and the Polygate reference copy (`~/workspace/polygate-port/original/`, v0.7.2).
Every claim below cites its source; anything not verified from a primary source is
marked **UNVERIFIED** instead of asserted.

## 1. What Polygate does today (Electron, reference copy)

Desktop shell: `original/desktop/main.cjs` (Electron 45, `electron-builder` 26,
`package.json` v0.7.2). The shell spawns **one** child — the Bun gateway
(`resources/bin/bun.exe` + `resources/gateway.js`, or `backend/main.ts` in dev) —
waits for a `{"polygateReady": true}` JSON line on stdout (25 s timeout), then
opens a `BrowserWindow` at `http://127.0.0.1:<port>`. On quit it POSTs
`/admin/shutdown` with the launch token, waits ≤10 s, then `taskkill /T /F`
(Windows) or `child.kill()`; a 12 s force timer ends it. The gateway itself
spawns the tunnel helpers (see §3); Electron never spawns them directly.

Window/tray today (`main.cjs`):
- `closeToTray` pref (default on): `win.on('close')` → `e.preventDefault(); win.hide()`,
  with a one-time Windows balloon hint. Tray menu: Open / Compact↔Full view / Exit.
  Tray click restores the window. `window-all-closed` → `app.quit()` only when
  not already quitting; the tray's Exit is the real quit path.
- Compact view (small portrait, always-on-top when pinned) vs full view, bounds
  remembered per view in `desktop.json` (`compactBounds`, `fullBounds`,
  `fullMaximized`); Ctrl+Shift+M toggles. `singleInstanceLock` + `second-instance`
  brings the existing window forward.
- Windows-portable quirk: the portable exe unpacks to `%TEMP%` and Windows
  Storage Sense can delete files there, so `main.cjs` `relocate()` copies the
  whole app once per version to `%LOCALAPPDATA%\Polygate\app\<version>`,
  verifies it against a `.polygate-files` manifest + `.polygate-copy` stamp,
  and re-execs from there. **This problem does not exist in Tauri**: a Tauri
  NSIS/MSI install is a real installed app, not a self-extracting temp copy —
  do not port `relocate()`.
- IPC is origin-pinned: handlers reject any sender whose frame origin is not
  exactly `http://127.0.0.1:<port>` (`fromDashboard`). The Tauri port must keep
  an equivalent allow-list (Tauri commands are callable from the webview by
  default; scope them in capabilities, §2).

Updater today (`original/desktop/updater.cjs`, `releases.cjs`):
- **Windows portable only.** `canInstall` is true only when packaged on
  Windows with a `PORTABLE_EXECUTABLE_FILE` target. On Linux/dev it reports
  `kind: 'windows', canInstall: false` and check-only.
- Check: `GET https://api.github.com/repos/B3hnamR/Polygate/releases/latest`
  (15 s timeout), accepts only stable releases (`draft === false`,
  `prerelease === false`, tag `^v\d+\.\d+\.\d+$`), assets must match
  `https://github.com/B3hnamR/Polygate/releases/download/<tag>/<name>`
  exactly, size ≤ 1536 MiB. Retry: 6 h after a check, 15 min after an error.
- Install: downloads `Polygate-<version>-Windows-x64[-Full].exe` + its
  `.sha256` file, verifies the checksum file is a single line
  `<sha256>  <name>`, cross-checks the GitHub API `digest` (`sha256:…`) if
  present, enforces `bytes === asset.size`, hash match, and `MZ` magic;
  then a PowerShell helper (`desktop/apply-update.ps1`) waits for the old
  process to exit, swaps the exe, and relaunches. Confirmation:
  `update-started.json` is written only after the dashboard proves itself
  (`/admin/state` returns `mode === 'desktop'` and the new version);
  a stale `.polygate-backup-*` exe older than 7 days is deleted.
- No code signing is verified today — only SHA-256 + GitHub-asset-host
  allow-list (`github.com`, `release-assets.githubusercontent.com`,
  `objects.githubusercontent.com`, `github-releases.githubusercontent.com`).

## 2. Tauri 2 sidecars: bundling, discovery, running

### 2.1 Declaration — `bundle.externalBin`, target-triple naming

- Tauri v1 docs (the mechanism is unchanged in v2; the v2 shell-plugin docs
  below confirm the same API): `tauri.conf.json → bundle.externalBin` lists
  binaries by path relative to `src-tauri/`; the file on disk **must** carry a
  `-<TARGET_TRIPLE>` suffix before the extension, e.g.
  `binaries/my-sidecar-x86_64-unknown-linux-gnu`,
  `binaries/my-sidecar-x86_64-pc-windows-msvc.exe`
  (source: https://v1.tauri.app/v1/guides/building/sidecar/ — v1 page;
  **UNVERIFIED** against a v2 `tauri.conf.json` reference page in this pass,
  but the v2 shell plugin source resolves the same plain name, see §2.2).
  Find the host triple with `rustc -Vv | grep host` / `rustc --print host-tuple`.
- Non-executable data (Psiphon's `psiphon.json`, `server-list.dat`, licences,
  `usque.patch`) are **not** sidecars: they belong in `bundle.resources`,
  resolved at runtime via `app.path().resolve_resource(...)`. Do not list
  them in `externalBin`.
- **Trap — one binary per triple, no fallback.** The bundler picks exactly
  the file matching the build target. A binary renamed to the wrong triple
  ships broken and fails only at runtime. The build must produce/rename one
  file per target (x86_64-pc-windows-msvc, x86_64-unknown-linux-gnu,
  aarch64-unknown-linux-gnu) and fail the build if any is missing — the
  current `build-linux.sh` already fails loudly on a missing helper; keep
  that property.

### 2.2 Running — `tauri-plugin-shell`, Rust side

- Sidecars moved out of Tauri core in v2 into the shell plugin.
  Rust: `app.shell().sidecar("binaries/my-sidecar")` returns a `Command`;
  `.args([...]).env(...).spawn()` returns `(Receiver<CommandEvent>, CommandChild)`
  (source: https://docs.rs/tauri-plugin-shell/latest/src/tauri_plugin_shell/lib.rs.html
  — `Shell::sidecar`, `Command::new_sidecar`).
- **Lifecycle is automatic on exit**: the plugin's `on_event` handler kills
  every tracked child when it sees `RunEvent::Exit`
  (same source: "all spawned child processes are killed when the application
  exits"; `for child in children.into_values() { let _ = child.kill(); }`).
  That replaces Electron's manual `taskkill /T /F` — but note the trap below.
- **Trap — `kill()` kills the direct child only.** `CommandChild::kill`
  sends a kill to the spawned PID (via `shared_child`); there is no
  documented process-tree kill in the shell plugin
  (source: same docs.rs source, `CommandChild::kill` → `self.inner.kill()`).
  Polygate's helpers spawn no grandchildren today (usque, psiphon-tunnel-core,
  wireproxy, opencode are leaf processes), so this is safe **only if that
  stays true** — e.g. OpenCode must not be allowed to spawn a persistent
  daemon that outlives it. If a helper ever forks, add an explicit
  tree-kill (Windows `taskkill /T`, Unix process-group kill) in the port.
- **Trap — capabilities are mandatory.** By default every shell command is
  blocked; `capabilities/*.json` must grant `shell:allow-spawn` (long-running
  `spawn()`) and/or `shell:allow-execute` (one-shot `execute()`), with an
  entry per sidecar with `"sidecar": true` naming the exact `externalBin`
  value and, ideally, a validated `args` list
  (source: https://v2.tauri.app/plugin/shell/ — permission table and the
  `shell:allow-execute` example with `"sidecar": false` for a system binary;
  the `sidecar: true` flag distinguishes a bundled sidecar from a system
  binary of the same name). Rust-side `CommandChild::kill()` does not go
  through the permission layer; JS-side `child.kill()` needs
  `shell:allow-kill`. **Do not** grant a wildcard shell scope: a sidecar
  entry that allows arbitrary args turns the webview into arbitrary native
  execution. Polygate's helpers take a fixed arg shape (port, config path)
  — allow-list exactly that.
- **Trap — stdout/stderr are line events, not a pipe you own.** `spawn()`
  yields `CommandEvent::Stdout/Stderr` lines on the `rx` channel. The
  current code parses helper stdout for readiness ("Received handshake
  response" for wireproxy, JSON notices for Psiphon, SOCKS-port probe for
  usque — see §3). Keep that parsing in Rust, keyed on the same strings,
  and keep the "port open ≠ tunnel up" rule (usque listens before the
  MASQUE handshake completes).
- The gateway itself is **in-process** in the approved port design (axum in
  the Tauri binary), so it is not a sidecar. Only the four helpers below
  are sidecars. The Electron "spawn Bun, wait for `polygateReady` JSON line"
  handshake disappears; replace it with an in-process readiness signal.

### 2.3 Window / tray in Tauri 2

- Tray is core Tauri, not a plugin: `tauri::tray::TrayIconBuilder`,
  available on `desktop` with the `tray-icon` Cargo feature
  (source: https://docs.rs/tauri/2.0.0-beta.12/x86_64-apple-darwin/tauri/tray/struct.TrayIconBuilder.html
  and docs.rs `tauri/src/tray/mod.rs` source — `#![cfg(all(desktop,
  feature = "tray-icon"))]`). Menu via `tauri::menu`, events via
  `on_menu_event` / `on_tray_icon_event`.
- **Linux traps, from that same docs.rs source**: (a) the icon sometimes
  will not show unless a menu is set — set at least an empty `Menu`;
  (b) a menu, once set on Linux, cannot be removed/replaced (only its
  content can change) — so build the full menu once and mutate items
  (e.g. the Compact/Full label) instead of rebuilding it; (c) tooltip is
  unsupported on Linux, title unsupported on Windows; (d) click events
  are **unsupported on Linux** — the icon still shows a context menu on
  right-click, but a left-click-to-restore handler will never fire there.
  Polygate today restores on tray click: on Linux the port must rely on
  the menu's "Open Polygate" item instead.
- Close-to-tray: there is no built-in "close to tray" flag. The standard
  pattern (also how the Electron code works) is to intercept
  `WindowEvent::CloseRequested`, call `api.prevent_close()` and `window.hide()`.
  **UNVERIFIED** from a primary source in this pass (no v2 docs page on
  `CloseRequested` was opened); verify against `docs.rs/tauri` `WindowEvent`
  during Wave 1. Keep the Electron semantics exactly: hide only when the
  pref is on, a real quit path from the tray menu, and — unlike Electron —
  remember that hiding preserves the webview (no reload on restore), so
  the "re-send view state on show" logic in `main.cjs` becomes unnecessary.
- **Linux tray dependency**: the underlying `tray-icon` crate needs GTK
  and `libappindicator`/`libayatana-appindicator` at build/run time
  (source: https://docs.rs/crate/tray-icon/0.13.5/src/tray_icon/lib.rs.html).
  The Linux packaging step must declare/install those; a headless/server
  Linux build without them gets no tray (and must not crash — guard tray
  creation and fall back to window-only).

## 3. Mapping Polygate's sidecars to Tauri

All four helpers are already separate processes spawned with fixed argv in
the reference copy; none is linked into the gateway. That maps 1:1 onto
Tauri sidecars. What changes is only discovery (bundled path resolution
instead of the `appDir` search) and lifecycle ownership (plugin kills them
on exit instead of the gateway's `killTree`).

| Helper | Today (reference copy) | Tauri mapping |
|---|---|---|
| **usque (WARP)** | Patched usque v4.2.1 (MIT), `resources/warp/` — `usque-linux-amd64`, `usque-linux-arm64`, `usque-windows-amd64.exe` + `usque.patch`, `sha256.txt` (sources: `original/resources/warp/README.md`, `original/THIRD_PARTY_NOTICES.md`). Spawned by `backend/warp.ts`: `spawn(helper, ['-c', identity, 'socks', '--http2', '-b', '127.0.0.1', '-p', port, '-d', '8.8.8.8', '-d', '9.9.9.9', '--keepalive-period', '10s', '--always-reconnect'])`. Pool of 2, ports from 40000 upward (`freePort`). Discovery: user `helperPath` setting → `POLYGATE_WARP_HELPER` env → `<appDir>/warp/`, `<stateDir>/bin/`, `<appDir>/resources/warp/`, exe dir → `which usque`; must be executable (`runnable()` checks `X_OK` on Unix). | One sidecar per triple: `binaries/usque-x86_64-pc-windows-msvc.exe`, `binaries/usque-x86_64-unknown-linux-gnu`, `binaries/usque-aarch64-unknown-linux-gnu`. **Keep the user-supplied-path override**: the sidecar path is only the default; `helperPath`/`POLYGATE_WARP_HELPER` must still be honoured via a plain `Command::new(path)` fallback (that path is *not* a sidecar and needs its own capability entry if spawned from JS — spawn it from Rust instead). Keep the local patch: it retargets registration at `api.devices.cloudflare.com`, fragments the ClientHello, enables HTTP/2 keepalive — a stock usque build is **not** equivalent. Re-verify the patch applies to whatever usque version is re-bundled. |
| **psiphon-tunnel-core** | Official builds, commit `c49818e8b2fe7b64657aea27b53f12d1374d21eb` (2026-11-10), GPLv3, `resources/psiphon/` — `psiphon-tunnel-core-windows-i686.exe` (note: **32-bit**), `psiphon-tunnel-core-linux-amd64`, + `psiphon.json`, `server-list.dat`, `sha256.txt` (source: `original/resources/psiphon/README.md`). Spawned by `backend/psiphon.ts`: `spawn(core, ['-config', <per-region JSON>, '-serverList', 'server-list.dat'])`, one client per region, own data dir, own SOCKS port, `DisableLocalHTTPProxy: true`, `DisableRemoteServerListFetcher: true`. Discovery requires the binary **and** `psiphon.json` **and** `server-list.dat` in the same folder. | Sidecar `binaries/psiphon-tunnel-core-…` **plus** `psiphon.json` + `server-list.dat` as `bundle.resources` (they are data, not executables). **Trap — 32-bit Windows binary**: the triple for a 32-bit exe is `i686-pc-windows-msvc`, not `x86_64-pc-windows-msvc`; `externalBin` must name it with the i686 triple or the bundler will not find it. **Trap — no Linux arm64**: there is no official Linux arm64 build (`psiphon.ts` `coreName()` returns `''` there and the UI reports "no official client"); the port must keep Psiphon disabled on `aarch64-unknown-linux-gnu`, not ship a renamed x86_64 binary. **Trap — GPLv3**: shipping the binary triggers GPLv3 source-offer duties; keep `LICENSE` + the commit pin in the bundle (as today) and confirm the offer text survives the Tauri packaging step. |
| **wireproxy (Surfshark)** | wireproxy v1.1.3 (ISC), `resources/surfshark/` — `wireproxy-windows-amd64.exe`, `wireproxy-linux-amd64`, `wireproxy-linux-arm64` (source: `original/resources/surfshark/README.md`). Spawned by `backend/surfshark.ts`: `spawn(bin, ['-c', <per-region wireproxy.conf>])`, one client per location, SOCKS5 on 127.0.0.1; config file (WireGuard keys) is written mode `0600` and deleted once the tunnel is up. Discovery: `POLYGATE_SURFSHARK_DIR` env → `<appDir>/surfshark/`, `<appDir>/resources/surfshark/`, exe dir. | Sidecar per triple (all three targets exist upstream — the only helper with full arch coverage). Keep the config-file lifecycle exactly: write `0600`, delete after handshake, never log the config contents (today's `clean()` redacts keys from output lines). |
| **OpenCode CLI (agent engine)** | **Not** a bundled sidecar today: OpenCode 2.3.0 is downloaded at runtime from npm (`@opencode/cli-windows-x64` / `-arm64`, SHA-512 integrity pinned in `backend/agent-engine.ts`, `ENGINE_VERSION = '2.3.0'`, `ENGINE_PACKAGES`), extracted (`package/bin/opencode.exe`), verified (`MZ` magic, `package.json` name/version, SHA-256 manifest), and installed under the user data dir (`<data>/agent/2.3.0/opencode.exe`); the full desktop build pre-downloads it (`scripts/build-desktop-full.ts`). Spawned by `backend/agent-engine.ts`: `spawn(exe, [..., 'serve', '--hostname', '127.0.0.1', '--port', port])` with a dedicated `HOME`/config dir; killed via `taskkill /T /F` on Windows. **Windows-only today** (`ENGINE_PACKAGES` has only Windows entries; Linux agent support is out of scope in the reference copy). | Two options, decide in Wave 1: (a) keep it a **runtime-downloaded** binary (not a Tauri sidecar) — preserves the pinned-version + integrity-check flow and the user's ability to re-install it, but then it is spawned with plain `std::process::Command` from Rust and the port must own its lifecycle/tree-kill explicitly (the shell plugin only tracks children it spawned); (b) bundle it as a sidecar in the **full** build only — then the version is frozen at build time, the in-app "install engine" flow must be removed for that build, and the `presentedOpenCodeVersion` compatibility check (bridge must report exactly 2.3.0) still applies. **Do not** do a hybrid where a bundled copy and a downloaded copy can disagree about which one is running. Whichever is chosen, keep the `update: 'disable'` OpenCode config and the `opencode:` Basic-auth password — the engine serves HTTP on loopback with no other auth. |

Cross-cutting traps for all four:
- **Executable bit**: today `runnable()` rejects a file without `X_OK` on
  Unix and reports `chmod +x <path>` as the fix. Tauri's bundler preserves
  the bit for `externalBin` files **UNVERIFIED** in this pass — the build
  must assert `X_OK` on the staged Linux binaries (the current
  `build-linux.sh` does `chmod 0755` explicitly; keep an equivalent step).
- **SHA-256 identity**: today each helper ships with a `sha256.txt` and the
  Linux packager greps it per-arch. Keep a per-binary hash check at
  startup (or at least at build time) — a sidecar is privileged native code
  and a corrupted/replaced helper must fail closed, not run.
- **No `resources/` path assumptions**: today discovery searches
  `<appDir>/warp|psiphon|surfshark`, `<appDir>/resources/…`, the exe dir,
  and env overrides, in that order. In Tauri the bundled location is
  decided by the bundler (next to the binary / inside the `.app` /
  AppImage mount), so discovery must use the shell plugin's resolution
  (`sidecar(name)`) first, and only then the legacy env-var / user-path
  overrides. Never hard-code a relative `resources/…` path.
- **Ports**: helpers bind loopback SOCKS ports (WARP from 40000,
  Psiphon/Surfshark per-region free ports). That logic lives in the gateway
  and is unchanged by the shell change — but the "port already taken"
  behaviour (never take over another program's listener; move to the next
  free port) must be preserved, since a stale sidecar from a crashed run
  can still hold the port.

## 4. Updater: `tauri-plugin-updater` on Linux vs Windows

### 4.1 What the plugin is and requires

- Crate `tauri-plugin-updater` **2.14.1** (latest on docs.rs, checked
  2026-12-12; source: https://docs.rs/crate/tauri-plugin-updater/latest),
  JS package `@tauri-apps/plugin-updater`. Register with
  `tauri_plugin_updater::Builder::new().build()`; check/install from JS
  with `check()` then `update.downloadAndInstall(...)`, relaunch with
  `@tauri-apps/plugin-process` `relaunch()`
  (source: same docs.rs page; https://v2.tauri.app/plugin/updater/).
- **Signature verification cannot be disabled.** A keypair is generated
  with `tauri signer generate`; the public key goes in
  `tauri.conf.json → plugins.updater.pubkey` (inline content, **not** a
  file path); the private key must be in `TAURI_SIGNING_PRIVATE_KEY` at
  build time (`.env` files do not work)
  (source: https://v2.tauri.app/plugin/updater/ — "Signing updates").
  This is strictly stronger than today (SHA-256 only) and replaces the
  `.sha256`-file + GitHub-digest cross-check — but the release pipeline
  must now guard the signing key, and **losing the private key strands
  installed users** (same source). Key custody is a release-process
  decision, not a code decision.
- **MSRV discrepancy (trap)**: the v2 docs page says the plugin requires
  Rust ≥ **1.94**, while the docs.rs page for 2.14.1 says ≥ **1.90**
  (sources: https://v2.tauri.app/plugin/updater/ vs
  https://docs.rs/crate/tauri-plugin-updater/latest). Pin the toolchain
  to the higher (1.94) until the discrepancy is resolved upstream.
- Config: `bundle.createUpdaterArtifacts: true` (or `"v1Compatible"` while
  migrating v1 users; the setting will be removed in v3), plus
  `plugins.updater.endpoints` — HTTPS enforced in production; endpoint
  URLs support `{{current_version}}`, `{{target}}` (`linux`/`windows`/
  `darwin`), `{{arch}}` (`x86_64`/`i686`/`aarch64`/`armv7`)
  (source: https://v2.tauri.app/plugin/updater/). Static-JSON mode
  (`version`, `platforms.<OS-ARCH>.url/.signature`, `notes`, `pub_date`)
  can be served from GitHub Releases directly, which matches today's
  GitHub-only distribution; a dynamic server returns 204 when no update
  is available. Runtime reconfiguration (endpoints, pubkey, custom
  target, downgrade-allowing `version_comparator`) is Rust-only
  (same source, "Runtime Configuration").
- **Windows quirk**: Tauri quits the app automatically before installing
  an update on Windows (installer limitation); `installMode` (`passive`
  default / `basicUi` / `quiet`) is configurable under
  `plugins.updater.windows.installMode` (same source). `quiet` cannot
  request admin rights by itself. Today's PowerShell swap-and-relaunch
  (`apply-update.ps1`) and the `update-started.json` confirmation dance
  are replaced by the plugin + `relaunch()`; keep an equivalent
  post-update health check (dashboard `/admin/state` version match)
  before declaring the update successful, because the plugin reports
  install success, not app health.

### 4.2 Linux vs Windows — the important asymmetry

| | Windows | Linux |
|---|---|---|
| Artifacts the v2 docs describe | `myapp-setup.exe` (+`.sig`), `myapp.msi` (+`.sig`) — NSIS and MSI bundles are re-used as the update bundle (source: https://v2.tauri.app/plugin/updater/) | `myapp.AppImage` (+`.sig`) in `target/release/bundle/appimage/` — the AppImage is re-used as the update bundle (same source) |
| Self-update | NSIS/MSI in place | **AppImage only, per the v2 docs page.** The page documents no `.deb`/`.rpm` updater artifact. |
| Newer changelog claim | — | The updater changelog for **2.10.x (2026-04-04)** records: "Updater plugin now supports all bundle types: Deb, Rpm and AppImage for Linux; NSiS, MSI for Windows" (source: https://v3.tauri.app/release/updater/all-versions/ — changelog, incl. PR tauri-apps/plugins-workspace#2624; also `.deb` support PR #1991 and the AppImage-permissions fix #1636). |

- **Trap — do not assume `.deb`/`.rpm` self-update works.** The v2
  docs page (the primary user-facing source) still documents only
  AppImage on Linux, while the changelog claims Deb/Rpm support from
  2.10.0. Polygate's Linux distribution today is a **tarball**
  (`polygate-linux-<arch>.tar.gz`, `scripts/build-linux.sh`) — there is
  no `.deb`, no `.rpm`, no AppImage at all. So the port has a prior
  decision to make: (a) ship an **AppImage** as the self-updating Linux
  format and keep the tarball as a manual-install fallback (updater
  disabled there, check-only with a "download" link — mirroring today's
  `canInstall: false` on Linux); or (b) spike `.deb` self-update against
  2.14.1 in Wave 1 and only claim it if the spike installs cleanly
  (package-manager-owned files, root prompts, and the AppImage
  cross-device-link fixes in 2.14.0 — "installing an AppImage update no
  longer fails with `Invalid cross-device link (os error 18)`" — show
  this area is still being fixed upstream). **Recommendation: (a)** —
  AppImage for self-update, tarball stays manual.
- **Full vs standard build**: today the Windows asset name encodes the
  flavour (`Polygate-<version>-Windows-x64[-Full].exe`, `-Full` = Python
  + OpenCode bundled). The updater's `{{target}}`/`{{arch}}` variables
  do not encode a flavour. Use the runtime `target` override
  (`check({ target: 'windows-x86_64-full' })` / Rust `custom target`,
  source: https://v2.tauri.app/plugin/updater/ — "Custom target") or a
  separate endpoint per flavour, so a standard install is never offered
  a Full bundle (and vice versa). This must be decided before the first
  signed release — a wrong-flavour update is a silent downgrade of
  functionality.
- **Check cadence / state machine**: today's checker (6 h retry, 15 min
  after error, stable-only, semver compare) maps directly onto the
  plugin's `check()` + the frontend state the dashboard already renders
  (`idle/checking/available/current/error`, progress %). Keep the same
  cadence and the same "stable releases only" rule; the plugin's default
  comparator is `update.version > current` and downgrades need an
  explicit `version_comparator` (same source). The GitHub API
  rate-limit handling (403/429 → "try again later") must be re-implemented
  in the check path — the plugin surfaces a generic error.
- **Linux tarball users**: with option (a), the updater must be
  **disabled** for tarball installs (detect: no `APPIMAGE` env / not an
  AppImage bundle) and the UI must say "download the new release"
  instead of offering install — exactly today's Linux behaviour. Do not
  let the plugin attempt to replace a tarball-extracted binary.

## 5. Recommendation

1. **Sidecars**: use `tauri-plugin-shell` + `bundle.externalBin` for
   usque, psiphon-tunnel-core and wireproxy (one file per target triple);
   ship `psiphon.json`, `server-list.dat`, licences and `usque.patch` as
   `bundle.resources`. Keep the user-path/env overrides and the
   executable-bit + SHA-256 checks. Keep OpenCode as a **runtime-downloaded**
   binary (option (a) in §3) for now — it preserves the pinned 2.3.0 +
   integrity flow and avoids freezing the engine into the installer;
   revisit only if the full build wants a frozen engine. Spawn all
   helpers from Rust, with per-sidecar `shell:allow-spawn` capabilities
   and fixed arg allow-lists; never grant wildcard shell scope.
2. **Window/tray**: core `TrayIconBuilder` (`tray-icon` feature) +
   `CloseRequested` → `prevent_close()` + `hide()`; accept the Linux
   limits (no click-to-restore, menu always set, menu never replaced).
   Drop Electron's `%TEMP%` relocation entirely. Add the Linux
   `libappindicator`/GTK packaging dependency.
3. **Updater**: adopt `tauri-plugin-updater` 2.14.1 with Ed25519 signing
   (new keypair, custody decided before first release), GitHub Releases
   as the static-JSON endpoint, flavour encoded via custom target.
   Windows: NSIS (keep the current portable-style distribution only if a
   portable NSIS/MSI story is defined — the plugin updates *installed*
   NSIS/MSI apps, not a standalone portable exe; the current portable
   exe + PowerShell swap has **no Tauri equivalent** and is the biggest
   open distribution question). Linux: AppImage for self-update,
   tarball stays check-only/manual.
4. **Spike before committing (Wave 1)**: (i) a minimal Tauri app with one
   sidecar per triple + capability scoping + kill-on-exit, incl. the
   i686 Psiphon triple; (ii) an AppImage self-update round-trip with a
   signed test key; (iii) a `.deb` self-update attempt to settle the
   2.10.0 changelog claim; (iv) `CloseRequested` hide-to-tray on
   Windows + Linux (AppIndicator present and absent).

## 6. Semantic traps found (checklist)

- [ ] `externalBin` needs the `-<triple>` suffix; a bare name is silently not bundled.
- [ ] "Sidecar" in Tauri v1 docs (`tauri::api::process::Command::new_sidecar`)
      vs v2 (`tauri_plugin_shell::ShellExt::sidecar`) — v1 code samples do not compile in v2.
- [ ] `app.sidecar` in the task brief is not an API: the Rust call is `app.shell().sidecar(name)`, the JS call is `Command.sidecar(name)`; there is no `app.sidecar`.
- [ ] Shell-plugin `kill()` kills one PID, not a tree (no `taskkill /T` equivalent).
- [ ] Capabilities: without `sidecar: true` + `shell:allow-spawn`, `spawn()` fails with "not allowed"; a missing capability looks like a missing binary.
- [ ] Linux tray: no click events, tooltip unsupported, menu cannot be replaced once set, icon invisible without a menu.
- [ ] Updater MSRV: v2 docs say Rust ≥ 1.94, docs.rs 2.14.1 says ≥ 1.90.
- [ ] Updater Linux: v2 docs document AppImage only; `.deb`/`.rpm` support exists only as a 2.10.0 changelog line — unverified by spike.
- [ ] Updater signatures cannot be disabled; losing `TAURI_SIGNING_PRIVATE_KEY` strands installed users.
- [ ] `{{target}}`/`{{arch}}` do not encode the Full/standard flavour — a separate mechanism is required.
- [ ] Psiphon Windows binary is i686 (`i686-pc-windows-msvc` triple); Linux arm64 has no Psiphon at all.
- [ ] The Electron portable-relocation logic (`%LOCALAPPDATA%` copy) has no Tauri counterpart and must not be ported.

## Sources

- Polygate reference copy v0.7.2: `original/desktop/main.cjs`,
  `original/desktop/updater.cjs`, `original/desktop/releases.cjs`,
  `original/desktop/apply-update.ps1`, `original/backend/warp.ts`,
  `original/backend/psiphon.ts`, `original/backend/surfshark.ts`,
  `original/backend/agent-engine.ts`, `original/scripts/build-desktop-full.ts`,
  `original/scripts/build-linux.sh`, `original/resources/warp/README.md`,
  `original/resources/psiphon/README.md`,
  `original/resources/surfshark/README.md`,
  `original/THIRD_PARTY_NOTICES.md`, `original/package.json`.
- https://v2.tauri.app/plugin/shell/ (Shell plugin, permissions; crawled 2026-12-11)
- https://v2.tauri.app/plugin/updater/ (Updater plugin, signing, config, installMode; crawled 2026-12-11)
- https://v1.tauri.app/v1/guides/building/sidecar/ (externalBin, target-triple naming — v1 page)
- https://docs.rs/tauri-plugin-shell/latest/src/tauri_plugin_shell/lib.rs.html (`Shell::sidecar`, kill-on-exit)
- https://docs.rs/crate/tauri-plugin-updater/latest (2.14.1; MSRV ≥ 1.90)
- https://docs.rs/tauri/2.0.0-beta.12/x86_64-apple-darwin/tauri/tray/struct.TrayIconBuilder.html and docs.rs `tauri/src/tray/mod.rs` (`tray-icon` feature, Linux notes)
- https://docs.rs/crate/tray-icon/0.13.5/src/tray_icon/lib.rs.html (Linux GTK/appindicator deps)
- https://v3.tauri.app/release/updater/all-versions/ (updater changelog 2.10.x, 2026-04-04; 2.14.x, 2026-10-28)
