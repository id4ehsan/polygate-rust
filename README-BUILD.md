# Building Polygate from source

Same layout as the shipped portable zip/tarball, built by you.
**Output exes are self-signed by default** on Windows, like shipped
builds: `build.ps1` creates/reuses a self-signed code-signing
certificate `CN=Polygate` in `Cert:\CurrentUser\My`, signs
`out\*.exe` (plus the NSIS setup with `-Installer`) with a DigiCert
RFC3161 timestamp if reachable, verifies each signature, and exports
`out\Polygate-self-signed-codesign.cer`. Self-signed is **not
CA-trusted** — SmartScreen still warns unless that `.cer` is imported
into Trusted Root + Trusted Publisher. Use `-NoSign` for an unsigned
build (`-Sign` is the explicit default).

## Windows

Prerequisites: Rust MSVC toolchain (https://rustup.rs), Visual Studio
Build Tools with "Desktop development with C++" + Windows 10/11 SDK,
WebView2 Runtime (preinstalled on current Windows), Bun
(https://bun.sh) or Node.js LTS.

```powershell
# extract source tarball, then:
cd rust
powershell -ExecutionPolicy Bypass -File .\build.ps1
.\out\polygate-desktop-0.8.0-beta.3-windows-x86_64.exe
```

Optional NSIS installer (needs `cargo install tauri-cli --version ^2`):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Installer
# setup exe lands in .\out\ (also self-signed; add -NoSign to skip)
```

## macOS

Prerequisites: Xcode Command Line Tools (`xcode-select --install`),
Rust (https://rustup.rs), Bun (https://bun.sh) or Node.js LTS.
No WebKitGTK needed (system WKWebView via Tauri).

Double-click `build.command` in Finder (first time, right-click →
Open if Gatekeeper objects to the script itself), or from Terminal:

```sh
cd rust
chmod +x build.command   # only if the executable bit was lost
./build.command
./out/polygate-desktop
```

`build.command` is a thin wrapper: it supplies a `sha256sum` shim
(macOS ships `shasum -a 256`), runs `./build.sh`, then **ad-hoc
codesigns** `out/polygate-desktop` and `out/backend-rs`
(`codesign --force --sign -`, verified with `codesign --verify`).
Ad-hoc is **not** Developer ID signing and **not** notarization —
Gatekeeper will still warn/block if the outputs are copied to
another Mac or carry a quarantine attribute (clear it yourself with
`xattr -dr com.apple.quarantine out`); locally built binaries
normally run without that step.

Known gap: `build.sh` still collects the Linux x86_64 sidecars
(Psiphon/Aether/OpenCode) into `out/` — there are no pinned macOS
Aether/Psiphon sidecars in this source yet, so those tunnel/agent
helpers will not execute on macOS. The desktop + backend binaries
themselves are built natively for your Mac. This path is untested
on a real Mac.

## Linux (x86_64)

Prerequisites: Rust, Bun or Node, WebKitGTK dev libraries
(`libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev`
on Debian/Ubuntu), curl/tar/sha256sum.

```sh
cd rust
./build.sh
./out/polygate-desktop
```

## What the scripts do

1. Verify pinned sidecars already in source (Psiphon official core,
   Aether v2.5.4 + `pt/psiphon-tunnel-core` + `pt/lyrebird`) by SHA-256;
   a missing/mismatched file stops the build with a named error.
2. Download OpenCode 2.7.0 if absent — its ~274 MB binary is the one
   sidecar not in the source archive. Fetched from the pinned npm
   package (`@opencode/cli-windows-x64` / `cli-linux-x64` 2.7.0,
   registry.npmjs.org) and SHA-256-verified against the pin in
   `resources/opencode/sha256.txt` before use.
3. Build the React frontend (`desktop-tauri/frontend`, bun or npm)
   into `frontend/dist`. The two WebAssembly modules
   (`src/api-wasm`, `src/agent-logic-wasm`) ship in source; regenerate
   only if you change `api-rs`/`agent-logic-rs`: install
   `wasm-bindgen-cli 0.2.130`, add `wasm32-unknown-unknown` target,
   build each crate for that target and run
   `wasm-bindgen --target web --out-dir <wasm dir> --out-name <api_rs|agent_logic_rs>`.
4. `cargo build --release --locked` for `backend-rs` (headless
   gateway) and `desktop-tauri/src-tauri` (Tauri shell embedding the
   backend + frontend dist; window loads the local gateway URL).
5. Collect `out/` mirroring the shipped zip root: desktop + backend
   exes, `ui/`, `psiphon/` (core+json+server-list together),
   `agent/2.7.0/opencode[.exe]`, `aether/<platform>/` with
   `psiphon.json`+`server-list.dat` beside Aether and `pt/` helpers,
   licences. Keep the whole `out/` folder together when moving it.

Captcha Chromium is not bundled in shipped builds either; it is
runtime-downloaded, hash-pinned, on first use.
