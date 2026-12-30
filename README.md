# Polygate (Rust/Tauri port)

A Rust port of [Polygate](https://github.com/B3hnamR/Polygate) — a local AI
gateway with pooled free-provider accounts, routing exits, relays, an embedded
coding agent, and MCP — with the Electron shell replaced by
[Tauri](https://tauri.app/).

> **Not the official project.** This is an independent, unofficial port.
> Upstream Polygate is developed at
> [github.com/B3hnamR/Polygate](https://github.com/B3hnamR/Polygate);
> report upstream issues there, and port-specific issues here.
>
> **Status (2026-12-30): work in progress, not a cutover replacement.**
> The port tracks upstream **0.8.0-beta.3** (`ea0ef58`). The wired backend
> passes its recorded HTTP replay surface (136/136) and 279 backend tests,
> but live Windows/provider/tunnel proof is still being collected, and
> several thousand recorded obligations (exports, env vars, error paths)
> remain uncovered. Do not treat a green test suite as proof a build works
> on your machine. See [Known gaps](#known-gaps-and-live-unproven-areas).

## What it does

Polygate runs a local gateway (default `http://127.0.0.1:4317`) exposing
OpenAI- and Anthropic-compatible APIs plus MCP, backed by pooled accounts
from free providers, with a React dashboard for accounts, routing, relays,
logs, and settings. Settings and activity data are stored in the original
app's formats (`settings.vault` AES-256-GCM + `vault.key`,
`activity.sqlite`), so existing Polygate state can be carried over.

### Providers

- OpenCode Free, Kilo, Z.ai / ZCode, DeepAI Code
- QwenWork, WorkBuddy, Freebuff (added in upstream beta.3)
- Free-provider canary: route checks that classify an exit as
  ok / incomplete / used-up / refused / unknown with status, detail, and
  retry timing, instead of a bare verdict

### Routing exits

- **Direct** and **proxy pool**
- **Cloudflare WARP** via the [Aether](https://github.com/patterniha/Aether)
  sidecar (patterniha fork v2.5.4, MASQUE), with identity reuse across
  reconnects, trace probing of idle tunnels, and a managed route row in
  Routing
- **Psiphon** with three selectable backends:
  - official `psiphon-tunnel-core` sidecar (default)
  - Aether `--psiphon-only` (alternate; also enables Linux arm64, which
    official Psiphon has no build for)
  - Aether Psiphon-through-WARP (single region DK)
- **Tor** (opt-in, disabled by default, excluded from auto-rotation):
  `--tor-only` and WARP→Tor modes via Aether's embedded arti client +
  lyrebird pluggable transports. Tor exit IPs are widely blocklisted by AI
  providers; treat this as a fallback exit, not a primary
- **Surfshark** WireGuard, implemented natively in Rust
  (boringtun + smoltcp, no sidecar executable)
- **Relays** (Vercel / Netlify / Cloudflare / Deno templates) with
  Vercel instance rotation: when an instance's egress is confirmed used
  up, the gateway recycles it and retries on a fresh address instead of
  retiring the whole relay

### Agent, MCP, captcha

- Embedded **OpenCode 2.7.0** agent (pinned sidecar), with bounded
  shutdown and orphan cleanup so no engine process survives exit
- **MCP**: 25 native Rust built-in tools (7 gateway, 8 filesystem
  traversal-confined to `POLYGATE_MCP_FILES_ROOT`, 10 browser tools via
  chromiumoxide), plus a Rust MCP client for remote presets
  (Context7, DeepWiki, ExaSearch, GitHub) and user-configured servers
- **Captcha**: chromiumoxide backend with a runtime-downloaded,
  hash-pinned Chromium (not bundled, due to Chrome for Testing
  redistribution terms)

### Desktop shell

Tauri shell embedding the same Rust backend in-process: window,
close-to-tray, tray health menu with Pause/Resume, compact view,
autostart (Start with Windows), folder picker, external-link handling,
and a startup log. The backend also runs headless on its own; the
dashboard is served over HTTP either way. Doctor checks the Rust
components that actually ship (backend, state, sidecars, captcha
Chromium, MCP built-ins, WebView2), not Python/Node.

## Settings location

Desktop and backend share the **original app's location**:

| Platform | State directory |
|---|---|
| Windows | `%APPDATA%\Polygate\state` |
| Linux | `~/.config/Polygate/state` |
| macOS | `~/Library/Application Support/Polygate/state` |

`POLYGATE_STATE` and `POLYGATE_USER_DATA` environment overrides still
win. Legacy state folders from earlier port builds are migrated
copy-if-absent on first run (never overwritten or deleted), including
the `warp\` and `agent\` subfolders.

## Repository layout

The repository root is the port tree (formerly `rust/` in the working
copy; some internal docs still use that prefix).

| Path | What |
|---|---|
| `backend-rs/` | Gateway, providers, routing/exits, relays, admin API, agent interface |
| `desktop-tauri/` | Tauri shell (`src-tauri/`) + React dashboard (`frontend/`) |
| `mcp-rs/`, `acme-rs/`, `server-rs/`, `psiphon-rs/`, `opencode-rs/`, `wireproxy-rs/` | MCP, ACME/HTTPS, free-provider bridge, Psiphon/Aether supervision, OpenCode supervision, native WireGuard |
| `api-rs/`, `agent-logic-rs/` (+ `-napi` adapters) | Dashboard logic ported to Rust, compiled to WebAssembly for the UI |
| `*-rs/` (identity, proxy, protocols, panel, captcha-*, …) | Unit ports with characterization tests against the original |
| `resources/` | Sidecar licences, READMEs, SHA-256 pins, Psiphon config/server list (binaries not in git, see below) |
| `research/` | Feasibility and compatibility notes (vault format, sidecars, MCP, …) |
| `MAP.md`, `DECISIONS.md`, `DECISIONS-QUEUE.md`, `LIVE-TEST-PLAN.md` | Port map, architecture decisions, open decisions, live-test plan |
| `docs/` | Original analysis and port plan |

## Building

Source-only delivery: no compiled binaries are published from this
repository. Build on Windows with `build.ps1`, on Linux with
`build.sh`, and on macOS with `build.command`; the scripts auto-add
missing rustup targets, download/hash-verify pinned sidecars
(including OpenCode 2.7.0), collect the shipped layout in `out/`, and
`build.ps1` self-signs output executables by default (`-NoSign`
opt-out; self-signed, SmartScreen still warns). On Windows run:
`powershell -ExecutionPolicy Bypass -File .\build.ps1`. See
`README-BUILD.md`. The Z.ai account generator is native Rust
in-process; no Python/`main.py` is required.

Prerequisites: a current Rust toolchain (rustup), [Bun](https://bun.sh/)
for the frontend, the Tauri CLI (`cargo install tauri-cli --version ^2`),
and wasm-bindgen (`cargo install wasm-bindgen-cli --version 0.2.130`).
Generated frontend `.wasm` modules and Tauri icons are not committed;
regenerate the wasm first with `./scripts/build-wasm.sh`, and icons with
`cargo tauri icon desktop-tauri/frontend/public/favicon.svg` before
bundling installers.
Windows builds need the WebView2 Evergreen runtime at run time; Linux
builds need WebKitGTK development libraries.

```sh
# Generated frontend wasm (not committed)
./scripts/build-wasm.sh

# Frontend
cd desktop-tauri/frontend
bun install
bun run build          # Vite build into frontend/dist

# Desktop app (embeds the backend)
cd ../src-tauri
cargo check
cargo tauri build --no-bundle   # binary only; omit --no-bundle for installers

# Headless backend
cd ../../backend-rs
cargo test
cargo build --release
```

Notes:

- The dashboard compiles inlined WebAssembly at import time; the served
  CSP includes `'wasm-unsafe-eval'`, which WebView2/Chromium require.
  Removing it brings back a silent black window.
- Windows release builds so far are cross-compiled
  (`x86_64-pc-windows-gnu` + MinGW-w64 + NSIS) and self-signed with a
  DigiCert timestamp — **not CA-trusted**, so SmartScreen warns. No MSI
  is produced (the `-beta.3` suffix is not valid for WiX versioning);
  NSIS only.
- If cargo runs out of space in a small `/tmp`, point `TMPDIR` and the
  target directory at a larger filesystem.

## Sidecar binaries are not in this repository

Release builds bundle pinned third-party executables; git does not.
Before running a self-built binary with WARP/Psiphon/Tor/agent features,
place the pinned binaries at the paths below, verifying SHA-256 against
the `sha256.txt` / README in each `resources/` folder:

| Component | Expected path | Source |
|---|---|---|
| Aether v2.5.4 (+ `pt/psiphon-tunnel-core`, `pt/lyrebird`) | `resources/aether/<platform>/aether[.exe]`, `resources/aether/<platform>/pt/` | [patterniha/Aether](https://github.com/patterniha/Aether) releases |
| Psiphon tunnel core (official) | `resources/psiphon/psiphon-tunnel-core-*` | [Psiphon-Labs/psiphon-tunnel-core-binaries](https://github.com/Psiphon-Labs/psiphon-tunnel-core-binaries) |
| OpenCode 2.7.0 | `resources/opencode/2.7.0/opencode.exe` | OpenCode releases (see `resources/opencode/README.md`) |

Licences and third-party notices for all three ship in `resources/`.
The captcha Chromium is downloaded at run time (pinned + hash-verified),
not bundled. Missing sidecars fail closed with a named status in the
dashboard/Doctor rather than silently degrading.

## Known gaps and live-unproven areas

- **Live proof outstanding**: Windows first paint/WebView2 behaviour,
  WARP/Psiphon/Tor tunnels and provider acceptance on a real network,
  captcha live solve, provider logins/inference for the newer providers,
  ACME against a real domain, TUN/elevation paths. Offline and Linux
  checks are weak evidence for Windows behaviour.
- **Updater install** is not implemented (`canInstall: false`); update
  *check* only. Windows portable self-swap has no Tauri equivalent yet.
- **MCP parity**: native browser tools use CSS selectors, not Playwright
  snapshot refs; screenshot returns base64 JSON, not an MCP image block;
  `read_multiple_files` / `edit_file` / `directory_tree` and full
  Playwright-MCP parity (~25 more tools) are not ported. External
  Playwright/Files presets remain available for compatibility.
- **Aether Psiphon backends**: status is log-parsed; "Update servers"
  has no equivalent there (official backend only); Aether forces
  non-inproxy protocol limits the config overlay cannot remove.
- **Tor**: no exit-country selection or renew; circuits rotate exit IPs
  mid-session; bootstrap can take minutes with bridges.
- **Captcha**: install is API-only, no dashboard button yet; live solve
  unproven.
- Relay rotation count is currently fixed at 4, ignoring a changed
  `relayRotations` setting.
- ~2,778 recorded obligations (exports, env vars, error paths) are
  uncovered and awaiting item-by-item decisions
  (`DECISIONS-QUEUE.md`); unmerged upstream PRs #18/#19 are not ported (PR #17 no longer exists upstream).

## Licence and attribution

This port is a derivative of
[Polygate](https://github.com/B3hnamR/Polygate) by B3hnamR and is
distributed under the **GNU Affero General Public License v3.0**
(see [LICENSE](LICENSE)), the original project's licence. The React
dashboard and other carried-over assets remain under their original
terms; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and the
per-component notices in `resources/`.

Sidecars are separate programs, run as subprocesses and not linked:
Aether (AGPL-3.0), Psiphon tunnel core (GPL-3.0), OpenCode (MIT),
lyrebird (BSD-3-Clause/GPL notices in `resources/aether/LICENSES/`).
