# xtask — scripts/ port

Port of `original/scripts/*` (1,280 lines) to Rust subcommands.
Run from anywhere inside `polygate-port/` (root is discovered
upward, or set `POLYGATE_PORT_ROOT`):

```sh
cargo run --manifest-path rust/xtask/Cargo.toml -- <command>
# or add a cargo alias: xtask = "run --manifest-path rust/xtask/Cargo.toml --"
```

Every executor supports `--dry-run` (plan only). Nothing here
writes into `original/`; `fetch-wireproxy --root` must point at a
packaging tree the caller owns.

## Script-by-script mapping

| original script | xtask | status |
|---|---|---|
| `build-desktop.ts`, `build-desktop-full.ts` | `build-desktop [--debug] [--no-bundle]` | Electron/Bun packaging replaced by `cargo tauri build` on `rust/desktop-tauri`. Resource manifest/verify logic (`resourceManifest`/`verifyResources`) ported as `verify-resources <dir> <manifest.json>` + `resource_manifest()` in the library. Windows portable-exe + PowerShell swap still has no Tauri equivalent (Bob decision, unchanged). |
| `build-linux.sh` | `build-linux [amd64\|arm64]` | Native `backend-rs` release binary packaged as `release/polygate-linux-<arch>.tar.gz` + `.sha256` sidecar (same names). No Bun runtime, no bundled sidecar binaries: WARP/Psiphon/Surfshark data planes are the Rust crates / fail-closed, so the tarball carries `bin/backend-rs` + `release.json` only. Cross-arch needs the matching rust target installed; failure is explicit. |
| `fetch-wireproxy.py` | `fetch-wireproxy [all\|target] [--offline] [--root DIR] [--from-dir DIR]` | Full port: pinned 1.1.3 archive + binary SHA-256s (never fetched checksums), manifest (`sha256.txt`) must equal the pins, LICENSE verified, exactly one plain tar member, size bounds, atomic writes, verified cache in `build/wireproxy/1.1.3/`. `--from-dir` provisions from a local/mock archive directory; `--offline` refuses download (cache/local only). Online fetch shells out to `curl` (std has no HTTPS client) and trusts bytes only after both pin checks. Never executes the binary. |
| `verify-windows-native-report.ts` | `verify-windows-report` (stdin JSON) | Exact port: seven named cases, duplicates/blocked/missing/prefixed-renamed all refused. |
| `verify-acme.sh` | `verify-acme [--dry-run]` | Plan, Pebble config, `/admin/https` state classifier and cert-validity check ported + unit-tested. **Execution gap:** the dockerised Pebble + gateway harness needs a Rust gateway image with an admin control channel equivalent to `build/manage.js`; without docker the command fails explicitly instead of faking a pass. Live ACME staging remains a mandatory pre-cutover test. |
| `verify-installer.sh` | `verify-installer [--archive F --checksum F] [--dry-run]` | Archive-vs-sidecar checksum verification (corrupt archive rejected) + harness plan ported. **Execution gap:** the disposable-container install/update/uninstall harness (simulated systemctl, `install.sh` against the Rust tarball) is not ported; without docker it fails explicitly. |
| `verify-pool.ts` | `verify-pool [--report F] [--dry-run]` | Plan + `/admin/pool` report shaping (ready == deep-ready == total) ported. **Execution gap:** the live run (throwaway gateway + two local forwarders + mock model + blocked-exit recovery) is not ported as an executor. |
| `ui-navigation.mjs` | `ui-plan [page]` | Navigation logic ported as a pure plan (Routing submenu expansion, Settings scope, no re-click of the current page). |
| `ui-crawl.mjs`, `ui-scenarios.mjs`, `verify-ui.mjs` | `ui-plan` (JSON) | Page lists, crawl allowlists (safe buttons/tabs) and the 20 scenario step names ported as data. **Execution gap:** driving Chromium needs a webdriver/Playwright harness against a throwaway gateway + mock model; xtask deliberately does not fake UI verification. This is the ~1wk harness from MAP.md, still open. |
| `dev.ts` | `dev [--dry-run]` | Backend (`cargo run` backend-rs) + Vite dev servers, stopped together. Token/state come from the environment (`POLYGATE_ADMIN_TOKEN`, `POLYGATE_STATE`) instead of the original's hard-coded dev token. |
| `fetch-bun.py`, `bundle-bun.py` | `fetch-bun`, `bundle-bun` | **Obsolete, explicit error:** the Rust port ships no Bun runtime (native binary, in-process desktop gateway), so there is nothing to fetch/bundle. |
| `build-warp-helper.sh` | `build-warp-helper` | **Obsolete, explicit error:** the Go usque helper is replaced by `rust/usque-rs`; its MASQUE data plane is Unsupported pending Bob's funding decision, so there is no helper to rebuild/compare. |

## Tests

`cargo test` in this crate: arg parsing, build/dev plans, Windows
report exactness, wireproxy provisioning against a mock archive
(both pins verified, corrupt archive + offline cache miss +
manifest drift refused), resource manifest/verify (`.vercel`
excluded, tamper/unexpected refused), ACME/installer/pool report
shaping, UI navigation logic. All offline.
