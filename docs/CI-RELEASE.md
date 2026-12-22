# CI and releases

Two workflows live in `.github/workflows/`:

- **`ci.yml`** — on push to `main`, PRs, and manual dispatch. Matrix
  `ubuntu-latest` + `windows-latest`: backend tests/build + localhost
  smoke test (healthz, admin auth 401/200), wasm regeneration
  (`scripts/build-wasm.sh`, wasm-bindgen-cli 0.2.130), frontend build
  with bun, and `cargo check` of the desktop crate. This is the first
  time the Windows exe runs on real Windows in automation; it has so
  far only been cross-compiled and PE-verified.
- **`release.yml`** — on pushing a `v*` tag. Matrix `windows-latest`
  + `ubuntu-latest` + `macos-latest` (Apple Silicon/arm64), then
  packaging and upload to a GitHub release.

## Current prerelease is NOT built by CI

`v0.8.0-beta.3-rust.1` assets are the exact locally built files; their
hashes are in the release notes (Windows zip `939cf669…`). CI output
would differ — the local signing key and sidecar binaries are not in
this repo — so **do not** let CI overwrite that prerelease. Upload its
assets manually. CI is for future releases, starting from the next tag.

## Release pipeline (future tags)

1. Tag `vX.Y.Z` (add `-beta.N`/`-alpha.N`/`-rc.N` for a prerelease;
   the workflow sets the prerelease flag automatically for those).
2. Per-OS job downloads pinned sidecars and verifies SHA-256:
   - Aether patterniha **v2.5.4** release archives (includes
     `pt/psiphon-tunnel-core` and `pt/lyrebird`); archive hashes from
     `resources/aether/README.md`.
   - Psiphon official tunnel-core at commit `5ef8dc79…`
     (Psiphon-Labs/psiphon-tunnel-core-binaries); hashes from
     `resources/psiphon/sha256.txt`.
   - OpenCode **2.6.6** Windows x64 from the npm registry tarball
     (`@opencode/cli-windows-x64`); exe SHA-256 from
     `resources/opencode/README.md`. Windows only, as in local builds
     (a `@opencode/cli-darwin-arm64@2.6.6` package exists, but the
     agent install code is Windows-only today, so it is not bundled
     on macOS/Linux).
   - macOS sidecars: Aether `aether-macos-arm64.tar.gz` (22,720,783 B,
     SHA-256 `2073ac8f…879a46`, verified against the patterniha/Aether
     v2.5.4 release asset digest 2026-12-22), including its
     `pt/psiphon-tunnel-core` and `pt/lyrebird`. There is **no official
     Psiphon macOS build** at commit `5ef8dc79…` (that repo ships
     android/ios/linux/windows only), so on macOS the Aether alternate
     Psiphon backend is the only Psiphon path.
3. Regenerates frontend wasm (`scripts/build-wasm.sh`), builds the
   frontend with bun, builds backend + Tauri desktop. Icons are not
   committed; CI regenerates them from
   `desktop-tauri/frontend/public/favicon.svg` if absent.
4. Packages: Windows portable zip + NSIS installer; Linux AppImage +
   deb; macOS arm64 `.dmg` + `.app.zip` + backend tarball
   (`polygate-<version>-macos-arm64-backend.tar.gz`, backend binary +
   Aether resources). Sidecars are placed into the `.app` via
   `desktop-tauri/src-tauri/tauri.macos.conf.json`. A final job merges
   all artifacts, writes `SHA256SUMS` over every asset (macOS
   included), and uploads everything to the release via
   `softprops/action-gh-release`.

## Signing (optional secrets)

No signing key is in the repo. To sign Windows binaries in CI, add
repository secrets (Settings → Secrets and variables → Actions):

- `WINDOWS_CERT_PFX_BASE64` — base64-encoded `.pfx`
- `WINDOWS_CERT_PASSWORD` — its password

Without them the workflow ships **unsigned** binaries and prints a
warning; SmartScreen will warn users. A self-signed cert can be used
the same way, but remains not CA-trusted.

macOS builds are **ad-hoc signed only** (`APPLE_SIGNING_IDENTITY=-`):
no Developer ID certificate and no notarization, so Gatekeeper will
warn/block on first launch (right-click → Open, or
`xattr -dr com.apple.quarantine Polygate.app`). Proper signing needs
an Apple Developer account, `APPLE_CERTIFICATE` /
`APPLE_CERTIFICATE_PASSWORD` / `APPLE_SIGNING_IDENTITY` secrets, and
notarization credentials (`APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`)
wired into the workflow — not done yet.

## Known TODOs before first CI release

- Confirm Aether archive internal layout (workflow flattens one level
  if nested) and that extracted `pt/` helpers land where
  `tauri.windows.conf.json` / `tauri.linux.conf.json` expect them.
- Verify the Windows portable zip layout matches the manually built
  zip (exe-anchored `aether/`, `psiphon/`, `agent/` folders).
- Confirm bundle file names Tauri produces (NSIS/AppImage/deb) match
  the collect steps; adjust globs if Tauri renames them.
- Decide signing: add the secrets above, or accept unsigned CI builds
  (local builds remain self-signed).
- Linux arm64 is not in the matrix yet (official Psiphon has no arm64
  build; Aether alternate backend covers it locally).
- macOS is arm64 only (`macos-latest`); Intel macs are not built
  (Aether also ships `aether-macos-x86_64.tar.gz`, SHA-256
  `c0485147…74fc43`, if an Intel job is added later).
- macOS code gaps before the dmg is fully functional: `platform_dir()`
  in `backend-rs/src/warp_aether.rs` returns `None` for macOS and no
  macOS Aether/pt/lyrebird binary hashes are pinned in code, so the
  bundled Aether helper will not be discovered/verified until those
  pins are added from a real mac archive extraction; official Psiphon
  backend cannot work on macOS (no upstream build); OpenCode agent
  remains Windows-only. The mac job has never run — first run is the
  real test (archive layout, bundle names, icon generation).

## Adding the workflows to GitHub

The Muse GitHub App lacks the `workflows` permission (pushing
`.github/workflows/*` returns 403), so add them once via the web UI:
repo → **Actions** tab → "set up a workflow yourself" (or Add file →
Create new file → `.github/workflows/ci.yml`), paste the file content,
commit; repeat for `release.yml`. Alternatively grant the App the
workflows permission in its installation settings, after which pushes
work normally.
