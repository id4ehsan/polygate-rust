# CI and releases

Two workflows live in `.github/workflows/`:

- **`ci.yml`** — on push to `main`, PRs, and manual dispatch. Matrix
  `ubuntu-latest` + `windows-latest`: backend tests/build + localhost
  smoke test (healthz, admin auth 401/200), wasm regeneration
  (`scripts/build-wasm.sh`, wasm-bindgen-cli 0.2.130), frontend build
  with bun, and `cargo check` of the desktop crate. This is the first
  time the Windows exe runs on real Windows in automation; it has so
  far only been cross-compiled and PE-verified.
- **`release.yml`** — on pushing a `v*` tag. Same matrix, then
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
     `resources/opencode/README.md`. Windows only, as in local builds.
3. Regenerates frontend wasm (`scripts/build-wasm.sh`), builds the
   frontend with bun, builds backend + Tauri desktop. Icons are not
   committed; CI regenerates them from
   `desktop-tauri/frontend/public/favicon.svg` if absent.
4. Packages: Windows portable zip + NSIS installer; Linux AppImage +
   deb. A final job merges artifacts, writes `SHA256SUMS`, and uploads
   everything to the release via `softprops/action-gh-release`.

## Signing (optional secrets)

No signing key is in the repo. To sign Windows binaries in CI, add
repository secrets (Settings → Secrets and variables → Actions):

- `WINDOWS_CERT_PFX_BASE64` — base64-encoded `.pfx`
- `WINDOWS_CERT_PASSWORD` — its password

Without them the workflow ships **unsigned** binaries and prints a
warning; SmartScreen will warn users. A self-signed cert can be used
the same way, but remains not CA-trusted.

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

## Adding the workflows to GitHub

The Muse GitHub App lacks the `workflows` permission (pushing
`.github/workflows/*` returns 403), so add them once via the web UI:
repo → **Actions** tab → "set up a workflow yourself" (or Add file →
Create new file → `.github/workflows/ci.yml`), paste the file content,
commit; repeat for `release.yml`. Alternatively grant the App the
workflows permission in its installation settings, after which pushes
work normally.
