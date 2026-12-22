# OpenCode (bundled agent engine)

Polygate's Agent feature runs the pinned OpenCode CLI as a separate program.
This folder holds the official Windows x64 build of that engine, bundled with
the Windows release so the Agent works without a first-run download. It is
not linked into Polygate; Polygate starts it as a sidecar process.

## Files

| File | What it is |
|---|---|
| `2.6.6/opencode.exe` | OpenCode CLI 2.6.6 for Windows x64 (273,736,584 bytes) |
| `2.6.6/manifest.json` | Install manifest: pinned version, npm package, SHA-512 integrity pin, SHA-256 of the exe, install timestamp (epoch ms) |
| `2.6.6/package.json` | The npm package's own `package.json`, verbatim |
| `LICENSE` | MIT licence of OpenCode (see "Licence" below) |
| `README.md` | This file |
| `sha256.txt` | SHA-256 of every other file in this folder |

## Where the program comes from

The exe is the unmodified contents of the official npm package
`@opencode/cli-windows-x64@2.6.6`, downloaded from the npm registry:

```
https://registry.npmjs.org/@opencode/cli-windows-x64/-/cli-windows-x64-2.6.6.tgz
```

That is the pin recorded in the port
(`rust/opencode-rs/src/install.rs`, `ENGINE_PACKAGES`; upgraded ahead of
upstream Polygate's 2.3.0 pin per ADR-019 amendment, 2026-12-21 —
2.6.6 is npm `latest`, released 2026-12-20): version `2.6.6`, package
`@opencode/cli-windows-x64`, integrity

```
sha512-PGGyLji6i8ZIsHosbWNr0fTdqwNJ29O/R+H1Y0UZmev0aev/oc/l3YmFxTjT1RU7GH+haIrzBgc03Ag6eBn3GA==
```

Verification done when this copy was packaged (2026-12-21):

- Downloaded tarball: 131,900,489 bytes; its SHA-512 matches the pinned
  integrity above exactly.
- The tarball contains only `package/bin/opencode.exe` and
  `package/package.json`; only those two entries were extracted.
- `package.json` says name `@opencode/cli-windows-x64`, version `2.6.6`,
  licence `MIT`, `os: ["win32"]`, `cpu: ["x64"]`, repository
  `git+https://github.com/anomalyco/opencode.git`.
- `opencode.exe` starts with the `MZ` magic and is a PE32+ x86-64 Windows
  executable; its SHA-256 is
  `0288c42bedd7c7694e382157f9cbb1b1ea98881b90247ba6c993eed02539cb9b`,
  also recorded as `exeSha256` in `2.6.6/manifest.json`. The backend
  re-hashes the exe against the manifest before starting it.

## Installed layout (Windows)

The Windows NSIS installer ships these files beside the Polygate exe
(Tauri bundle resources in `tauri.windows.conf.json`):

```
<install dir>\Polygate.exe
<install dir>\agent\2.6.6\opencode.exe
<install dir>\agent\2.6.6\manifest.json
<install dir>\agent\2.6.6\package.json
<install dir>\agent\LICENSE
<install dir>\agent\README.md
<install dir>\agent\sha256.txt
```

The backend searches for the bundled engine exe-anchored, in order:
`exe_dir/agent/2.6.6`, `exe_dir/../agent/2.6.6`, then
`resources/agent/2.6.6` (the Tauri resource dir). A portable zip must
likewise carry the `agent/` folder beside the exe.

Only the x64 package is bundled. A Windows arm64 pin exists in the code
(`@opencode/cli-windows-arm64@2.6.6`) but is not bundled here; on arm64 the
runtime-download fallback below applies.

## Windows only; Linux is not bundled

The original Agent engine is Windows-only: the pinned packages are
`cli-windows-x64` / `cli-windows-arm64`, and install refuses non-Windows.
So this Windows exe is **not** included in the Linux deb/AppImage/tarball
(`tauri.linux.conf.json` has no `agent/` resources) — shipping a Windows
binary there would only add ~261 MiB that can never run. On Linux the Agent
engine remains unavailable, as in the original.

## Runtime-download fallback

Bundling does not replace the runtime install path. If no valid bundled
engine is found (missing, wrong version/package/integrity in the manifest,
or exe hash mismatch), the backend falls back to downloading the same
pinned package from `registry.npmjs.org` over HTTPS, verifying the same
SHA-512 integrity pin, extracting only `package/bin/opencode.exe` and
`package/package.json`, and writing the same `manifest.json` beside the
installed exe.

## Licence

OpenCode is MIT-licensed. The npm tarball contains no licence file (only
the exe and `package.json`, which declares `"license": "MIT"`), so
`LICENSE` here is the licence text from the upstream repository at the
matching version tag:

```
https://raw.githubusercontent.com/anomalyco/opencode/v2.6.6/LICENSE
```

(MIT License, Copyright (c) 2025 opencode.) Source code:
<https://github.com/anomalyco/opencode>.
