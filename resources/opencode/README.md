# OpenCode (bundled agent engine)

Polygate's Agent feature runs the pinned OpenCode CLI as a separate program.
This folder holds the official builds of that engine bundled with the desktop
releases (Windows x64, Linux x64, macOS arm64) so the Agent works without a
first-run download. It is not linked into Polygate; Polygate starts it as a
sidecar process. The other pinned platforms (Windows arm64, Linux arm64,
macOS x64) use the verified runtime download below.

## Files

| File | What it is |
|---|---|
| `2.7.0/opencode.exe` | OpenCode CLI 2.7.0 for Windows x64 (276,827,016 bytes) |
| `2.7.0-linux-x64/opencode` | OpenCode CLI 2.7.0 for Linux x64, glibc (274,725,040 bytes) |
| `2.7.0-darwin-arm64/opencode` | OpenCode CLI 2.7.0 for macOS arm64 (238,128,544 bytes) |
| `*/manifest.json` | Install manifest per platform: pinned version, npm package, SHA-512 integrity pin, SHA-256 of the program, install timestamp (epoch ms) |
| `*/package.json` | The npm package's own `package.json`, verbatim |
| `LICENSE` | MIT licence of OpenCode (see "Licence" below) |
| `README.md` | This file |
| `sha256.txt` | SHA-256 of every other file in this folder |

## Where the programs come from

Each program is the unmodified contents of the official npm package for its
platform, downloaded from the npm registry, e.g.:

```
https://registry.npmjs.org/@opencode/cli-linux-x64/-/cli-linux-x64-2.7.0.tgz
```

The pins recorded in the port (`rust/opencode-rs/src/install.rs`,
`ENGINE_PACKAGES`; 2.7.0 per Bob's 2026-12-30 decision) are:

| Package | Tarball integrity (SHA-512) | Program SHA-256 |
|---|---|---|
| `@opencode/cli-windows-x64` | `sha512-FgPDdn2VLfbhiqDivk/nPnvr/a+Jq+nIZYs549b51lV1JJ9ts4iQROeeSQK3B0X7ak3/GU1kyvEU/bSn3ST1sA==` | `c5b30f63511b44e04f3d1c4a5474ee03133e2549047032f932d9e7cb4f121522` |
| `@opencode/cli-windows-arm64` | `sha512-kO4QWuTeJ9TtpmDqRjwGepMu/Qz1hehFYJ1l8Q32VhwpooDFOUaQ6fIWC9r0jR47IhpD4Zl6y5zHH6frYGYxLQ==` | `07ff87117e862b1fc8029a0856c1c4414b4eee0bee026e0716529ed42bd223a2` |
| `@opencode/cli-linux-x64` | `sha512-BHQKQLSCXRDZwDoc1A1UpOoV/G1bvv8K0RZC9pOqJHyQ6P+O2qnbSdr7UyVRCDfpTS8MO8+KgfdbZYcgvjscZA==` | `bf3ddd8cf109662af4653847461b6e557dc3cf5b1595af72bfea8dbc837f9f6a` |
| `@opencode/cli-linux-arm64` | `sha512-eBvKcAnEAWRGr+ZSanx7tPklWrtmvP5qjhWLMGrUeLm3uh11WUHJyjyXf7m2CU2VS4WwH9zIRpyzyU46khqnJw==` | `e29b27b0ac43d013952c163ad1162c5fed9cf1f5155ecb4dfa66bc3d4321458e` |
| `@opencode/cli-darwin-arm64` | `sha512-KWjOvFcJLWEhCtnfD4IqbV2R7KuQiIw+4PY+MTz3itHddj9PuSQfuQpOLKbhCPf7N7IJnqr76wDFbjKC62B5kQ==` | `78c50eaf4820dfbd04fb4124aef1102abc80e794a6534ee14fec4a29e1f0c830` |
| `@opencode/cli-darwin-x64` | `sha512-Ueypqt2MwhgSEs3rgK8WEsTOqIHbGL/d38UpWhXnvDfTKZPkS2hGvHWLSfChYca8HGRDGt4Gz+6NZkz3aMCK0g==` | `7e155f26d0e3878dd5e8c6936db25e50c433758b8ee04d090d310babfd75c5bb` |

Verification done when the Linux/macOS copies were packaged (2026-12-30, all six tarballs downloaded and hashed; the program was not executed in the sandbox):

- All six registry packages exist at 2.7.0 with the `os`/`cpu` fields their
  names claim; every downloaded tarball's SHA-512 matches the integrity pin
  above exactly (windows-arm64, linux-arm64 and darwin-x64 were downloaded
  only to pin their program SHA-256; they are not bundled here).
- Each tarball contains only `package/bin/opencode[.exe]` and
  `package/package.json` (plus directory entries); only those two files were
  extracted.
- `package.json` says licence `MIT`, repository
  `git+https://github.com/anomalyco/opencode.git`, and the matching
  `os`/`cpu`.
- The Linux program is an ELF x86-64 executable (dynamically linked,
  `/lib64/ld-linux-x86-64.so.2` — glibc; the `-musl` npm variants are not
  pinned or bundled) (not executed in the sandbox; first run is Bob's Windows/Linux build).
  The macOS program is a Mach-O arm64 executable; it cannot be run on the
  Linux build machine, so its first execution is on a Mac.
- The backend re-hashes the program against the manifest (and the manifest
  against the pins above) before starting it.

## Installed layout

Every desktop package ships the same `agent/` tree (Tauri bundle resources
in `tauri.windows.conf.json` / `tauri.linux.conf.json` /
`tauri.macos.conf.json`), with that platform's program:

```
agent/2.7.0/opencode[.exe]
agent/2.7.0/manifest.json
agent/2.7.0/package.json
agent/LICENSE
agent/README.md
agent/sha256.txt
```

Where that tree lands depends on the package format: beside the exe
(Windows install dir / portable zip), `usr/lib/Polygate/agent/…` (deb,
AppImage), or `Contents/Resources/agent/…` (macOS .app). The backend
searches exe-anchored in that order — beside the exe, one level above it,
`../lib/Polygate/agent/2.7.0`, `../Resources/agent/2.7.0` — plus the Tauri
resource dir (`POLYGATE_RESOURCE_DIR`/`POLYGATE_APP_DIR`),
`POLYGATE_OPENCODE_DIR`, and the working directory.

## Runtime-download fallback

Bundling does not replace the runtime install path. If no valid bundled
engine is found (missing, wrong version/package/integrity/exe-hash in the
manifest, or program hash mismatch), the backend falls back to downloading
the same pinned package for the current platform from `registry.npmjs.org`
over HTTPS, verifying the same SHA-512 integrity pin, extracting only
`package/bin/opencode[.exe]` and `package/package.json`, marking it
executable on Linux/macOS, and writing the same `manifest.json` beside the
installed program under `<state>/agent/engine/2.7.0/`.

## Licence

OpenCode is MIT-licensed. The npm tarballs contain no licence file (only the
program and `package.json`, which declares `"license": "MIT"`), so
`LICENSE` here is the licence text from the upstream repository at the
matching version tag:

```
https://raw.githubusercontent.com/anomalyco/opencode/v2.7.0/LICENSE
```

(MIT License, Copyright (c) 2025 opencode.) Source code:
<https://github.com/anomalyco/opencode>.
