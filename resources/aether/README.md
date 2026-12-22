# WARP helper (Aether)

Polygate's WARP route runs Aether v2.5.4 as a separate helper
process, once per pool slot, each serving a loopback SOCKS5 proxy
(`rust/backend-rs/src/warp_aether.rs`). The route is labelled
**WARP** in the UI; the Aether name is used here only factually,
for attribution. No Aether logo or branding is shipped.

Includes Aether v2.5.4 from patterniha/Aether (a fork of
CluvexStudio/Aether), AGPL-3.0-only.

## Files

| File | What it is |
|---|---|
| `windows-x86_64/aether.exe` | Aether for Windows x86_64 |
| `linux-x86_64/aether` | Aether for Linux x86_64 (static musl build) |
| `linux-arm64/aether` | Aether for Linux arm64 (static musl build) |
| `LICENSE` | GNU AGPL v3, the licence of Aether |
| `LICENSES/<platform>/` | The `LICENSES/` folder from each platform's release archive, verbatim (Aether licence, generated third-party notices, and the lyrebird / psiphon-tunnel-core notices for the `pt/` helpers — see below) |
| `sha256.txt` | SHA-256 of every file in this folder except itself |

There is no Windows arm64 build: the fork does not build one, so
WARP is not offered on Windows arm64 (a user-supplied helper path
in WARP settings still works there).

## Provenance

Official, unmodified binaries from the patterniha/Aether
**v2.5.4** GitHub release (2026-12-20; patterniha/Aether is a
fork of CluvexStudio/Aether, whose last bundled release here was
v2.5.0),
<https://github.com/patterniha/Aether/releases/tag/v2.5.4>,
downloaded 2026-12-21. Each archive was verified against both
its per-archive `.sha256` file and the release `SHA256SUMS.txt`
before extraction:

| Archive | Bytes | SHA-256 |
|---|---:|---|
| `aether-windows-x86_64.zip` | 26,371,249 | `623521d52c60d87ab06b9485d7ab9ac506c6b8c48e1c9420a958ce5b6715b5c2` |
| `aether-linux-x86_64-musl.tar.gz` | 25,316,241 | `b8af14794b4f11d2e50716bcdf03c1f7b7ccdeeae072b3861d8358d9beced6b8` |
| `aether-linux-aarch64-musl.tar.gz` | 23,008,409 | `be6e8499dcf649f53120cb979efcdcb4712e859d17b037809e89b8c7d3e0215e` |

The `aether`/`aether.exe` binary, `LICENSES/`,
`pt/psiphon-tunnel-core[.exe]`, and `pt/lyrebird[.exe]` are
extracted. The pt core ships since 2026-12-22 for the alternate
Psiphon backend (Bob decision: prototype Aether `--psiphon-only`
supervisor + A/B, official client stays default/fallback; Linux
arm64 Psiphon works only through this backend). `pt/lyrebird`
ships since 2026-12-22 for the opt-in Tor exit prototype (Bob
decision: both modes — `--tor-only` plain Tor and `--tor`
WARP->Tor — disabled by default, excluded from auto-rotation;
lyrebird is the obfs4 pluggable transport Aether passes via
`--tor-pt`). `run-aether.bat` is **not** shipped.

| pt core | Bytes | SHA-256 |
|---|---:|---|
| `windows-x86_64/pt/psiphon-tunnel-core.exe` | 22,687,232 | `b59a0adf45ff697178ead62b82986d8d958dd75dff9df0680686dc05116e47a1` |
| `linux-x86_64/pt/psiphon-tunnel-core` | 22,573,218 | `7973b51833d142f1a2fb53b0c6ca9fa6dfa18b745580c7deac6d21203cac7b1b` |
| `linux-arm64/pt/psiphon-tunnel-core` | 21,037,218 | `c23e2f286d6e1872db6afe82ce342be561530495af8339d9c388d37416cabbbd` |

These pt hashes are pinned in `rust/psiphon-rs/src/lib.rs` and
verified before spawning, like the Aether binary pins.

| pt lyrebird | Bytes | SHA-256 |
|---|---:|---|
| `windows-x86_64/pt/lyrebird.exe` | 18,311,680 | `a829d460bdfa9c21e124f093a7ed7e8baaabfb96c153b478a9428ef409ee5c41` |
| `linux-x86_64/pt/lyrebird` | 17,916,066 | `87a5fd8939e3a66899c1ae20640928da55ab8a6931f79e420bc72374ed781fcf` |
| `linux-arm64/pt/lyrebird` | 15,532,194 | `d4d5574222b5c90fdde0e0195ad8397997b5ecb8fe1c1679a236148c22e27f32` |

These lyrebird hashes are pinned in
`rust/backend-rs/src/tor.rs` and verified before spawning, like
the Aether binary pins. Re-verified 2026-12-22: patterniha/Aether
v2.5.4 is still the latest release, fork HEAD is the v2.5.4
release commit `84b2eb3c1a7d8f6135c5b1d40bb71baa0ecfaa6c`,
official CluvexStudio latest is v2.5.0, and PattN pins the same
v2.5.4 — no Aether upgrade.

Extracted binaries:

| Binary | Bytes | SHA-256 |
|---|---:|---|
| `windows-x86_64/aether.exe` | 25,295,872 | `53b05e7e1e0ea115cede0da114a12556179b37747feaab6ed2c26fda60772692` |
| `linux-x86_64/aether` | 21,681,496 | `058932ef581521a6b0db6c27afa8d1a57619eecfde760e02000638adc8b3b6e3` |
| `linux-arm64/aether` | 18,789,800 | `b5437c16de1d4484b01d387beec450ac3d44eff7088acbf60b7dc22a7da78bb6` |

These three hashes are pinned in
`rust/backend-rs/src/warp_aether.rs`; Polygate verifies the
bundled binary against its pin before spawning it and refuses to
run a mismatched binary. The Linux x86_64 binary reports
`aether 2.5.4` for `--version`, and every flag in Bob's exact
27-flag tunnel set was re-verified present in its `--help`
(checked at pin time; no live tunnel test was run then).

## Licence and source

Aether is licensed under the GNU Affero General Public License
v3.0 only (AGPL-3.0-only); see `LICENSE`. Polygate runs it as a
separate process and does not link to it.

Corresponding source for the exact v2.5.4 binaries above is the
patterniha/Aether source tree at tag `v2.5.4` (commit
`84b2eb3c1a7d8f6135c5b1d40bb71baa0ecfaa6c`):
<https://github.com/patterniha/Aether/tree/v2.5.4>. Anyone who
receives these binaries from Polygate may obtain that
corresponding source from the address above; Polygate releases
that redistribute the binaries must pass this offer and the
licence notices along with them.

Trademark: "Aether" is the name of the CluvexStudio project that
patterniha/Aether forks. Polygate uses it only to identify the
bundled helper factually, as above; the feature itself is
presented to users as WARP.
