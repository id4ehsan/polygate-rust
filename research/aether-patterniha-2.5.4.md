# Aether: patterniha fork v2.5.4 vs CluvexStudio v2.5.0

Checked 2026-12-21 (Tehran). Sources: GitHub API for both repos, full
clone of `patterniha/Aether` with `CluvexStudio/Aether` as upstream
remote (commit/tag diffs), release-asset metadata, Actions run
metadata, and the downloaded v2.5.4 Linux x86_64 assets run locally
(`--version`/`--help`/startup validation only; no registration, no
tunnel, no Windows run). Bob's flag set was taken verbatim from
`AETHER_BOB_ARGS` in `rust/backend-rs/src/warp_aether.rs`.

## Verdict

**v2.5.4 is a small, auditable delta: 9 commits, all by patterniha,
on top of the exact upstream v2.5.0 commit.** It is not an upstream
release — CluvexStudio still has no tag past v2.5.0 (its `main` since
v2.5.0 is 6 README/docs commits, no code), and there is no open
patterniha PR upstream carrying these changes. But patterniha is not
a stranger: they are upstream's #2 contributor (91 commits in the
v2.5.0 tree; merged PRs #139/#141/#147/#156), and the fork is a true
GitHub fork whose v2.5.0 tag is byte-identical to upstream's
(`88393a60b4976f334446ce59f125fa7426fa4ec7`).

For Polygate the changes that matter, in order:

1. **Windows identity DACL fix (2.5.3)** — real bug fix for the
   elevated-then-unelevated case; see §3.
2. **HTTP/3 scan narrowed to 4 IPv4 gateways × 7 ports (2.5.3)** —
   directly changes Bob's `--scan balanced --ip v4` (no `--h2`)
   behaviour; fewer candidates, port 443 tried last; see §5.
3. **boring 5.3 → 5.7.2 (2.5.4)** — GREASE signature algorithm now
   always sent with GREASE; Bob's `--enable-grease-sigalgs` becomes a
   documented no-op (kept, still parses); see §5.
4. **No server-padding change and no MASQUE SNI default change in
   2.5.1–2.5.4** — both predate v2.5.0; see §4 (conflict flag).

Bob's exact 27-token flag set parses and passes startup validation
on the v2.5.4 Linux binary (§6). Trust posture is the same shape as
upstream v2.5.0 (Actions-built, SHA-256 sums, no signatures or
attestations) with two fork-specific caveats: releases are
pre-published by hand before assets exist, and the release is
mutable/re-runnable (§2). Pin archive + binary hashes fail-closed,
exactly as today, and update the source offer/attribution to the
fork tag.

## 1. Provenance

- `patterniha/Aether`: GitHub fork of `CluvexStudio/Aether`
  (API `fork: true`, parent/source = CluvexStudio/Aether), created
  2026-09-24, 49 stars / 9 forks at check time vs upstream
  2,671 / 231. AGPL-3.0, same `LICENSE`/`TRADEMARK.md` as upstream.
- Divergence point is exactly upstream v2.5.0
  (`88393a60…`, 2026-12-12). `v2.5.0..v2.5.4` = 9 commits, 15 files,
  +492/−242 (incl. Cargo.lock). All 9 authored+committed by
  `patterniha <71074308+patterniha@users.noreply.github.com>`,
  none GPG/SSH-signed; tags are lightweight (point at commits).
- The fork also carries its own older release line (v2.3.1–v2.3.13,
  Oct 2026) from when patterniha's work was landing upstream via
  PRs; v2.4.0/v2.5.0 tags match upstream SHAs exactly.
- No upstream endorsement of 2.5.1–2.5.4 was found: no upstream tag,
  no open PR, release bodies in the fork are just `.` (no notes).
  The commit messages are the changelog, and they are detailed.

## 2. Releases, assets, Actions, reproducibility

Each fork release (v2.5.0–v2.5.4) has 25 assets: 12 archives
(windows-x86_64 zip; linux x86_64/arm64/armv7 glibc+musl;
macos arm64/x86_64; android arm64/armv7/x86_64), a `.sha256` per
archive, and `SHA256SUMS.txt`. Same set/layout as upstream v2.5.0
(binary + `pt/` lyrebird/psiphon-tunnel-core + `LICENSES/`;
Windows zip adds `run-aether.bat`; still no Windows arm64).

- **Uploader is `github-actions[bot]` for every asset**, and each
  tag has a successful `release` workflow run at the tag SHA
  (v2.5.4: run 50649443705, head `84b2eb3c…`). The workflow file is
  unchanged from v2.5.0: tag push → matrix builds
  (`cargo build --release --features tor`) → checksums →
  `softprops/action-gh-release@v2` with `draft: true`;
  `contents: write` only on the release job, checkout with
  `persist-credentials: false`.
- **Caveat — publish order**: fork releases are created/published by
  patterniha first (author = patterniha, `published_at` ≈ tag-push
  time) and the workflow then uploads assets into the already-public
  release, so for a window the release page exists with no/stale
  assets. Upstream v2.5.0 did it the other way (bot draft, assets,
  then publish). v2.5.4's run was attempt 2 (macos-arm64 leg +
  release job re-run ~5.5 h later; all assets re-uploaded
  2026-12-20T21:54Z); v2.5.2 took 11 attempts. Assets are therefore
  replaceable by re-running the workflow — pin hashes, don't trust
  the tag alone.
- **No signatures/attestations**: no cosign/Sigstore, no GitHub
  build attestation, no Windows/macOS code signing in the workflow
  (same as upstream). Integrity = GitHub TLS + SHA256SUMS + the
  API asset `digest` field + Polygate's in-repo pin.
- **Source availability**: full source at the tag (AGPL-3.0-only),
  committed `Cargo.lock`, vendored `quiche/` in-tree, `pt/` sources
  pinned by commit in the build scripts (lyrebird `fc105a03c0e0`,
  CluvexStudio psiphon-tunnel-core
  `83aa73b9b982e7421e00117f5b0c5aceb5dda452`). Corresponding-source
  offer must point at `patterniha/Aether` tag `v2.5.4`
  (`84b2eb3c1a7d8f6135c5b1d40bb71baa0ecfaa6c`), not CluvexStudio.
- **Not bit-reproducible as configured**: `dtolnay/rust-toolchain@stable`
  (unpinned), actions by major tag, `lukka/get-cmake@latest`,
  `*-latest` runners, Go `1.26`, musl cross toolchain and kernel
  headers fetched by URL without checksum verification. Concrete
  proof: fork and upstream built the *same* v2.5.0 source and the
  archives differ (windows zip 26,359,527 B
  `e2e02080…` fork vs 26,359,528 B `5e1200ab…` upstream).

Downloaded and verified 2026-12-21 — archive SHA-256 matches
`SHA256SUMS.txt`, the per-archive `.sha256`, and the GitHub API
asset digest in all four cases:

| v2.5.4 archive | Bytes | SHA-256 |
|---|---:|---|
| `aether-windows-x86_64.zip` | 26,371,249 | `623521d52c60d87ab06b9485d7ab9ac506c6b8c48e1c9420a958ce5b6715b5c2` |
| `aether-linux-x86_64.tar.gz` (glibc) | 25,591,938 | `8ab7c3aa9cbee8c9882ac224c4ba79239ca2c7fb167f1ebca6fb12c66070c6e3` |
| `aether-linux-x86_64-musl.tar.gz` | 25,316,241 | `b8af14794b4f11d2e50716bcdf03c1f7b7ccdeeae072b3861d8358d9beced6b8` |
| `aether-linux-aarch64-musl.tar.gz` | 23,008,409 | `be6e8499dcf649f53120cb979efcdcb4712e859d17b037809e89b8c7d3e0215e` |

Extracted binaries (the Polygate pin candidates; musl for Linux,
as today):

| Binary | Bytes | SHA-256 |
|---|---:|---|
| `windows-x86_64/aether.exe` | 25,295,872 | `53b05e7e1e0ea115cede0da114a12556179b37747feaab6ed2c26fda60772692` |
| `linux-x86_64/aether` (musl, static-pie) | 21,681,496 | `058932ef581521a6b0db6c27afa8d1a57619eecfde760e02000638adc8b3b6e3` |
| `linux-x86_64/aether` (glibc) | 21,830,128 | `4d8e6bfb83886b86fb84a151f7a25d58cc7684a25c895230765d903adcf61e8a` |
| `linux-arm64/aether` (aarch64-musl) | 18,789,800 | `b5437c16de1d4484b01d387beec450ac3d44eff7088acbf60b7dc22a7da78bb6` |

## 3. Windows key-file DACL (the PattN point — confirmed in code)

`aether/src/config.rs`, `write_private_file` (identity TOML via
`save`/`save_masque_creds`, plus psiphon config and bridge cache):
temp file → restrict → write → fsync → rename; Unix mode 0600.

- **v2.5.0–v2.5.2** (identical SDDL in all three tags):
  `D:PAI(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)` — protected DACL
  (`P`, no inheritance), full access (`FA`) for owner (`OW`),
  SYSTEM (`SY`), Administrators (`BA`), nobody else.
- **Bug**: a file saved by an elevated run is owned by the
  Administrators group; the same user unelevated holds BA only as
  deny-only, and `OW` doesn't help, so the next unelevated run
  fails loading its identity with `Access is denied (os error 5)`
  until re-registration.
- **v2.5.3** (`3eb55ed`, "config: let the user read private files an
  elevated run saved", in v2.5.3 and v2.5.4): SDDL becomes
  `D:PAI(A;;FA;;;OW)(A;;FA;;;<user-SID>)(A;;FA;;;SY)(A;;FA;;;BA)`,
  where the SID is `TokenUser` from the process token
  (`OpenProcessToken`/`GetTokenInformation`/`ConvertSidToStringSidW`)
  — the same SID elevated or not. Still protected, still FA-only
  for owner/user/SYSTEM/Admins; no other principal added.
- **Limits**: fix applies on *write* only — an identity already
  saved elevated under ≤2.5.2 stays unreadable unelevated until an
  elevated run re-saves it, the ACL is repaired manually, or it's
  deleted/re-registered. If the SID lookup or DACL set fails, it
  logs a warning and saves with the folder's permissions (fallback
  pre-dates 2.5.3; now also triggered by SID failure). Not live-
  tested on Windows here — code-read only.

## 4. Server padding & MASQUE SNI — conflict flag

**Neither changed in 2.5.1–2.5.4.** `git diff v2.5.0..v2.5.4`
touches no padding code and no SNI code/defaults. Any claim that
the fork's 2.5.x line introduced/changed these is wrong:

- `--tls-server-padding` was added by patterniha in `99c23a3`
  ("Add ten TLS options…", 2026-10-24), already in upstream
  v2.4.0 and v2.5.0. Default is **none**; help in both versions:
  "bytes of padding asked of the server, from 0 to 65535, as Chrome
  asks 6000 (default none)" — BoringSSL `server_padding` extension
  `0x12e0`, applied to every fingerprinted handshake (MASQUE H2+H3,
  WARP API, ECH DoH). Bob's `--tls-server-padding 6000` is exactly
  the Chrome value and exactly what the in-tree Chrome test fixture
  asserts (`hello.server_padding() == Some(6000)`). No conflict;
  the 2.5.4 fingerprint change is GREASE-sigalgs (§5), not padding.
- MASQUE SNI: default `auto` since `4ad6187` ("sni: choose the
  MASQUE server name from a list", CluvexStudio, 2026-12-12, in
  v2.5.0): `www.cloudflare.com` first, then `cdnjs.cloudflare.com`,
  `imagedelivery.net`, `static.cloudflareinsights.com`,
  `developers.cloudflare.com`, `blog.cloudflare.com`,
  `speed.cloudflare.com`, `dash.cloudflare.com` (scan tries ~1 in 4
  gateways with another name/opener and adopts what answers;
  `:authority` stays `cloudflareaccess.com`). Unchanged in 2.5.4.
  Bob's single `--masque-sni www.grok.com` overrides the pool
  entirely (one name, always sent; no adoption) in both versions.

## 5. Commits v2.5.1–v2.5.4 (all patterniha)

| Tag | Commit | Change |
|---|---|---|
| v2.5.1 (2026-12-13) | `8e95ace` | `--psiphon-tactics -1\|0\|1` (+env): force psiphon tactics off/on, overriding shape/proxy/`--psiphon-config` (strips any `DisableTactics` spelling); `-1` default = previous rules. Bad value refused before psiphon starts. **Anomaly: no version bump — `Cargo.toml` at v2.5.1 still says 2.5.0, so that binary self-reports 2.5.0.** |
| v2.5.2 (2026-12-14) | `301f9be` + `3834cfa` release | `--handshake-via` handoff takes IPv6 gateways/`-6`/`--dual` (writes IPv6 packets from the identity's IPv6 address; remembered/org gateways no longer IPv4-only; `--exit-loc` no longer "not with -6"). Author-tested with psiphon NL → `[2606:4700:103::1]:8443`. |
| v2.5.3 (2026-12-19/20) | `36fe737` | **H3 scan list**: without `--team`, HTTP/3 scan tries *only* `162.159.198.2`, `162.159.199.1`, `162.159.198.1`, `162.159.199.2` (v4) and `2606:4700:103::1/::2` (v6), port-by-port in order `8095, 1701, 4500, 4443, 8443, 500, 443`, every scan mode. The 64 spare gateways and `2606:4700:103::/48` sampling are gone. H2 and team scans unchanged. For Bob (`--ip v4`, H3): 28 candidates, 443 last — expect different connect timing/exit-IP diversity across pool slots; `--peer` still bypasses scan. |
| v2.5.3 | `3eb55ed` | Windows DACL names the user SID (§3). |
| v2.5.3 | `ca5cec9` + `b8ec65e` release | `--handshake-via` psiphon now starts *inside* the carrier tunnel even behind `--upstream` (previously dialled straight through the upstream proxy; PattN issue #57 "upstream proxy refused… code 1"). Falls back to upstream/direct only if the carrier carries no data. Author-tested behind Xray mixed inbound. |
| v2.5.4 (2026-12-20/21) | `3c1165d` + `84b2eb3` release | **boring/boring-sys/tokio-boring 5.3.0 → 5.7.2** (aether + vendored quiche `Cargo.toml`, lockfile). BoringSSL ≥5.4 puts a GREASE value first among signature algorithms whenever GREASE is on and dropped `SSL_CTX_set_grease_sigalgs_enabled`, so: `--enable-grease-sigalgs` is now a **no-op kept for old command lines** (help says so); `--disable-grease` also removes GREASE sigalgs; a GREASE hello without the flag (e.g. Chrome 120 profile) now carries GREASE sigalgs too. Default sigalgs (no `--tls-sigalgs`) now start ML-DSA-44/65/87 — moot for Bob, who lists his own (GREASE is prepended to his list). Otherwise hello unchanged per commit message/tests. |

No other functional/security changes: no CLI removals, no config
format change, no registration/API change, no TLS-verify/pinning
change, workflow untouched. Security-relevant net: DACL fix
(availability, same-user only), psiphon-inside-carrier (avoids
direct dialling the carrier exists to avoid), newer BoringSSL
(specific CVE fixes **UNVERIFIED** — no changelog audit done),
narrower H3 probing.

## 6. Bob's flags on v2.5.4 (verified by running it)

Downloaded `aether-linux-x86_64.tar.gz` (hash above), extracted,
ran the glibc binary (musl binary also checked):

- `--version` → `aether 2.5.4`, exit 0 (both glibc and musl).
- `--help` → exit 0, 596 lines / 37,913 B,
  sha256 `e8798fe893f97535596c7131c8b68a99778591ebefcb3cf94e4f1a005bf8234b`.
  All 15 Bob flags present, incl. `--enable-grease-sigalgs`
  ("no effect, kept for older command lines"), `--tls-server-padding`
  ("as Chrome asks 6000"), `--masque-sni`, `--opener` (stun),
  `--quick-reconnect`, `--protocol masque`, `--scan balanced`,
  `--ip v4`.
- Exact 27-token `AETHER_BOB_ARGS` + `--help` → exit 0 (parse).
- Exact Bob args + supervisor args (`--bind/--config/--masque-config/
  --dns 8.8.8.8,9.9.9.9/--tls-verify/--log-level info`) with a
  deliberately invalid `--bind`: startup validation
  (`check_tls_options` + SNI + opener, which run before bind parsing
  in `lib.rs`) passed and it failed only at
  `Error: --bind not-an-address is not an address…`. So the TLS
  values (ciphers, groups incl. `X25519MLKEM768`, sigalgs incl.
  `mldsa44/65/87`, brotli cert compression, ALPS `new`, the full
  trust-anchor list, padding 6000), `www.grok.com` SNI and
  `stun` opener are all accepted by BoringSSL 5.7.2 as shipped.
  Negative controls: padding `65536` → named TLS error before bind;
  unknown flag → `unknown option` exit 1. (`--protocol/--scan/--ip`
  values are validated later than bind; they are the documented
  values in help/source.) No tunnel or registration was attempted.

## 7. Implications if Polygate pins v2.5.4

- Update pins to §2 hashes, `AETHER_VERSION`, README provenance +
  AGPL source offer (fork repo, tag `v2.5.4`, commit `84b2eb3c…`),
  and refresh `LICENSES/` from the new archives (boring 5.7.2
  notices). Keep `--enable-grease-sigalgs` in argv: no-op on 2.5.4,
  functional on 2.5.0 rollback.
- Live-test deltas: H3 scan with the 4-gateway list (connect time,
  pool exit diversity, 443-last port order on Bob's network);
  Windows elevated-register → unelevated-run identity load (and the
  pre-existing elevated-saved identity case, §3); fingerprint with
  GREASE sigalgs now unconditional.
- Rollback stays clean: config/identity format unchanged, flag set
  valid on both versions.

**Unverified**: any live tunnel/registration on 2.5.4; Windows
execution incl. the DACL fix; boring 5.7.2 changelog/CVEs;
upstream's intent to merge or supersede 2.5.1–2.5.4.
