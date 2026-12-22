# Replace Polygate Psiphon with Aether's Psiphon access — investigation

Date: 2026-12-22. Investigation only; no code/build changes.
Sources: bundled Aether v2.5.4 `--help` (run locally), patterniha/Aether
v2.5.4 source `aether/src/psiphon.rs` + `psiphon-build.sh` (read via
GitHub), `rust/research/psiphon.md`, `rust/research/aether*.md`,
`rust/resources/{aether,psiphon}/README.md`, CluvexStudio release notes
v2.1.0–v2.4.0.

## Short answer

Feasible. Aether does **not** reimplement Psiphon: it supervises the
same official `psiphon-tunnel-core` (Go, GPL-3.0), built from source
at pinned commit `83aa73b9…` by `psiphon-build.sh`, shipped in the
release archives' `pt/` folder beside `aether`. Polygate currently
extracts only the `aether` binary and does **not** ship `pt/`, so
replacement means shipping `pt/psiphon-tunnel-core[.exe]` per platform
(Windows x86_64 ≈22.7 MB, Linux x86_64 ≈22.6 MB from the PattN bundle
of the same release) and driving it through Aether instead of directly.

Three modes (`--help`, verified in bundled v2.5.4):

- `--psiphon-only` — no WARP tunnel; `--bind` SOCKS5 is plain Psiphon.
  This is the drop-in semantic match for Polygate's Psiphon route.
- `--psiphon` — Psiphon inside WARP (aether → warp → psiphon → net),
  served on `--psiphon-bind` (default 127.0.0.1:1821). Exit is Psiphon,
  but depends on WARP connecting first; double-tunnel latency.
- `--psiphon-reverse` — WARP dialled through Psiphon; exit is WARP.
  Not a Psiphon-route replacement.

Plus `--psiphon-region CC`, `--psiphon-mode auto|cdn|direct`,
`--psiphon-tactics -1|0|1` (fork v2.5.1), `--psiphon-config <json>`
overlay, `--psiphon-cdn-ips/-sni/-sets`, `--psiphon-http <addr>`
(HTTP CONNECT as well as SOCKS5), `--psiphon-dir`, `--psiphon-bin`,
`--psiphon-server-entries <file>`, ready timeout env (default 180 s).
`--handshake-via <CC>` (Psiphon only for the MASQUE handshake, then
direct) is a WARP feature, not a Psiphon exit.

## How Aether drives it (source, v2.5.4)

- Finds the core beside the exe, in `./pt`, on PATH, or
  `--psiphon-bin`; spawns `psiphon-tunnel-core -config <state>/
  aether-psiphon.json -dataRootDirectory <state> [-serverList <file>]`,
  parses JSON notices from stderr (`ListeningSocksProxyPort`,
  `Tunnels`, `AvailableEgressRegions`, errors), `kill_on_drop`, Linux
  `PR_SET_PDEATHSIG`. Readiness = tunnel count > 0 + SOCKS port.
- Aether holds the user-facing SOCKS listener from process start and
  relays to Psiphon's own loopback port behind it, so the port
  Polygate dials is stable while Psiphon reconnects.
- Built-in config: propagation channel and sponsor IDs are the
  generic `FFFFFFFFFFFFFFFF` (env/overlay can replace them),
  `ClientVersion "1"`, remote server-list fetch **enabled** (S3 URL +
  signature key), inproxy probability forced to 0, tunnel protocols
  limited to a non-inproxy list in auto mode (CDN/direct shapes limit
  further and disable tactics), tactics on for standalone auto mode.
  `--psiphon-config` JSON is laid over the built-in config, so
  Polygate's issued IDs / client version / fetcher-off can in
  principle be restored — but keys Aether sets after the overlay
  (data dir, ports, HTTP off, region, tactics when forced) win, and
  removing `LimitTunnelProtocols`/inproxy-zeroing via overlay needs
  a live check.
- Regions: one egress region per Aether process. Polygate's
  multi-region spread = N `aether --psiphon-only` processes, each
  with own `--bind`, `--psiphon-region`, `--psiphon-dir` (and own
  `--config` stem so state defaults don't collide). No WARP identity
  is loaded/registered in `--psiphon-only` (early return in lib.rs).
- Available regions and exit location surface only as log lines
  (`[*] psiphon can leave from: …`, exit announce); there is no API.
  Polygate's panel/status/update-nodes semantics would parse logs —
  workable, but a fragile interface across fork releases.

## Versus Polygate today

Today: official Psiphon-Labs binaries (2026-12-04, core `f58f61c2c1`),
Windows i686 28.4 MB + Linux amd64 10.6 MB, **no Linux arm64, no
macOS**; per-region processes from `backend-rs` supervisor; issued
sponsor/channel IDs, ClientVersion 189; remote list fetcher and
HTTP proxy disabled; bundled signed `server-list.dat` bootstrap;
full protocol set incl. inproxy; renew = wipe region store +
restart; update-nodes = dedicated client replacing region list;
exit IP via trace; used-up/skip/renew bookkeeping in Polygate.

Gains from Aether access:

- Linux arm64 Psiphon (archive `pt/` is per-platform; verify arm64
  archive contents at pin time) — closes a real platform gap.
- One supervisor/binary family for WARP + Psiphon; CDN-fronting
  shapes (`--psiphon-mode cdn`, CDN edge sets) and tactics forcing
  that Polygate doesn't expose today; HTTP CONNECT option.
- `--psiphon` inside-WARP and `--handshake-via` become available as
  extra route types later (not replacements).
- Windows package shrinks ~5.7 MB (22.7 vs 28.4 MB core); Linux
  grows ~12 MB (22.6 vs 10.6 MB). Net across the 10-file release:
  roughly neutral, Linux tarballs larger.

Losses / risks:

- Same tunnel-core, so no protocol/performance gain in
  `--psiphon-only`; extra Aether relay hop on loopback (negligible)
  and an extra process layer to supervise/kill (Job Object on the
  Aether parent should cascade to the core child; verify on Windows).
- Default config is worse for Polygate: generic sponsor/channel,
  ClientVersion 1, remote list fetch on (direct S3 fetch — censored
  networks may block it, and Polygate deliberately disabled it),
  inproxy disabled + protocol limiting (fleet entries are heavily
  inproxy-capable; connect success on Bob's network could drop).
  Overlay must restore Polygate semantics and be live-verified.
- Update-nodes/renew/status fidelity drops to log parsing; Aether
  has no renew/update API (restart process + wipe `--psiphon-dir`
  approximates renew; update-nodes has no equivalent — region list
  refresh would ride the remote fetcher or a fresh process's log).
- Psiphon core version becomes whatever Aether pins (`83aa73b9…`,
  build-from-source by Aether CI, unsigned like the rest) instead of
  Polygate tracking Psiphon-Labs binaries directly; updates wait on
  Aether releases. GPL-3.0 duties unchanged (notices already ship
  under `resources/aether/LICENSES/`; source offer = pinned commit).
- Maturity: Psiphon modes exist since upstream v2.1.0 (Oct 2026),
  actively changed (v2.4 listener rework, fork tactics/handshake
  fixes Dec 2026). PattN issue #57 shows real-world breakage in
  adjacent paths. No live test of `--psiphon-only` from Polygate yet.

## Effort if adopted

Small-to-medium: ship/pin/hash `pt/` cores for win-x64/linux-x64/
linux-arm64, supervisor spawn variant (`aether --psiphon-only
--bind … --psiphon-region … --psiphon-dir … --psiphon-config …`),
log parsing for regions/ready/errors, Doctor/status/panel wiring,
remove `resources/psiphon/` binaries (keep json/dat if overlay/
entries still use them), packaging + notices, tests. Estimate
1–2 days of cycles plus Bob's live A/B on his network — the live
connect/renew/used-up behaviour is the real gate, not the code.

## Recommendation

Do not replace outright yet. Prototype Aether Psiphon as an
alternate backend behind the existing panel/Routing (official
sidecar stays default/fallback), A/B it on Bob's network for
connect time, region availability, renew, and sustained provider
use; adopt for Linux arm64 immediately if it works there, since
today there is no Psiphon at all. Replace fully only if A/B shows
parity with Polygate's IDs/fetcher-off overlay applied.

Decision options for Bob:
1. Keep official sidecar; add Aether Psiphon only where official
   has no build (Linux arm64).
2. Prototype alternate backend + A/B, decide after live results.
3. Replace fully with `--psiphon-only` (accept log-parsed status,
   no true update-nodes, Aether-pinned core version).
4. Add `--psiphon` inside-WARP as a new route type in addition,
   keeping the current Psiphon route unchanged.
