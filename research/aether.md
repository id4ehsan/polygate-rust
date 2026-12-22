# Aether (CluvexStudio/Aether) — usque replacement evaluation

> **Superseded pin (2026-12-21):** this evaluation covers
> CluvexStudio/Aether v2.5.0. The bundled sidecar is now
> patterniha/Aether v2.5.4 (fork, AGPL-3.0-only); see
> `resources/aether/README.md` and DECISIONS.md ADR-020
> amendments. Historical v2.5.0 findings below are unchanged.

Checked 2026-12-19. Sources: upstream repo at HEAD
`88393a60b4976f334446ce59f125fa7426fa4ec7` (README, `Docs/DOCS.en.md`,
`aether/src/{cli,config,account,provision,masque,masque_h2,consts,prompt,
socks,lib}.rs`, `aether/Cargo.toml`, `.github/workflows/release.yml`,
`LICENSE`, `TRADEMARK.md`), GitHub repo/release pages, and
`rust/research/usque.md` for the Polygate-side contract. Read-only
inspection only: no binary was built, downloaded, or run, and no live
Cloudflare test was performed. Anything not verified from a primary
source is marked **UNVERIFIED**.

## Verdict

**Viable as a bundled sidecar, and a materially better fit than the
patched Go usque — subject to a live qualification pass.** Aether is a
Rust userspace WARP client that already implements the exact data plane
usque-rs lacks: Cloudflare-dialect CONNECT-IP over HTTP/2 (TCP) *and*
HTTP/3 (QUIC), mTLS enrolment, a smoltcp netstack, and a no-auth SOCKS5
front-end. It has a one-shot `--register masque` equivalent to
`usque register --accept-tos`, `--bind 127.0.0.1:<port>` for the pool,
`--h2` for the HTTP/2 carrier Polygate uses today, endpoint scanning
with data-plane validation, ClientHello fragmentation (the usque patch's
`USQUE_FRAGMENT`), and official pinned releases with SHA-256 sums for
Windows x86_64, Linux x86_64 and Linux arm64 (plus musl/armv7/macOS/
Android). Licence is **AGPL-3.0-only**, compatible with bundling as a
separate process from AGPL Polygate provided corresponding source and
notices ship with it (see §6; trademark is the sharper constraint).

Blockers / conditions, none fatal:

1. **No Windows arm64 build** (explicitly not built upstream). Same gap
   as usque today (windows-amd64 only), so no regression.
2. **No `--accept-tos` gate.** Registration sends a `tos` timestamp
   automatically. Polygate must keep user acceptance of Cloudflare's
   terms as its own UI action before first spawn, exactly as today.
3. **Identity format is incompatible** with usque `config.json`
   (TOML, different fields). Fresh registration per pool slot is the
   clean migration; conversion is possible in principle (§4) but
   **UNVERIFIED** live and risks breaking the usque identity.
4. **Release archives bundle Tor + Psiphon pluggable transports**
   (`pt/` with lyrebird and psiphon-tunnel-core, binary built
   `--features tor`). Polygate should ship only the `aether` binary +
   `LICENSES/` and verify MASQUE mode does not need `pt/` (expected,
   **UNVERIFIED** live), or accept the size and the extra GPL
   redistribution duties.
5. **Exact archive sizes and hashes were not obtainable** from the
   release page text extraction; they must be recorded when pinning
   (§3). README claims a 7–10 MB static musl binary; the tor-feature
   release binary plus `pt/` will be larger (**UNVERIFIED**).
6. **Default TLS posture needs pinning down in argv**: default MASQUE
   SNI is `www.cloudflare.com` (not the WARP client's
   `consumer-masque.cloudflareclient.com`), and docs vs code disagree
   on whether gateway SPKI pins are enforced without `--tls-verify`
   (§5). Ship `--tls-verify` and live-test the SNI combination.
7. **Young, single-maintainer-dominated project** (created 2026-07-14;
   §1). Pin a version, keep usque as rollback for one release, and
   expect to track upstream closely. Cloudflare dialect/ToS risk is
   unchanged from usque (§6).

## 1. What Aether is

- **Language/stack**: Rust (edition 2021, `aether` crate v2.5.0) on
  tokio; vendored Cloudflare **quiche** (in-tree `quiche/`, path
  dependency) + **BoringSSL** (`boring`/`tokio-boring`) for QUIC/HTTP3
  and for a Chrome-fingerprint ClientHello on every TLS handshake;
  **smoltcp 0.14** userspace TCP/IP stack; `h2` crate for HTTP/2;
  `boringtun` for WireGuard. Also builds `libaether.a`/`.so` with a C
  API (not needed by Polygate; do not link it — sidecar only, §6).
- **Purpose**: censorship-circumvention WARP client for DPI-heavy
  networks (Persian-first docs, Telegram channel). It discovers a
  reachable Cloudflare edge, validates it end-to-end (a candidate must
  pass real traffic, not just handshake), opens a tunnel, and serves a
  local SOCKS5 proxy (default `127.0.0.1:1819`, no auth). No root, no
  TUN driver.
- **Transports**: MASQUE over HTTP/3 (default) or HTTP/2 (`--h2`);
  WireGuard (`--wg`); WireGuard-over-MASQUE (`--gool`, NAT64 exit);
  nested WireGuard (`--gool-classic`); nested MASQUE (`--mim`);
  optional Tor (`--tor`, arti, feature-gated) and Psiphon chaining.
  Polygate needs only plain MASQUE `--h2` (and optionally `--h3` as a
  future setting).
- **Protocol dialect** (from `consts.rs`, `masque.rs`, `masque_h2.rs`,
  `account.rs` — this is the real Cloudflare dialect, not generic
  RFC 9484):
  - Registration: `POST /v0a4471/reg` with `key_type: curve25519`,
    `tunnel_type: wireguard`, a `tos` timestamp, model `PC`, locale
    `en_US`, random serial; headers `User-Agent: WARP for Android`,
    `CF-Client-Version: a-6.35-4471`. Then `PATCH /v0a4471/reg/<id>`
    with `warp_enabled: true`, and MASQUE enrolment via the same PATCH
    with `key_type: secp256r1`, `tunnel_type: masque`, key = base64
    SPKI DER of a fresh P-256 key. API host
    `api.devices.cloudflare.com` with fallback to
    `api.cloudflareclient.com` (the host in Polygate's usque patch is
    the new primary here) and then two hard-coded Cloudflare edge IPs.
    Retries: 5 attempts, backoff, `Retry-After` honoured (capped 30 s);
    429 gets a "wait a few minutes" message.
  - Client identity for MASQUE: self-signed P-256 X.509 cert (empty
    subject/issuer, serial 0, 365-day lifetime, renewed when <7 days
    remain) presented as mTLS client cert on both carriers.
  - HTTP/3: extended CONNECT, `:protocol: cf-connect-ip`,
    `:authority: cloudflareaccess.com`, `:path: /` (default),
    `capsule-protocol: ?1`, empty user-agent; IP packets in QUIC
    datagrams (quarter-stream-id + context-id 0) and capsules
    (ADDRESS_ASSIGN etc. parsed; assigned addresses synced into the
    netstack).
  - HTTP/2: plain `CONNECT https://cloudflareaccess.com:443` with
    headers `cf-connect-proto: cf-connect-ip`, `pq-enabled: false`,
    empty user-agent; IP packets as DATAGRAM capsules (type 0) in the
    DATA stream. A 400 response triggers reconnect (up to 4 tries in
    `connect_ip`), matching the v2.5.0 release note "h2 reconnects
    when it gets a 400". H2 flow-control windows are enlarged
    (64 KiB max frame, sysprofile-sized windows) to avoid the
    window/RTT throughput ceiling.
  - SNI: default `www.cloudflare.com` (`--masque-sni` to change, e.g.
    `consumer-masque.cloudflareclient.com`, the name the official WARP
    client and usque send); `:authority` stays `cloudflareaccess.com`
    regardless. Optional ECH (`--ech`), off by default.
  - Server authentication: three hard-coded SPKI SHA-256 pins in
    `consts.rs` (two self-signed `masque.cloudflareclient.com` keys,
    one Google Trust Services `cloudflareaccess.com` key);
    hostname verification is off, so pins are the check — when they
    are enforced (§5).
  - Data-plane validation: DNS probe packets inside the tunnel;
    2 successful probe replies required before the tunnel counts as
    up (`--no-data-check` disables; do not disable).
  - Endpoint discovery: scans documented Cloudflare ranges/ports,
    modes `turbo|balanced` (default)`|thorough|verified|ironclad`,
    last-known-good gateway saved in a `-lastconn.toml` sibling file
    and reused with `--quick-reconnect`. H3 flows optionally open
    with a STUN request / QUIC-v2 packet (`--opener`, H3 only).
  - Obfuscation: `--noize off|light|firewall`(MASQUE default)
    `|balanced|gfw|aggressive`; `--fragment` splits the TLS
    ClientHello on H2 and on WARP-API calls (default chunks 8–16
    bytes, 2–10 ms apart; `--fragment-size`/`--fragment-delay` tune).
    Note fragmentation covers the whole first write until first read,
    not just the first 2 KiB as in the usque patch.
- **Maturity** (GitHub page at check time): created 2026-07-14,
  2,658 stars, 231 forks, 24 watchers, 326 commits, 16 releases/tags,
  not archived, default branch `main`, HEAD = v2.5.0 tree
  (`Cargo.toml` version 2.5.0). Latest release **v2.5.0,
  2026-12-12**; release cadence roughly monthly-to-fortnightly
  (v2.0.0 Sep 12, v2.1.0 Sep 22, v2.3.0 Oct 4, v2.4.0 Oct 24,
  v2.5.0 Dec 12 — secondary source). Contributors: ~10 in the last
  year with one dominant author (secondary source, gitranks; counts
  differ from GitHub's 326 commits). Issues/PRs ~148 total
  (secondary). Active and popular for its niche, but five months old
  and effectively single-maintainer: bus-factor and churn risk are
  real. The CLI surface is huge and still moving (v2.5.0 changed
  `--protocol warp` to mean WireGuard, made bad `--bind` an error,
  stopped loading psiphon-tunnel-core from cwd). Pin exactly; do not
  float.
- **Licence**: `LICENSE` is the full **AGPL-3.0** text;
  `Cargo.toml` declares `license = "AGPL-3.0-only"`. Release archives
  ship a `LICENSES/` folder (Aether licence, third-party notices
  generated from `cargo metadata`/`cargo tree`, plus lyrebird and
  psiphon-tunnel-core licences/notices for `pt/`). `TRADEMARK.md`
  separately reserves the Aether name/logo: derivative products need
  prior written permission to use the name/branding. See §6.

## 2. CLI

One binary, flags-or-prompts: every prompt has a flag and an
`AETHER_*` env equivalent; flags win. Prompts only appear on a TTY
(`prompt_line` returns `None` when stdin is not a terminal, and
defaults are taken), so a supervised spawn with stdin closed and the
flags below never blocks on input. Unknown options are a hard error
with usage text. `-v/--version` prints `aether 2.5.0`; `help`/`--help`
prints the full flag/env list (source of truth: `cli.rs` USAGE).

### Registration (usque `register --accept-tos` equivalent)

```sh
aether --register masque \
  --config <state>/warp/aether-<n>.toml \
  --masque-config <state>/warp/aether-<n>-masque.toml
```

- `--register masque|wg|gool|gool-classic|mim|all` registers and
  exits, no scan, no tunnel. For `masque`: registers the device
  (WireGuard keypair first), enables WARP, enrols the P-256 MASQUE
  key, saves only once WARP is enabled. **An existing identity file
  is kept, never replaced** — point at a new path for a new identity.
  Exit 0 on success; errors print `Error: <detail>` to stderr, exit 1.
- There is **no ToS flag or prompt**; the `tos` field is filled
  automatically. Polygate's existing user-acceptance gate must run
  before this (and before a tunnel spawn that could auto-register).
- Identity paths: `--config` is the base (default `aether.toml` in
  cwd); MASQUE identity defaults to the `-masque` sibling
  (`aether.toml` → `aether-masque.toml`), `--masque-config` overrides
  exactly, `--wg-config` likewise for WireGuard. Sibling files also
  appear: `<masque-config>-lastconn.toml`, `-secondary` (mim/gool),
  `-team-<name>` (Zero Trust). Always pass absolute `--config` and
  `--masque-config` per pool slot.
- **Config format**: TOML, flat keys (`config.rs`
  `PersistedIdentity`): `device_id`, `access_token`, `cert_pem`,
  `key_pem`, `cert_issued_at`, `ipv4`, `ipv6`, `wg_private_key`
  (base64 32 B), `wg_peer_public_key` (base64 32 B), `client_id`
  (base64 3 B), `organization`, `gateway_proxy`,
  `assigned_endpoint`. Contains private keys + access token; written
  atomically (temp file + rename), mode 0600 on Unix, restrictive
  ACL (owner/SYSTEM/administrators) attempted on Windows. A corrupt
  file is quarantined to `<name>.corrupt` and startup errors rather
  than silently re-registering.
- Auto-repair behaviours Polygate should control: if Cloudflare
  refuses the saved identity, Aether registers a fresh device and
  rewrites the file unless `AETHER_REPROVISION=0`; an expiring
  MASQUE cert is re-enrolled automatically on start. Recommend
  `AETHER_REPROVISION=0` so registration pacing/rate-limit backoff
  stays Polygate's (trace failure → supervisor rotates), while cert
  renewal stays automatic. Note: for a non-team MASQUE identity with
  a valid cert, startup does **not** call the account API (no profile
  refresh/refusal check in that path), so a refused identity is
  detected by data-plane failure, not proactively — the docs'
  "checks the saved identity on startup" overstates this path.

### Tunnel / proxy

```sh
aether --masque --h2 -4 \
  --bind 127.0.0.1:<port> \
  --config <state>/warp/aether-<n>.toml \
  --masque-config <state>/warp/aether-<n>-masque.toml \
  --scan balanced --quick-reconnect \
  --dns 8.8.8.8,9.9.9.9 \
  --tls-verify --log-level info
# split/fragment attempt adds: --fragment
# pinned-endpoint attempt adds: --peer 162.159.198.2:443
```

- `--bind <ip:port>` SOCKS5 listen (default `127.0.0.1:1819`);
  `--http-proxy <ip:port>` additionally serves HTTP CONNECT on the
  same tunnel (off by default; Polygate does not need it). SOCKS5 is
  **no-auth**, CONNECT and UDP ASSOCIATE, IPv4/IPv6/domain targets;
  domain targets resolve **inside** the tunnel via `--dns`
  (default `1.1.1.1,1.0.0.1`; set `8.8.8.8,9.9.9.9` for usque parity).
  Client cap 512–8192 by resources (`AETHER_MAX_CLIENTS`).
- `--masque` (default protocol), `--h2`/`--http2` for TCP carrier,
  `--h3`/`--quic` for UDP. `-4`/`-6`/`--dual` scan family.
  `--peer <ip:port>` forces a gateway and skips scanning (retried
  forever on failure); `--h2-peer` overrides the H2 dial target.
  `--scan`, `--noize`, `--fragment[-size|-delay]`, `--masque-sni`,
  `--startup-secs` (default 30), `--validate-secs` (default 10),
  `--reconnect-secs` (default 2), H2 keepalive env
  `AETHER_MASQUE_H2_KEEPALIVE_SECS` (default 15) /
  `_TIMEOUT_SECS` (default 20) — set 10/5 to mirror the usque patch
  if desired.
- **Lifecycle**: the SOCKS listener is *bound* before identity load
  and tunnel setup (bind failure exits immediately with a hint, e.g.
  Windows excluded port ranges), but only *served* once a tunnel is
  established and data-validated; between reconnects the listener is
  held and greetings go unanswered. So Polygate's SOCKS greeting
  probe is meaningful here (unlike usque, which answers before the
  handshake) — but keep the trace-through-tunnel `warp=on` gate as
  the readiness criterion regardless.
- **Reconnect**: the process essentially never exits on tunnel
  failure. `run_masque` loops forever: retry last-good gateway,
  rescan, 2 s delay, gateway rested 300 s after 2 consecutive short
  (<300 s) tunnel ends. There is no equivalent of usque's
  `Failed to connect tunnel` early-abort line; Polygate's start
  deadline + trace probe + kill is the abort mechanism, and its
  20 s monitor/restart-with-backoff supervision still applies on top
  (kill and respawn to force a fresh scan/identity). Startup errors
  that do exit: bad flags/bind, corrupt config, registration failure
  when no identity exists, invalid TLS/API option values.
- **Logging**: `env_logger`, timestamped, to stderr; `--log-level
  error|warn|info|debug|trace` (default info), `RUST_LOG` overrides.
  Useful info lines: `Aether v2.5.0`, `[+] identity ready:
  device=… ipv4=…`, `[+] selected MASQUE gateway …`,
  `[+] using cloudflare edge …`, `[masque] MASQUE transport:
  HTTP/2 (TCP) to …`, `[h2] connect-ip status: 200`,
  `[+] socks5 server listening on 127.0.0.1:<port>`,
  `[-] MASQUE tunnel ended: …; reconnecting`. Device id is logged;
  tokens/keys are redacted in `Debug` output. Capture last N chars
  as today; do not parse logs for readiness (trace gate instead).
- **Shutdown**: no graceful-shutdown protocol found in `main.rs`/
  `lib.rs` (tokio `signal` feature is enabled; Ctrl-C handling
  **UNVERIFIED**). Treat as kill-to-stop (SIGTERM/TerminateProcess),
  as with usque; no deregistration is needed or performed.
- **Env hygiene**: scrub inherited `AETHER_*`, `RUST_LOG`,
  `SSL_CERT_FILE/DIR` from the child env and set explicitly
  (`AETHER_REPROVISION=0`, keepalive vars). `USQUE_FRAGMENT` handling
  is replaced by `--fragment` argv.

## 3. Releases / binaries

From `release.yml` (tag `v*` → draft GitHub release) and README.
Latest: **v2.5.0 (2026-12-12)**, 12 archives, each with a matching
`.sha256` file plus a combined `SHA256SUMS.txt`:

| Archive | Target |
| --- | --- |
| `aether-windows-x86_64.zip` | Windows x86_64 MSVC (+ `run-aether.bat`) |
| `aether-linux-x86_64.tar.gz` | Linux x86_64 glibc (Fedora-built; README: glibc ≥ 2.34) |
| `aether-linux-arm64.tar.gz` | Linux aarch64 glibc |
| `aether-linux-armv7.tar.gz` | Linux armv7 gnueabihf |
| `aether-linux-x86_64-musl.tar.gz` | Linux x86_64 musl, static |
| `aether-linux-aarch64-musl.tar.gz` | Linux aarch64 musl, static |
| `aether-linux-armv7-musl.tar.gz` | Linux armv7 musl, static |
| `aether-macos-arm64.tar.gz` / `aether-macos-x86_64.tar.gz` | macOS (not notarized) |
| `aether-android-arm64/armv7/x86_64.tar.gz` | Android/Termux |

- **No Windows arm64** — workflow comment: "not built: it has never
  been verified on a real arm64 Windows machine." Polygate's current
  usque set (win-amd64, linux-amd64, linux-arm64) maps 1:1 onto
  `aether-windows-x86_64.zip`, `aether-linux-x86_64.tar.gz` (or the
  `-musl` static build to drop the glibc floor — decide by live
  test), `aether-linux-arm64.tar.gz` / `aether-linux-aarch64-musl`.
- **Archive contents**: `aether`/`aether.exe`, `pt/` (lyrebird +
  psiphon-tunnel-core, built from source by `pt-build.sh`/
  `psiphon-build.sh` with Go 1.26), `LICENSES/` (Aether licence +
  generated third-party notices + pt licences). Binary built
  `cargo build --release --features tor` (arti included).
- **Checksums, no signatures**: SHA-256 per archive + `SHA256SUMS.txt`
  generated in the release job. No code signing (Windows/macOS), no
  cosign/Sigstore, no build attestation in the workflow. Integrity
  therefore rests on GitHub TLS + Polygate pinning the hash in-repo
  and verifying fail-closed at packaging/startup, as with Psiphon.
  **Exact sizes/hashes: UNVERIFIED** — not exposed by the release
  page extraction; record them from the downloaded v2.5.0 assets
  when pinning. README's only size claim is a 7–10 MB static musl
  binary (OpenWrt section); tor-feature archives with `pt/` will be
  substantially larger.
- **Build from source**: Rust latest stable (unpinned — CI uses
  `dtolnay/rust-toolchain@stable`, Fedora latest, actions by major
  tag; musl cross toolchain and kernel headers fetched without
  checksum verification in `release.yml`), C/C++ compiler, CMake,
  NASM on Windows, Go 1.26 for `pt/`. `cd aether && cargo build
  --release` (vendored `../quiche` must be present);
  `--bin aether` without `--features tor` gives a smaller binary
  with no arti and no need for `pt/`. Feasible, but cross-compiling
  BoringSSL for Windows/Linux-arm64 in Polygate's pipeline is real
  work and makes Polygate the builder of record for AGPL source
  correspondence. Prefer official pinned binaries first; revisit a
  from-source, tor-less build only if archive size or `pt/`
  redistribution becomes a problem.

## 4. Compatibility with Polygate's WARP route

| Expectation (usque today) | Aether |
| --- | --- |
| SOCKS5 exit proxy, loopback, no auth, domain targets, remote DNS | ✅ `--bind 127.0.0.1:<port>`; CONNECT + UDP ASSOCIATE (superset); DNS in-tunnel, `--dns 8.8.8.8,9.9.9.9` for parity |
| Pool of 1–4 instances | ✅ one process per slot, distinct `--bind` port + `--masque-config` (+ derived `-lastconn`); stagger starts so 4 scans don't probe-storm; exit-IP diversity across slots not guaranteed (same edge possible) — same caveat as usque |
| HTTP/2 MASQUE (TCP, UDP-blocked networks) | ✅ `--h2`; H3 available if Polygate later wants it |
| Readiness via trace `warp=on` | ✅ documented check is exactly `curl -x socks5h://127.0.0.1:1819 https://www.cloudflare.com/cdn-cgi/trace` → `warp=on`; keep Polygate's trace gate (default `https://1.1.1.1/cdn-cgi/trace`) |
| Endpoint candidates `162.159.198.183/.2`, user endpoint | ✅ `--peer <ip>:443` per attempt, or drop `--peer` and let Aether scan (its discovery is better than Polygate's candidate list; recommend scan-first with `--peer` fallback attempts, or vice versa — live-test both) |
| ClientHello fragmentation (split) | ✅ `--fragment` (+ size/delay); also fragments API calls; parameters differ from usque patch (8–16 B/2–10 ms default vs 64 B/2 ms/2 KiB) — map Polygate's `split` setting to `--fragment` on/off, optionally `--fragment-size 64 --fragment-delay 2` |
| Registration pacing / 429 backoff / rotation | ⚠️ Aether retries internally (5 attempts) and can auto-reprovision; set `AETHER_REPROVISION=0`, keep Polygate pacing ≥12 s between `--register` runs and its 15 min rate-limit backoff (match `429`/rate-limit text in output) |
| Identity reuse (usque `identity-<n>.json`) | ❌ not directly; see below |
| Keepalive / always-reconnect | ✅ internal reconnect loop; H2 ping env vars |
| Helper discovery / hash verification / fail closed | ✅ same pattern as Psiphon: bundled pinned binary + licence + SHA-256, refuse to run on mismatch |

**Identity import**: usque JSON has `private_key` (base64 ECDSA P-256
DER), `endpoint_pub_key`, `id`, `access_token`, `ipv4`, `ipv6`.
Aether TOML requires `device_id`, `access_token`, `ipv4`, `ipv6`,
`wg_private_key`/`wg_peer_public_key` (32 B base64 each, parse-checked),
and optionally `cert_pem`/`key_pem`/`cert_issued_at`. A converter
could map `id→device_id`, token, addresses, dummy WG keys (zeros
parse), and either (a) leave cert/key empty — Aether then enrols a
**new** P-256 key via PATCH on first start, which rotates the
device's MASQUE key and breaks the usque identity for rollback; or
(b) convert usque's P-256 private key to PKCS#8 PEM and mint a
self-signed cert from it, preserving the enrolled SPKI
(`cert_issued_at` would be fabricated). (b) is plausible but
**UNVERIFIED** against Cloudflare and needs an X.509 builder in
Polygate. Recommendation: **fresh `--register masque` per slot**
(paced; 1–4 registrations), keep usque identity files untouched for
rollback, delete Aether identities on rotate as today.

**Behavioural differences to absorb in the supervisor**:
process rarely exits (deadline/kill instead of exit-code handling);
listener bound-but-unserved during scan/reconnect (greeting probe
times out, port stays occupied — free-port scan must treat the port
as taken from spawn); scan can take longer than usque's fixed-endpoint
connect (balanced scan + validation; budget the trace deadline
accordingly, e.g. keep 15 s per attempt only for `--peer` attempts,
longer for scan attempts — tune live); `-lastconn.toml` state per
slot (quick-reconnect across restarts; delete on rotate).

## 5. Security posture

- **TLS verification**: MASQUE gateway hostname verification off;
  SPKI pins exist in code and `pin_endpoint: true` is passed in the
  tunnel/verify paths, but `Docs/DOCS.en.md` says certificates "are
  not checked, except the MASQUE gateway's with `--team` or
  `--tls-verify`", and `--tls-verify` help says it holds the gateway
  to the pins and checks API/DoH against system roots. Whether pins
  are enforced by default could not be confirmed from the code read
  (`install_verification` internals not inspected) — **treat default
  as unverified and ship `--tls-verify`** (without `--insecure`).
  Live-test `--tls-verify` with default SNI `www.cloudflare.com`
  vs `--masque-sni consumer-masque.cloudflareclient.com`: a gateway
  presenting a cert outside the 3 pins would fail closed under
  `--tls-verify`, which is the desired behaviour but must not break
  the common path. WARP-API calls use the Chrome-fingerprint
  BoringSSL stack; root checking only with `--tls-verify`/`--team`
  per docs — another reason to pass `--tls-verify`, since
  registration carries the access token.
- **Credential storage**: identity TOML 0600/ACL-restricted, atomic
  writes, corrupt-file quarantine, redacted `Debug`. Access token,
  WG private key, and MASQUE key/cert all in one file per slot —
  same sensitivity as usque `identity-*.json`; keep state-dir
  permissions as today. Logs include device id and tunnel IPs.
- **Telemetry / phone-home**: none found in docs/code read. External
  calls in plain MASQUE mode: WARP API (register/enrol/refresh),
  gateway scan probes, in-tunnel DNS, data-plane DNS probes.
  `--exit-loc` lookup, ECH lookup, Zero Trust gateway, Tor/Psiphon
  bridge fetches are all off unless flagged — Polygate must not set
  them. **UNVERIFIED** exhaustively (no full audit); the binary is
  large and feature-rich, so the unused surface (Tor, Psiphon,
  Zero Trust, routing rules, upstream proxy) is attack surface
  Polygate carries but does not use. Mitigations: scrub env, pass
  only the §2 flags, omit `pt/` if live test allows, consider the
  tor-less from-source build later.
- **Update mechanism**: none in the binary (no self-update found);
  `aether.sh` installer/updater is for Termux and must not be used.
  Updates = Polygate re-pinning a new release + hash.
- **Known issues**: v2.5.0 notes fix UDP with `--bind 0.0.0.0`,
  route rules on tor/psiphon ports, gool slow start, H2 400
  reconnect. No `SECURITY.md`/audit claim found in the tree listing;
  no CVE history known (**UNVERIFIED**). Dependencies are current
  (tokio 1.52, boring 5.3, smoltcp 0.14, arti 0.46 optional) with a
  committed `Cargo.lock`; vendored quiche means quiche fixes arrive
  only via Aether releases. `unsafe` FFI to BoringSSL in `tls.rs`
  (ECH, GREASE, ALPS, cert compression) is hand-written — audit
  signal is mixed: extensive tests in-tree (config, account, socks,
  masque handshake tests), careful error handling, but very fast
  feature churn by a small team.
- **Proxy exposure**: no-auth SOCKS5; Aether warns when binding
  non-loopback. Polygate binds loopback only, as today.

## 6. Differences vs patched usque v4.2.1, licence, ToS, risks

- **vs usque**: Go→Rust; MIT→AGPL-3.0-only; fixed endpoint +
  Polygate candidate iteration → built-in scan/validation/
  quick-reconnect; H2-only → H2+H3+WG+gool+mim+Tor/Psiphon (unused
  modes are surface, §5); `register --accept-tos` → `--register
  masque` with automatic `tos`; JSON identity → TOML identity with
  WG+MASQUE keys; usque patch items are all upstream features here
  (new API host is primary with old-host fallback, fragmentation
  built in, H2 keepalive configurable). Aether's Chrome
  ClientHello fingerprint differs from Go's and from the official
  WARP client's — plausibly better on DPI networks, **UNVERIFIED**
  for registration fingerprinting/429 behaviour from Polygate's
  user networks. Throughput: smoltcp + enlarged H2 windows vs
  gVisor netstack — **UNVERIFIED**; SSE/long-lived streams through
  the tunnel are the stress case, as with usque-rs.
- **Licence / bundling**: AGPL-3.0-only, separate process, unmodified
  official binary. For AGPL Polygate this is aggregation, not a
  conflict, provided Polygate ships: the Aether licence + third-party
  notices (in-archive `LICENSES/`), and corresponding source for the
  exact binary (pin tag/commit `v2.5.0` /
  `88393a60b4976f334446ce59f125fa7426fa4ec7` and include a source
  archive or written offer in the release, closing the same gap
  `THIRD_PARTY_NOTICES.md` flags for Psiphon). If `pt/` ships,
  lyrebird (Tor pluggable transport) and psiphon-tunnel-core (GPL-3.0)
  duties attach too — another reason to omit `pt/`. Do **not** link
  `libaether` into Polygate (that would make the combined work's
  AGPL obligations Polygate-wide in a way the sidecar model avoids;
  also unnecessary). **Trademark**: `TRADEMARK.md` requires written
  permission to use the Aether name/logo in derivative products.
  Keep the route labelled "WARP" in UI, use the name only factually
  in notices ("includes Aether v2.5.0, © CluvexStudio, AGPL-3.0"),
  ship no logo; binary filename `aether(.exe)` is nominative but
  flag for Bob/legal, or seek permission. Not legal advice.
- **Cloudflare ToS**: unchanged from usque. Consumer WARP terms
  licence use of *the Application*; third-party MASQUE clients are
  undocumented, detectable (registration model/serial, fingerprint,
  scan pattern), and Aether's circumvention positioning (gool/mim
  exit-country tricks, SNI spoofing, STUN openers) is more
  conspicuous than usque's, even if Polygate uses none of it.
  Keep `--accept-tos`-equivalent user consent in Polygate UI, plain
  `--masque --h2` only, no exit-country features. Registration
  rate-limiting (429) remains the practical enforcement risk;
  Aether's scan probing may also trip network-level heuristics on
  some ISPs (**UNVERIFIED**).
- **Maintenance risk**: 5-month-old, single-maintainer-dominated,
  fast-moving CLI; Cloudflare can break every third-party client at
  once, and fixes land at upstream's pace. Mitigate: pin v2.5.0,
  keep usque sidecar + identities for one release as rollback,
  hash-verify fail-closed, and re-qualify on each upstream bump
  (flags have already changed semantics between releases).

## 7. Integration plan (exact)

Packaging (per platform, mirroring Psiphon pattern):
`resources/aether/{aether[.exe], LICENSES/, README.md, sha256.txt}`
from pinned **v2.5.0** archives `aether-windows-x86_64.zip`,
`aether-linux-x86_64.tar.gz` (or `-musl`, decide live),
`aether-linux-arm64.tar.gz` (or `aether-linux-aarch64-musl.tar.gz`);
record archive + binary SHA-256 and sizes at pin time (**currently
UNVERIFIED**, §3); omit `pt/` and `run-aether.bat` pending live
confirmation that MASQUE mode needs neither; include corresponding-
source archive/offer for v2.5.0 in the Polygate release; no Windows
arm64 (report unsupported, as today). Discovery order and
`helperPath`-style override can reuse the usque logic with new names
(`POLYGATE_WARP_HELPER` semantics preserved or renamed — Bob's call).

Per pool slot `n` (1–4), state under `<stateDir>/warp/`:
`aether-<n>.toml` (base), `aether-<n>-masque.toml` (identity, 0600),
`aether-<n>-masque-lastconn.toml` (Aether-managed).

1. Register (only after user ToS acceptance; paced ≥12 s, 90 s
   timeout, output capped, 429 → 15 min backoff as today):
   `aether --register masque --config …/aether-<n>.toml
   --masque-config …/aether-<n>-masque.toml --tls-verify`
   with stdin closed, scrubbed env + `AETHER_REPROVISION=0`.
   Validity check: identity file exists, parses as TOML, has
   non-empty `device_id`/`access_token`/`cert_pem`/`key_pem`/`ipv4`.
2. Tunnel:
   `aether --masque --h2 -4 --bind 127.0.0.1:<port>
   --config … --masque-config … --scan balanced --quick-reconnect
   --dns 8.8.8.8,9.9.9.9 --tls-verify --log-level info`
   plus `--fragment` on split attempts, `--peer <endpoint>:443` on
   pinned attempts. Env: scrubbed + `AETHER_REPROVISION=0`,
   `AETHER_MASQUE_H2_KEEPALIVE_SECS=10`,
   `AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS=5` (optional parity).
   stdin closed, stdout/stderr captured (last 1600 chars).
3. Readiness: SOCKS greeting probe (answers only once serving),
   then trace through tunnel must return an IP with `warp=on`
   (reject `warp=off`), deadline per attempt type (pinned ≈15 s as
   today; scan attempt longer — set from live timings). Attempt
   order replacing split×endpoint matrix: scan+plain →
   scan+fragment → pinned candidates (user, `162.159.198.183`,
   `162.159.198.2`) plain/fragment. Kill process between attempts.
4. Supervision: keep 20 s monitor (greeting + round-robin trace),
   3 failures → kill → restart backoff 5 s doubling to 60 s, give
   up after 6 — unchanged, except restart also clears nothing by
   default (lastconn reuse is a feature); rotate = stop all, delete
   `aether-<n>-masque.toml` + `-lastconn.toml`, re-register paced.
5. Status/settings: keep existing API shapes; `engine` value and
   helper-path setting rename are UI decisions for Bob. Report
   Aether version (`aether --version` at discovery, hash-verified
   binary only) in status for supportability.

**Live qualification required before cutover** (none of this was run
here): register + H2 tunnel + trace `warp=on` on Windows x64 and
Linux x64/arm64 from Bob's network; `--tls-verify` with default vs
`consumer-masque` SNI; fragment on/off where usque split was needed;
scan vs `--peer` timings; pool of 4 (scan contention, exit IPs);
long-lived SSE + throughput vs usque; kill/restart/rotate;
identity-refused and cert-renewal paths; binary without `pt/`;
archive sizes/hashes recorded; glibc floor on target Linux
(or musl build chosen).

## 8. Unverified items (explicit)

- Exact v2.5.0 archive/binary sizes and SHA-256 values (record at
  pin time from the actual assets).
- Any live behaviour: registration success/429 rate, H2/H3 tunnel,
  trace `warp=on`, scan timings, throughput, SSE stability,
  Windows execution, arm64 execution, `pt/`-less operation.
- Whether SPKI pins are enforced without `--tls-verify`
  (docs/code discrepancy, §5); `--tls-verify` + default SNI
  compatibility.
- Ctrl-C/SIGTERM graceful shutdown; contributor counts and release
  dates before v2.5.0 (secondary sources); CVE/audit history.
- usque-identity conversion (§4b) and its effect on the enrolled key.
- Trademark nominative-use position and AGPL source-offer mechanics
  (flagged for Bob/legal; not legal advice).
