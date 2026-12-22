# wireproxy (Surfshark) — Rust replacement feasibility

Date: 2026-12-12. Scope: step 6 sidecar, ADR-016 (port sidecars too).
Deliverable crate: `rust/wireproxy-rs/`. Original read-only; call sites
traced in `original/backend/surfshark.ts` (432 lines) unless noted.
Prior mapping: `rust/research/tauri-sidecars-updater.md` §3 (sidecar per
triple) — this file supersedes that only if/when the netstack dialer lands.

## 1. What Polygate actually uses (traced)

wireproxy v1.1.3, unmodified, ISC, one process per chosen location
(`original/resources/surfshark/README.md`, `THIRD_PARTY_NOTICES.md`).
Binaries shipped: `wireproxy-windows-amd64.exe`, `wireproxy-linux-amd64`,
`wireproxy-linux-arm64` — no macOS, no Windows arm64.

### 1.1 Discovery / env
- `binName()`: win32+x64 → `.exe`; linux x64/arm64 → respective binary;
  anything else → `''` and the route reports no build for the platform.
- `folders()`, in order: `POLYGATE_SURFSHARK_DIR` env → `<appDir>/surfshark`
  → `<appDir>/resources/surfshark` → `<dirname(execPath)>/surfshark`
  (`appDir = POLYGATE_APP_DIR || cwd`). `runnable()` = regular file + `X_OK`
  on Unix; a present-but-not-executable file gets a `chmod +x` message
  (`wireproxyMissing()`). No `PATH` lookup, no user-configured path
  (unlike WARP's `helperPath`).

### 1.2 Keys (account key pair, manual WireGuard setup)
- User pastes private (and optionally public) key; `publicKeyOf()` validates
  `/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/` + 32-byte decode, derives the
  X25519 public key via Node crypto (PKCS8 DER prefix), and
  `setSurfsharkKeys()` rejects a public key that does not belong to the
  private one. Private key is stored in settings, never in status/public
  settings, redacted from errors (`redactError`, `clean()` strips
  key-shaped runs from wireproxy output lines).

### 1.3 Server list
- Public, unauthenticated: `https://api.surfshark.com/v4/server/clusters/generic`,
  fallback `…/v3/server/clusters`, 30 s cancellable fetch. `parseServers()`
  keeps only `^[a-z0-9-]+\.prod\.surfshark\.com$` hosts with a valid
  WireGuard `pubKey`, dedupes by id (first label), sorts country/location.
  Retired locations are pruned from the user's selection on update.

### 1.4 Config generation — the whole wireproxy surface
`configText(server, port)` emits exactly (byte-for-byte; fixture in
`rust/wireproxy-rs` tests):

```ini
[Interface]
Address = 10.14.0.2/32
PrivateKey = <account private key>
DNS = 162.252.172.57
MTU = 1280

[Peer]
PublicKey = <server pubKey>
Endpoint = <id>.prod.surfshark.com:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25

[Socks5]
BindAddress = 127.0.0.1:<port>
```
(trailing newline). Constants: stored address default `10.14.0.2/16`,
prefix rewritten to `/32`; DNS `162.252.172.57`; WG port 51820; MTU 1280
(deliberately low, tunnel-inside-tunnel); keepalive 25. No preshared key,
no ListenPort, no `[http]`, no TCP tunnels, no SOCKS auth, no IPv6
address/AllowedIPs. File: `<stateDir>/surfshark/<region>/wireproxy.conf`,
written mode `0600`, deleted once the tunnel is verified up, on exit, and
on stop (`dropConf`). Spawn: `spawn(bin, ['-c', conf], {windowsHide,
stdio: ignore/pipe/pipe})` — no env overrides, no other flags.

### 1.5 Ports, lifecycle, health
- One instance per region; port from `freePort(47400, avoid)` (scan up to
  +300, exclusive loopback bind check, never takes over a listener;
  Psiphon starts 47100). Renew/reconnect picks a fresh port; plain restart
  reuses the old port. No limit on region count (test uses 140).
- Readiness is two-stage: stdout/stderr line matching
  `/Received handshake response/i` (error lines `/error|failed|could not|unable/i`
  minus DEBUG are kept, key-redacted, ≤300 chars), then `learnExit()`:
  up to 3 × `traceVia('127.0.0.1', port, 20000)` (`backend/warp.ts`:
  SOCKS-bridge fetch of `https://1.1.1.1/cdn-cgi/trace`, exit IP/loc).
  Only then `state='ready'` and the config file is deleted.
- Deadlines: no handshake in 45 s → failed (message names UDP 51820
  blocking / replaced key); handshake but no traffic → +30 s → failed.
- Exit handling: unexpected exit → failed, restart with backoff
  `min(120s, 5s·2^restarts)`, max 5 restarts, only if enabled.
  Monitor every 30 s: re-`learnExit` for handshaken-but-no-exit instances,
  prune spent exits, up/down notifications.
- Renewal = respawn same region (hostname re-resolved → possibly another
  server/exit IP), rate-limited 3/hour/instance when auto.
- Routing surface: `pickSurfshark` (spread round-robin or single pinned,
  skip used-up per scope), virtual route `socks5://127.0.0.1:<port>` per
  region, exit-group registration (`backend/exit-group.ts`). All of that
  is gateway logic and stays gateway logic in the port; only the tunnel
  process is being replaced.

### 1.6 What the SOCKS5 server must speak
Polygate's client is `socksConnect()` in `backend/socks-bridge.ts`:
greeting `[05 01 00]` (no-auth only; username/password offered only if the
route URL carries credentials, which Surfshark's never does), CONNECT
only, target as domain name (ATYP 0x03, "so the proxy resolves it — no
DNS leak") or IPv4/IPv6 literal, standard reply parsing, 15 s timeout.
No UDP ASSOCIATE, no BIND. Upstream wireproxy likewise lists SOCKS5 UDP
as TODO and HTTP proxy as CONNECT-only (pkg.go.dev README, §4) — neither
is used by Polygate anyway. **HTTP proxy front-end: not used, do not port**
(parsed in the crate only so a config containing it round-trips).

### 1.7 Subset used, in one line
One WireGuard peer, IPv4-only inner address, `AllowedIPs 0.0.0.0/0`,
endpoint hostname:51820, keepalive 25, MTU 1280, in-tunnel DNS server
162.252.172.57, unauthenticated SOCKS5 CONNECT (domain/IPv4/IPv6 targets)
on loopback, TCP only. That is a small, well-defined subset — but it
still needs a full userspace TCP/IP stack (see §2).

## 2. Why this is not just "swap the binary for a crate"

wireproxy (Go) = wireguard-go device + `tun/netstack` (gVisor TCP/IP
stack) + armon/go-socks5 with `Dial: vt.Tnet.DialContext` and the
netstack as DNS `Resolver` (routine.go, §4). The gVisor stack is what
turns decrypted IP packets into TCP streams and resolves domain targets
through the tunnel DNS. Rust has no drop-in equivalent of that bundle:

| Piece | Go today | Rust candidate | Licence | State (checked 2026-12-12) |
|---|---|---|---|---|
| WireGuard protocol | wireguard-go (MIT) | **boringtun 0.7.1** (Cloudflare) | BSD-3-Clause | Fetched from crates.io in this run (not in local cache before). Packet-level `Tunn` API only. README warns master is restructuring, use crates.io. Deployed in WARP clients per upstream. Maintenance cadence **UNVERIFIED** beyond 0.7.1 existing (search snippets conflict; do not rely). Pulls `ring` + RustCrypto chacha20poly1305/blake2, x25519-dalek. |
| WireGuard protocol (alt) | — | **gotatun 0.10.3** (Mullvad fork of boringtun) | MPL-2.0 (pre-2026-03-05 contributions BSD-3) | Fetched in this run. Actively released (0.11.0 CLI 2026-12-08 per crates.io snippet). MPL-2.0 weak copyleft: usable in closed/commercial binaries, changes to its own files must be published — needs Bob's licence call vs boringtun's BSD-3. API shape similar (device/noise/tun/udp modules); **UNVERIFIED** whether its `tun` module helps without a real TUN device. |
| Userspace TCP/IP | gVisor netstack via wireguard-go `CreateNetTUN(localAddrs, dnsServers, mtu)` (MIT; gVisor Apache-2.0) | **smoltcp 0.13.1** | 0BSD | Fetched in this run. Standalone event-driven stack, `medium-ip` + `socket-tcp/udp/dns` features exist. But it is a poll-driven embedded stack: we must write the `phy::Device` over boringtun packets, the poll loop, TCP socket bridging to async/blocking streams, retransmit timers, ephemeral ports, and a DNS client. No ready-made "dial TCP through smoltcp" API. |
| SOCKS5 server | armon/go-socks5 | **fast-socks5 1.0.0** (tokio) or hand-rolled | MIT | Fetched in this run; no-unsafe, domain/IPv4/IPv6, UDP supported. Crate README itself lists "Tests have to be implemented" as TODO. Our surface is tiny (CONNECT, no-auth), so the crate in `rust/wireproxy-rs` hand-rolls it over a `Dialer` trait instead — fewer deps, exact reply codes; revisit if tokio integration makes fast-socks5 cheaper. |
| X25519 keys | Node crypto / wireguard-go | **x25519-dalek 2.0.1** | BSD-3-Clause | Already in local cache; same crate boringtun re-exports. Derivation tested against RFC 7748 vectors. |
| Base64 | Buffer | base64 0.22.1 | MIT OR Apache-2.0 | In cache. |

There is no maintained Rust "wireguard-go + netstack" equivalent
(**UNVERIFIED** as a negative claim beyond the candidates above; defguard's
`defguard_wireguard_rs` appeared in one secondary source and was not
evaluated — it targets TUN devices, which Polygate must not create).

## 3. What was built (`rust/wireproxy-rs/`)

- `config`: `polygate_config()` emits the §1.4 text byte-exactly;
  strict `Config::parse` (unknown section/key, duplicates, bad keys/MTU/
  endpoint/CIDR rejected) + round-trip; `[http]`/PresharedKey parse-only.
- `keys`: original key regex semantics, `public_key_of`, pair check with
  original error wording, `clean()` output redaction.
- `socks5`: no-auth CONNECT front-end (domain/IPv4/IPv6), reply-code
  mapping, two-thread relay, over a `Dialer` trait. `DirectDialer` is
  test-only (system DNS = leak if ever used for real).
- `transport`: `BoringTunTransport` over boringtun 0.7.1 — handshake
  initiation, encapsulate (MTU-enforced), decapsulate with queue drain,
  `update_timers` (keepalive/rekey), stats/handshake-complete.
  Two-peer loopback test: handshake 148/92-byte messages, inner IPv4
  packet round-trip both ways. `NetstackDialer`: explicit
  `ErrorKind::Unsupported`, refuses to dial outside the tunnel.
- `discovery`: bin names, folder order incl. `POLYGATE_SURFSHARK_DIR`,
  runnable check, missing-binary messages — for the fallback sidecar path.
- Tests: 15 unit + 4 integration, all offline. Exact results in README.

## 4. Sources
Primary / first-party where possible; fetched crate metadata is from the
crates.io downloads in this run (`~/.cargo/registry/src/*/boringtun-0.7.1`
etc.: licence fields, `src/noise/mod.rs` API).
- Original: `original/backend/surfshark.ts`, `socks-bridge.ts`, `warp.ts`
  (`freePort`/`traceVia`), `resources/surfshark/README.md`,
  `THIRD_PARTY_NOTICES.md`, `tests/surfshark.test.ts`.
- wireproxy: https://pkg.go.dev/github.com/pufferffish/wireproxy
  (features, sample config, SOCKS5-UDP TODO); routine.go mirror showing
  `socks5.Config{Dial: vt.Tnet.DialContext, Resolver: vt}`:
  https://git.purplebored.pl/n/wireproxy/raw/commit/aa207764b2a68191c5e6c7f13da69bd7cff40c09/routine.go
- wireguard-go netstack: https://git.zx2c4.com/wireguard-go/plain/tun/netstack/tun.go
  (`CreateNetTUN`, gVisor stack, DNS servers, MIT).
- boringtun: https://github.com/cloudflare/boringtun?branch=master
  (BSD-3-Clause, restructuring warning, library vs CLI);
  https://blog.Cloudflare.com/boringtun-userspace-wireguard-rust
- gotatun: https://docs.rs/crate/gotatun/latest (MPL-2.0, fork of
  BoringTun, pre-2026-03-05 BSD-3 note); https://crates.io/crates/gotatun-cli
- smoltcp: https://lib.rs/crates/smoltcp (0BSD, event-driven, hosted
  examples Linux-only — that caveat is about raw/TAP devices, not
  `medium-ip` over our own packet pump; **UNVERIFIED** on Windows).
- fast-socks5: https://docs.rs/crate/fast-socks5/latest (MIT, tokio,
  no-unsafe, tests TODO).

## 5. Risks / unverified
- **Crypto**: boringtun is real WireGuard crypto (Noise IK, ChaCha20-
  Poly1305, BLAKE2s, X25519) — do not hand-roll any of it. Residual risk
  is maintenance/audit posture, not algorithm choice. gotatun is the
  actively-maintained fork but MPL-2.0; boringtun BSD-3 but cadence
  unverified. Either way pin exact version + Cargo.lock.
- **Netstack correctness** is the bulk of the remaining risk: TCP
  retransmission/congestion behaviour of smoltcp vs gVisor under loss,
  many concurrent connections (gateway fan-out), half-close semantics,
  RST handling, ephemeral-port exhaustion, poll-loop CPU when idle.
  smoltcp is embedded-first; throughput/latency for a proxy workload is
  **UNVERIFIED** — needs a spike with real traffic before committing.
- **DNS**: domain targets must resolve via 162.252.172.57 *inside* the
  tunnel (UDP/53 over smoltcp, or smoltcp `socket-dns`). Falling back to
  the system resolver would leak every hostname outside Surfshark and
  silently break the route's purpose. Also: endpoint hostname
  (`*.prod.surfshark.com`) is resolved *outside* the tunnel by wireproxy
  today (system DNS) — keep that, and re-resolve on renew/reconnect for
  exit-IP rotation; roaming (endpoint IP change mid-session) behaviour
  of wireguard-go vs our pump is **UNVERIFIED**.
- **MTU**: 1280 inner; outer UDP datagram = 1280 + 32 (WG) + 28 (UDP/IP)
  ≈ 1340 — safe under typical 1500 and nested tunnels. smoltcp MSS must
  be clamped to MTU−40; PMTUD/ICMP inside the tunnel is limited
  (AllowedIPs v4-only, no ICMP handling in our subset) — black-hole risk
  if Surfshark or the path drops large packets is **UNVERIFIED** live.
- **IPv6**: inner tunnel is IPv4-only (address/AllowedIPs/DNS all v4),
  yet SOCKS clients may ask for IPv6 literals (socks-bridge sends them).
  What wireproxy/gVisor does with an IPv6 target on a v4-only netstack
  (fail? v4-mapped?) is **UNVERIFIED**; our dialer must fail closed with
  a SOCKS error, never dial directly.
- **Handshake/readiness mapping**: no stdout line to grep in-process;
  use `handshake_complete()` + the same `traceVia` egress check and
  45 s/+30 s deadlines. Cookie replies / rate limiting are handled inside
  boringtun (`RateLimiter`); behaviour under Surfshark load **UNVERIFIED**.
- **Key material in-process**: today the private key sits in a 0600 file
  briefly and in a separate process. In-process it lives in gateway
  memory; config-file lifecycle disappears (good), but crash dumps/logs
  must never include it — keep `clean()` redaction on all error paths.
- **Platforms**: in-process removes the per-triple sidecar and could add
  macOS/Windows-arm64, but that changes the supported-platform story
  (`wireproxyMissing` wording, packaging) — a product decision, and
  smoltcp/boringtun on Windows is **UNVERIFIED** in this run (Linux only).
- **Live verification gap**: no Surfshark account/key was available;
  nothing here has talked to a real Surfshark endpoint. Handshake
  interop is proven only boringtun↔boringtun loopback.

## 6. Effort estimate (remaining, after this crate)
- smoltcp device + poll loop + TCP bridging + in-tunnel DNS + UDP socket
  pump + endpoint resolution/roaming + timers: the real work,
  roughly 800–1,500 lines plus tests; days, not hours, mostly in
  edge cases (half-close, backpressure, many conns, idle CPU).
- Gateway integration: replace spawn/stdout parsing with in-process
  instances behind the same `pickSurfshark`/exit-group surface, keep
  deadlines/backoff/renew semantics: moderate, mechanical.
- Live test with a real Surfshark key + exit-IP/trace verification and a
  soak (rekey at ~2 min, keepalive, network drop/return): mandatory gate.

## 7. Verdict
**Feasible, with the netstack as the one hard part.** Config, keys,
SOCKS5 surface and the WireGuard packet transport are done and tested
offline in `rust/wireproxy-rs/`. Do not cut over until the smoltcp
dialer exists and passes a live Surfshark test; until then keep shipping
the Go wireproxy sidecar exactly as `tauri-sidecars-updater.md` §3 says
(discovery code for that path is in the crate). Prefer boringtun
(BSD-3-Clause) unless Bob accepts MPL-2.0 for gotatun's maintenance;
that licence choice should be made before the netstack work starts,
since the pump code differs slightly between them.
