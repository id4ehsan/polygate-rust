# wireproxy-rs

Rust replacement for the **wireproxy** sidecar as Polygate uses it for
the Surfshark route (one WireGuard peer per location, SOCKS5 on
loopback). Feasibility, call-site trace, licences and risks:
`../research/wireproxy.md`.

## Implemented

- `config` — `polygate_config()` emits the config text byte-exactly as
  `backend/surfshark.ts` `configText()` does (Address /32, DNS
  162.252.172.57, MTU 1280, Endpoint host:51820, AllowedIPs 0.0.0.0/0,
  PersistentKeepalive 25, `[Socks5]` loopback bind); strict
  `Config::parse` + round-trip. `[http]` and `PresharedKey` parse/generate
  for completeness — Polygate never emits them, and there is **no HTTP
  proxy front-end** (Polygate does not use one).
- `keys` — WireGuard key validation (original regex semantics), X25519
  public-key derivation via x25519-dalek, key-pair check and output
  redaction, all with the original's user-facing wording.
- `socks5` — unauthenticated SOCKS5 CONNECT front-end (domain / IPv4 /
  IPv6 targets, reply-code mapping, bidirectional relay) over a `Dialer`
  trait. This is exactly the surface `backend/socks-bridge.ts` speaks.
  No UDP ASSOCIATE / BIND / username-password (unused by Polygate).
  `DirectDialer` is **test-only**: it resolves domains with the system
  resolver, which would leak DNS outside the tunnel.
- `transport` — `BoringTunTransport` over boringtun 0.7.1 (BSD-3-Clause,
  pinned; gotatun/MPL-2.0 **not** adopted — that licence call is Bob's):
  handshake initiation, encapsulate (MTU-enforced), decapsulate with
  queue drain, keepalive/rekey timers, stats. Proven offline by a
  two-peer loopback handshake + inner-packet round-trip test.
- `netstack` — the userspace netstack dialer (the piece wireproxy gets
  from wireguard-go's gVisor stack), smoltcp 0.13.1 (0BSD, pinned,
  minimal features: `medium-ip`, `proto-ipv4`, `socket-tcp/udp/dns`):
  - One poll thread owns the boringtun transport, a smoltcp `Interface`
    on an IP-medium device over the packet pump, the socket set (TCP +
    one DNS client), and the outer UDP socket. It initiates the
    handshake on start, drives `update_timers` every second
    (keepalive/rekey), roams the endpoint on authenticated datagrams
    from a new source, and sleeps on the datagram receive until the
    next smoltcp/deadline timer (stream writes wake it via a loopback
    wakeup datagram).
  - `NetstackDialer::start(config, index)` resolves the endpoint
    hostname with the system resolver (outside the tunnel, as wireproxy
    does), binds UDP and starts the handshake;
    `wait_handshake(timeout)` / `stats()` are the in-process equivalent
    of watching wireproxy stdout for "Received handshake response"
    (stats also surface the last outer-send error, e.g. UDP blocked).
    Renew/reconnect = drop + start again (re-resolves, may land on a
    different server), mirroring the original's respawn lifecycle.
    `start_with_endpoint` / `start_with_transport` take a pre-resolved
    endpoint / caller-supplied datagram carrier (tests use an
    in-process channel pair — this sandbox blocks even loopback UDP
    sends with EPERM, so the UDP carrier itself is only bind/poke
    tested here and round-trip tested where the OS permits).
  - `dial()` implements the SOCKS5 `Dialer` trait: TCP connect through
    the tunnel, domain targets resolved by smoltcp's DNS client
    **inside** the tunnel to the config DNS server (162.252.172.57),
    multiple A records tried in order, dial deadline 15 s by default
    (matching `socks-bridge.ts`), DNS deadline 10 s, refused → SOCKS
    REP 0x05, timeout/unreachable → 0x04. Streams are blocking
    `Read`/`Write` with backpressure both ways and half-close (FIN
    after queued bytes, read side stays open); dropping the last
    handle aborts the socket.
  - **Fail closed, never direct-dial**: IPv6 targets (inner tunnel is
    IPv4-only), domain targets with no config DNS, targets outside
    `AllowedIPs`, and a dead tunnel all error. There is no path from
    `dial` to a system TCP connect or system DNS lookup for the target.
- `discovery` — bundled-binary names, search order including
  `POLYGATE_SURFSHARK_DIR`, runnable check, missing-binary messages, for
  the fallback path that keeps shipping the Go sidecar until cutover.

Offline netstack tests (in-process WireGuard peer with its own smoltcp
interface at 10.14.0.1, TCP echo + DNS responder, generated test keys):
128 KiB echo through the two-peer tunnel with half-close EOF, 8
concurrent connections, SOCKS5 CONNECT by domain with the query proven
to reach the in-tunnel DNS responder, SOCKS5 refused → REP 0x05,
failure-closed (IPv6 / no-DNS domain / loopback direct-dial trap /
dead endpoint / DNS timeout / outside AllowedIPs), endpoint-resolution
start, UDP carrier round-trip-or-EPERM.

## Gaps (explicit, not silent)

- **Not live-tested against Surfshark** (no account key available, and
  this sandbox blocks UDP egress): handshake interop is
  boringtun↔boringtun, TCP/DNS are smoltcp↔smoltcp over an in-process
  carrier. A live test with a real key — handshake, exit-IP/trace
  check, rekey at ~2 min, keepalive, network drop/return, throughput
  under loss (smoltcp vs gVisor congestion behaviour) — is still the
  mandatory gate before cutover. Do not cut over on these tests alone.
- IPv4 inner tunnel only (matches Polygate's config); IPv6 SOCKS
  targets fail closed with `Unsupported`. No ICMP, no UDP relay
  (SOCKS5 UDP unused by Polygate, TODO in wireproxy upstream), no
  HTTP proxy front-end.
- Per-location lifecycle (45 s/+30 s deadlines, backoff, renew rate
  limits, exit-IP learning) stays gateway logic, as today; this crate
  provides the dialer + handshake/stats signals it needs. Gateway
  wiring is not part of this crate.
- Linux-tested only in this run; Windows/macOS unverified (the code is
  portable std + smoltcp/boringtun, no OS-specific calls).
- boringtun maintenance cadence remains unverified (research doc §5);
  versions are pinned exactly in `Cargo.toml`/`Cargo.lock`.

## Verify

```sh
export PATH="$HOME/.cargo/bin:$PATH" TMPDIR="$HOME/.tmp"
export CARGO_BUILD_BUILD_DIR="$HOME/workspace/.cache/cargo-build/wireproxy-netstack"
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Results 2026-12-12: `cargo test` 28 passed (24 unit + 4 integration),
0 failed, stable over 5 repeat runs; `cargo clippy --all-targets --
-D warnings` clean; `cargo fmt` applied. Dependencies were already in
the local cargo cache (smoltcp 0.13.1, boringtun 0.7.1); no network
fetch was needed.
