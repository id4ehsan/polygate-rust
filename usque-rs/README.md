# usque-rs — feasible subset, not a full reimplementation

Rust replacement for the part of the `usque` (Cloudflare WARP / MASQUE)
sidecar interface that Polygate actually uses. Feasibility analysis:
[`../research/usque.md`](../research/usque.md).

## Implemented (real, offline-tested)

- **Identity/config** (`config`): usque JSON format, unknown-field
  preservation, Polygate's validity rule, `endpoint_h2_v4` rewrite,
  0600 write, endpoint candidate ordering.
- **Settings** (`settings`): `WarpSettings` normalisation + strict patch
  validation with Polygate's messages/clamps.
- **Discovery** (`discovery`): configured path → `POLYGATE_WARP_HELPER` →
  bundled locations → `which usque`; execute-bit check and the
  present-but-not-executable message.
- **Policy** (`policy`): handshake-split order, `USQUE_FRAGMENT` parsing,
  free-port scan, restart backoff, failure/cooldown thresholds,
  registration pacing (12 s spacing, 15 min rate-limit backoff).
- **SOCKS5 front-end** (`socks`): loopback, no-auth CONNECT with
  IPv4/IPv6/domain targets, delegating to a `Dialer`; liveness probe.
  This is the only SOCKS mode Polygate's client uses.
- **Registration, offline half** (`register`): P-256 device-key
  generation in usque's encodings, register/enrol request construction,
  response → identity mapping. No network calls.
- **Capsule codec** (`capsule`): QUIC varints, RFC 9297 capsules,
  RFC 9484 CONNECT-IP datagram/address/route entries.
- **Transport boundary** (`transport`): exact helper argv/env
  reproduction for migration, plus the `MasqueTransport` seam.
- **Text** (`text`): helper-output classification and
  `cdn-cgi/trace` parsing with Polygate's strings.

## Explicitly NOT implemented (gaps)

- **The MASQUE transport**: CONNECT-IP over HTTP/2 in Cloudflare's
  dialect (extended CONNECT, mTLS with a self-signed certificate from
  the device key, endpoint public-key pinning, capsule datagrams,
  keepalive/reconnect). `UnsupportedTransport` / `UnsupportedDialer`
  return explicit `Error::UnsupportedTransport`; the SOCKS front-end
  fails CONNECT with reply `0x01` and never dials directly.
- **Userspace TCP/IP stack** turning tunnel IP packets into SOCKS
  streams (usque uses gVisor netstack; the Rust candidate is smoltcp,
  not in the local cargo cache at time of writing).
- SOCKS5 UDP ASSOCIATE and username/password auth (Polygate never
  requests them from the WARP helper).
- Live registration HTTP calls, HTTP/3 mode, native TUN, HTTP proxy,
  L4 modes, port forwarding, ZeroTrust — none used by Polygate.

Do not ship this as a WARP replacement until the transport + stack land
and pass a live test (registration, tunnel up, trace `warp=on`,
reconnect, split-handshake path). Until then the Go helper remains the
data plane; this crate is the interface/supervision layer around it.

## Tests

Offline only (loopback echo for the SOCKS relay test). No Cloudflare
calls.

```sh
TMPDIR=$HOME/.tmp CARGO_BUILD_BUILD_DIR=$HOME/workspace/.cache/cargo-build/usque-rs \
  cargo test --offline
cargo clippy --offline --all-targets
```

Dependencies are pinned to versions present in the local cargo cache
(base64 0.22.1, p256 0.13.2, rand 0.8.8, serde_json 1.0.157).
