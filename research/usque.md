# usque (Cloudflare WARP / MASQUE) — Rust port feasibility

Checked 2026-12-12. Sources: Polygate reference copy (`original/`, v0.7.2,
read-only), upstream usque README at the pinned commit, docs.rs/crates.io
pages, Cloudflare's Application Terms. Anything not verified from a
primary source is marked **UNVERIFIED**.

## Verdict

**Partial: feasible subset implemented; full replacement is feasible in
principle but is a multi-week protocol project, not a port.** Everything
around the tunnel (identity/config, discovery, settings, supervision
policy, SOCKS5 front-end, registration request/response handling,
capsule codec) is implemented in `rust/usque-rs/` with offline tests.
The data plane — CONNECT-IP over HTTP/2 in Cloudflare's dialect plus a
userspace TCP/IP stack — is **not** implemented and returns explicit
`UnsupportedTransport` errors. No existing Rust crate implements
Cloudflare's WARP dialect; generic MASQUE crates exist but are new,
mostly HTTP/3-oriented, and none was verified against Cloudflare.
Shipping the subset as a WARP replacement today would break WARP; the
Go helper must remain the data plane until the transport lands and
passes a live test.

## 1. How Polygate uses usque today (every call site)

All logic is in `original/backend/warp.ts` (491 lines); consumers are
`backend/admin.ts` (HTTP API), `backend/transport.ts` (route selection),
`backend/checklist.ts`, `backend/main.ts` (start/stop), `src/panels.tsx`
(UI). Packaging: `package.json` (Windows), `scripts/build-linux.sh`,
`Dockerfile`, `install.sh` (chmod), `scripts/build-warp-helper.sh`
(rebuild recipe).

### Binary obtained / patched

- Locally patched **usque v4.2.1** (commit
  `6aa03fc97d12848dce34eedbd187fb1077b5d1ea`), MIT, shipped as three
  prebuilt binaries in `resources/warp/` (`usque-windows-amd64.exe`,
  `usque-linux-amd64`, `usque-linux-arm64`) + `LICENSE`, `README.md`,
  `usque.patch`, `sha256.txt`. No macOS/arm64-Windows build.
- Patch (`resources/warp/usque.patch`, 3 changes): registration host
  `api.cloudflareclient.com` → `api.devices.cloudflare.com`;
  `USQUE_FRAGMENT` ClientHello fragmentation (first 2 KiB in 64-byte
  segments, 2 ms apart); HTTP/2 `ReadIdleTimeout` 10 s / `PingTimeout`
  5 s. A stock usque is **not** equivalent.
- Rebuild recipe pins Go 1.27.2, offline module cache, compare-before-
  write; patch-to-binary equivalence is explicitly **not** proven
  (`THIRD_PARTY_NOTICES.md`).

### Discovery

Order: settings `helperPath` → `POLYGATE_WARP_HELPER` env →
`<appDir>/warp/<name>` → `<stateDir>/bin/<name>` →
`<appDir>/resources/warp/<name>` → exe dir → `which usque`.
`appDir` = `POLYGATE_APP_DIR` or cwd. Candidate must be a regular file
with the execute bit (Unix); present-but-not-executable gets a
`chmod +x` message distinct from missing. Changing `helperPath` via the
API is restricted to the Windows app / admin token (`checkHelperPath`).

### Spawned processes (only two shapes)

1. Registration (one-shot, 90 s timeout, 1 MiB output cap):
   `usque -c <identity> register --accept-tos`
2. Tunnel (long-running, pool of 1–4, default 2):
   `usque -c <identity> socks --http2 -b 127.0.0.1 -p <port> -d 8.8.8.8
   -d 9.9.9.9 --keepalive-period 10s --always-reconnect`
   stdin ignored, stdout/stderr captured (last 1600 chars), env =
   parent env with `USQUE_FRAGMENT` removed or set to the split spec.

That is the entire CLI surface Polygate uses: `register` + `socks
--http2`. No HTTP/3/QUIC, no TUN, no HTTP proxy, no L4 modes, no port
forwarding, no ZeroTrust, no auth on the SOCKS listener, no UDP.

### Config / identity files

`<stateDir>/warp/identity-<n>.json` (n = 1..pool), mode 0600. Polygate
reads only `private_key`, `access_token`, `endpoint_pub_key` (all must
be non-empty for validity) and rewrites `endpoint_h2_v4` before each
start attempt. Full usque config fields (upstream README at pinned
commit): `private_key` (base64 ECDSA P-256 ASN.1 DER, confidential),
`endpoint_v4/v6`, `endpoint_h2_v4` (default `162.159.198.2`),
`endpoint_h2_v6`, `endpoint_pub_key` (PEM P-256, pinned),
`license` (confidential), `id`, `access_token` (confidential),
`ipv4`/`ipv6` (assigned tunnel addresses).

### Ports / protocols exposed

Loopback SOCKS5 only, from `settings.warpProxyPort` (default 40000)
upward; each tunnel scans up to 300 ports for a free one and never
takes over another program's listener. Polygate's client
(`backend/socks-bridge.ts`) uses no-auth CONNECT with domain targets
(remote DNS) or IP targets, then bridges to a local HTTP proxy for
Bun's fetch. Readiness is **not** port-open (usque listens before the
MASQUE handshake): a real request to
`POLYGATE_WARP_TRACE_URL` (default `https://1.1.1.1/cdn-cgi/trace`)
through the tunnel must return an IP, and connect fails if
`warp=off`. The managed route `warp` (`socks5://127.0.0.1:<basePort>`)
is a label; the live tunnel is chosen per request (round-robin,
cooldown after 3 failures/30 s, pins, spent-egress marking).

### Registration / enrolment flow (Polygate side)

Per identity: if missing/invalid, register — paced ≥12 s apart, 15 min
backoff on rate limiting (output matching `429|1015|rate limit|too
many`), identity file deleted first, chmod 0600 after, validity
re-checked. Rotation (`warpRotate`, optional timer) stops all tunnels
and re-registers fresh identities. Upstream flow inside the helper:
device registration against the API (`v0a4471`, headers
`User-Agent: WARP for Android`, `CF-Client-Version: a-6.35-4471` —
constants seen in the patch context and forks; **UNVERIFIED** against
the pinned source in this pass), then MASQUE key enrolment
(`key_type: secp256r1`, `tunnel_type: masque`; Cloudflare's own API
docs confirm those enum values:
https://developers.cloudflare.com/api/resources/zero_trust/subresources/devices/subresources/registrations).
`--accept-tos` means the user accepts Cloudflare's terms via Polygate's
UI action; a native implementation must keep that explicit.

### Health checks / supervision

- Start: SOCKS greeting probe (≤60 × 250 ms), then trace-through-tunnel
  ≤15 s; `Failed to connect tunnel` in helper output aborts early.
  Attempts iterate split order (plain → split, remembering what worked;
  `split` setting auto/off/on; spec from `POLYGATE_WARP_FRAGMENT`,
  default `64:2:2048`) × endpoint candidates (user endpoint, then
  `162.159.198.183`, `162.159.198.2`).
- Monitor every 20 s: SOCKS greeting per tunnel + one real trace probe
  round-robin; 3 probe failures → kill process → exit handler restarts
  with backoff (5 s if stable ≥60 s, else doubling 5→60 s; give up
  after 6 failed restarts). Epoch/lifecycle cancellation on
  disconnect/rotate/settings-disable.
- API: `GET /admin/warp/status`, `POST /admin/warp/{connect,
  disconnect,install,rotate,settings}`. Settings: `engine`
  embedded/disabled, `autoStart`, `pool` 1–4, `rotateMinutes`,
  `helperPath` ≤500 chars, `endpoint` (IPv4 only), `split`, SOCKS port
  1024–65535 (refused while tunnels run on other ports).
- Env vars: `POLYGATE_WARP_HELPER`, `POLYGATE_WARP_FRAGMENT`,
  `POLYGATE_WARP_TRACE_URL`, plus `POLYGATE_APP_DIR`. `USQUE_FRAGMENT`
  is set on the helper only.

## 2. The subset Polygate actually needs

| Piece | Needed | Implemented in usque-rs |
|---|---|---|
| Identity parse/write/validate, endpoint rewrite | yes | ✅ `config` |
| Settings normalise/validate | yes | ✅ `settings` |
| Helper discovery + messages | yes (until native) | ✅ `discovery` |
| Split policy, fragment spec, free port, restart/health/registration pacing | yes | ✅ `policy` |
| SOCKS5 no-auth CONNECT front-end (v4/v6/domain) | yes | ✅ `socks` (dialer seam) |
| SOCKS greeting probe, trace parsing, output classification | yes | ✅ `socks`, `text` |
| P-256 keygen, register/enrol request build, response mapping | yes | ✅ `register` (offline; no HTTP call) |
| Capsule/varint codec (RFC 9297/9484) | for transport | ✅ `capsule` |
| Exact helper argv/env (migration supervision) | transitional | ✅ `transport` |
| **CONNECT-IP/HTTP2 Cloudflare dialect transport** | **yes — the tunnel** | ❌ explicit `UnsupportedTransport` |
| **Userspace TCP/IP stack (IP packets → SOCKS streams) + DNS via 8.8.8.8/9.9.9.9** | **yes** | ❌ |
| mTLS client cert from device key, endpoint pubkey pinning, ClientHello fragmentation, H2 keepalive | yes (inside transport) | ❌ |
| SOCKS UDP ASSOCIATE, SOCKS auth | no | ❌ (rejected explicitly) |
| HTTP/3, TUN, HTTP proxy, L4, portfw, ZeroTrust | no | ❌ |

## 3. Rust ecosystem for the missing data plane

Generic MASQUE exists in Rust now, but it is young and HTTP/3-first;
Polygate needs HTTP/2 (TCP) specifically — that is the whole point of
the `--http2` mode on UDP-blocked networks.

- **rama-masque** (rama 0.5.0, 2026-11-24): CONNECT-UDP + CONNECT-IP
  over HTTP/1.1/2/3, client connector + packet session API
  (https://ramaproxy.org/docs/rama/proxy/masque/index.html,
  https://ramaproxy.org/docs/rama/proxy/masque/connect_ip/index.html).
  Most complete candidate; still no Cloudflare dialect, no WARP
  registration, no netstack, and adopting rama is a large dependency.
  Licence **UNVERIFIED** in this pass.
- **h3wire-masque**: CONNECT-UDP + CONNECT-IP over HTTP/3 only
  (https://docs.rs/h3wire-masque/latest/h3wire_masque/); sibling crates
  MIT OR Apache-2.0, API explicitly unstable pre-1.0
  (https://crates.io/crates/h3wire-async). Wrong transport for Polygate.
- **quon-masque / hopf-masque / skimasque-core**: sans-IO or server-
  leaning CONNECT-IP/UDP codecs (https://docs.rs/quon-masque/latest/quon_masque/,
  https://docs.rs/hopf-masque/latest/hopf_masque/,
  https://docs.rs/skimasque-core/latest/skimasque_core/). Useful as
  references; maturity **UNVERIFIED**.
- **h2 + rustls + tokio** (all in local cargo cache: h2 0.4.17,
  rustls 0.23.x, tokio 1.54): the hand-rolled path. `h2` supports
  extended CONNECT via `h2::ext::Protocol` (`:protocol` pseudo-header).
  rustls supports client certs and custom server verification (needed
  for endpoint public-key pinning — the endpoint cert is self-signed;
  verification is by pinned SPKI, not WebPKI). ClientHello
  fragmentation needs wrapping the TCP stream under rustls, like the
  Go patch — doable, but TLS fingerprint will differ from Go's.
- **smoltcp 0.14.0** (0BSD, https://docs.rs/crate/smoltcp/latest/source/Cargo.toml):
  the userspace TCP/IP stack candidate (usque uses gVisor netstack).
  **Not in the local cargo cache**; needs network fetch + pinning.
  smoltcp is a bare-metal stack: many sockets, timers, DNS client,
  and TCP performance tuning are on us. Existing netstack wrappers
  (e.g. watfaq-netstack in clash-rs) are TUN-oriented, not
  SOCKS-dialer-oriented (**UNVERIFIED** fit).
- **p256 0.13.2** (cached): device keys — used by usque-rs already.
  Self-signed client-cert generation needs an X.509 builder (rcgen —
  not in cache; or hand-rolled DER, since the cert is reportedly
  24 h, self-signed, and only the public key is checked —
  **UNVERIFIED** against pinned source).
- **WARP registration in Rust**: no crate found. The API is
  undocumented, versioned by client-version constants, and
  fingerprint-sensitive (third-party clients report 429s when the
  request doesn't look like the Android app, and constants changed
  twice in 2026 — https://pkg.go.dev/github.com/mistgate/mistgate@v0.1.89/internal/node/warp/cfapi).
  usque-rs builds the requests; sending them reliably is its own risk.
- Prior art that a Rust WARP MASQUE client is possible: usque-app
  claims a Rust MASQUE engine (https://github.com/georgexie2333/usque-app/blob/HEAD/README.md);
  licence/reusability **UNVERIFIED**, not evaluated as a dependency.

Cloudflare dialect specifics that generic crates won't give us
(evidence: upstream README "Cloudflare's implementation isn't exactly
RFC 9484 compliant", hence the connect-ip-go fork,
https://github.com/Diniboy1123/usque/tree/6aa03fc97d12848dce34eedbd187fb1077b5d1ea):
extended-CONNECT `:protocol` token reportedly `cf-connect-ip` rather
than RFC `connect-ip` (**UNVERIFIED** live), CONNECT URI
`https://cloudflareaccess.com` (fork constants, **UNVERIFIED**),
SNI `consumer-masque.cloudflareclient.com` (in patch), mTLS with
self-signed cert from the enrolled P-256 key, server pinned by
`endpoint_pub_key`, tunnel addresses from registration (not
ADDRESS_ASSIGN), DNS handled client-side.

## 4. Licences / terms

- usque upstream: **MIT** (© 2025 Diniboy1123; `resources/warp/LICENSE`).
  Reimplementing from its documented behaviour is licence-clean;
  copying Go code would need the MIT notice. usque-rs is original code
  written from Polygate's usage + public docs.
- Cloudflare: consumer WARP is governed by the Application Terms of
  Service (https://www.cloudflare.com/application/terms/, updated
  2024-10-18): a personal, revocable licence to use *the Application*;
  §3 notes it operates like a VPN but isn't for hiding identity.
  The terms do not document third-party clients; usque itself is
  unofficial and warns it is detectable and must not be used for abuse
  (upstream README disclaimer). **No documented permission or
  prohibition for third-party MASQUE clients was found** — this is a
  legal/product risk Bob already carries by shipping usque; a Rust
  reimplementation doesn't change it, but `--accept-tos` acceptance
  must remain a user action. Not legal advice.
- Candidate crates: smoltcp 0BSD; h3wire family MIT OR Apache-2.0;
  rama-masque, quon-masque, hopf-masque licences **UNVERIFIED**.

## 5. Effort estimate for the remainder

Rough, single experienced Rust dev, assuming live testing against
Cloudflare is permitted (it was forbidden here, so nothing below is
validated):

| Work | Estimate |
|---|---|
| HTTP/2 CONNECT-IP client (h2+rustls, mTLS cert gen, SPKI pinning, capsule datagrams, keepalive/reconnect, fragmentation wrapper) | 2–4 weeks incl. dialect debugging |
| smoltcp netstack integration (TCP dialer for SOCKS, UDP DNS to 8.8.8.8/9.9.9.9, timers, backpressure, many-socket behaviour) | 2–3 weeks |
| Live registration client (fingerprint/429 behaviour, enrol, error mapping) | 0.5–1.5 weeks + ongoing breakage risk |
| Supervisor integration into backend core, pool/rotation/health parity | 0.5–1 week |
| Live qualification (networks that reset ClientHello, idle/NAT, Windows+Linux, soak) | 1–2 weeks elapsed |
| **Total** | **~6–11 weeks**, high variance on dialect/fingerprint unknowns |

Alternative: adopt rama-masque for the CONNECT-IP layer — could cut
the first row, at the cost of a large new dependency whose HTTP/2
CONNECT-IP client path is unproven against Cloudflare (**UNVERIFIED**);
spike it for 2–3 days before committing either way.

## 6. Fidelity risks

1. **Dialect drift**: Cloudflare can change the MASQUE dialect,
   registration constants, or fingerprint checks at any time; every
   third-party client breaks together. The Go helper has the same
   exposure, but upstream usque absorbs fixes; a Rust fork absorbs
   them ourselves.
2. **TLS fingerprint**: rustls ClientHello ≠ Go's. Registration and
   MASQUE endpoints may treat it differently (429 / reset). The split
   handshake only helps where SNI-based DPI is the blocker.
3. **Netstack behaviour**: gVisor vs smoltcp differ in TCP options,
   retransmission, MTU/fragmentation, IPv6 handling. Polygate traffic
   is HTTPS to model APIs, which is forgiving, but long-lived SSE
   streams through the tunnel are the stress case.
4. **DNS**: domain targets must resolve inside the tunnel via the
   configured resolvers; a leak or a local-resolver fallback would be
   a silent fidelity/security regression. usque-rs's SOCKS layer
   passes domains through untouched; the future dialer must too.
5. **Readiness semantics**: port-open ≠ tunnel-up. Any native
   implementation must keep the trace-through-tunnel gate and
   `warp=off` rejection, or routing will send traffic into a dead
   tunnel.
6. **Identity compatibility**: existing `identity-*.json` files must
   keep working (usque-rs preserves unknown fields; private key is
   standard SEC1 DER). Rotating identities to migrate would burn
   registration rate-limit budget.
7. **Performance**: HTTP/2-over-TCP head-of-line blocking is inherent
   to Polygate's chosen mode (already true today); smoltcp tuning
   decides whether we match the Go helper's throughput.

## 7. What was implemented here

`rust/usque-rs/` (~2,260 lines incl. tests): config, settings,
discovery, policy, socks, register, capsule, transport, text modules
as tabled in §2. Dependencies pinned to local-cache versions
(base64 0.22.1, p256 0.13.2, rand 0.8.8, serde_json 1.0.157); builds
offline. **Tests: 31/31 pass, clippy clean, fmt clean** (offline;
loopback echo only, no Cloudflare calls). Transport entry points
return explicit `UnsupportedTransport`; SOCKS CONNECT fails closed
(reply 0x01), never a direct dial.

## 8. Unverified claims (explicit)

- Registration header/body exact values and the register-then-enrol
  sequence in pinned usque v4.2.1 (inferred from patch constants,
  forks, and Cloudflare API docs; upstream source not read here).
- `:protocol` token `cf-connect-ip`, CONNECT URI, client-cert
  properties (24 h self-signed, public-key-only check).
- rama-masque / quon-masque / hopf-masque licences and HTTP/2
  CONNECT-IP client maturity; smoltcp wrapper fit for SOCKS dialling.
- Whether crates.io network fetch works in this environment for
  smoltcp/rcgen (API returned 403 to a bare curl; cargo fetch not
  attempted — subset needed only cached crates).
- Cloudflare ToS position on third-party clients (no documented
  permission/prohibition found; not legal advice).
