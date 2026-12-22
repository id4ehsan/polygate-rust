# HTTPS / ACME in Rust for the Polygate local gateway

Checked 2026-12-12 (docs.rs and letsencrypt.org pages crawled 2026-12-11 23:16–23:17 UTC).
Primary sources only: docs.rs crate pages/source, the crates' own repositories
(via docs.rs source views), letsencrypt.org docs, and the Polygate reference
copy (`~/workspace/polygate-port/original/`, v0.7.2). Every claim cites its
source; anything not verified from a primary source is marked **UNVERIFIED**.

## 1. What Polygate does today (`original/backend/https.ts`)

Hand-rolled ACME client — no ACME library at all. The whole protocol is
implemented in `https.ts` (~600 lines) on top of Node/Bun crypto:

- **Directory**: Let's Encrypt production
  `https://acme-v02.api.letsencrypt.org/directory`, staging
  `https://acme-staging-v02.api.letsencrypt.org/directory`
  (overridable via `POLYGATE_ACME_DIRECTORY`).
- **Account**: P-256 ECDSA key, JWS `ES256`, JWK thumbprint; account key +
  `kid` persisted in `<stateDir>/tls/acme-account.json` (mode `0600`);
  `badNonce` retried once; POST-as-GET for polls.
- **Identifiers**: one identifier per order — `dns` (domain) or `ip`
  (public IPv4). IP orders request `profile: 'shortlived'`.
- **Challenge**: **HTTP-01 only**. The code picks the `http-01` challenge
  from the authorization and throws if the CA offers none
  (`'The certificate authority offered no http-01 challenge'`).
  Challenge answers live in an in-memory `token → keyAuthorization` map,
  served by a dedicated challenge server on `httpPort` (default 80,
  `0.0.0.0`) that also does the HTTP→HTTPS 301 redirect — with a host
  allow-list so a forged `Host` header cannot turn it into an open
  redirect (only the configured domain/IP is redirected to).
- **CSR**: hand-built DER PKCS#10 (`buildCsr`), with a SAN extension
  (`dNSName` or `iPAddress`); P-256 cert key; the cert/key pair is
  validated (`checkPrivateKey`, validity window) before install, written
  atomically via a `-pair-before.json` journal so a crash mid-replace
  keeps the previous pair, key file `0600`, cert `0644`, dir `0700`.
- **Modes**: `off` / `domain` / `ip` / `custom` (user-pasted PEM).
  `httpsRuntime()` returns TLS only if the pair parses and matches;
  **an expired cert is kept on TLS while renewal recovers — a configured
  secure panel is never downgraded to public plaintext**
  (`applyListener`: configured HTTPS without usable files rebinds to
  loopback-only HTTP). `localTarget()` tells the desktop shell whether
  the gateway is HTTPS (public port) or loopback HTTP.
- **Pre-flight checks**: domain mode resolves the domain's A record
  (`dns.resolve4`) and warns if it does not point at this machine's
  detected public IP (detected via `1.1.1.1/cdn-cgi/trace`, `api.ipify.org`,
  `ifconfig.me/ip`, 10-min cache); IP mode rejects private/reserved IPv4
  (`privateV4`); ports must be 1–65535; binding port 80 failing produces
  "Free it, or run the service with permission to bind low ports".
- **Renewal**: timer every 6 h + a check 30 s after start; renew when
  `expires - now < max(1 day, lifetime / 3)`; single-flight guard
  (`job.running` / `applying`, 409 on concurrent apply); renewal failure
  notifies but keeps serving the old cert.
- **Listener**: `startHttps(rebindFn, plainListener)` — the gateway
  rebinds between loopback HTTP (port 4317) and public HTTPS
  (port 443 / configured port, `0.0.0.0`) via a `rebind({port, host, tls})`
  callback owned by `backend/main.ts`/`serve.ts`.

### 1.1 Correction: Caddy / DuckDNS / Cloudflare

The task brief says to check `https.ts` for "Caddy/DuckDNS/Cloudflare".
The code does **none** of those for HTTPS:

- **No Caddy in the gateway.** Caddy appears only as an *external*
  reverse-proxy option: `install.sh` writes a ready-made Caddy (and
  nginx) snippet to `/etc/polygate/proxy-example.conf` for `proxy` mode,
  where the user runs their own web server in front of Polygate listening
  on 127.0.0.1 (`original/install.sh`, `proxy` mode; `docker-compose.https.yml`
  only publishes ports 80/443 for the built-in mode). The gateway itself
  never shells out to Caddy and never speaks its API.
- **No DuckDNS anywhere.** A repo-wide grep finds `duckdns` only in
  `original/README.md:77` ("HTTPS automation (Caddy/DuckDNS/Cloudflare)").
  There is no DuckDNS API call, token, or domain handling in `https.ts`,
  `install.sh`, or anywhere else. The README line is aspirational/stale
  relative to the code.
- **No Cloudflare DNS-01.** Cloudflare appears in the codebase for the
  WARP helper, the mail Worker, and relay deployment — never for DNS
  records or ACME DNS-01. No DNS-01 challenge is implemented at all.

Consequence: **the Rust port does not need Caddy, DuckDNS, or Cloudflare
DNS-01 to reach parity.** DNS-01 would only be needed for a *new*
feature (wildcard certs, or issuing when port 80 is blocked). See §5.

## 2. Let's Encrypt constraints that shape the choice

From https://letsencrypt.org/docs/challenge-types/ and
https://letsencrypt.org/docs/profiles/ (both read 2026-12-12):

- **HTTP-01**: only on **port 80** (the ACME standard forbids arbitrary
  ports); can validate **domain names and IP addresses**; cannot issue
  wildcards; follows redirects (≤10, only to ports 80/443).
- **DNS-01**: TXT record at `_acme-challenge.<domain>`; the only way to
  issue **wildcards**; **cannot validate IP addresses**; needs a DNS
  provider API for automation, and Let's Encrypt warns that full DNS API
  credentials on the web server raise the blast radius if hacked
  (use narrowly scoped credentials).
- **TLS-ALPN-01** (RFC 8737): TLS on **port 443**, custom ALPN; can
  validate **domain names and IP addresses**; cannot issue wildcards;
  "ACME client support is limited".
- **Profiles** (the `profile` field on a new order):
  `classic` = 90-day cert, DNS identifiers only, max 100 names,
  auth reuse 30 days; `tlsserver` = 45-day, DNS only, max 25 names,
  auth reuse 7 h; **`shortlived` = 160-hour (~6.6-day) cert,
  identifiers DNS *and* IP, max 25 names, auth reuse 7 h, order
  lifetime 8 h**. Let's Encrypt: "We recommend this profile for those
  who fully trust their automation to renew their certificates on time.
  This profile is not for everyone." IP certificates **must** use
  `shortlived` — that is why today's code passes `profile: 'shortlived'`
  for IP orders. (The profiles page says the directory object is the
  canonical list of available profiles.)
- Short-lived consequence: with 160 h validity and the existing
  "renew when < lifetime/3 remains" rule, an IP cert renews roughly
  every ~4 days and re-validates nearly every time (7 h auth reuse) —
  the port-80 challenge path must be *permanently* healthy, not just
  healthy on issuance day. A renewal outage leaves days, not weeks,
  of margin.

## 3. Crate comparison (primary sources)

### 3.1 `instant-acme` — **recommended**

- **Version**: **0.8.6** (latest on docs.rs, checked 2026-12-12).
  Source: https://docs.rs/crate/instant-acme/latest —
  "Async pure-Rust ACME (RFC 8555) client", Apache-2.0, "used in
  production at Instant Domain Search", Tokio + rustls, MSRV 1.70.
- **What it does**: speaks RFC 8555 to the CA and nothing else. It
  returns challenge data and leaves challenge-serving entirely to the
  caller — exactly Polygate's shape (own port-80 axum listener serving
  `token → keyAuthorization` from a shared map).
- **Challenge types**: `ChallengeType::{Http01, Dns01, TlsAlpn01,
  DeviceAttest01}`; `Identifier::{Dns, Ip}` (source: docs.rs
  `instant_acme` enum pages, and the crate source via
  `https://raw.githubusercontent.com/djc/instant-acme/main/src/types.rs`
  fetched 2026-12-12). So HTTP-01 for domain **and** IP, DNS-01
  available later without changing crates, TLS-ALPN-01 available.
- **Profiles + ARI — the decisive features**: `NewOrder` has
  `.profile("shortlived")` and `.replaces(CertificateIdentifier)` (ARI,
  RFC 9773), and the directory exposes advertised `profiles`
  (source: crate source `src/types.rs` lines ~480–590, ~706–722 —
  `pub profile: Option<String>`, `pub replaces`, `RenewalInfo`,
  `SuggestedWindow`). The docs.rs front page lists "ACME renewal
  information (ARI)" and "Profiles" as supported extensions. No other
  candidate below offers both. ARI lets renewal follow the CA's
  suggested window instead of a fixed fraction — a genuine improvement
  over today's `lifetime / 3` rule (keep the old rule as a fallback
  if ARI is unavailable for a cert).
- **CSR**: `Order::finalize()` takes an rcgen-generated keypair/CSR —
  the hand-rolled DER builder (`buildCsr`) is deleted, not ported.
  (rcgen 0.13 is a dependency of this crate's `rcgen` feature;
  source: docs.rs 0.7.2 `Cargo.toml.orig` and the 0.8.x feature list.)
- **Account**: P-256 ECDSA account keys only ("Only supports P-256
  ECDSA account keys for now", docs.rs) — identical to today's code,
  so the existing `acme-account.json` key format (PKCS#8 PEM) can be
  re-used; credentials serialize/deserialize for storage.
  External account binding, key rollover, contact updates, revocation
  are supported.
- **Crypto backend**: features `hyper-rustls` (default) +
  `aws-lc-rs` (default) or `ring`; if both are enabled `aws-lc-rs`
  wins. Pick **one** and align it with the rest of the gateway's
  rustls provider, or the binary carries two crypto providers.
  Optional `x509-parser` + `time` features enable ARI
  `CertificateIdentifier` extraction / `RenewalInfo` fetching.
- **Caveats**: 0.x versioning (API churn is possible — pin an exact
  version and expect a migration on 1.0); device-attestation support
  is experimental (irrelevant here); account keys are P-256-only
  (fine — matches today).

### 3.2 `rustls-acme` — the all-in-one alternative (not recommended for Polygate)

- **Version**: **0.15.4** (2026-08-11; source:
  https://docs.rs/crate/rustls-acme/latest — versions list).
  Apache-2.0/MIT. "Easy-to-use, async compatible ACME client library
  for rustls" (source: https://docs.rs/rustls-acme/latest/rustls_acme/).
- **Shape**: it **owns the TLS accept loop**. High-level API is a
  stream of incoming TLS connections (`AcmeConfig::new([...]).incoming(...)`);
  polling the stream performs acquisition *and* renewal. Low-level API
  exposes `AcmeState` + `ResolvesServerCertAcme` (a
  `rustls::server::ResolvesServerCert`) for use with your own listener.
  Validation is **TLS-ALPN-01 by default (recommended) or HTTP-01**;
  both can share port 443 / the same listener.
- **Axum**: an `axum` feature provides `AxumAcceptor` for `axum-server`
  (source: docs.rs `rustls-acme` lib page; `axum-server ^0.8` is an
  optional dependency). Note the trap: that is `axum-server`, a
  *separate server crate*, not `axum::serve` — adopting it swaps the
  HTTP server stack, it is not a drop-in for an axum router.
- **Why not**: (a) it inverts control — Polygate needs ACME as a
  *step* inside its own apply/renew state machine (job log, rollback
  journal, `rebind()`, "never downgrade" rule), not as the owner of
  the accept loop; (b) **profile selection and IP identifiers are
  UNVERIFIED for this crate in this pass** — its docs never mention
  profiles or IP identifiers, and the IP-cert mode is a first-class
  Polygate feature that must keep working; (c) **no DNS-01**
  (TLS-ALPN-01/HTTP-01 only); (d) it requires exactly one crypto
  backend (`ring` or `aws-lc-rs`, compile error otherwise) and pulls
  `futures-rustls`/`futures` io traits, which then need bridging to
  Tokio (`tokio` feature, `TokioIncoming`). Its `DirCache` is handy,
  but Polygate already has its own cert-file layout to preserve.
- **When it would win**: if the port ever moves to "TLS-ALPN-01 on
  443 only, no port-80 listener" — then `rustls-acme` (or its Tokio
  fork below) is the shortest path. That is a product decision, not
  available for free today.

### 3.3 `acme-lib` — reject

- **Version**: **0.9.1** (source: https://docs.rs/crate/acme-lib/latest).
  MIT. "Uses ACME v2… synchronous I/O and blocking calls… relies
  heavily on the `openssl` crate" (same page). Offers `http_challenge` /
  `dns_challenge`, `FilePersist`, P-256/P-384/RSA keys.
- **Reject**: blocking/synchronous API on a Tokio gateway (every call
  would need `spawn_blocking`); OpenSSL as a native dependency on
  Windows/Linux desktop distribution (exactly what the rustls choice
  avoids); docs still cite "ACME draft spec 18" (pre-RFC 8555) —
  no profiles, no ARI, no IP-identifier handling documented.
  It is a fine small sync tool; it is the wrong shape for this gateway.

### 3.4 `acme2` — reject

- **Version**: **0.5.1** (docs.rs build 2025-01-13; source:
  https://docs.rs/acme2/latest/acme2/). "A Tokio and OpenSSL based
  ACMEv2 client… Support for DNS01 and HTTP01 validation" (same page).
- **Reject**: OpenSSL dependency (same objection as `acme-lib`) and
  stale — no release since January 2025 in the docs.rs record, while
  profiles/ARI (2025–2026 Let's Encrypt features) postdate it.
  **UNVERIFIED** whether 0.5.1 supports profiles at all; do not assume.

### 3.5 Others observed, not adopted

- `tokio-rustls-acme2` **0.15.1** (2025-12-21; source:
  https://lib.rs/crates/tokio-rustls-acme2) — a Tokio fork of
  `rustls-acme`. Only relevant if §3.2's shape is chosen *and* the
  futures-io bridging is painful. Adds a small-maintainer fork to the
  dependency tree for no Polygate-specific benefit.
- `axum-server-acme` (source: https://docs.rs/axum-server-acme/latest/axum_server_acme/)
  — "Automatic TLS certificates for axum-server through the ACME
  protocol", wraps `rustls-acme`, serves TLS-ALPN-01 on the same
  listener, requires polling `AcmeState`. Same objections as §3.2,
  plus it ties the gateway to `axum-server`.
- `acme-client2` 0.3.0 (published 2026-12-10, source:
  https://crates.io/crates/acme-client2) — brand-new async ACME client
  (Tokio 1.88+). Too new to evaluate from a primary source in this
  pass; **UNVERIFIED** for profiles/IP/ARI. Re-check in a later wave;
  do not adopt now.

## 4. TLS serving in Rust (the other half)

ACME issuance and TLS serving are separate decisions. For serving:

- **rustls** is the TLS stack (pure Rust; the port already chose
  tokio + axum + reqwest, and rustls is the matching TLS provider).
  **Version pin: UNVERIFIED in this pass** — pin from docs.rs at
  implementation time and align its crypto provider (`ring` vs
  `aws-lc-rs`) with `instant-acme`'s feature choice (§3.1) so the
  binary carries one provider.
- **`axum-server` `RustlsConfig`** (source: docs.rs
  `axum-server` `tls_rustls` source, latest):
  `RustlsConfig::from_config(Arc<ServerConfig>)`,
  `from_pem` / `from_der` / `from_pem_file`, and — the important one
  for Polygate — **`reload_from_config` / `reload_from_der`**, backed
  by `ArcSwap`, which hot-swaps the certificate without rebinding
  the listener. That maps directly onto today's `rebind({port, host,
  tls})` + renewal flow: on renewal, build a new `ServerConfig` and
  `reload_from_config` it; on mode change, rebind the listener.
  Note from the same source: "You need to set ALPN protocols (like
  `http/1.1` or `h2`) manually" on `from_config` — today's Bun server
  negotiates HTTP/1.1; set `alpn_protocols = [b"http/1.1"]`
  explicitly or clients may negotiate nothing.
- **Alternative**: plain `axum::serve` with a `tokio-rustls` accept
  loop you own. More code, full control over the rebind semantics
  (port/host changes, loopback-vs-public switch). Prefer
  `axum-server` + `RustlsConfig` unless the rebind logic proves
  awkward — it already solves the hot-reload problem.
- **Custom-cert mode** is unchanged in shape: parse PEM cert + key,
  verify they match (rustls will reject a mismatched pair at
  `ServerConfig` build time — that replaces today's `checkPrivateKey`
  call), keep the `0600` key / `0644` cert / `0700` dir discipline,
  and keep the atomic-replace journal (`-pair-before.json`) so a
  crash mid-write never leaves a half-written pair.
- **Key parsing**: rustls 0.23-era types are
  `rustls::pki_types::{CertificateDer, PrivateKeyDer}` (source: same
  `axum-server` source, `config_from_der`); PEM parsing via
  `rustls-pki-types` `PemObject`. Do not hand-parse PEM/DER again.

## 5. DNS-01 / DuckDNS / Cloudflare — only if a new feature demands it

- No ACME crate performs DNS-01 by itself: the crate only hands you
  the TXT value (`keyAuthorization`); *publishing* the TXT record is a
  DNS-provider API call you write. `instant-acme` exposes the DNS-01
  challenge (`ChallengeType::Dns01`), so the crate side is already
  covered if this is ever needed.
- **DuckDNS**: **UNVERIFIED from a primary source in this pass** (its
  API docs were not opened). It is commonly a single HTTPS GET with a
  token to set a TXT record — if adopted, that call is ~20 lines, but
  its rate limits, token handling, and propagation delay must be read
  from duckdns.org first. DuckDNS only helps if the user points a
  `*.duckdns.org` name at the server; it is not a general solution.
- **Cloudflare DNS-01**: API token scoped to DNS-edit on one zone,
  `POST /zones/:id/dns_records` for `_acme-challenge.<domain>` TXT,
  then delete after validation, with a propagation wait. The
  Cloudflare token must be stored in the vault (it is already a
  vault-stored secret class in Polygate for relay deployment).
  Let's Encrypt's warning (§2) applies: a DNS API credential on the
  gateway raises the blast radius; prefer a token scoped to the single
  `_acme-challenge` record if the provider supports it, and CNAME
  delegation of `_acme-challenge` to a dedicated zone where possible.
- **Recommendation: do not implement DNS-01 in v1.** Nothing in
  today's product needs it (no wildcards, no port-80-blocked issuance
  path — HTTP-01 already covers domain + IP). Add it later behind the
  same `instant-acme` order flow if a wildcard or blocked-port-80
  requirement arrives, starting with Cloudflare (scoped token, real
  API) rather than DuckDNS (single-purpose free service).

## 6. Recommendation

**Crate set: `instant-acme` 0.8.6 + `rustls` + `rcgen` 0.13 +
`axum-server` (`RustlsConfig` with `reload_from_config`) on Tokio.**

- `instant-acme`: async, pure Rust, Tokio + rustls, P-256 account keys
  (matches today), HTTP-01 + DNS-01 + TLS-ALPN-01, `Identifier::Ip`,
  **`NewOrder::profile("shortlived")`** (mandatory for IP certs) and
  **ARI** (`replaces` / `RenewalInfo`) — the only candidate with both.
  Features: `hyper-rustls` + exactly one of `ring` / `aws-lc-rs`
  (align with rustls), plus `x509-parser` + `time` for ARI.
- Keep today's architecture, ported 1:1: a port-80 axum listener
  serving `/.well-known/acme-challenge/<token>` from a shared
  `HashMap` + the host-allow-listed 301 redirect; a separate public
  HTTPS listener (443/configured port) whose `ServerConfig` is
  hot-reloaded on renewal; the same job log / single-flight guard /
  "never downgrade to public plaintext" / atomic-pair-journal rules;
  renewal driven by ARI's suggested window with the existing
  `max(1 day, lifetime/3)` rule as fallback; staging directory for
  all development (production rate limits are easily exhausted).
- Delete, do not port: the hand-rolled JWS/JWK code, the `badNonce`
  retry, and the hand-built DER CSR (`buildCsr`) — `instant-acme` +
  `rcgen` replace all three.
- Preserve exactly: `acme-account.json` key material (re-import the
  P-256 PEM if present, else create fresh), the `tls/` file layout
  and permissions, the DNS A-record pre-flight warning, the public-IP
  detection chain, and the `custom` (pasted PEM) mode.
- Do **not** adopt `acme-lib` (blocking + OpenSSL), `acme2`
  (OpenSSL + stale), `rustls-acme`/`axum-server-acme` (owns the
  accept loop; profiles/IP unverified), or `acme-client2` (too new,
  unverified). Do not implement DNS-01 / DuckDNS / Cloudflare DNS in
  v1; the README's "Caddy/DuckDNS/Cloudflare" line describes no code
  that exists and must not drive the port scope.

## 7. Semantic traps found (checklist)

- [ ] "ACME client" ≠ "TLS server": `instant-acme` issues certs but
      serves nothing; `rustls-acme` serves TLS but dictates the accept
      loop. Picking one for the other's job is the most likely wrong turn.
- [ ] `axum-server` ≠ `axum::serve`: the `rustls-acme` axum integration
      and `axum-server-acme` bind you to the `axum-server` crate.
- [ ] HTTP-01 is port 80 only; a configured `httpPort ≠ 80` can serve
      redirects but can never validate. (Today's code already binds 80
      for validation; keep it.)
- [ ] DNS-01 cannot validate an IP address, and IP certs must use the
      `shortlived` profile — a crate without profile support cannot do
      Polygate's IP mode at all. Verify profile support, don't assume it.
- [ ] `shortlived` = 160 h, auth reuse 7 h: renewal is a standing
      validation conversation, not a cached permission; the port-80
      path must stay healthy permanently.
- [ ] `classic` (90 d, DNS-only, 100 names) vs `tlsserver` (45 d) vs
      `shortlived` (160 h, DNS+IP, 25 names) — the profile changes the
      identifier types, not just the lifetime.
- [ ] ALPN must be set manually on `RustlsConfig::from_config`
      (`http/1.1`), or negotiation can fail silently.
- [ ] `instant-acme` account keys are P-256-only; `acme-lib`'s P-384/RSA
      account keys are not interchangeable without re-registration.
- [ ] `instant-acme` 0.x: pin the exact version; expect API churn before 1.0.
- [ ] Staging first, always: production LE rate limits are exhausted
      by a handful of test issuances (both `rustls-acme` docs and
      `acme-lib` docs warn about this explicitly).
- [ ] README.md:77 ("HTTPS automation (Caddy/DuckDNS/Cloudflare)") is
      not a description of `https.ts` — do not scope the port from it.

## Sources

- Polygate reference copy v0.7.2: `original/backend/https.ts`,
  `original/install.sh` (Caddy/nginx proxy snippet, `proxy` mode),
  `original/docker-compose.https.yml`, `original/README.md:77`,
  `original/backend/agent-engine.ts` (unrelated; OpenCode only).
- https://letsencrypt.org/docs/challenge-types/ (HTTP-01 port 80, IP
  validation, DNS-01 wildcard-only/IP exclusion, TLS-ALPN-01)
- https://letsencrypt.org/docs/profiles/ (classic/tlsserver/shortlived
  table: validity, identifier types, max names, auth reuse)
- https://docs.rs/crate/instant-acme/latest (0.8.6, Apache-2.0, ARI +
  Profiles, P-256-only, features)
- https://docs.rs/instant-acme/latest/instant_acme/ (ChallengeType,
  Identifier, NewOrder, RenewalInfo, LetsEncrypt)
- https://raw.githubusercontent.com/djc/instant-acme/main/src/types.rs
  (`NewOrder::profile`, `.replaces`, directory `profiles`)
- https://docs.rs/crate/acme-lib/latest (0.9.1, sync/blocking, OpenSSL)
- https://docs.rs/acme2/latest/acme2/ (0.5.1, Tokio + OpenSSL)
- https://docs.rs/crate/rustls-acme/latest (0.15.4, 2026-08-11, deps incl.
  `axum-server ^0.8`, `rcgen ^0.13`, `futures-rustls ^0.26`)
- https://docs.rs/rustls-acme/latest/rustls_acme/ (TLS-ALPN-01 default,
  HTTP-01, `AcmeState`/`ResolvesServerCertAcme`, `DirCache`, polling)
- https://docs.rs/axum-server-acme/latest/axum_server_acme/ (Acceptor,
  TLS-ALPN-01 on 443, poll `AcmeState`)
- https://docs.rs/axum-server/latest/src/axum_server/tls_rustls/mod.rs.html
  (`RustlsConfig::{from_config, from_pem, reload_from_config}`, ALPN note)
- https://lib.rs/crates/tokio-rustls-acme2 (0.15.1, 2025-12-21)
- https://crates.io/crates/acme-client2 (0.3.0, published 2026-12-10)
