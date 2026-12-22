# acme-rs — Polygate built-in HTTPS

Port of `original/backend/https.ts` (330 lines) per
`rust/research/acme-https.md` §6.

## Crate set (exact pins, verified 2026-12-12)

- **instant-acme 0.8.6** (`hyper-rustls` + `ring` + `rcgen` +
  `x509-parser` + `time`): HTTP-01 only, `Identifier::Ip`,
  `NewOrder::profile("shortlived")` for IP certs (mandatory), P-256
  account keys. Hand-rolled JWS/DER-CSR deleted, as research directs —
  except CSR generation itself: instant-acme's `Order::finalize()` uses
  a P-384 key and puts every identifier in a DNS SAN (wrong for IP
  certs), so `issuer::build_csr` builds a P-256 CSR with the correct
  SAN type via rcgen and calls `finalize_csr`.
- **rcgen 0.14.12** (not research's 0.13: instant-acme 0.8.6's rcgen
  feature requires rcgen 0.14.2+, so 0.14 keeps one rcgen in the tree).
- **rustls 0.23.49** (`ring`, matching instant-acme's provider — one
  crypto provider in the binary), ALPN explicitly `http/1.1`.
- **axum-server 0.9.2** (`tls-rustls`): `AxumServerReloader` wraps
  `RustlsConfig::reload_from_config` for hot cert swap without rebind.

## Ported behaviour

Modes `off/domain/ip/custom`; apply validation (hostname, public IPv4,
ports, email, custom PEM match/expiry + SAN names); DNS A-record
preflight warning; single-flight job with 60-step log; rollback of
settings + cert pair on failure; atomic cert-pair journal
(`<id>-pair-before.json` wins while present; key 0600 / cert 0644 /
dir 0700); port-80 challenge answers + host-allow-listed 301 redirect
(forged Host cannot open-redirect); renewal rule
`expires-now < max(1d, lifetime/3)`; status shape; `localTarget`;
**never downgrade**: configured HTTPS without usable files plans
loopback-only recovery, expired cert stays on TLS.
Account file keeps the original `tls/acme-account.json`
`{pem, directory, kid}` format: existing accounts migrate via
`Account::from_parts(kid, pkcs8, directory)`; new accounts persist the
same shape. No Caddy/DuckDNS/Cloudflare DNS-01 (original has none).

## Integration API (coordinator)

```rust
let service = HttpsService::new(deps /* impl HttpsDeps: settings/save,
    rebind(plan, tls), resolve4, detect_public_ip, notify */,
    Arc::new(InstantAcmeIssuer::new(tls_dir, env POLYGATE_ACME_DIRECTORY)),
    CertStore::new(state_dir));
// port 80:
serve(challenge::router(ChallengeState { store: service.challenges.clone(),
    config: service.live_config.clone() }), http_port)
// admin: service.apply(body) / disable() / renew() / status(challenge_running)
// scheduler: renewal_check() at +30s then every 6h
// listener: service.listener_plan() + service.runtime_tls();
//   hot reload via certs::AxumServerReloader + axum_server::bind_rustls
```

## Gaps

- **No live ACME test** (forbidden here; staging test still needed
  before shipping, incl. IP `shortlived` order + account migration
  against a real directory).
- Account contact email: `create_from_key` does not take contacts, so a
  brand-new account is created without the `mailto:` contact the
  original sent; needs `update_contacts` after creation (TODO).
- Port-80 bind ownership (candidate-listener swap during apply,
  "free it or bind low ports" error) is the coordinator's; this crate
  provides the router + shared challenge store/config.
- Listener rebinding (`src/listener.rs`): `ListenerController` owns
  the gateway listener once the host attaches a router factory +
  `serve_initial` (backend binary) or `serve_initial_listener`
  adopting a host-pre-bound socket (Tauri desktop host, attached
  2026-12-13 — desktop `/admin/https/*` stays the original truthful
  404 and no challenge/renewal runs there; see
  `rust/desktop-tauri/README.md`). Address change binds the candidate
  before stopping the old listener; same-address plain<->TLS stops,
  binds, and rolls back to the previous kind on failure; TLS->TLS
  hot reloads the cert; loopback recovery is 127.0.0.1-only. No host
  attach = explicit rebind error (acme service rolls back).
  **Live ACME still pending**: needs a real domain/IP + directory
  (staging first); no live issuance has been run.
- ARI (`replaces`/renewal-info) not wired; lifetime/3 rule retained.
- Public-IP detection chain + DNS resolve are deps seams, not ported.
- `POLYGATE_ACME_INSECURE` not ported (deliberately: TLS verification
  off for the CA is not carried over without a decision).

## Tests

11/11 tests (6 acme + 5 listener), offline only: config validation, never-downgrade/renewal, challenge +
redirect allow-list, journal atomicity + perms, CSR/server-config/
reload, mock-issuer apply + failing-renewal rollback, plain<->TLS
rebind same port, candidate-bind failure keeps old listener,
bad-cert rollback, loopback recovery, unattached-host error,
adopted pre-bound socket (desktop host) + rebind from it.
