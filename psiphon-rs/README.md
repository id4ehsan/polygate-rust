# psiphon-rs — Polygate Psiphon supervision layer (ADR-018)

Unit: `original/backend/psiphon.ts` (435 lines) + the bundled
`psiphon-tunnel-core` sidecar. Research: `rust/research/psiphon.md`.
**This is not a Psiphon client and makes no tunnel-port claim.** No
Rust Psiphon implementation exists (searched crates.io/GitHub
2026-12-12; only wrappers around the Go binary), and the transport
(SSH/OSSH/meek/QUIC/inproxy/Conjure/TLS-OSSH + handshake/tactics/
discovery, GPL-3.0 upstream) is not reimplemented here. Per Bob's
2026-12-19 decision (ADR-018) the official sidecar is bundled
unchanged from `rust/resources/psiphon/` and supervised from Rust,
exactly as the original supervises it.

## What is implemented

- Settings (`PsiphonSettings`) + `psiphonConfig` normalisation;
  settings-patch validation with the original's error strings;
  `psiphonStatus()` JSON shape (camelCase, region rows, route block).
- Bundled-client discovery: platform/arch binary names (Windows i686,
  Linux x86-64, nothing else), folder order incl. `POLYGATE_PSIPHON_DIR`,
  runnable + `psiphon.json` + `server-list.dat` qualification,
  `psiphonMissing` messages.
- Per-region client-config generation exactly as `launch()` (SOCKS only,
  `DisableLocalHTTPProxy`, no remote server-list fetcher, no
  upgrade/feedback, `EgressRegion`), spawn argv builder (not executed),
  region/nodes/store paths, ports from 47100 (update-nodes +90).
- Notice parsing (`AvailableEgressRegions`/`Tunnels`/`Error`/`Alert`)
  and `saveRegions` merge-vs-replace semantics.
- `server-list.dat` parse/encode (hex lines, legacy prefix, unknown
  fields preserved), accessors, aggregate summary, redacted `Debug`
  (entries carry server credentials — never log `fields`).
- Manager: connect/disconnect/renew/update-nodes validation order and
  error codes, busy guard, spread/single picking, per-scope
  (OpenCode/Kilo/other) used-up skipping, spent/Kilo marks, 3-per-hour
  renew bookkeeping + recheck scope, unavailable wording, virtual
  routes (`psiphon:<REGION>`).
- SOCKS5 front-end (no-auth CONNECT) over a `Dialer` trait.
- `Supervisor` (`src/sidecar.rs`): spawns the bundled official
  client per region (config emit + `-config`/`-serverList` argv),
  parses stdout/stderr notices (`Tunnels count > 0` = ready),
  restart backoff, renew (fresh store), update-nodes, settings
  reconcile, stop-all, exit-IP trace through the region SOCKS port.
  Missing binary / unsupported platform (Linux arm64) fail closed.

## What is explicitly not implemented

- **Tunnel transport**: not reimplemented — it is the bundled
  official client's. `UnsupportedBackend`/`UnsupportedDialer`
  remain for fail-closed callers/tests. Nothing reports a region
  `ready` except the client's own `Tunnels` notice (or a test
  backend inserting via `Manager::insert_instance`).
- Server-entry signature verification (exact signed payload/framing
  unverified offline — bundled signatures are 72 bytes, not raw
  Ed25519; see research §3). `verify_signature` returns `Unsupported`.
- Handshake/tactics/discovery, tunnel-core datastore compatibility,
  exit-IP learning and provider checking (caller seams), restart
  backoff/monitor timers, route-selection persistence.

## Tests

Offline only, synthetic server entries (never real ones):

```sh
TMPDIR=$HOME/.tmp CARGO_BUILD_BUILD_DIR=$HOME/workspace/.cache/cargo-build/psiphon-rs \
  cargo test --offline --manifest-path rust/psiphon-rs/Cargo.toml
TMPDIR=$HOME/.tmp CARGO_BUILD_BUILD_DIR=$HOME/workspace/.cache/cargo-build/psiphon-rs \
  cargo clippy --offline --all-targets --manifest-path rust/psiphon-rs/Cargo.toml
```

20 integration tests: the 14 interface tests (settings
normalisation/patch errors, discovery, config generation,
notices/region merging, server-list parse/encode/summary/redaction,
unsupported connect/update/renew, validation order, picking
(spread/single/spent/Kilo), renew limit + recheck, status JSON
shape, SOCKS refusal/piping) plus 6 fake-sidecar lifecycle tests in
`tests/sidecar.rs` (connect/ready/pick/renew/disconnect,
missing-binary + arm64 fail-closed, crash/restart, update-nodes,
settings reconcile, folder order/free-port). The fake sidecar emits
real notice shapes; a live tunnel is **not** proven by these tests.
