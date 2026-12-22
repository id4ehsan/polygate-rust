# Psiphon (psiphon-tunnel-core) — Rust port feasibility

Checked 2026-12-12. Sources: the Polygate reference copy (`original/`,
read-only; Psiphon binary **not** executed), `rust/HANDOFF.md`,
`rust/research/tauri-sidecars-updater.md`, and Psiphon-Labs primary sources
on the web (cited inline). Anything not verified from a primary source or
from the reference copy is marked **UNVERIFIED**.

## Verdict

**Do not attempt a full Rust reimplementation of psiphon-tunnel-core.**
There is no Rust Psiphon client to adopt (see §5), and the transport is a
decade-old, actively evolving circumvention system (upstream repo: created
2014, ~5,092 commits, GPL-3.0, Go; the bundled Linux binary alone is
~10.5 MB, Windows i686 ~28 MB). A faithful port is a person-years project
whose hard parts — TLS/QUIC fingerprint mimicry, tactics, inproxy/WebRTC,
Conjure, server-entry partitioning/discovery — exist precisely to resist
reimplementation drift, and it would need continuous tracking of upstream
protocol changes plus live-network testing against Psiphon's production
servers to prove anything.

What *is* feasible, and is delivered in `rust/psiphon-rs/`: everything
Polygate itself does around the tunnel — settings/status shapes, region
picking and used-up-exit bookkeeping, bundled-client discovery,
per-region client-config generation, notice parsing, `server-list.dat`
parsing/encoding, and a SOCKS5 front-end over a dialer seam — with the
tunnel transport behind a trait whose shipped implementation returns an
explicit `Unsupported` error. Connect/renew/update-nodes never fake
success and no region is ever reported `ready` by this crate alone.

Bob's decision (same shape as captcha-happy): **keep the official
psiphon-tunnel-core as a sidecar** (Tauri `externalBin`, per
`tauri-sidecars-updater.md` §3 — i686 triple on Windows, no Linux arm64),
fund a multi-month transport subset (see §7 for what even a subset
entails), or drop the Psiphon route. ADR-016 ("port sidecars too") cannot
be satisfied for Psiphon at reasonable cost/fidelity.

## 1. How Polygate uses Psiphon today (traced)

Core: `original/backend/psiphon.ts` (435 lines). One tunnel-core process
per chosen region, each with its own data dir and loopback SOCKS port,
together one managed route `psiphon` (`psiphon://local`). Call sites:

- **Admin routes** (`backend/admin.ts:670-676`):
  `GET /admin/psiphon/status`, `POST .../connect`, `.../disconnect`,
  `.../update` (update-nodes), `.../renew {region}`,
  `.../settings` (allow-listed patch keys `enabled, autoStart, regions,
  mode, pinned, skip, renew`). Also route toggle = connect/disconnect
  (`admin.ts:591`), route is undeletable (`admin.ts:601`), restore calls
  `reconcilePsiphon` + `setPsiphonSettings({})` (`admin.ts:175-177`).
- **Lifecycle** (`backend/main.ts:15,168,171`): `startPsiphon()` at boot
  (connects iff `autoStart` or Psiphon is the route in use),
  `stopPsiphon()` on shutdown.
- **Routing** (`backend/transport.ts`, `backend/exit-group.ts`): Psiphon
  registers as an exit group — `pick/ready/live/unavailable/virtualRoute
  (psiphon:<REGION> → socks5://127.0.0.1:<port>)/regionsReady/spent/
  kiloLimited/clean/failed/ok/skips/setChecker`. Per-request scope
  (`opencode`/`kilo`/`other`) decides which used-up marks apply.
- **Z.ai generator** (`backend/zai-generator.ts:7,321-327`):
  `psiphonRegionsReady()` + `psiphonVirtualRoute(region)` as an IP source.
- **UI**: `src/psiphon.tsx` (panel: regions, spread/single, renew, update
  servers), `src/mini.tsx` (status poll + connect/disconnect),
  routing-map/guide/logs labels. Status shape is the contract.
- **Tests**: `tests/psiphon.test.ts` (327 lines) — picking, skipping,
  renew/check flow, settings validation, region-list merging, all with
  stand-in SOCKS servers; no real tunnel. That is exactly the layer the
  Rust crate reproduces.

### Spawn / config / ports

- Discovery (`findPsiphon`): folders in order —
  `$POLYGATE_PSIPHON_DIR`, `<appDir>/psiphon`,
  `<appDir>/resources/psiphon`, `<exeDir>/psiphon`
  (`appDir = $POLYGATE_APP_DIR || cwd`). A folder qualifies only if it
  contains the runnable binary **and** `psiphon.json` **and**
  `server-list.dat`. Binary name: Windows
  `psiphon-tunnel-core-windows-i686.exe` (32-bit), Linux x86-64
  `psiphon-tunnel-core-linux-amd64`, **nothing else** (no Linux arm64,
  no macOS) — `coreName()` returns `""` and status reports
  "no official client for this platform". Non-executable binary gets a
  `chmod +x` hint in `problem`.
- Spawn: `spawn(core, ['-config', <dir>/polygate.config, '-serverList',
  <folder>/server-list.dat], {windowsHide, stdio: ignore/pipe/pipe})`.
  Stdout+stderr are parsed line-wise as JSON notices; only
  `AvailableEgressRegions`, `Tunnels` (count>0 ⇒ ready, 0 after ready ⇒
  reconnecting), `Error`/`Alert` (message kept, 300 chars) are acted on.
- Per-region config = bundled `psiphon.json` (5 keys only:
  `ClientPlatform`, `ClientVersion`, `PropagationChannelId`, `SponsorId`,
  `ServerEntrySignaturePublicKey` — values are Psiphon-issued IDs + a
  public key, not reproduced here) plus overrides:
  `DataRootDirectory=<state>/psiphon/<region-lowercase>`,
  `LocalSocksProxyPort=<port>`, `DisableLocalHTTPProxy: true`,
  `DisableRemoteServerListFetcher: true`, `EnableUpgradeDownload: false`,
  `EnableFeedbackUpload: false`, `EstablishTunnelTimeoutSeconds: 0`,
  and `EgressRegion: <REGION>` (omitted for update-nodes).
  So: **SOCKS only, no HTTP proxy; no remote server-list download** —
  new servers arrive only via the tunnel handshake/discovery.
- Ports: `BASE_PORT = 47100`, each region a checked-free port from there
  (`freePort` in `warp.ts`); update-nodes from `47100 + 90`. No region
  count limit (test exercises 60).
- Data dirs: `<state>/psiphon/<region>/` and `<state>/psiphon/nodes/`,
  each holding tunnel-core's own store
  `ca.psiphon.PsiphonTunnel.tunnel-core/`. Fresh reconnect deletes the
  region store (new server ⇒ usually new exit IP); a missing region
  store is seeded by copying the nodes store.
- Settings (`PsiphonSettings`, `backend/types.ts:89`): `enabled`
  (default true), `autoStart` (false), `regions[]`, `mode`
  `spread|single`, `pinned`, `skip` (true), `renew` (true), plus
  persisted `available[]`, `updatedAt`, `spent{ip: untilMs}`.
- Behaviour around the tunnel: round-robin spread or pinned single;
  used-up exits skipped per provider scope (OpenCode marks persisted by
  exit IP, Kilo marks in-memory ~30 min); automatic new address at most
  3×/hour/region, then the new exit is checked with that provider
  (`setPsiphonChecker`, registered by `transport.ts`) before it carries
  that provider again; 3 consecutive request failures ⇒ renew; crashed
  client restarted with backoff `min(120s, 5s·2^restarts)`, 5 restarts
  max; exit IP learned via `traceVia` (Cloudflare trace through the
  SOCKS port, `warp.ts`); 30 s monitor prunes marks/re-learns IPs/
  notifies; busy guard (`psiphon_busy` 409) serialises
  connect/disconnect/update; epoch counter stops a start racing a stop.
- **Update-nodes** (`psiphonUpdateNodes`): one extra client with no
  region, fresh nodes store, port from 47190, up to 90 s, finishing 15 s
  after `Tunnels count>0` (or on dashboard cancel, saving nothing).
  Its `AvailableEgressRegions` **replaces** `available` (a normal
  client's report only merges — clients on different servers know
  different lists), `updatedAt` is stamped, non-running regions' stores
  are wiped so they pick up the new node list next start. Failure with
  no connection and no regions ⇒ 502.
- Bundled artefacts (`resources/psiphon/README.md`,
  `THIRD_PARTY_NOTICES.md:25`): official unmodified builds from
  Psiphon-Labs/psiphon-tunnel-core-binaries commit
  `c49818e8b2fe7b64657aea27b53f12d1374d21eb` (2026-11-10), GPLv3
  `LICENSE`, `sha256.txt`. Linux packaging copies binary+json+dat+
  LICENSE+README and `chmod 0755` (`scripts/build-linux.sh:61-67`).

### Subset actually used

Polygate uses tunnel-core as a black box with a narrow surface:
per-region `EgressRegion` + local SOCKS5, three notice types, handshake
discovery (implicitly), and the bundled signed server list as bootstrap.
It does **not** use: HTTP proxy, packet-tunnel/TUN mode, remote
server-list fetcher, upgrade download, feedback upload, upstream proxy,
split tunnelling, authorizations, or any client-library API. That
narrows the *interface* (fully reproduced in the crate) but not the
*transport*: which wire protocols a given server entry offers is chosen
by tunnel-core per connection, and Polygate neither restricts
(`LimitTunnelProtocols` is never set) nor observes the choice. A Rust
transport would therefore have to speak whatever the fleet requires —
see §3.

## 2. `server-list.dat` as shipped (offline inspection)

271,370 bytes, 100 lines. Each line is hex; the plaintext is
`0 0 0 0 {<JSON>}` (blank legacy prefix fields + JSON object) — the
classic Psiphon server-entry encoding (upstream README shows the same
hex form for `server-entry.dat`). Aggregate facts only (entries contain
server credentials — `sshPassword`, `webServerSecret`, obfuscation keys —
and must not be copied into logs/tests):

- All 100 entries carry a `signature` field and `configurationVersion`.
- 21 regions represented (CA 21, US 14, NL 11, DE 10, GB 7, …; also FI,
  LT, RS which are not in Polygate's `KNOWN` fallback list).
- Capabilities across entries: `ssh-api-requests` 100, `OSSH` 97,
  `SSH` 89, `QUICv1` 56, `INPROXY-WEBRTC-OSSH` 50, `QUIC` 41,
  `UNFRONTED-MEEK` 27, `INPROXY-WEBRTC-SSH` 24, `TLS` 21, meek
  passthrough variants ~35, `FRONTED-MEEK*` ~10, `SHADOWSOCKS` 2,
  `CONJURE` 2, `INPROXY-WEBRTC-QUIC-OSSH` 4. I.e. the current fleet is
  predominantly OSSH/QUIC/inproxy/meek — plain SSH alone covers most
  entries on paper, but capability presence does not mean the server
  will accept/complete a plain-SSH tunnel from a censored network, and
  tactics can disable protocols per client (**UNVERIFIED** how often
  plain SSH succeeds in practice; no live test was run).
- Entry fields (union): `ipAddress, region, capabilities, providerID,
  frontingProviderID, sshPort, sshUsername, sshPassword, sshHostKey,
  sshObfuscatedPort, sshObfuscatedKey, sshObfuscatedQUICPort,
  sshObfuscatedConjurePort, TlsOSSHPort, SshShadowsocksPort/Key,
  meekServerPort, meekCookieEncryptionPublicKey, meekObfuscatedKey,
  meekFrontingDomain/Host/Hosts/Addresses/AddressesRegex/DisableSNI,
  inproxySSHPort, inproxyOSSHPort, inproxyQUICPort,
  inproxySessionPublicKey, inproxySessionRootObfuscationSecret,
  tacticsRequestPublicKey, tacticsRequestObfuscatedKey, webServerSecret,
  tag, configurationVersion, signature`.

## 3. What the Psiphon protocol actually is

Primary sources: upstream README
(https://github.com/Psiphon-Labs/psiphon-tunnel-core), protocol package
docs (https://pkg.go.dev/github.com/psiphon-Labs/psiphon-tunnel-core@v2.0.9+incompatible/psiphon/common/protocol),
protocol constants
(https://github.com/psiphon-Labs/psiphon-tunnel-core/blob/v2.0.8/psiphon/common/protocol/protocol.go),
meek paper (http://www.icir.org/vern/papers/meek-PETS-2015.pdf).

- **Core**: every tunnel is an SSH connection to a Psiphon proxy server;
  the client authenticates the server with a pre-shared SSH host key from
  the server entry (README "Traffic Security"). Local SOCKS/HTTP proxies
  relay each connection through SSH channels; there is also a
  packet-tunnel (TUN) mode Polygate does not use.
- **Obfuscation transports** wrapping that SSH (protocol constants,
  v2.0.8 list; newer entries add inproxy/TLS/Shadowsocks capabilities):
  plain `SSH`; `OSSH` (obfuscated SSH — seed message + stream-cipher
  transform of the SSH handshake, à la obfuscated-openssh, so the wire
  looks random); meek family (`UNFRONTED-MEEK-OSSH`,
  `UNFRONTED-MEEK-HTTPS-OSSH`, session-ticket variants,
  `FRONTED-MEEK-OSSH`, `FRONTED-MEEK-HTTP-OSSH`) — TCP tunnelled in
  HTTP(S) request/response bodies with polling, fronted mode hiding
  behind a CDN front domain (domain fronting; meek paper); `QUIC-OSSH`
  and `FRONTED-MEEK-QUIC-OSSH`; refraction networking
  (`TAPDANCE-OSSH`, `CONJURE-OSSH`); `MARIONETTE-OSSH` (protocol
  mimicry). Default-disabled upstream: Marionette, TapDance,
  fronted-meek-QUIC. Current capability strings (§2) show the fleet has
  since added inproxy (WebRTC relay) and TLS-OSSH variants — the exact
  current `SupportedTunnelProtocols` list at the bundled commit is
  **UNVERIFIED** (not read from that commit's source).
- **Server entries & signing**: entries (address, SSH host key,
  obfuscation parameters, capabilities) are distributed partitioned to
  prevent enumeration; clients embed a bootstrap list, discover more in
  the handshake, and may fetch out-of-band lists verified with
  configured public keys; some lists are encrypted ("obfuscated server
  lists") (README "Server Entries"). Per-entry signing is Ed25519:
  `ServerEntrySignaturePublicKey` is a base64 Ed25519 public key,
  `AddSignature`/`VerifySignature` sign the Go-JSON marshalling of the
  entry minus unsigned/local fields (`RemoveUnsignedFields`) — protocol
  package docs. Remote server lists use a separate authenticated-package
  format (RSA-4096 PKCS#1 v1.5 over SHA-256, per upstream
  `authPackage.go` as indexed; Polygate disables that fetcher anyway).
  **Offline check performed here**: the bundled entries' `signature`
  values decode to **72 bytes**, not a raw 64-byte Ed25519 signature,
  and verifying the first entries against the bundled public key with a
  reconstructed Go-canonical JSON payload (sorted keys, Go HTML
  escaping, ±`tag`, ±legacy prefix, several field removals) **failed**.
  So the exact signed payload/signature framing at this version is
  **UNVERIFIED** — the crate therefore refuses signature verification
  rather than pretending. (Possible causes, all unverified: a framing
  prefix, a different canonicalisation, or a signature scheme change
  since the indexed docs.)
- **Handshake/API**: after SSH connects, the client makes Psiphon API
  requests (`psiphon-handshake`, `psiphon-connected`, `psiphon-status`,
  OSL, …; over SSH channels for `ssh-api-requests` servers). The
  handshake returns newly discovered server entries, sponsor/homepage
  data, upgrade info and **tactics** — remotely delivered, targeted
  configuration/obfuscation parameters (README). Update-nodes and
  region availability in Polygate are side effects of this.
- **Circumvention optimisations**: many concurrent connection attempts
  across servers×transports, fastest-working wins, remembered
  server/transport affinity, quality tests (README). This racing/
  datastore/tactics machinery is most of tunnel-core's bulk and the
  reason a subset client would connect less often, especially from the
  censored networks Psiphon exists for.
- **Fingerprinting surface**: upstream maintains forks of TLS (uTLS-style
  ClientHello mimicry), QUIC, ICE/WebRTC stacks (vendored/replaced
  dependencies in the repo layout). Rust's rustls/quinn do not offer
  equivalent ClientHello/QUIC fingerprint control; a Rust client would
  present a novel, easily fingerprinted handshake even if the protocol
  logic were correct. This is a fidelity risk, not just effort.

## 4. Licence / legal

- psiphon-tunnel-core is **GPL-3.0** (repo licence; file headers
  "GPLv3 or later"; bundled `resources/psiphon/LICENSE`).
  - Shipping the **unmodified binary as a separate process** (today's
    model, and the Tauri sidecar option) triggers GPLv3 source-offer /
    corresponding-source duties for that binary. Polygate's
    `THIRD_PARTY_NOTICES.md:52` already flags that complete
    corresponding source for the exact shipped binaries "remains to be
    established" — that gap must be closed regardless of the port.
  - **Translating** tunnel-core's Go code to Rust would produce a
    derivative work: the resulting transport (and arguably the combined
    program if linked in-process) would have to be GPL-3.0. Whether
    Polygate's own licence is compatible is **UNVERIFIED** here
    (`original/LICENSE` not assessed) and is a Bob/legal decision, not
    an engineering one. A clean-room reimplementation from protocol
    documentation avoids copying expression but not the practical
    problem that the only complete spec is the GPL source itself.
  - The crate delivered here contains no Psiphon code: shapes and
    behaviour were taken from Polygate's own `psiphon.ts` and public
    format facts; server-entry *data* is not copied (tests use
    synthetic entries).
- **Service/identity**: `PropagationChannelId`/`SponsorId` and the
  server list are Psiphon-issued; using Psiphon's production network
  through a non-official client may breach Psiphon's terms and could get
  the channel/sponsor IDs revoked, breaking the route for all users.
  **UNVERIFIED**: no Psiphon terms/permission for third-party clients
  were found in this pass. This risk alone argues for the official
  binary.
- Circumvention tooling is export/sanctions-sensitive in some
  jurisdictions; not assessed here (**UNVERIFIED**), flag for Bob.

## 5. Existing Rust implementations

Searched crates.io and GitHub for a Rust Psiphon client/protocol
implementation (queries: `psiphon site:crates.io`, Rust
`psiphon-tunnel-core`, `"psiphon" rust crate ssh obfuscated meek`).
**None found.** What exists is wrappers that run the Go binary, e.g.
qu-cipher/cipher (Rust/Slint VPN client: "It doesn't implement any VPN
protocol itself… Psiphon (its ConsoleClient)", downloads a pinned
ConsoleClient build — https://github.com/qu-cipher/cipher) and other
Rust-shell apps embedding tunnel-core as a library/sidecar. `siphon-*`
crates are an unrelated SIP/media project. Building blocks exist in
Rust (SSH clients, QUIC, WebRTC, TLS) but none speaks Psiphon's
handshake/tactics/entry ecosystem, and fingerprint mimicry (§3) is the
missing piece in each.

## 6. What `rust/psiphon-rs/` delivers

- Settings type + `psiphonConfig` normalisation; settings-patch
  validation with the original's error strings and single-mode pin
  fixup; status JSON byte-shape-compatible with `psiphonStatus()`
  (camelCase keys, region rows, route block, available-region union).
- Discovery: `core_name` per platform/arch (incl. no-arm64 rule),
  folder order incl. `POLYGATE_PSIPHON_DIR`, runnable+triple-file
  qualification, `psiphonMissing` messages.
- Client-config generation exactly as `launch()` (base preserved,
  overrides incl. SOCKS-only/no-remote-list), spawn argv builder
  (for the sidecar option; not executed), region/nodes/store paths.
- Notice-line parsing (`AvailableEgressRegions`/`Tunnels`/`Error`/
  `Alert`) and `saveRegions` merge-vs-replace semantics.
- Server-list parse/encode (hex lines, legacy prefix, unknown fields
  preserved), region/capability/signature accessors, aggregate summary,
  redacted `Debug` (credential fields never printed). Signature
  verification explicitly `Unsupported` (§3).
- Manager state machine: connect/disconnect/renew/update-nodes with the
  original's validation order and error codes/statuses, busy guard,
  spread/single picking with tried-set and per-scope used-up skipping,
  spent/Kilo marks, 3-per-hour renew bookkeeping + recheck scope,
  failure counting, unavailable-reason wording, virtual routes.
- SOCKS5 front-end (no-auth CONNECT, IPv4/domain/IPv6) over a `Dialer`
  trait; shipped `UnsupportedDialer` answers every CONNECT with a SOCKS
  failure reply. A test-only direct dialer proves byte piping.
- `TunnelBackend` trait + `UnsupportedBackend`: connect/renew/update
  fail with 501 `psiphon_unsupported` after validation; disconnect and
  settings remain fully functional. Nothing reports `ready` without a
  real backend inserting the instance.

Gaps (deliberate): tunnel transport (all wire protocols), handshake/
tactics/discovery, datastore compatibility with tunnel-core's store,
exit-IP learning (`traceVia`) and provider checker (caller seams, as in
the original split), restart/backoff timers and the 30 s monitor
(caller/async-runtime concern), route-selection persistence
(`ensureRoute` fallback choice stays with the routes owner), signature
verification, and any live-network behaviour. No equivalence claim with
a running Psiphon route is made; offline tests only.

## 7. Effort if Bob insists on a Rust transport

Rough, **UNVERIFIED** estimates for one experienced engineer, excluding
legal/permission work and live-network validation:

| Scope | Estimate | Notes |
|---|---|---|
| Plain-SSH-only client (entry parse, SSH auth with entry credentials/host key, handshake API, SOCKS) | 6–12 weeks | Connects only where plain SSH to a known entry works; no obfuscation, no tactics, likely blocked exactly where Psiphon is needed; terms risk (§4) unchanged. |
| + OSSH + unfronted meek | +2–4 months | Obfuscator seed/cipher, meek polling/cookie crypto; still no fronting/QUIC/inproxy. |
| + fronted meek (uTLS-grade fingerprinting) + QUIC-OSSH | +4–8 months | Needs TLS/QUIC fingerprint control Rust stacks don't expose; may require forking rustls/quinn. |
| Parity (inproxy/WebRTC, Conjure, TLS-OSSH, tactics, DSL/OSL, datastore, racing/affinity, packet tunnel) | person-years + permanent upstream tracking | This is re-creating tunnel-core; upstream has ~5k commits since 2014 and still changes capabilities (inproxy/TLS/Shadowsocks are recent). |

Every tier also needs: GPL/licence decision, Psiphon permission/terms
review, and live tests against production servers from censored-network
conditions — none of which this offline pass could do.

## 8. Recommendation

1. Keep official psiphon-tunnel-core as a Tauri sidecar (per
   `tauri-sidecars-updater.md`), wired behind this crate's
   `TunnelBackend` seam if desired; close the corresponding-source gap
   noted in `THIRD_PARTY_NOTICES.md`.
2. Record ADR-016 as **not satisfiable for Psiphon** (like the
   captcha-happy backend decision) unless Bob funds §7 and accepts the
   licence/terms/fingerprint risks.
3. Do not ship the crate's `UnsupportedBackend` as a user-facing
   "Psiphon" feature: status must keep reporting the route unavailable
   until a real backend exists.
