# MCP in Rust — research for the Polygate port

Checked 2026-12-12. All external claims cite a primary source (the crate's own
docs / repository, docs.rs, or the MCP specification). Where a claim could not
be verified from a primary source, that is stated explicitly.

## 1. What Polygate's `backend/mcp.ts` does today

Source: `~/workspace/polygate-port/original/backend/mcp.ts` (588 lines),
`backend/types.ts:103,107` (`McpServer`, `McpSettings`), `backend/main.ts:69,72`
(route wiring). Line numbers below refer to `mcp.ts`.

### 1.1 The hub as an MCP server (what clients connect to)

- **Endpoints.** `POST /mcp` serves every configured server at once;
  `POST /mcp/<server>` serves one server under its bare tool names
  (`handleMcp`, `main.ts:72`). `GET` returns 405 (`allow: POST, DELETE`),
  `DELETE` ends a session (204), `OPTIONS` answers CORS. Body cap 4 MiB;
  JSON-RPC **batches of 1–100 messages are accepted** and answered as an array.
- **Methods offered: only four.** `initialize`, `ping`, `tools/list`,
  `tools/call`. Anything else is `-32601` ("Polygate does not offer …").
  **No resources, no prompts, no sampling, no elicitation, no completions.**
  `capabilities` advertises only `{ tools: { listChanged: false } }`.
  Server-initiated requests from downstream servers are answered: `ping` → `{}`,
  `roots/list` → `{ roots: [] }`, anything else → `-32601`.
- **Sessions.** `initialize` mints a UUID, returned in the `mcp-session-id`
  response header and tracked in an in-memory map (cap 2,000 entries, 24 h
  expiry sweep). The id is **never validated** on later requests — it is only
  used for a `last` timestamp. There is no `Mcp-Protocol-Version` header
  handling and no server-initiated SSE stream (a `GET` is 405, so clients
  re-list tools to pick up changes).
- **Auth and scoping (Polygate's own, not MCP's).** Every request is
  authenticated with a Polygate client API key (`authenticate`, `keys.ts`).
  Access is re-validated on every call (`checkAccess`): key still exists,
  unchanged (SHA-256 fingerprint of the key value), enabled, unexpired, budget
  not exhausted; the hub can be switched off mid-session. Per-server key lists
  (`McpServer.keys`) restrict which keys may use a server. Agent keys are
  opt-in per tool: `agentMcpCatalog` / `saveAgentMcpSelection` record a
  SHA-256 fingerprint of (server signature, tool definition); a tool whose
  definition changed loses consent until re-approved.
- **Tool naming.** Hub names are `<server>__<tool>`, sanitised to
  `[A-Za-z0-9_-]`, capped at 64 chars; over-long names are truncated with a
  6-hex SHA-1 suffix, and collisions get a suffix from `sha1(serverId/tool)`.
  The same map is built for listing and calling.
- **Built-in tools (7, all read-only except `test_route`).**
  `gateway_status`, `list_models`, `list_routes`, `test_route`,
  `recent_errors`, `read_logs`, `list_mcp_servers` — exposed as
  `polygate__<name>` on the hub and bare on `/mcp/polygate`. Tool failures are
  reported as tool errors (`isError: true`) so the model can react; unknown
  tools are protocol errors (`-32602`). Built-ins return both a text rendering
  and `structuredContent`.
- **Management (not MCP wire protocol).** `cleanServer` validates server
  configs (name `^[a-z][a-z0-9-]{0,23}$`, transports `http | sse | stdio`,
  URL must be http(s), relays may not carry MCP); **local (stdio) servers can
  only be added/changed from the desktop app or the root-only manager CLI, never
  from the web dashboard** (`canManageLocal`). `parseImport` reads Claude
  Desktop / Claude Code / Cursor (`mcpServers`), VS Code (`servers`) and
  OpenCode (`mcp`) config formats. `testServer` connects ephemerally and lists
  tools. Secrets sent back masked (`••••••••`) keep their saved value; a masked
  value for a renamed header/env, or a changed origin, is refused rather than
  silently re-sent elsewhere.

### 1.2 The hub as an MCP client (what it connects to)

`McpServer` (`types.ts:103`): `{ id, name, title?, enabled,
transport: 'http' | 'sse' | 'stdio', url?, headers?, command?, args?, env?,
cwd?, routeId?, timeoutSec?, keys?, disabledTools?, created? }`.

- **Three transports, hand-written** (`Channel` interface: `open/send/close`,
  `onMessage/onClose`).
  - `HttpChannel` — Streamable HTTP: POST per message, `Accept:
    application/json, text/event-stream`, `mcp-session-id` and
    `mcp-protocol-version` headers, 30 s per-send deadline, background SSE
    reading of the answer stream, `DELETE` to end a session, 404 with a known
    session id → `SessionExpired` → one reconnect.
  - `SseChannel` — legacy HTTP+SSE (2024-11-05): long GET event stream, the
    server-announced `endpoint` event gives the POST URL; **the endpoint must
    be same-origin or it is refused** (credentials in headers must not leak).
  - `StdioChannel` — newline-delimited JSON-RPC over a child process's stdio.
    Secrets are stripped from the environment (`POLYGATE_*` never passed on);
    on Windows, native `.exe`/`.com` are spawned directly and `.cmd`/`.bat`
    shims go through `cmd.exe` with explicit `%`-doubling quoting; on POSIX the
    child gets its own process group and is killed with `SIGTERM` to the group
    (Windows: `taskkill /pid /T /F`). Stderr is rate-limited into the log
    (20 lines/min).
- **Protocol versions offered:** `['2025-06-18', '2025-03-26', '2024-11-05']`
  (`PROTOCOLS`); the first is offered at `initialize`, the server's answer is
  accepted if it is in the list, else the first is assumed.
- **Client behaviour.** `McpClient` correlates requests by incrementing id,
  per-request timeouts (remote connect 30 s, stdio connect 120 s for
  npx/uvx downloads, tool calls 5–600 s, default 60 s), sends
  `notifications/cancelled` on timeout, answers server `ping`/`roots/list`,
  refreshes the tool list on `notifications/tools/list_changed`, paginates
  `tools/list` (max 20 pages). `syncMcp` reconciles live connections with
  settings (reconnect on signature change — the signature covers transport,
  URL, headers, command, args, env, cwd and route); failed servers are not
  retried for 30 s; `ready()` refuses to reuse a connection made for older
  settings and throws `AccessChanged` if the key/server/tool changed before
  dispatch. Remote servers are reached **through a Polygate route** (direct,
  proxy, proxy pool, WARP — never a relay); the route is part of the connection
  signature, and a server whose route is switched off is refused, not rerouted.
- **No resources/prompts on the client side either.** The client only ever
  calls `initialize`, `tools/list` (paginated) and `tools/call`.

## 2. The Rust option: `rmcp` (official Rust SDK)

### 2.1 What it is, version checked

- `rmcp` is "the official Rust implementation of the Model Context Protocol",
  usable to build both servers and clients.
  Source: https://docs.rs/crate/rmcp/0.17.0 (page crawled 2026-12-11) and
  https://crates.io/crates/rmcp (page crawled 2026-12-11).
- **Version trap — read this first.** The docs.rs page I read is **0.17.0**,
  but the current crates.io README (same crawl date) says "Migrating to 3.x?
  See the migration guide" and "This SDK implements the stable MCP
  **`2026-07-28`** specification while remaining fully compatible with the
  **`2025-11-25`** release and earlier versions". The 0.17.0 docs.rs page is
  therefore a stale line, not the current release. **Pin the exact 3.x version
  from crates.io at port time; do not pin 0.17.0.** The exact latest 3.x patch
  version was not established from a primary source in this pass — verify on
  crates.io when adding the dependency.
- Feature flags (docs.rs 0.17.0; confirmed in substance by the current
  crates.io README Transports table): `client`, `server`, `macros`
  (`#[tool]`), `schemars`, `auth` (OAuth2), TLS backends `reqwest` (rustls,
  "recommended default"), `reqwest-native-tls`, `reqwest-tls-no-provider`;
  transports `transport-io`, `transport-child-process`,
  `transport-streamable-http-client` (+ `-reqwest` default backend),
  `transport-streamable-http-server`, `transport-async-rw`,
  `transport-worker`.

### 2.2 Transports — what exists and the one that does not

Current crates.io README, "Transports" table (crawled 2026-12-11):

| Transport | Feature | Notes |
|---|---|---|
| stdio (server) | `transport-io` | `stdio()` |
| Child process (client) | `transport-child-process` | `TokioChildProcess` + `ConfigureCommandExt` |
| Streamable HTTP (server) | `transport-streamable-http-server` | `StreamableHttpService`, "a Tower service you can mount on any router" (axum/hyper) |
| Streamable HTTP (client) | `transport-streamable-http-client-reqwest` | `StreamableHttpClientTransport::from_uri(...)`, reqwest backend; up to 16 concurrent POSTs (`max_concurrent_requests`), `control_request_timeout` default 5 s |
| Worker / in-process | `transport-worker` | embedding/testing |

- **SSE is not a transport in `rmcp`.** "There is no separate 'SSE transport'
  to configure — it's an implementation detail of Streamable HTTP" (SSE
  parsing behind the `client-side-sse` feature). And, decisively:
  > "The standalone two-endpoint **HTTP+SSE transport** defined in protocol
  > revision `2024-11-05` … is a **deliberate non-goal** for `rmcp`. … it
  > ships **no legacy HTTP+SSE client or server transport**."
  > "Talking to a legacy `2024-11-05`-only server — front it with a proxy
  > that speaks Streamable HTTP, or pin a dependency to a release that
  > predates the transport's removal. `rmcp` will not add the legacy
  > transport back."
  Source: crates.io `rmcp` README, "Legacy HTTP+SSE transport (2024-11-05)
  — intentionally not provided" (crawled 2026-12-11). Polygate's `SseChannel`
  therefore has **no `rmcp` replacement**.
- **Server side fits the planned stack.** `StreamableHttpService` is a Tower
  service mountable on an axum router — the port already plans tokio + axum,
  so the hub can live on the existing gateway router instead of a second HTTP
  server. The client transport is reqwest-based, matching the planned
  reqwest HTTP layer.
- **Protocol versions.** `rmcp` "negotiates automatically on connect — the
  client offers a preferred `ProtocolVersion` and falls back to one the server
  supports" (`ProtocolVersion::LATEST`, `V_2026_07_28`, `KNOWN_VERSIONS`).
  Whether `KNOWN_VERSIONS` still contains Polygate's `2025-06-18`,
  `2025-03-26` and `2024-11-05` was **not verified from a primary source in
  this pass** — check `rmcp::model::ProtocolVersion::KNOWN_VERSIONS` at port
  time. The crates.io README only promises `2026-07-28` and `2025-11-25`
  "and earlier versions", which is not precise enough to rely on.

### 2.3 Server-side shape: static macros vs Polygate's dynamic tools

- `rmcp`'s documented happy path is compile-time: `#[tool]`,
  `#[tool_router]`, `#[tool_handler]` generate the tool's `inputSchema` /
  `outputSchema` from Rust types via `schemars` (JSON Schema 2020-12, the
  dialect the spec requires), and `Json<T>` gives structured output.
  Source: crates.io `rmcp` README, "Tools" (crawled 2026-12-11).
- Polygate's hub tools are **runtime-discovered**: names, schemas and
  availability come from downstream servers at runtime, are renamed
  (`server__tool`), length-capped, and gated per API key and per agent
  fingerprint. **A `#[tool]` macro cannot express a tool that does not exist
  at compile time.** The port must therefore implement the `ServerHandler`
  trait by hand (`list_tools` / `call_tool` dispatching through the hub's own
  registry) and keep Polygate's auth/scoping/consent layer in front of it.
  Whether `rmcp` exposes a runtime tool registry beyond the macro-generated
  `ToolRouter` was **not verified from a primary source in this pass** — do
  not assume one exists; the hand-written `ServerHandler` is the safe plan.
  The 7 built-in tools *can* use `#[tool]` (their schemas are static), but
  they still need the per-key/agent gating wrapped around them.
- Resources/prompts: `rmcp` supports them (`list_resources`,
  `read_resource`, `list_prompts` on `ServerHandler`, capabilities builder
  flags). Polygate offers neither today, so the port should advertise neither
  — do not enable the capabilities just because the SDK offers them.
- Tasks (SEP-1686 long-running tool calls) exist in `rmcp` 0.17.0+; Polygate
  has no equivalent (it uses timeouts + `notifications/cancelled`). Out of
  scope; do not adopt.
- Pagination: `rmcp`'s `list_all_*` helpers walk at most 64 pages
  (`DEFAULT_LIST_ALL_MAX_PAGES`) and then error — Polygate caps at 20 pages
  today. A server with >64 pages of tools would behave differently; keep an
  explicit cap and treat the error as "page manually", per the README.

### 2.4 Client-side shape and Polygate-specific gaps

- `TokioChildProcess` covers stdio servers; `StreamableHttpClientTransport`
  covers modern HTTP servers. Both are `Transport` impls passed to
  `.serve(..)`; any `Transport` impl can be substituted.
- **Gap 1 — legacy SSE servers.** No `rmcp` transport. Options: (a) hand-roll
  a small SSE client that implements `rmcp`'s `Transport` trait (reusing the
  `SseChannel` logic: GET event stream, `endpoint` event, same-origin check,
  POST answers); (b) drop `sse` servers (breaking change for any user with a
  2024-11-05-only server — needs an explicit product decision, not a silent
  porting choice). Do not pin an old `rmcp` to keep SSE.
- **Gap 2 — Polygate routes.** Downstream HTTP must travel via the user's
  chosen route (proxy / proxy pool / WARP), and the route is part of the
  connection identity. `rmcp`'s client transport is "transport-agnostic" with
  a default reqwest backend, but whether a custom `reqwest::Client` (with
  Polygate's proxy/SOCKS configuration) can be injected was **not verified
  from a primary source in this pass**. If it cannot, implement a custom
  `Transport` over Polygate's own reqwest layer. Either way, the route logic
  stays in Polygate code, not in `rmcp`.
- **Gap 3 — stdio process control.** Polygate's `StdioChannel` has
  Windows-specific spawning/quoting, `POLYGATE_*` env stripping, and
  process-group kill semantics. Whether `TokioChildProcess` exposes cwd/env/
  process-group control sufficient to reproduce those was **not verified from
  a primary source in this pass**. Verify before assuming a drop-in; the
  Windows `.cmd`/`.bat` quoting path is the most likely place a naive port
  breaks (a shell interpreting `%VAR%` or quotes).
- **Gap 4 — sessions.** Polygate's hub issues session ids but never enforces
  them. `rmcp`'s Streamable HTTP server implements real sessions (the README
  documents session recovery, reinitialisation timeouts, `with_stateful_mode`
  / stateless mode). Clients that do not echo `Mcp-Session-Id` will break
  under strict enforcement — a behaviour change to test against real clients
  (Claude Desktop/Code, Cursor, VS Code), not just the spec.

## 3. The hand-rolled alternative

Hand-rolled JSON-RPC over axum (server) + reqwest (client) is feasible precisely
because Polygate's MCP surface is narrow: 4 methods, tools only, no resources/
prompts/sampling, no server-initiated streams. The current TypeScript code is
already a hand-rolled implementation, so a port could transliterate it almost
1:1, keeping the batch acceptance, lax sessions, custom routing and stdio
quoting exactly. Cost: Polygate owns all spec-conformance work forever
(protocol-version negotiation, session handling, SSE parsing, JSON-RPC error
codes); every future spec revision is manual work, and there is no
conformance test suite to lean on. This is a fallback, not the first choice.

## 4. Semantic traps (things that look equivalent but are not)

1. **Batches.** Polygate accepts JSON-RPC batches (1–100). The Streamable
   HTTP spec (2025-06-18, below) says the POST body "MUST be a single
   JSON-RPC *request*, *notification*, or *response*". `rmcp`'s server will
   presumably reject batches — verify, and check whether any real client
   relies on batching against Polygate today.
2. **Lax sessions → strict sessions.** See §2.4 Gap 4. Also the spec says a
   missing required session id gets 400 and an expired one 404 (client must
   re-initialize); Polygate today returns neither.
3. **`GET /mcp` 405 is compliant.** The spec allows a GET to either open an
   SSE stream or return 405. Polygate's 405 is fine; do not "fix" it by
   adding a stream nobody asked for.
4. **Header casing is not a trap.** Polygate uses lowercase `mcp-session-id`;
   the spec writes `Mcp-Session-Id`. HTTP header names are case-insensitive.
5. **No `MCP-Protocol-Version` header today.** The spec requires clients to
   send it on requests after initialization; `rmcp` clients will. The Rust
   hub must accept it, not reject unknown headers.
6. **`2025-06-18` is not the current spec.** The MCP spec's current revision
   is newer (the `rmcp` README targets `2026-07-28`); Polygate's
   `PROTOCOLS[0] = '2025-06-18'` is the newest *it* offers. Negotiating up
   is a behaviour change to test, not a free upgrade.
7. **Tool-name validation differs.** Polygate's 64-char cap + SHA-1 suffix is
   its own rule (for Claude/OpenAI/Cursor acceptance). `rmcp` has its own
   tool-name validation (`tool_name_validation.rs` in the repo, contents not
   verified here) — the hub's renaming must run before names reach `rmcp`,
   or names valid in Polygate may be rejected.
8. **`structuredContent` shape.** Polygate returns an object, or
   `{ items: data }` for non-objects. The 2026-07-28 spec (SEP-2106) allows
   any JSON value; older revisions required an object. Keep the object form.
9. **SSE ≠ HTTP+SSE.** "SSE" appears in two places: as the *response format*
   of Streamable HTTP (supported by `rmcp`) and as the *legacy transport*
   (not supported). Do not let the shared acronym hide Gap 1.
10. **OAuth `auth` feature ≠ Polygate auth.** `rmcp`'s `auth` is OAuth 2.x
    for MCP authorization. Polygate authenticates with its own client API
    keys plus per-key/per-tool consent. Do not replace the latter with the
    former; the API-key layer stays in front of the `rmcp` service.

## 5. Recommendation

**Use `rmcp` (3.x, pinned from crates.io at port time) for both sides,
with two hand-written pieces kept in Polygate code:**

- **Hub server:** `rmcp` `server` + `transport-streamable-http-server`
  (`StreamableHttpService` mounted on the existing axum router), with a
  hand-written `ServerHandler` that dispatches `tools/list` / `tools/call`
  through Polygate's runtime hub registry (dynamic downstream tools cannot
  use `#[tool]`; the 7 static built-ins may). Keep Polygate's API-key auth,
  per-server key scoping, agent fingerprint consent, and the
  `canManageLocal` restriction in front of / around the service — none of
  that is `rmcp`'s job.
- **Downstream clients:** `rmcp` `client` + `transport-child-process`
  (stdio) + `transport-streamable-http-client-reqwest` (Streamable HTTP),
  after verifying (a) custom `reqwest::Client` injection for Polygate routes
  or writing a custom `Transport`, and (b) `TokioChildProcess` can reproduce
  the Windows quoting / env-stripping / process-group kill behaviour.
- **Legacy SSE:** hand-roll one small `Transport` impl for the 2024-11-05
  HTTP+SSE client (porting `SseChannel`, including its same-origin endpoint
  check), *or* take an explicit decision to drop `sse` servers. Do not pin
  an old `rmcp` for it.
- **Verify before coding:** `ProtocolVersion::KNOWN_VERSIONS` coverage of
  `2025-06-18` / `2025-03-26` / `2024-11-05`; batch handling of the
  `rmcp` server; runtime tool registration options; session enforcement
  behaviour against the real clients Polygate users use.

## Sources

- Polygate (reference copy, read-only):
  `~/workspace/polygate-port/original/backend/mcp.ts`,
  `~/workspace/polygate-port/original/backend/types.ts`,
  `~/workspace/polygate-port/original/backend/main.ts`.
- `rmcp` 0.17.0 docs: https://docs.rs/crate/rmcp/0.17.0 — "the official Rust
  implementation of the Model Context Protocol"; feature flags; transport
  table (stdio / streamable HTTP pairs). Crawled 2026-12-11.
- `rmcp` current README / crates.io: https://crates.io/crates/rmcp —
  3.x migration note; "implements the stable MCP `2026-07-28` specification
  while remaining fully compatible with the `2025-11-25` release and earlier
  versions"; Transports table; "Legacy HTTP+SSE transport (2024-11-05) —
  intentionally not provided"; pagination cap (64 pages); `Json<T>`
  structured output; JSON Schema 2020-12. Crawled 2026-12-11.
- `rmcp` repository: https://github.com/modelcontextprotocol/rust-sdk —
  feature-flag table (`transport-streamable-http-client-reqwest`,
  `transport-streamable-http-server`, TLS backends); `FEATURES.md`
  referenced for resources/prompts/sampling/roots/logging/completions.
- MCP specification, Transports (2025-06-18):
  https://modelcontextprotocol.io/specification/2025-06-18/basic/transports —
  two standard transports (stdio, Streamable HTTP); single MCP endpoint
  supporting POST and GET; POST body MUST be a single JSON-RPC message;
  request → `application/json` or `text/event-stream`, notification/response
  → 202; `Mcp-Session-Id` assignment/echo; `MCP-Protocol-Version` header;
  Origin validation, localhost binding, authentication. (Streamable HTTP
  "replaces the HTTP+SSE transport from protocol version 2024-11-05".)
