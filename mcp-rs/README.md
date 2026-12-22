# mcp-rs — Polygate MCP hub

Port of `original/backend/mcp.ts` (588 lines) per `rust/research/mcp.md`.
Tools-only hub: `initialize`, `ping`, `tools/list`, `tools/call` (anything
else `-32601`), 7 built-in tools, downstream stdio / Streamable HTTP /
legacy HTTP+SSE servers renamed `<server>__<tool>` (64-char cap, SHA-1
suffix, collision suffix), per-key scoping, agent fingerprint consent,
batch 1–100, 4 MiB body cap, lax sessions (issued, never validated),
GET 405 / DELETE 204 / OPTIONS CORS, management validation
(`cleanServer`/`slug`/`parseImport`, masked-secret rules, `canManageLocal`
gate as a boolean input), agent catalog/selection, status shapes.

## rmcp decision (research §5, verified against the actual crate)

- **rmcp 3.13.0** pinned exact (current 3.x on crates.io, checked
  2026-12-12; not the stale 0.17.0 docs line). Features: `server`,
  `client` only — no `macros`/`schemars` (dynamic tools), no `auth`
  (Polygate API keys stay in front).
- `rmcp_glue::HubHandler` is the hand-written `ServerHandler`:
  `list_tools`/`call_tool` dispatch through the hub registry,
  `supported_protocol_versions` narrowed to Polygate's three
  (`2025-06-18`, `2025-03-26`, `2024-11-05` — all present in rmcp
  3.13's `KNOWN_VERSIONS`, verified in source), capabilities tools-only.
- The HTTP surface is **not** rmcp's `StreamableHttpService`: it enforces
  strict sessions and single-message bodies, which would break batch
  clients and lax-session clients (research traps 1–2). That is a
  client-visible change for Bob to approve. Dispatch is shared, so
  mounting the rmcp service later is routing, not a rewrite.
- Downstream channels are ported 1:1 behind `HttpTransport` because
  rmcp's client transport cannot take Polygate's routed fetcher
  (proxy/pool/WARP, route = connection identity; never a relay, never
  silently rerouted), rmcp ships no legacy HTTP+SSE transport, and stdio
  needs `POLYGATE_*` env stripping + process-group kill + Windows
  `.cmd`/`.bat` quoting. The legacy SSE channel is additionally exposed
  as `rmcp_glue::LegacySseTransport: Transport<RoleClient>` with the
  same-origin endpoint check.

## Integration API (coordinator)

```rust
let hub = Hub::new(HubDeps {
    directory,   // impl Directory: key_exists / route_kind / default_route
    access,      // impl AccessControl: authenticate(headers) + check_access(principal)
    builtins,    // impl BuiltinProvider over gateway state (7 tools)
    http,        // impl HttpTransport over the routed fetcher (ReqwestTransport = direct-only, refuses other routes)
    version, log, channel_factory: None,
}, settings.mcp.clone());
router = router.merge(mcp_rs::http::router(hub.clone()));
hub.sync(settings.mcp) on settings change; hub.stop() on shutdown;
hub.mcp_state(can_manage_local, desktop) / hub.server_status(&s) /
hub.agent_catalog(agent_key) / hub.validate_agent_selection(..) /
hub.test_server(&s) / hub.reconnect(id) for admin routes;
types::clean_server(..) / parse_import(..) / slug(..) for management.
```

## Gaps

- `BuiltinProvider` is implemented by backend-rs
  (`backend-rs/src/builtins.rs`) over settings/models/event log/hub;
  `test_route` for non-direct routes is a tool error (exit transport
  not ported). `UnwiredBuiltins` remains the honest default for
  other hosts.
- Routed HTTP not wired: `ReqwestTransport` refuses non-`direct` routes
  explicitly. Coordinator injects the proxy/pool/WARP fetcher.
- Stdio stderr rate-limiting (20 lines/min) delegated to the log sink.
- Windows stdio paths compile-guarded (`cfg(windows)`) but untested here
  (Linux VM); `quote_cmd_arg` itself is unit-tested.
- `settle()` (wait-for-connect after save) not ported; `connect` is
  awaitable directly.
- No live downstream servers tested; mocks are in-process + loopback
  HTTP/SSE + a real python3 stdio child.

## Tests

11/11 tests, clippy `-D warnings` clean, fmt clean. `cargo test` offline:
hub list/call/builtins/agent-consent, HTTP batch/sessions/methods/auth,
management validation, SSE parser, legacy SSE loopback + rmcp Transport,
stdio child with env stripping, rmcp handler info.
