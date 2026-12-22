# agent-rs — Polygate agent interface

Interface shape of `original/backend/agent.ts` (1111 lines, `agentApi`)
plus the engine routes in `backend/admin.ts:772-780`, against
`rust/opencode-rs` (API shaping / events SSE / engine supervision /
`NativeAgentCore`).

## What is here

- `routes::ROUTES`: all 44 routes (4 engine + 40 agentApi) with method,
  path and operation name; desktop-only gate ("The agent runs in the
  desktop app only", 404) in the router, as admin.ts does.
- `service::AgentService`: the operation surface (`call(op, query, body)
  -> (status, JSON)`, `events(session, last_event_id) -> SSE stream`).
  Status conventions preserved (202 engine install, 409 undo conflict
  shape is the implementor's body, GatewayError-style
  `{error:{type,message}}`).
- `events::EventJournals`: per-session journal, `id: <epoch>:<seq>`
  framing, `pg_<n>` ids, controller stamp, 2048-entry/1 MiB retention,
  Last-Event-ID replay window, `agent.replay` reset + `agent.state`
  frames, 15 s `: ping` heartbeat in the router. Polygate event types:
  `agent.stream/paused/approval.blocked/approval.auto/mode/changes/
  undone/deleted/replay/state`.
- Modes (`ask/accept-edits/plan/rules/full` -> engine agent names +
  descriptions), `FULL_CONSENT`, `note_for` approval consent notes,
  `session_title` cleaning.

## What is NOT here (explicit)

Execution. `service::NativeAgentService` delegates to
`opencode_rs::NativeAgentCore` and returns **501 `agent_unsupported`**
for every operation, including events. No fake sessions, messages,
approvals or events. The pinned OpenCode sidecar remains the only
engine; a native core (model loop, tools, Code Mode, subagents,
compaction; 4–8 months to parity per research/opencode.md) is Bob's
pending funding decision.

The `agent-*.ts` modules (trust, permissions, library, terminal, git,
project, chains, merge, recovery, attachments, backups, paths) are not
ported here — they belong with the sidecar-backed `AgentService`
implementation the coordinator builds over opencode-rs transport.
`GET/POST /admin/agent/mcp` should delegate to mcp-rs
`agent_catalog`/`validate_agent_selection`.

## Integration API (coordinator)

```rust
router = router.merge(agent_rs::http::router(service, Arc::new(|| desktop)));
// service: impl AgentService over opencode-rs Client/Transport + agent-* logic,
// merged behind the admin auth gate.
```

## Tests

5/5 tests, clippy `-D warnings` clean, fmt clean. Offline: route-table completeness/no-dupes, modes/notes/titles, journal
replay window, native service never fakes, router desktop gate +
dispatch + SSE framing with a mock service.
