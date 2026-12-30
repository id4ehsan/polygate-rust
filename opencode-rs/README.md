# opencode-rs — Polygate's OpenCode subset interface

Status: **interface + lifecycle logic only. No agent execution core.**
This crate does not run an agent, does not answer prompts, and must not be
presented as an OpenCode replacement. The pinned OpenCode 2.7.0 sidecar
remains the only execution engine. Feasibility analysis:
`rust/research/opencode.md`.

## What is here

Traced from `original/backend/agent.ts` and `original/backend/agent-engine.ts`
(the only Polygate code that talks to the engine):

- `api` — request shaping for every `/api/...` call Polygate makes
  (info/config/skill/model/agent self-test, sessions, messages with cursor
  history, prompt with files/skills/delivery, inbox, interrupt, agent/model
  switch, permissions + saved permissions, forms, revert stage/commit/clear,
  experimental instruction entries, MCP list, event stream), Basic-auth
  header, `{data}` envelope unwrapping, and `engine()`'s error mapping.
  Typed response shapes preserve unknown fields. `Transport` is a seam: the
  backend core supplies HTTP; tests supply fixtures.
- `events` — incremental SSE parser (split multi-byte characters, bad-event
  skipping) and the event vocabulary the controller/UI handle, with
  `Unknown` preserved.
- `config` — `ENGINE_PERMISSIONS`, the five mode agents, `engineConfig`
  JSON exactly as Polygate writes it, protected-folder rules, engine paths,
  `engineEnv`, shell choice, the OpenCode Free presented-version check, and
  self-test evaluation over fetched payloads.
- `install` — pinned packages (Windows x64/arm64, SHA-512 integrity),
  registry allow-list, tarball verification (SHA-512 → gunzip → tar-pick
  only `opencode.exe` + `package.json` → `MZ` → name/version → manifest),
  exe re-hash, prune candidates, bundled-engine candidates. The download
  itself is the caller's; no HTTP client is bundled.
- `engine` — status presentation, `serve` spawn arguments, Windows
  tree-kill, crash/restart policy, config-file set + hashes, tamper
  detection (`configChanges`).
- `unsupported` — `NativeAgentCore`: every execution operation
  (create session, prompt, tools, compaction, subagents, Code Mode)
  returns an explicit `Unsupported` error. It never fabricates a response.

## Gaps (explicit)

- **No execution core**: no model loop, no tools (read/edit/write/patch/
  shell/glob/grep/webfetch/websearch/question/skill/subagent/execute),
  no session persistence or history projection, no compaction/title
  generation, no permission asking, no forms, no snapshots/diff engine,
  no MCP client, no skills loading, no plugin host, no Code Mode JS
  runtime, no provider layer. That is the bulk of OpenCode; see the
  research note for effort and fidelity risks.
- No HTTP client, async supervision, file watching, or timers: the backend
  core owns those and calls the decision logic here.
- No download streaming/progress/cancel: `verify_tarball` takes complete
  bytes (≤300 MiB cap enforced); streaming SHA-512 + progress is caller work.
- PAX `size` headers that disagree with the tar header are rejected as
  damage (the TS `TarPicker` trusts them mid-stream); equivalent for
  well-formed npm tarballs, stricter otherwise.
- Pinning covers all six desktop platforms OpenCode 2.7.0 ships
  (Windows/Linux/macOS x x64/arm64, SHA-512 + exe SHA-256 each;
  2026-12-27, Bob queued mac/Linux bundling). Windows-x64,
  linux-x64 and darwin-arm64 are bundled; the rest use the verified
  runtime download. The Linux `-musl` variants are not pinned.
- Not wired into the front door or desktop shell; nothing here is live.

## Tests

Offline fixture tests (`tests/subset.rs`, `tests/fixtures/`) mirror the
shapes in `original/tests/fixtures/fake-opencode.ts`:

```sh
export TMPDIR=$HOME/.tmp
export CARGO_BUILD_BUILD_DIR=$HOME/workspace/.cache/cargo-build/opencode-rs
cargo test --offline --manifest-path rust/opencode-rs/Cargo.toml
cargo clippy --offline --all-targets --manifest-path rust/opencode-rs/Cargo.toml
```
