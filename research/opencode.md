# OpenCode 2.3.0 sidecar — Rust replacement feasibility

Checked 2026-12-12. Polygate side: `original/` (v0.7.2, read-only) —
`backend/agent-engine.ts` (565 lines), `backend/agent.ts` (1,111 lines),
the other `backend/agent-*.ts` helpers, `backend/admin.ts`,
`scripts/build-desktop-full.ts`, `tests/fixtures/fake-opencode.ts`.
Upstream: opencode.ai docs (primary, opened 2026-12-12) plus web search
corroboration; anything not verified from a primary source is marked
**UNVERIFIED**. Companion crate: `rust/opencode-rs/` (interface only).

## 0. Version — no discrepancy in the pin, stale comments around it

- `ENGINE_VERSION = '2.3.0'` (`backend/agent-engine.ts:21`). HANDOFF's
  "OpenCode 2.3.0" is correct for `original/`.
- The bridge identity recipe also presents `version: "2.3.0"`
  (`vendor/bridge/identity.js` `DEFAULT_RECIPE`), and
  `tests/agent-compatibility-diagnostics.test.ts` asserts both.
- Stale traces of earlier pins remain and must not be read as current:
  comments citing **2.2.5** behaviour (`agent.ts` event stream/MCP
  debounce/step files, `agent-attachments.ts` PromptInput), tool fixtures
  captured from 2.2.5 and 2.0.32 (`tests/fixtures/opencode-2.2.5-windows-tools.json`,
  `opencode-2.0.32-windows-tools.json`, 12 tools each), a 2.3.2 regression
  test, and `README.md:333` naming the wrong packages
  (`@opencode-ai/core` / `opencode-ai` — those are the V1 line; the pin is
  `@opencode/cli-windows-*`). `backend/proxy-engine.ts` still sends a
  `opencode/latest/2.1.4/cli` UA in one probe — unrelated to the engine pin.
- Upstream has moved on: search results consistently report 2.5.1 as the
  newest 2.x (2026-12-09) with a parallel 1.19.x line. **UNVERIFIED**
  against a primary release page in this pass; either way Polygate is
  pinned and self-tests the exact version, so upstream drift does not
  affect the port until Bob approves a pin bump.

## 1. How Polygate uses OpenCode today

### 1.1 Download, pin, install (`agent-engine.ts`)

- **Windows desktop only.** `ENGINE_PACKAGES` has exactly two entries:
  `@opencode/cli-windows-x64` and `@opencode/cli-windows-arm64`, each with
  a pinned npm SHA-512 integrity. Install on non-Windows throws
  `agent_desktop_only` (404); unknown arch throws
  `agent_engine_unsupported` (501). There is no Linux/macOS agent today.
- Download: `https://registry.npmjs.org/<pkg>/-/<base>-2.3.0.tgz`,
  registry allow-listed (`assertRegistry`: HTTPS, exact host, no port/
  credentials, checked again on the final URL, redirects refused),
  300 MiB cap, 15 min timeout, cancellable, progress in status.
- Streaming verify: SHA-512 over the tarball as it downloads; a hand-rolled
  `TarPicker` extracts **only** `package/bin/opencode.exe` and
  `package/package.json` (pax path/size honoured, everything else skipped
  whatever its name), then `MZ` magic and package name/version checks.
  Staging dir → atomic rename into `<agent>/engine/2.3.0/` with
  `manifest.json` `{version, package, integrity, exeSha256, installedAt}`;
  old version folders and `.download-*` leftovers pruned (~250 MB/engine).
- Before every start the exe is re-hashed against `exeSha256`
  (`agent_engine_changed` on mismatch). A **bundled** engine (Full build,
  `scripts/build-desktop-full.ts` pre-downloads the same pinned package
  into `agent/2.3.0/`) is found beside the backend/cwd/Electron resources
  and must match package+integrity pin; a user-installed engine wins.
- Admin surface: `GET /admin/agent/engine`,
  `POST …/engine/install` (202, async), `…/install/cancel`, `…/start`,
  `…/stop` (`backend/admin.ts:774-778`).

### 1.2 Spawn, supervise, config, env

- Spawn: `opencode.exe serve --hostname 127.0.0.1 --port <free port>`,
  cwd = `<agent>/home`, stdin ignored, stdout/stderr appended to
  `engine.log` (rotated >5 MiB), window hidden. Random 24-byte base64url
  password per launch; clients use Basic auth `opencode:<password>`.
  The password never reaches the dashboard (`engineConnection()` only).
- Health: poll `GET /api/info` (2 s timeout, 150 ms interval, 30 s cap),
  then **self-test** (§1.4) plus config-tamper check; any problem kills
  the engine — it is never used with a configuration it was not given.
- Crash supervision: restart after 1/2/5/10/30 s, give up after >5 crashes
  in 10 min; user start resets the count. Stop: `taskkill /pid /T /F`
  (tree — shell children), 5 s grace. Config folder is **watched** while
  running (OpenCode hot-reloads config); any change Polygate did not write
  stops the engine as tampering. `syncEngineModels()` rewrites config to
  refresh the model list and re-arms the watch with the new hashes.
- Paths (`enginePaths`, root = `POLYGATE_AGENT_DIR` or `<state>/agent`):
  `engine/2.3.0/`, `home/{config/opencode,cache,state,userhome}`,
  `data/` (shortened past 110 chars for Git snapshot path limits),
  `skills/`, `engine.log`. Polygate's own records live alongside:
  `turns/`, `rules/`, `trust/`, `projects/`, `library.json`, `folders.json`,
  `paused.json`, backups.
- Env (`engineEnv`): user's env minus `POLYGATE_*`/`OPENCODE_*`/`XDG_*`,
  plus isolated `XDG_CONFIG/DATA/CACHE/STATE_HOME`, `OPENCODE_TEST_HOME`,
  `OPENCODE_PASSWORD`, `POLYGATE_AGENT_KEY` (Polygate's own client key for
  the agent, `backend/keys.ts`), and disable switches:
  `OPENCODE_DISABLE_PROJECT_CONFIG`, `OPENCODE_CONFIG_PROJECT_DISABLE`,
  `OPENCODE_DISABLE_CLAUDE_CODE{,_SKILLS}`, `OPENCODE_DISABLE_AUTOUPDATE`,
  `OPENCODE_DISABLE_MODELS_FETCH`. Project config, Claude Code files and
  project skills are off **whether or not a folder is trusted**
  (`agent-trust.ts`); only Polygate-applied instruction entries reach the
  agent (§1.3).
- Config (`engineConfig` → `opencode.json`, 1-space JSON, plus the
  `polygate-scrub` JS plugin that strips `OPENCODE_PASSWORD`/
  `OPENCODE_SERVER_PASSWORD`/`POLYGATE_AGENT_KEY` from shell-command env;
  anything else in the config folders is deleted):
  - `update: "disable"`, `share: "disabled"`, `snapshots: true`,
    `shell:` PowerShell 7 if present else Windows PowerShell.
  - One provider `polygate`: package `@ai-sdk/openai-compatible`,
    `settings.baseURL = <gateway>/v1`, `apiKey: {env:POLYGATE_AGENT_KEY}`;
    models = tool-capable catalog models from enabled providers plus
    usable model chains, each with context/output limits (unknown →
    32k window, output `min(32k, window/2)`) and `low/medium/high`
    reasoning variants (`body.reasoning_effort`).
  - `policies`: `provider.use *` deny, `provider.use polygate` allow —
    no other provider can be used even if credentials exist.
  - `permissions`: shared ordered rules (`*/* ask`; read/glob/grep/
    question/skill/webfetch/websearch allow; `.env` reads ask; edit/shell/
    external_directory/subagent ask) + protected-folder denies
    (`external_directory`/`read`/`edit` on Polygate's own folders, last).
  - `agents`: five primary agents, one per Polygate mode — `polygate-ask`,
    `-accept-edits` (+edit allow), `-plan` (edit/shell/subagent/
    `polygate_shared_*` deny), `-rules` (+edit allow; controller checks
    commands), `-full` (no extra rules — only the live controller answers
    yes, so Full cannot persist across restart).
  - `websearch: {provider: "exa"}` (keyless; queries leave the machine —
    owner's explicit choice, allowed without asking in every mode).
  - `skills: [<agent>/skills]` — Polygate's library only, plus built-ins.
  - Optional `mcp.servers.polygate_shared`: remote MCP at `<gateway>/mcp`,
    Bearer agent key, `oauth: false`, `codemode: false` (tools listed
    directly, each call approval-gated; plan mode denies them).

### 1.3 HTTP API surface Polygate calls

All calls go through `engine()` in `agent.ts` (30 s timeout, Basic auth,
`{data}` envelope unwrapped except history/children, 404-on-session-route
→ `agent_session_not_found`, other errors truncated to 300 chars) or the
self-test/health fetches in `agent-engine.ts`. Complete list:

| Area | Calls |
| --- | --- |
| Self-test/health | `GET /api/info[?directory=]`, `GET /api/config?directory=`, `GET /api/skill?directory=`, `GET /api/model?directory=`, `GET /api/agent?directory=` |
| Sessions | `POST /api/session` `{title, agent, model:{providerID:"polygate",id,variant?}, location:{directory}}`; `GET /api/session?directory=`; `GET /api/session?parentID=&directory=&limit=100` (children); `GET/PATCH{title}/DELETE /api/session/:id`; `GET /api/session/active` |
| Messages | `GET /api/session/:id/message?limit=200&order=asc` then `&cursor=` pages; `GET /api/session/:id/context`; `GET /api/session/:id/diff` (display metadata only) |
| Prompt/inbox | `POST /api/session/:id/prompt` `{text, delivery:"steer"\|"queue", files?:[{name,uri:"data:…;base64,…",source:{type:"inline"}}], skills?:[{id,name}]}`; `GET /api/session/:id/inbox`; `DELETE …/inbox/:inbox`; `PATCH …/inbox/:inbox {delivery:"steer"}` |
| Control | `POST /api/session/:id/interrupt`; `POST …/agent {agent}`; `POST …/model {model}` |
| Permissions | `GET /api/session/:id/permission`; `POST …/permission/:req/reply {decision:"once"\|"reject", message?}` — **never** the engine's saved "always"; `GET /api/permission/saved` + `DELETE /api/permission/saved/:id` (Polygate deletes any saved rules before creating a session) |
| Forms (question tool) | `GET /api/session/:id/form`; `POST …/form/:form/reply {answer}`; `DELETE …/form/:form` |
| Undo | `POST /api/session/:id/revert/stage {messageID, files:false}` (history only — Polygate restores bytes from its own backups); `POST …/revert/commit`; `DELETE …/revert` |
| Instructions | `PUT/DELETE /api/experimental/session/:id/instructions/entries/polygate-{global,project}` `{value:{text,source}}` before every prompt |
| Skills/MCP | `GET /api/skill?directory=` (also polled until it matches Polygate's library, ≤15×200 ms); `GET /api/mcp?location[directory]=` (poll until `polygate_shared` connected, 30 s) |
| Events | `GET /api/event?directory=` SSE, one stream per working folder, reopened on restart; volatile/server-wide in 2.2.5, filtered per folder by the controller |

Events the controller/UI handle: `server.connected/heartbeat`,
`session.created`, `session.agent.selected`, `session.inbox.{enqueued,
delivered,cancelled,delivery.changed}`, `session.execution.{started,
succeeded,failed,interrupted}`, `session.retry.scheduled` (controller
interrupts after 3 retries and pauses the session), `session.step.ended`
(files, Git projects only), `session.text/reasoning.{started,delta,ended}`,
`session.tool.{input.started,called,progress,success,failed}` (incl.
nested Code Mode `metadata.toolCalls`), `session.usage.updated`,
`permission.{asked,replied}`, `form.{created,replied,cancelled}`.
Message history shapes: `user` (text/files/skills), `assistant` content
parts (`text`/`reasoning`/`tool` with state), `idle` (outcome/error),
`agent-switched`.

### 1.4 Self-test (the contract a replacement must pass)

After every start, with the config Polygate wrote: `/api/info` version is
exactly 2.3.0; `/api/config` documents are only Polygate's config dir/file
and its MCP block matches (key substituted); `/api/skill` offers only
Polygate-library skills plus built-ins `opencode`/`report`/`browser` at
`skill://<id>/SKILL.md` or `/builtin/<id>.md`; `/api/model` offers only
`polygate` models; `/api/agent` permission lists for `build` and each mode
agent contain Polygate's rule sequence with nothing allowing more after
it. `tests/fixtures/fake-opencode.ts` encodes the same contract for tests.

### 1.5 Version presentation to OpenCode Free

The engine's model requests go to Polygate's gateway `/v1` with the agent
key; for OpenCode Free models the bridge (`vendor/bridge/identity.js`)
presents an OpenCode CLI identity whose recipe version must equal the
engine pin. `presentedOpenCodeVersion()` (`backend/providers.ts`) reads
the recipe; `freeIdentityProblem()` blocks Free models (in the model list,
at engine start — after a `syncIdentity()` attempt — and in the gateway
for agent-key traffic, 403 `agent_engine_outdated`) when presented ≠
2.3.0, unless the user enabled `agentFreeAllowDrift`. Rationale in code:
a different bridge version's tool translation is not verified against
this engine. Consequence for a native core: its tool list/schemas/order
and request shape are part of the Free gate fingerprint (fixtures capture
the 12-tool list; identity tests check tool profiles per version), so a
replacement that changes tools risks Free models being refused upstream
even if everything else works. That risk cannot be retired offline.

### 1.6 Workspace / file / terminal features: Polygate's, not the engine's

Much of the Agent feature is already Polygate code a Rust port keeps
regardless of engine: folder trust inventory/consent (`agent-trust.ts`),
project instructions/templates (`agent-project.ts`), skill library
(`agent-library.ts`), permission decision layer incl. project rules and
hardened git-inspection commands (`agent-permissions.ts`), attachments
validation (≤8 files, ≤10 MiB, inline only), model chains metadata,
turn recording with exact-byte backups + merge undo (`agent-backup.ts`,
`agent-merge.ts`, journalled undo in `agent.ts`), Git status inspection
(consent-gated, `agent-git.ts`), the user's own terminal panel
(`agent-terminal.ts` — separate from the agent's shell tool, env-scrubbed,
≤4 concurrent), pause/recovery records, and the whole React UI
(`src/agent*.tsx`, `agent-logic.ts` transcript/reconnect logic).
The engine contributes: session store + history projection, the agent
loop, tools, permission asking, forms, subagent child sessions, skills
loading, MCP client, snapshots/diff, compaction, title generation,
retry/backoff, config loading/reload, and the event stream.

## 2. Subset actually used vs full OpenCode

Used (must be replaced): the §1.3 API, the §1.2 config semantics
(providers/policies/permissions/agents/plugins/skills/mcp/websearch/
snapshots/shell), 12 built-in tools as captured in fixtures
(`edit, glob, grep, question, read, shell, skill, subagent, webfetch,
websearch, write, execute` — plus `patch` for supported GPT models per
upstream docs, which `agent.ts` already handles), Code Mode `execute`
(JS runtime calling the tool catalog, nested permission checks), child
sessions, forms, saved-permission storage (only to delete), instruction
entries (experimental API), Exa web search, remote MCP client with
direct tool listing, Git snapshots behind diff/revert, compaction and
context projection, session titles, usage/cost accounting.

Not used (need not be replaced): TUI, desktop/web UI, IDE integration,
all other providers and their auth/OAuth, models.dev catalog fetching
(disabled), share links (disabled), commands/slash templates from the
engine (Polygate templates are its own), LSP (V2 docs: not run — search
corroboration, **UNVERIFIED** primary), todos (off by default in V2 per
migration docs), worktree/session-move Code Mode namespaces, browser
namespace, image generation, plugin ecosystem beyond the one scrub hook,
project/global config discovery (disabled), auto-update (disabled),
the background service mode, `run`/`attach`/CLI surface. That is a large
fraction of the product — but the remaining subset is still a complete
coding-agent engine, not a shim.

## 3. Upstream: licence and architecture

- Canonical repo is **`anomalyco/opencode`** (formerly `sst/opencode`,
  which redirects; SST rebranded to Anomaly). The archived
  `opencode-ai/opencode` is a different, older project (now Crush) —
  do not confuse them; the V1 npm package is nevertheless `opencode-ai`
  and the V2 package `@opencode/cli` with per-platform
  `@opencode/cli-<os>-<arch>` binaries. Multiple independent sources
  agree; the repo page itself was not opened in this pass, so treat the
  move as corroborated, not primary-verified.
- **Licence: MIT** ("Copyright (c) 2025 opencode"), identical at V1 and V2
  tags per corroborating sources; Polygate's `THIRD_PARTY_NOTICES.md`
  already treats the CLI as run under its upstream licence as a separate
  process. **UNVERIFIED** from the primary `LICENSE` file in this pass —
  verify before copying any upstream code/prompts/tool descriptions into
  the port (MIT permits it with notice, but the notice must be kept).
  Note the scrub plugin and config Polygate writes are Polygate's own.
- Architecture (primary docs): V2 is a breaking rewrite — new plugin API,
  new server API/client contracts (`/api/...`, `{data}` envelopes), native
  plural config (`providers/agents/permissions[]/mcp.servers/skills[]`,
  ordered last-match-wins permission rules, `bash→shell`, `task→subagent`,
  `write/patch→edit`), V1 config still normalised in memory
  (https://opencode.ai/docs/migrate-v1). Tools and permission actions are
  documented at https://opencode.ai/docs/tools and
  https://opencode.ai/docs/permissions (both opened 2026-12-12):
  read/glob/grep/edit/write/patch/shell/webfetch/websearch/question/
  skill/subagent/execute (+experimental generate_image, browser and
  worktree Code Mode namespaces), external-directory checks, saved
  approvals. Client-server throughout: every UI talks to the same HTTP
  server Polygate drives. Implementation language of the V2 binary
  (TypeScript/Bun-compiled per secondary sources) is **UNVERIFIED**
  primary and does not matter for a clean-room subset.
- The API is labelled experimental upstream (secondary source) and moves
  fast (2.3.0 → 2.5.1 in weeks): pinning, as Polygate does, is load-bearing.

## 4. Rust building blocks

No crate is an OpenCode-subset engine; the pieces are generic:

- **Agent frameworks**: `rig-core` is the consolidated Rust LLM/agent
  library (providers, tool calling, streaming; MIT; frequent breaking
  releases — pin it). Others (swiftide, genai, async-openai, adk-rust,
  autoagents) are narrower or younger. Search-corroborated versions
  (rig-core 0.47.x, 2026-12) are **UNVERIFIED** against crates.io in this
  pass. Even with Rig, Polygate needs only an OpenAI-compatible streaming
  client to its own gateway — a hand-rolled loop over the existing
  gateway/axum stack is arguably less dependency than a framework whose
  abstractions (preamble/tools/memory) do not match session/event/
  permission semantics. Framework choice does not remove the hard parts
  (§5); it mainly buys provider wire formats Polygate does not need.
- **MCP**: `rmcp` (official Rust SDK; see `rust/research/mcp.md`) for the
  `polygate_shared` remote client.
- **JS runtime for Code Mode + plugin hook**: `rquickjs`/`boa` class
  engines (cf. happy-dom research: JS-only, no DOM — Code Mode needs no
  DOM, only tool-catalog bindings, `fetch`, and isolation). Feasible but
  a security-sensitive surface: nested calls must enforce permissions,
  timeouts, and output caps exactly.
- **Search**: `grep`/`glob` over `ignore`/`globset`/`regex` class crates
  or a bundled ripgrep equivalent; semantics (hidden files, limits,
  timeouts, previews) must match tool descriptions models were tuned on.
- **Snapshots/diff**: system Git (already required for undo) or `gix`;
  Polygate deliberately does not trust engine snapshot bytes for undo.
- **Reference implementations**: `aaif-goose/goose` (Apache-2.0, Rust
  agent product, not a library) and upstream's own Rust desktop rewrite
  (`anomalyco/opencode-rune`, MIT, search result only) prove a Rust agent
  is possible; neither is a drop-in subset. **UNVERIFIED** beyond search
  snippets; do not plan around them without a spike.

## 5. Effort and fidelity risks

Rough sizing for the used subset only, one experienced Rust dev, including
tests against the fake-opencode contract and Polygate's agent test suite
(~20 agent test files). Estimates, not commitments:

| Piece | Effort |
| --- | --- |
| HTTP server + session store + history/context projection + event bus/SSE + inbox/steer/queue | 3–5 weeks |
| Model loop: OpenAI-compat streaming, tool-call assembly, retries, compaction, titles, usage | 3–5 weeks |
| 12 tools + patch, permission asking/saved rules, forms/question, external-directory logic | 3–5 weeks |
| Subagents/child sessions, skills loading, instruction entries, config load/reload/watch | 2–3 weeks |
| Code Mode JS runtime + catalog + nested permissions; scrub-plugin equivalent | 2–4 weeks |
| MCP client (rmcp), Exa websearch, webfetch conversion | 1–2 weeks |
| Snapshots/diff/revert, Windows shell semantics (PowerShell scanning for permission resources), path/case rules | 2–4 weeks |
| Migration of existing user sessions/data, Free-gate validation, hardening, live model testing | 2–4 weeks, partly blocked on live testing |
| **Total** | **~4–8 months** to behavioural parity; a demo loop is weeks, parity is not |

Fidelity risks, in order:

1. **Model behaviour**: system prompts, tool descriptions/schemas, output
   truncation, compaction summaries and title prompts are upstream's and
   only partly observable (tool fixtures exist for 2.2.5; prompts do not
   in `original/`). A clean-room core will behave differently even if
   every API shape matches. Copying prompts/descriptions needs the MIT
   notice kept and a decision that behavioural cloning is intended.
2. **OpenCode Free gate**: tool fingerprint + presented version (§1.5).
   Failure mode is Free models refused for agent traffic; only a live
   test settles it, and upstream can move the gate.
3. **Session data compatibility**: existing users' sessions live in the
   engine's data dir in an undocumented store (**UNVERIFIED** format —
   secondary sources say SQLite). A native core either reads it, migrates
   it, or orphans history/undo. Polygate's own turn records reference
   engine message ids.
4. **Permission/shell scanning**: shell resources are scanner-produced
   command strings (compound commands split, external dirs inferred).
   Under-approximation is a security regression in ask/rules modes;
   Polygate's controller rules assume engine resources are exact.
5. **Event/history races**: the controller already encodes hard-won
   invariants (volatile stream, no history watermark, gap → unsafe turn).
   A replacement must preserve event ordering/durability semantics or
   undo recording breaks silently.
6. **Windows specifics**: PowerShell command semantics, path case-folding,
   Git snapshot path limits, tree-kill, file locking/formatters after
   edits. The agent is Windows-only today; a Rust core could enable
   Linux, but that is new scope, not parity.
7. **Experimental APIs**: instruction entries and the `/api` surface move
   between 2.x releases; the subset must be re-pinned per engine version
   Polygate claims compatibility with — or the native core defines its
   own contract and the controller changes with it (then fake-opencode
   parity is the wrong target; decide explicitly).

## 6. Verdict

- **Feasible, not a checkpoint.** Replacing the pinned OpenCode subset in
  Rust is a multi-month agent-engine project (~4–8 months to parity),
  comparable to the captcha-happy decision in kind: the interface is
  small, the semantics behind it are the product.
- **Done in this checkpoint** (`rust/opencode-rs/`): the full client-side
  interface (request/response shaping, event parsing, config/env,
  download verification, supervision policy, self-test evaluation) with
  offline fixture tests, and an explicit `Unsupported` execution core
  that never fakes agent responses. This is the seam a native core would
  implement behind, and it lets the backend core port proceed without
  pretending the engine is ported.
- **Recommendation**: keep the pinned, SHA-512-verified sidecar as the
  execution engine for now (it is already isolated: loopback, random
  password, scrubbed env, self-tested config, tree-kill), and treat a
  native core as its own approved project with live-model and Free-gate
  validation gates. ADR-016 ("sidecars too") is not satisfied by this
  checkpoint for OpenCode; it is scoped and priced.
- **Bob decisions needed**: (a) fund the native core (~months) vs keep
  OpenCode as a permanent pinned sidecar exception to ADR-016;
  (b) if funding: behavioural parity vs API-shape parity, copying
  upstream prompts/tool text under MIT vs clean-room, existing-session
  migration requirement, and whether Linux agent support is in scope;
  (c) pin bump policy (stay 2.3.0 vs track 2.x) independent of the port.

## 7. Unverified items

- Upstream repo move, MIT licence text, latest versions (2.5.1/1.19.x),
  V2 implementation language, LSP absence, API "experimental" label,
  session-store format: corroborated by search, not primary-verified.
- Rust crate versions/maturity (rig-core, rmcp beyond `mcp.md`, goose,
  opencode-rune): search-level only.
- Whether the Free gate checks tool schemas beyond name/order, and
  whether a native core's requests would pass: unknowable offline.
- Effort numbers are estimates from the traced surface, not measured.

## Sources

- Polygate `original/`: `backend/agent-engine.ts`, `backend/agent.ts`,
  `backend/agent-{attachments,backup,chains,git,library,merge,paths,
  permissions,project,recovery,terminal,trust}.ts`, `backend/admin.ts`,
  `backend/providers.ts`, `backend/keys.ts`, `vendor/bridge/identity.js`,
  `scripts/build-desktop-full.ts`, `tests/fixtures/fake-opencode.ts`,
  `tests/fixtures/opencode-2.2.5-windows-tools.json`,
  `THIRD_PARTY_NOTICES.md`, `rust/HANDOFF.md`,
  `rust/research/tauri-sidecars-updater.md`, `rust/research/mcp.md`.
- https://opencode.ai/docs/migrate-v1 (opened 2026-12-12)
- https://opencode.ai/docs/tools (opened 2026-12-12)
- https://opencode.ai/docs/permissions (search extract, 2026-12-12)
- Web search corroboration for repo move/licence/versions/Rust crates
  (2026-12-12); secondary sources not cited as primary anywhere above.
