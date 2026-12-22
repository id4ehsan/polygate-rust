# Polygate — whole-app port analysis (Rust + Tauri)

> Analysis/planning only, 2026-12-12. No code ported, no Rust built,
> `original/` unmodified. Source: `original/` (clone of
> https://github.com/B3hnamR/Polygate, v0.7.2, AGPL-3.0-only).
> "turi" = **Tauri**, confirmed by Bob 2026-12-12.
> Toolchain: `rust-anything` 5.3.1 (npm); Rust 1.100.1 / cargo 1.100.1
> installed via rustup 2026-12-12 (`$HOME/.cargo/bin`).
> Plan: `plan.md` (`rust-anything analyze --whole-app`, 577 lines).
> Map/decisions: `rust/MAP.md`, `rust/DECISIONS.md`.

## 1. What the app does

Polygate is a **free local AI gateway for Windows and Linux**. It sits
between coding clients (Cursor, Claude Code, Codex, OpenCode, scripts)
and multiple AI backends, on one localhost endpoint:

- **Drop-in API:** OpenAI Chat Completions / Responses / Completions,
  Anthropic Messages, and MCP, on `http://127.0.0.1:4317`, with `pg_`
  client keys and per-key budgets.
- **Providers:** pooled Z.ai (ZCode) accounts — GLM-5.4 / GLM-5.3-Flash
  quotas, token renewal, suspension retirement, claims — and pooled
  DeepAI Code accounts (32 models, PKCE login, machine-ID rotation,
  Theos meters), plus OpenCode/Kilo free tiers and any OpenAI-compatible
  key the user adds.
- **Routing & exits:** fallback chains, backup routes, Direct-off mode,
  Cloudflare WARP (MASQUE helper), Psiphon regions, Surfshark
  WireGuard (wireproxy), a verified proxy pool, and edge relays.
- **Built-in coding agent:** embedded OpenCode CLI 2.3.0 workspace
  (folder sessions, Ask-first / Full-access permissions, file backups,
  one-click turn Undo).
- **Local-first security:** encrypted vault (`settings.vault`), local-only
  secret endpoints, built-in HTTPS (Let's Encrypt ACME http-01), privacy
  redaction of secrets in logs/errors.
- **Dashboard:** React 19 + Vite UI served by the gateway, wrapped in
  Electron on desktop (tray, compact view, auto-updater).

## 2. Size (manual count — see note)

| Area | Files | Lines |
| --- | ---: | ---: |
| `src/` (React UI, incl. 3 CSS) | 56 code + 3 CSS | 10,855 |
| `backend/` (gateway, TS) | 77 | 23,564 |
| `desktop/` (Electron main, CJS) | 5 code (+ .d.cts, .ps1) | 577 |
| `vendor/` (bridge, captcha-mint, protocols) | 20 | 15,108 |
| `scripts/` (build/verify) | 18 entries | ~754 (TS/JS only) |
| `relays/` (edge) | 4 | 273 |
| `resources/mail-worker/` (JS) | 1 | 193 |
| `resources/generator/` (Python) | 19 | ~2,500 (est.) |
| `tests/` | 143 | 22,953 |
| **Total code** | **318** | **74,372** |
| Non-test source | ~175 | ~51,400 |
| Total on disk | — | 135 MB (mostly `resources/psiphon/` binaries, 75 MB) |

Note on counts: `rust-anything analyze` reports "4 packages, 122 source
files (44,647 lines), 142 test files, 52 UI files, 83 units". The manual
count is higher (318 files / 74,372 lines) because analyze groups some
files into units (e.g. `backend/` as one 21,163-line unit vs 23,564 by
`wc -l`) and counts `vendor/bridge/server.js` as 2,691 lines vs 3,442
by `wc -l` (likewise `captcha-happy.ts`: 1,982 vs 2,471). Treat
analyze's numbers as its own unit accounting and the manual numbers as
the file truth; the wave order is the same either way.

## 3. Architecture

```
Clients (Cursor / Claude Code / Codex / OpenCode / scripts)
        │  OpenAI / Anthropic / MCP over HTTP+SSE
        ▼
┌─────────────────────────────────────────────────────┐
│ Electron (desktop/main.cjs) ──spawns──► Bun runtime │
│  window/tray/updater/preload IPC     backend/main.ts│
│                                        │ node:http  │
│                              Bun.serve adapter (serve.ts)
│                                        ▼            │
│  gateway.ts ──► providers.ts / proxy-engine.ts /   │
│  transport.ts ──► routes: direct / proxy pool /     │
│  WARP (usque) / Psiphon / Surfshark (wireproxy) /  │
│  relays ──► upstreams: Z.ai, DeepAI, OpenCode Zen, │
│  Kilo, user OpenAI-compatible keys                  │
│  state.ts: settings.vault (AES-256-GCM) +           │
│  activity.sqlite (bun:sqlite) · auth/keys/backup    │
│  agent-engine.ts: OpenCode CLI child process        │
│  mcp.ts: MCP hub (stdio + HTTP/SSE servers)         │
│  https.ts: ACME (Let's Encrypt) + TLS rebinding     │
│  zai-*.ts / deepai-*.ts: pooled-account automation  │
│  vendor/bridge: OpenCode identity/proxy server      │
│  vendor/captcha-mint: CAPTCHA token minting         │
│  vendor/protocols/adapters.mjs: Zen proxy (3,868 l) │
└─────────────────────────────────────────────────────┘
        │  React dashboard (src/, Vite build → dist/)
        ▼  served by the gateway; Electron shows it
```

### Entry points (real ones — analyze's `createServer` list is not this)

| Entry point | What it is |
| --- | --- |
| `bun backend/main.ts` (`bun start`) | the gateway; default port 4317 |
| `electron .` → `desktop/main.cjs` | desktop shell; spawns Bun gateway child, tray, updater |
| `vite build` → `dist/` | React dashboard, served statically by the gateway |
| `vendor/protocols/adapters.mjs` (`#!/usr/bin/env node`) | Zen proxy CLI |
| `resources/mail-worker/` | Cloudflare Worker (mail) |
| `relays/` | Vercel / Netlify / Cloudflare / Deno edge relays |
| `resources/generator/*.py` | Python claim-automation scripts (Playwright) |
| `bun test tests` | 143 test files (140 use `bun:test`) |

### HTTP surface (from `backend/main.ts`)

- `/health`, `/healthz`, `/readyz`, `/metrics` (Prometheus, authed)
- `/v1/models`, `/v1/chat/completions`, `/v1/completions`,
  `/v1/responses`, `/v1/messages`, `/v1/messages/count_tokens`,
  `/v1/audio/transcriptions`, `/v1/deepai/*` (web_search,
  find_service, theos, usage)
- `/admin/*` (login/logout/session/password/reset-password/signout-all/
  shutdown, plus the dashboard API under `/admin/`)
- `/mcp`, `/mcp/<server>` — MCP hub; tools namespaced
  `<server>__<tool>` plus `polygate__*`
- Static UI under the dashboard path (`POLYGATE_DASHBOARD_PATH`,
  default `/`); CORS `*` on `/v1/`, same-origin elsewhere
- Env: `POLYGATE_PORT` (4317), `POLYGATE_HOST`, `POLYGATE_ADMIN_TOKEN`,
  `POLYGATE_ADMIN_PASSWORD`, `POLYGATE_STATE`, `POLYGATE_DESKTOP`,
  `POLYGATE_ALLOWED_HOSTS`, `POLYGATE_DASHBOARD_PATH`,
  `POLYGATE_TRUST_PROXY`, `POLYGATE_DEV`, `POLYGATE_READ_ONLY_STATE`,
  plus `POLYGATE_WARP_*`, `POLYGATE_PSIPHON_DIR`,
  `POLYGATE_SURFSHARK_DIR`, `POLYGATE_POOL_*`, `POLYGATE_HTTPS_*`,
  `POLYGATE_ACME_INSECURE`, `POLYGATE_NO_DISCOVERY`, …

## 4. Dependencies — and their Rust fit

**Zero runtime npm dependencies.** `package.json` has no
`dependencies` at all; devDeps are React/Vite/Electron/Playwright/
fonts/TypeScript only. Everything runtime is Node/Bun stdlib:

| Original | Rust fit |
| --- | --- |
| `node:http` (gateway handler) | **axum** (recommended by analyze D1) — good |
| `Bun.serve` (`serve.ts`, `https.ts` challenge server) | axum replaces it; disconnect-cancel semantics must be reproduced as cases |
| `bun:sqlite` (`state.ts` only) | **rusqlite** — good; schema compat is ADR-005 |
| `node:crypto` (AES-256-GCM, scrypt, HMAC, X509) | `aes-gcm`, `scrypt`, `hmac`, `x509-cert`/`rcgen` — good, verify byte formats |
| `node:fs/path/os/net/dns/tls/stream/events` | std + tokio — good |
| `node:child_process` (sidecars, git) | `tokio::process` — good |
| `undici` (1 unit) | **reqwest** — good (analyze) |
| `fetch` + SSE parsing (`mcp.ts`, `gateway.ts`) | reqwest + axum streaming — good; SSE edge cases need cases |
| WebSocket (`gateway.ts`, `providers.ts`, `kilo.ts`, …) | `tokio-tungstenite` — good |
| Electron 45 (`desktop/`) | **Tauri 2** (ADR-001/002) — the point of the port |
| React 19 + Vite (UI) | stays (ADR-007); Tauri serves the same build |
| Playwright/Chromium (`@playwright/test`, generator) | test-only + Python generator; no Rust equivalent needed for the app |
| happy-dom (`captcha-happy.ts`) | **none** — blocked unit; research needed (ADR-008) |
| `lucide-react`, `@fontsource/*` | UI assets; stay with the React build |
| ACME / Let's Encrypt (`https.ts`, hand-rolled) | `acme-lib` or equivalent — **research first** |
| MCP protocol (`mcp.ts`, hand-rolled JSON-RPC + SSE/stdio) | `rmcp` or hand-rolled — **research first** |
| Z.ai / DeepAI unofficial APIs | no crate; port the HTTP behaviour as-is (see §6) |
| WARP usque / Psiphon core / wireproxy / OpenCode CLI | sidecars, stay external (ADR-009) |

## 5. What is portable vs blocked

**Portable (analyze: 16 ready, 14 caution).** Start-here leaves:
`src/appearance.ts`, `src/mini-logic.ts`, `vendor/bridge/proxy.js`,
`panel.js`, `token-budget.js`, `transport-fingerprint.js`,
`vendor/captcha-mint/captcha*.ts` (small files), `src/api.ts`.
Caveats even there: several exports cannot cross the napi bridge as
declared (e.g. 3/4 in `captcha.ts`, 5/6 in `captcha-transport.ts`,
4/6 in `src/api.ts`) — bridge keeps them in the original; the whole-app
lift removes the bridge, so these need design decisions at port time.

**Caution (readiness 0, large/tangled).** `vendor/bridge/identity.js`
(2,006–2,743 lines), `backend/` as a whole (21–23k lines, readiness 0),
`vendor/protocols/adapters.mjs`, `desktop/`, `scripts/`. The backend is
one tangled core: `gateway.ts` ↔ `providers.ts` ↔ `transport.ts` ↔
`proxy-engine.ts` ↔ `state.ts` ↔ `zai-*/deepai-*` ↔ `agent-*`. Per
whole-app.md §5 it should be taken in one large piece (or a few large
pieces) rather than glued unit by unit.

**Blocked (analyze, 2 units).** `vendor/bridge/server.js` and
`vendor/captcha-mint/captcha-happy.ts` — dynamic code (eval / computed
imports), no Rust equivalent. `server.js` is the OpenCode→API bridge:
core, not peripheral. See ADR-008.

**Keep (51 units).** All `src/*.tsx` UI files — stay React in the
Tauri webview (ADR-007).

## 6. Biggest risks

1. **Unofficial provider APIs.** Z.ai ZCode and DeepAI Code are
   reverse-engineered web APIs (token renewal, PKCE, machine IDs,
   check-in nonces, Theos meters, claim flows). They change without
   notice and there is no contract to port against — only recorded
   traffic and the existing code. A provider change can break the port
   after the lift, and the only defence is the recorded app cases plus
   re-recording.
2. **Binary sidecars.** WARP usque helper, Psiphon core, wireproxy,
   OpenCode CLI (~250 MB per pinned version) are downloaded/bundled
   per platform. Tauri sidecar packaging, code-signing, and the
   Windows/Linux binary matrix are a project of their own; a missing
   binary is a runtime 503, not a build error.
3. **CAPTCHA / browser automation.** `captcha-happy.ts` (happy-dom),
   the Python generator (Playwright Chromium + ddddocr OCR), and the
   Z.ai claim flows depend on browser emulation and OCR. The blocked
   unit has no Rust equivalent; the Python part is out of scope
   (ADR-010) but still invoked by the app.
4. **Vault / state format.** AES-256-GCM `settings.vault` + `vault.key`,
   scrypt backups, `bun:sqlite` activity DB. Byte-for-byte compat
   (ADR-005) is a hard requirement; a wrong IV/tag layout or KDF
   parameter strands users. Verify against fixtures before wiring.
5. **Bun.serve → axum semantics.** Disconnect cancellation
   (`request.signal`), SSE backpressure, `reusePort` on Linux, TLS
   rebinding, and the hand-rolled ACME client are all behaviour that
   must be re-proved with cases, not assumed from the framework.
6. **JS semantics traps (analyze risk guide).** String offsets (UTF-8
   vs UTF-16), regex lookaround/backreferences (`fancy-regex`),
   `Intl`/locale strings (ICU4X edges, CJK segmentation),
   `Date.parse` leniency, JS number formatting (`1e+21`, `-0`,
   `Math.round` halves), JSON key order (`indexmap`), and
   insertion-ordered maps. Each needs recorded cases with non-ASCII
   and edge inputs.
7. **Windows-first desktop.** Portable updater, `taskkill` process
   trees, `%LOCALAPPDATA%` cache, PowerShell update helper, `.exe`
   handling, Psiphon i686 binary — all Windows-specific code that
   Tauri must replace or explicitly not support on a platform.
8. **AGPL-3.0.** The port is a derivative work of AGPL-3.0 code; it
   must stay AGPL-3.0, and the license/attribution files
   (`LICENSE`, `THIRD_PARTY_NOTICES.md`, `vendor/licenses/`) travel
   with it.
9. **Scale.** ~51k lines of non-test source, 83 units, 143 test files.
   This is a multi-week, multi-session port even with the UI kept.
   The `backend/` core alone is ~23k lines with readiness 0.

## 7. Realistic wave order

Per `plan.md` ("Pieces, in port order"), adapted for Tauri (desktop
shell first, so there is something to run the gateway in):

| Wave | Units | Purpose |
| --- | --- | --- |
| 0a | Tauri shell scaffold + axum front door | `rust/app` owns the entry point; proxies everything to the original Bun gateway; replay 100% before any unit moves |
| 0b | Start-here leaves (analyze top 10) | `appearance`, `mini-logic`, bridge `proxy/panel/token-budget/transport-fingerprint`, captcha-mint small files, `src/api.ts` |
| 1–2 | `vendor/bridge/identity.js`, `captcha-deadline`, `captcha-lease` | unblocks token-budget; identity is big (2k+ lines) |
| 3 | Blocked pair (research first) | `server.js`, `captcha-happy.ts` — explicit registries (ADR-008) |
| 4 | `backend/` core, in large pieces | gateway → providers/transport/proxy-engine → state/vault → zai-* → deepai-* → agent-* → mcp → https; `captcha-worker-dispatch` alongside |
| 5 | `scripts/` (shipped bits only), `src/agent-logic.ts`, `captcha-solver` | |
| 6–7 | `captcha-pool`, `mint`, `captcha.ts` | |
| — | UI: never ported | React stays; Tauri hosts it (ADR-007) |
| Lift | `app lift` when fallback rate is 0, all gates pass, obligations check is clean | then shadow (ADR-013), then cutover on Bob's say-so |

Checkpoints after each wave (ADR-012): gate + replay + fallback rate
reported to Bob before the next wave starts.

## 8. What blocks starting

1. ~~Cargo missing~~ — **resolved 2026-12-12**: cargo/rustc 1.100.1
   via rustup (`$HOME/.cargo/bin`). Tauri CLI and Linux system libs
   (webkit2gtk etc.) are still to be installed — Bob said "install
   everything you need"; install them after this plan is reported.
2. **Decisions unanswered** — all ADRs except ADR-001 are proposed.
   Frontier: ADR-002, -005, -006, -007, -008.
3. **Bun is present (1.4.4)** — the original can be run here for
   `app record` / `app replay`; provider flows additionally need real
   accounts and network access. Tauri CLI is **not** installed yet.
4. **Research not done** — `rust/research/` is empty. Required before
   the units that use them: Tauri sidecars + updater, rusqlite vault
   compat, axum SSE/backpressure, ACME, MCP protocol, happy-dom
   replacement, `server.js` dynamic dispatch.
5. **No app cases yet** — `rust/app-cases/` does not exist; recording
   the whole app (HTTP cases, SSE, error paths, traps) is step 3 of
   whole-app.md and must precede the front door.
