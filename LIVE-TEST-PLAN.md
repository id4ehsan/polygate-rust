# Polygate Rust/Tauri — live-test plan

Prepared 2026-12-13; updated 2026-12-17 after §B6's first Windows
attempt (portable-zip desktop exe) failed with a silent black window
— §B6 is rewritten below as the retest for that fix. No other live
test in this plan has run yet. All port
verification so far is offline: replay 136/136, fallback 0% on the
recorded surface, backend-rs 116/116 tests, original/ clean.
Obligations: 2,778 uncovered, not waived — passing this plan does not
waive them (see DECISIONS-QUEUE.md §7).

## How to use this plan

Run items in order within each section. Each item states: **steps**,
**expected**, **pass/fail**, **report back**. Never paste real tokens,
passwords, vault keys, or account credentials into a report — report
status codes, error strings with secrets redacted, timestamps, and
screenshots with secrets cropped.

Use a **throwaway state directory** for every first run, never your
production Polygate state, until §A3 (vault compat) passes:

```sh
export POLYGATE_STATE="$HOME/polygate-rust-test-state"   # fresh/empty
export POLYGATE_ADMIN_TOKEN="test-admin-token-123"        # throwaway
export POLYGATE_PORT=4317
mkdir -p "$POLYGATE_STATE"
```

Backend binary (headless/server form):

```sh
POLYGATE_STATE="$HOME/polygate-rust-test-state" \
POLYGATE_ADMIN_TOKEN="test-admin-token-123" POLYGATE_PORT=4317 \
  ./backend-rs    # artifact path in HANDOFF.md release checkpoint
```

Desktop form: launch the AppImage/binary from the release checkpoint;
it opens the dashboard on `http://127.0.0.1:<saved-or-free-port>`.

Report template per item:

```
Item: <id>  Result: PASS/FAIL/BLOCKED  Date/time+tz:
Build SHA-256: <from HANDOFF>  OS:
Observed: <status codes / error text, secrets redacted>
Expected vs actual diff:
Logs/screenshot attached: yes/no
```

## Status summary

- **Runnable now: 25 items** (§A1–A25) — need only Bob's machine,
  accounts, domains, or platform tokens he already controls.
- **Decision-blocked: 8 items** (§B1–B8) — cannot pass until Bob picks
  an option in DECISIONS-QUEUE.md; running them now should produce the
  documented explicit-unsupported result, which is itself worth
  confirming once (§B0).

---

## A. Runnable now

### A1. Release binary first boot (backend)
- Steps: start backend with fresh `POLYGATE_STATE` as above;
  `curl -s localhost:4317/healthz`; `curl -s localhost:4317/health`;
  list the state dir.
- Expected: both 200 with health JSON; state dir gains vault/activity
  files (`settings.vault`, `vault.key`, `activity.sqlite` or
  equivalents named in the smoke report); process stays up.
- Pass: 200s + files created + no panic in log. Fail: crash, missing
  files, or port bind error on a free port.
- Report: health JSON, `ls -la` of state dir (names/sizes only).

### A2. Admin auth flow
- Steps: `curl -si localhost:4317/admin/state` (no token);
  same with `-H "Authorization: Bearer test-admin-token-123"`;
  same with a wrong token. Then log in via the dashboard UI.
- Expected: 401 unauthenticated, 200 with correct token, 401 wrong
  token; UI login reaches the dashboard.
- Pass: exactly that pattern. Fail: any 200 without/with wrong token
  (stop and report immediately — security), or 401 with correct token.
- Report: three status codes + UI result.

### A3. Vault/SQLite compatibility with the original (cutover gate)
- Steps: copy (do not move) a real original state dir to a test dir;
  point `POLYGATE_STATE` at the copy; start Rust backend; check
  `/admin/state` shows your settings/accounts; stop; restart the
  *original* Bun app on the same copy; check it still reads settings.
- Expected: Rust opens the original vault/SQLite; original re-opens
  after Rust has written. No re-login/reset forced.
- Pass: both directions read the same settings. Fail: decrypt error,
  empty settings, or original rejecting the state afterwards.
- Report: pass/fail each direction; **never** attach the vault/key.

### A4. Client-key gate + /v1/models
- Steps: `curl -si localhost:4317/v1/models` (no key); create/read a
  client key in the dashboard; repeat with
  `-H "Authorization: Bearer <client-key>"`.
- Expected: 401 without key; 200 model list with key.
- Pass/fail: as A2 pattern. Report status codes + model count only.

### A5. MCP initialize + tools/list
- Steps: POST JSON-RPC `initialize` then `tools/list` to `/mcp` with
  the client key (exact payloads in backend-rs tests / MCP client of
  your choice, e.g. point your MCP client at
  `http://127.0.0.1:4317/mcp`).
- Expected: initialize result + 7 built-in tools listed; calling a
  read-only builtin (status/models) returns real data.
- Pass: handshake + list + one builtin call succeed.
- Report: client used, tool names, any protocol error verbatim.

### A6. Desktop app first launch (Linux)
- Steps: launch AppImage/binary; confirm window opens on the
  dashboard, tray icon appears, close window (app should hide to
  tray), reopen from tray, quit from tray; relaunch and confirm the
  same port is reused (`desktop.json`).
- Expected: Electron-parity behaviour per HANDOFF desktop checkpoint.
- Pass: all steps work; no second instance on double-launch.
- Report: distro, desktop environment, any missing tray/webkit error.

### A7. Tauri webview wasm init (api.ts + agent-logic)
- Steps: in the desktop app, open devtools if available (or watch for
  UI errors); exercise screens that call the API (dashboard load,
  settings save, agent panel model picker/transcript).
- Expected: data loads, no blank panels, no wasm/initSync console
  errors. This was never directly observed in the port environment.
- Pass: dashboard + agent UI fully functional. Fail: blank/stuck UI
  or wasm errors — capture console text.
- Report: console errors verbatim, screenshot of working dashboard.

### A8. Z.ai real account: login/catalog/inference
- Steps: add a real Z.ai account via dashboard (device-login or
  import-app); refresh catalog; send one small chat completion via
  `/v1/chat/completions` with a client key, non-streaming then
  streaming (`"stream":true`).
- Expected: account shows healthy, models listed, completion returns
  text; stream delivers incremental chunks ending `[DONE]`.
- Pass: all four. Fail: auth loop, empty catalog, 5xx, or buffered
  (all-at-once) stream. Report status codes + redacted error body.

### A9. DeepAI real account: OAuth/catalog/inference/extensions
- Steps: OAuth login via dashboard; catalog; one completion; one
  extension call (e.g. web_search) with client key; check proofMode
  helper setting does not break inference.
- Expected: as A8, plus extension returns results.
- Report: as A8, note proofMode used.

### A10. OpenCode + Kilo inference/catalog
- Steps: with pinned OpenCode sidecar present, catalog + one
  completion through opencode route; same for a Kilo/direct provider
  if configured.
- Expected: completions succeed. Note: native agent execution is
  §B4-blocked; inference via sidecar is what this tests.
- Report: provider, model, status codes.

### A11. Free provider + TLS-fingerprint acceptance
- Steps: enable free provider; catalog; one completion; repeat 5×
  over an hour. Watch for gate/auth refusals.
- Expected: completions succeed. Known risk: reqwest/rustls
  ClientHello differs from Bun's; upstream may refuse.
- Pass: ≥4/5 succeed. Fail: consistent refusal — that is the
  fingerprint gap materialising; report exact error/status each try.

### A12. Z.ai claims + mail (real, small)
- Steps: open claims UI; dry-run first; if dry-run is sane, one real
  claim on a low-value offer. Mail: verify delivery to a test inbox
  you control; deploy mail-worker only to a throwaway Cloudflare
  account/zone first.
- Expected: dry-run matches UI state; claim result truthful
  (success/needs-captcha/failure, never fake success); mail arrives.
- Pass: truthful outcomes. Report redacted results; no codes/tokens.

### A13. Captcha cards with real generator
- Steps: publish/list a captcha card; solve/refresh/abandon flows;
  confirm stale pruning. (Mint/solve itself is §B1-blocked; cards UI
  and lifecycle are runnable.)
- Expected: card lifecycle works; any mint attempt returns the
  explicit 501, not a fake ticket.
- Report: statuses per action.

### A14. Surfshark/WireGuard tunnel + exit IP
- Steps: enter Surfshark WireGuard keys in dashboard; connect;
  check status; route a request through the Surfshark exit; verify
  exit IP via the app's route test / an IP-echo through the proxy;
  disconnect; confirm traffic fails closed or returns to direct only
  as configured (never silently direct while "connected").
- Expected: handshake, tunnel carries traffic, exit IP is
  Surfshark's, disconnect clean. Offline tests used an in-process
  carrier (sandbox UDP blocked) — this is the first real UDP test.
- Pass: exit IP changes as expected. Report country/city only, no keys.

### A15. wireproxy online fetch (xtask)
- Steps: run xtask fetch-wireproxy with network on; verify pinned
  SHA-256 check passes; corrupt a copy and confirm refusal.
- Expected: fetch + hash verify; tampered file rejected.
- Report: version fetched, hash result.

### A16. Relay deploy — Cloudflare
- Steps: with a throwaway Cloudflare account/token, deploy relay via
  dashboard; inspect; send a request through it; update; remove.
- Expected: deploy succeeds, verification ping passes, traffic
  flows, remove cleans up. Token never echoed in UI/logs.
- Report: platform, status per step, redacted errors.

### A17. Relay deploy — Deno
- As A16 on Deno Deploy throwaway project.

### A18. Relay deploy — Netlify
- As A16 on Netlify throwaway site.

### A19. Relay deploy — Vercel (bun)
- As A16 on Vercel throwaway project. Note template is the
  vercel-bun variant; report any runtime mismatch verbatim.

### A20. ACME staging, then real domain (server install)
- Steps: on a server install (desktop never serves HTTPS — by
  design, matching original), point a test domain at the host, open
  port 80, set ACME directory to Let's Encrypt **staging**, apply
  HTTPS in dashboard; verify cert issued (staging CA warning is
  expected), HTTPS serves, plain→TLS rebind keeps admin reachable;
  renew; disable. Only then repeat with production directory.
- Expected: staging cert, hot rebind with rollback on failure,
  renewal scheduler works.
- Pass: staging full cycle. Report domain type (not necessarily the
  domain), statuses, redacted ACME errors. **Do not** start with
  production — rate limits.

### A21. MCP downstream via real exits
- Steps: configure a downstream MCP server; call its tool direct,
  then routed via proxy/pool/Surfshark exit; then via a WARP/Psiphon
  route (expect explicit fail-closed error, §B2/B3).
- Expected: direct + working exits succeed; unsupported exits error
  explicitly, never silently direct.
- Report: per-route result.

### A22. Pool live rotation + deep pool/route tests
- Steps: import real proxies you control/are authorised to use;
  pool test/find; route test incl. chat check; force a bad proxy
  into rotation and watch health/pick/report behaviour.
- Expected: healthy proxies picked, bad ones marked/down-weighted,
  truthful statuses. (Deep pool test was a documented gap — record
  exactly what it does/doesn't do.)
- Report: counts, statuses; no proxy credentials.

### A23. Streaming disconnect behaviour (real client)
- Steps: start a long streaming completion; kill the client
  mid-stream; check logs/metrics record a 499/cancel and upstream
  stops; repeat on `/v1/messages` (Anthropic shape).
- Expected: settle exactly once, no hung connection, next request
  normal.
- Report: recorded status, timing.

### A24. Backup export/restore round-trip (real settings)
- Steps: export backup from Rust build; restore into a fresh state
  dir; compare settings; also restore an original-made backup into
  Rust and vice versa (with A3 copy, not production).
- Expected: settings identical after restore; admin/HTTPS preserved
  per original semantics.
- Report: diffs by field name only, no secret values.

### A25. Startup background loops (fresh install + configured accounts)
Added 2026-12-19: catalog discovery and every other boot loop from
the original's `main.ts` are now wired in Rust (offline-verified:
discovery_background 6/6, background_loops 17/17); live behaviour
still needs one pass on a real install.
- Steps (fresh throwaway state): launch desktop and backend forms;
  confirm the model list populates without pressing Refresh
  (discovery at startup), then leave running past one
  `refreshMinutes` boundary. With real configured accounts/routes:
  enable `autoProbe` (models get probed on schedule); set a webhook
  and take all routes down/up (down + recovered notices arrive);
  exhaust a free exit (it is rechecked within ~10 min and returns
  when the allowance resets); enable the proxy pool (standby set
  fills, scheduled re-test runs); leave Z.ai/DeepAI accounts signed
  in (tokens refresh ahead of expiry, balances/check-ins stay
  fresh); enable the claim schedule for a near time (batch runs
  once that day); enable Surfshark auto-start, restart (tunnels
  connect at boot, monitor notices on drop/recover).
- Expected: each loop fires on its original interval/gate, stays
  inert when its feature is off/unconfigured, and a failing loop
  (e.g. webhook down, Surfshark keys missing) never stops serving
  or the other loops.
- Report: per-loop fired/not-fired with timestamps; any notice or
  log line that looks wrong (secrets redacted).

## B. Decision-blocked (confirm explicit-unsupported once: §B0)

### B0. Unsupported surfaces fail explicitly (runnable confirmation)
- Steps: attempt captcha mint, update install; rename `agent/`,
  `aether/`, `psiphon/` away and try agent start / WARP connect /
  Psiphon connect.
- Expected today: explicit 501/`canInstall:false`/not-installed
  errors, app stays up, nothing fakes success, exits fail closed
  (never a silent direct route).

### B1. Captcha live solve — chromiumoxide backend (ADR-021)

Decided 2026-12-19. Chromium not bundled: first use downloads
pinned Chrome-for-Testing headless-shell (~125 MB) into state
dir. Bob retest (Windows):

1. Z.ai → captcha status: backend chromiumoxide, Chromium
   not-installed. Install: progress, SHA-256 verified, ready.
2. Mint with real SceneId: ticket param returned (not 501);
   measure latency + solve rate over 10 mints; pool refill banks
   tickets, claims consume them.
3. Negative: delete cached Chromium: status not-installed, mint
   fails explicitly naming install, pool backs off (no hammering,
   no fake tickets).

### B2. WARP live tunnel — Aether sidecar (ADR-020, replaces usque)

Decided 2026-12-19: bundle pinned Aether (v2.5.0 then;
upgraded 2026-12-21 to patterniha/Aether fork v2.5.4);
supervision
wired, offline fake-sidecar tested. No live tunnel yet. Bob
retest (Windows portable zip, then Linux):

1. Package ships `aether/windows-x86_64/aether.exe` (Linux:
   `aether/linux-x86_64/aether`, exec bit) + `LICENSE`/`README.md`/
   `sha256.txt`; hashes match.
2. Dashboard → Routing → WARP: status installed (not "Not
   installed"), helper kind `aether`.
3. Connect: first connect registers fresh identities (paced,
   pool slots), tunnels become ready only after trace `warp=on`;
   egress IP/location appear; SOCKS ports warpProxyPort+i listen.
4. Route a request through WARP: answer returns, exit IP is the
   WARP egress (not direct). Rotate: new identities/egress.
   Disconnect: processes exit, route off. Reconnect works.
5. Negative: rename `aether/` away, restart: explicit
   not-installed, Connect fails closed, never direct.

### B3. Psiphon live tunnel — bundled official sidecar (ADR-018)

Decided 2026-12-19: bundle official `psiphon-tunnel-core`;
supervision is wired and offline-tested with a fake sidecar
(spawn/config/notices/renew/update/disconnect, missing-binary and
arm64 fail-closed). No live tunnel has run from the Rust build yet.
Bundled build upgraded 2026-12-21 to binaries-repo `5ef8dc79…`
(2026-12-04, tunnel-core `f58f61c2c1`; was `c49818e8…`
2026-11-10) — `psiphon.json`/`server-list.dat` unchanged, hashes
in `psiphon/sha256.txt`; retest only counts on a rebuild carrying
the new binaries.
Bob retest, on Windows (portable zip first) and Linux x86-64:

1. Confirm the package ships `psiphon/` beside the exe (Windows:
   `psiphon-tunnel-core-windows-i686.exe`, `psiphon.json`,
   `server-list.dat`, `LICENSE`, `README.md`, `sha256.txt`; Linux:
   `psiphon-tunnel-core-linux-amd64` + same data files, executable
   bit set). Verify `sha256.txt` hashes match.
2. Dashboard → Routing → Psiphon: status must show installed (no
   "not in this build" problem), platform `win32-x64`/`linux-x64`.
3. Choose 1–2 regions, Connect. Region state goes
   starting → ready within ~1 min; exit IP + location appear;
   `psiphon-tunnel-core` process is running; local SOCKS port
   47100+ is listening.
4. Route a request through Psiphon (set route / route test):
   answer comes back, exit IP is the Psiphon exit (not direct).
5. Renew (new address) on a ready region: reconnects, ready again,
   exit IP usually changes. Update servers: completes, region list
   refreshes, `updatedAt` stamps.
6. Disconnect: client processes exit, route switches off / falls
   back, requests no longer use Psiphon. Reconnect works.
7. Auto-start: enable autoStart (or leave Psiphon as route),
   restart the app: regions connect without manual Connect.
8. Negative: rename `psiphon/` away, restart: status shows the
   "not in this build" problem and Connect fails 503
   `psiphon_not_installed` — never a silent direct route.

### B4. Agent execution — bundled OpenCode sidecar (ADR-019)

Decided 2026-12-19: bundle pinned OpenCode 2.3.0 (Windows x64);
controller wired, offline fake-engine tested. Live execution
unproven. Bob retest (Windows portable zip first, then NSIS):

1. Package ships `agent/2.3.0/opencode.exe` + `manifest.json` +
   `package.json`, `agent/LICENSE`/`README.md`; exe SHA-256
   matches manifest.
2. Dashboard → Agent: engine status installed, version 2.3.0.
   Start engine: state running (self-test passes), no password
   shown anywhere.
3. Pick a trusted folder (trust prompt first), model list
   populated, create session, send a prompt that reads a file and
   one that edits a file: streaming text/tool events appear,
   edit asks approval in Ask mode; approve once; change lands.
4. Cancel a long turn; switch mode/model; rename; children/
   subagent if the model spawns one; changes list shows the edit;
   undo restores it (backups on).
5. Stop engine: process exits, sessions persist; start again:
   history intact, Full access (if used) expired to Ask.
6. Negative: rename `agent/` away, restart: engine status
   not-installed, Install downloads the pinned package (SHA-512
   verified) or fails explicitly; never fake responses.

### B5. Updater install — blocked on signing-key/flavour decision
Needs DECISIONS-QUEUE §2. After: publish signed release, check →
download → install → restart on Linux AppImage; tarball stays
check-only/manual unless decided otherwise.

### B6. Windows desktop retest — black-window fix (portable zip first), then NSIS
First attempt 2026-12-17: Bob ran the portable-zip desktop exe on
Windows and got a silent black window. Root cause: gateway CSP
`script-src 'self'` blocked WebView2 compiling the dashboard's
inlined WebAssembly (api/agent-logic `initSync`), so the module
graph died before React rendered. Fixes are in source (CSP adds
`'wasm-unsafe-eval'`; missing asset-like paths 404; UI embedded in
the desktop binary and extracted to config
`ui-embedded-<fingerprint>`, resolution exe/resource/config-anchored,
never cwd; boot placeholder/watchdog; `polygate-desktop.log`).
**Not Windows-tested yet** — this item is that retest. Use the
rebuilt artifacts and their new SHA256SUMS once supplied; do not
verify against the 2026-12-13 sizes/hashes. If the rebuilt exes are
still self-signed (not CA-trusted), SmartScreen will warn — report
that behaviour, plus AV reactions and WebView2 Evergreen runtime
presence.

Retest steps, in order:

1. **Portable zip first.** Extract the zip to a fresh folder, verify
   SHA256SUMS, and launch the desktop exe from the extracted folder.
   Keep `WebView2Loader.dll` beside the exe (required, with the
   WebView2 runtime); the `ui/` folder is only a fallback now — the
   UI is embedded in the exe.
   Expected: brief loading text/placeholder, then the dashboard —
   not a silent black window.
2. **Shortcut / other cwd.** Quit fully (tray Exit), then launch
   again via a desktop shortcut and/or from a different working
   directory (e.g. shortcut with a different "Start in", or a full
   path from a command prompt in another folder).
   Expected: same loading text, then dashboard. UI lookup must not
   depend on cwd.
3. **Basics once the dashboard loads:** tray icon, close-to-tray and
   reopen, quit from tray, dashboard login/data loads; backend exe
   `/healthz` + admin auth if testing it too.
   Also (external-link fix, 2026-12-17 — supersedes the earlier
   black-window-fix zip; if you already extracted that one, replace
   it with the new zip before testing): click an external https link
   in the dashboard (e.g. a relay token page — Cloudflare/Deno/
   Netlify/Vercel — or a GitHub link). Expected: it opens in your
   system browser, the dashboard window stays on the dashboard, and
   `polygate-desktop.log` gains an `external_link opened host=…`
   line (host only). Then export the usage CSV or a backup.
   Expected: the download completes via WebView2's default download
   UI (no in-app handler intercepts it) and the file opens.
4. **If it sticks** (black window, stuck loading text, or a visible
   boot error/timeout message — the visible message means the
   watchdog works but the test still fails): take a screenshot
   (secrets cropped) and send `polygate-desktop.log` — written to
   the config dir and beside the exe, contains startup / UI
   candidates / gateway / page_load, no token — plus which launch
   method and cwd you used, and whether WebView2 is installed.
   Do not delete state/logs before reporting.
5. **NSIS after portable passes:** install via
   `Polygate_0.7.2_x64-setup.exe`, launch the installed desktop,
   tray, generator open-log, update check (install stays
   `canInstall:false`, §2), uninstall; report SmartScreen/AV and
   WebView2 behaviour as above.

Pass: steps 1–2 both reach the dashboard (loading text first), step
3 basics work including the external https link opening in the
system browser and the CSV/backup download completing, and step 5
completes. Fail: silent black window, dead external links, a failed
download, or stuck/error boot on either launch method — report per
step 4.
Portable exe + PowerShell swap still has no Tauri equivalent (§2).

### B7. Size-gate approvals — blocked on [[size]] decisions
Needs DECISIONS-QUEUE §5 (identity 3.5x, token-budget 4.6x,
agent-logic 7.7x). No live test; gate re-run only. Listed here so
the count is honest: code already runs, gate paperwork pends.

### B8. MCP strict transport + obligations sign-off — blocked on §6/§7
Needs DECISIONS-QUEUE §6 (strict StreamableHttpService vs current
batch/lax) and §7 (2,778 obligations item-by-item). After §6 choice:
re-run A5/A21 with strict clients. §7 is a review process, not a
live test.

## Cutover criteria (proposed, Bob to confirm)

Do not cut over production state until: A1–A5, A8 or A9 (your main
provider), A14 if you use Surfshark, A20 staging if you use HTTPS,
A24, and B0 all pass; A3 passes both directions; and every FAIL has
either a fix or a written accepted-risk note. Decision-blocked
features must be visibly off/unsupported in the UI you ship, not
silently broken.

## Update 2026-12-19 — 0.8.0-beta.3 new providers (A26–A29)

Upstream moved 675c0c3 (0.7.2) → ea0ef58 (0.8.0-beta.3): 132 files,
+24,043/−628. Ported: WorkBuddy, QwenWork, Freebuff providers
(disabled by default, order workbuddy → qwenwork → freebuff after
NexaModel), their admin surfaces, startup preference. Backend tests
226/226, desktop 16/16, clippy/fmt clean — all offline/mock. Live
behaviour of the three new providers is UNPROVEN until A26–A29 run
with real accounts. Known gap: generation-accounting settlement
(`accounting.before/failed`) has no Rust gateway hook yet — usage
attribution for the new providers is pool lastUsed/status only.
Windows startup toggle and MSI incompatibility (NSIS only; no MSI
bundle) are unproven/unsupported respectively.

### A26. WorkBuddy live account
Enable WorkBuddy, add a real account (inspect/capacity shapes load
without error), catalog populates, one chat completion via /v1,
account status/usage updates, disable returns to prior routing.
Fail = inspect shape mismatch, auth loop, or models missing.

### A27. QwenWork live account + signup
Enable QwenWork, signup status loads, complete one real signup or
add an existing account, mail provider test passes, catalog +
one completion, browser/Chromium path (if used) starts and exits
cleanly. Fail = signup poll stuck, mail delivery silent-fail.

### A28. Freebuff live account
Enable Freebuff, login flow completes, availability/catalog refresh,
one completion incl. hosted-tools path, device-key rotate, logout.
Fail = login status stuck, workspace reconcile error.

### A29. 0.7.2 state upgrade + Windows startup toggle
Copy a real 0.7.2 state dir (settings.vault + vault.key), start
beta.3: vault opens, workbuddy/qwenwork/freebuff appear disabled in
order, existing providers/keys/routes unchanged, no data loss on
restart. On Windows: toggle startup on/off in desktop settings,
verify registry/login item, reboot or sign out/in, app starts
(minimized if chosen); toggle off removes it. NSIS only — there is
no MSI; an existing MSI install must be uninstalled manually first.

### A30. Issue #13/#15/#16 fingerprint fixes (live check)
With real accounts: WorkBuddy catalog loads (no HTTP 400 code
12403 "check ua"); DeepAI inference works on lane 10 with
APP_VERSION 0.3.60 and glm-5.3-flash shows 1048576 context;
Z.ai inference works with APP_VERSION 4.2.1 /
ai-sdk/anthropic/3.0.81 UA. These are third-party issue reports
folded in per ADR-022, not sandbox-verified — a failure here
means revert/adjust the literal, not debug the provider port.

### A31. Relay canary detail, OpenCode quit lifecycle, Z.ai headers (2026-12-20 later)
- Routing -> test a relay route (e.g. Netlify gateway-3822):
  result carries the canary detail summary (trusted
  bun/node-bun-ciphers relay reads used-up when exhausted;
  untrusted/missing/no-retry reads refused with the detail,
  not a bare generic error, not HTTP 400, no hang).
- Agent: start the agent (bundled OpenCode 2.6.6), then quit
  the desktop via tray / window close / quit menu — no
  opencode.exe left running in Task Manager afterwards;
  relaunch works (pid-file orphan cleanup, Job Object).
- Z.ai: with a real account, one chat completion and one
  billing/balance read succeed with the aligned headers
  (no accept-language/sec-fetch-mode, conditional
  anthropic-beta, x-api-key billing-only, UA node.js/24).
  Fail = 401/403/header rejection — adjust literals per
  ADR-022, do not debug the provider port first.

## 2026-12-21b additions
- Agent engine shows OpenCode 2.6.6 installed (bundled, no download); start engine, session/tool/approval/cancel/undo; tray Exit leaves no opencode.exe.
- Desktop tray menu: Gateway · health status, Open Polygate, Pause/Resume gateway (health flips Paused/Ready), Compact/Full view, Exit; tooltip shows health + port.
- Doctor: Surfshark WireGuard (native) check passes with no executable; Surfshark connect live tunnel.
- WARP/Aether v2.5.4 (patterniha fork) with Bob's exact flags (MASQUE HTTP/3, SNI www.grok.com): connect, trace warp=on, rotate, identity persists across restart.
- Psiphon (2026-12-04 build, core f58f61c2c1): B3 in full —
  installed status, region ready, routed request exit IP,
  renew, update servers, disconnect/reconnect, auto-start,
  missing-folder fail-closed.
