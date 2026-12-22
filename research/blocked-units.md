# Blocked units — `server.js` + `captcha-happy.ts` (ADR-008)

Checked 2026-12-12. ADR-008 (accepted 2026-12-12, `rust/DECISIONS.md:161`):
research each blocker first, then port each with the piece that uses it,
replacing dynamic dispatch with an explicit registry in Rust, rather than
keeping the unit in JS.

Files read (reference copy, read-only):
- `~/workspace/polygate-port/original/vendor/bridge/server.js` — **3,442 lines**
  on disk (ADR-008 / MAP.md say ~2,691; the on-disk file is longer — the
  smaller figure is presumably an older count or a non-blank/non-comment
  count; use 3,442 as the porting size).
- `~/workspace/polygate-port/original/vendor/captcha-mint/captcha-happy.ts` —
  **2,471 lines** on disk (ADR-008 says ~1,982; same caveat).
- Supporting files read for context: `vendor/bridge/package.json`
  (opencode-free-bridge 2.2.1, `bun >=1.0.0`), `vendor/captcha-mint/package.json`
  (happy-dom `^20.11.6`, undici `^8.10.0`),
  `vendor/captcha-mint/captcha-sync-worker.ts`.

External claims cite primary sources only (crate docs / repos, docs.rs, the
MCP spec is not relevant here). Where a claim could not be verified from a
primary source, that is stated explicitly.

## 1. `vendor/bridge/server.js` — OpenCode→API bridge

### 1.1 What it is

A self-contained OpenAI-compatible HTTP bridge to OpenCode's free tier
(`opencode-free-bridge` 2.2.1, `server.js` is `main` and `bin`). It serves
`GET /` (admin panel via `panel.js`), `GET /health`, `GET /v1/models`
(+ `/models`), `POST /v1/chat/completions` (+ `/chat/completions`), and
`/api/proxy` (+ `/api/proxy/test`), translating OpenAI chat-completions
requests (including tool calls, streaming SSE, Responses-API models) into
upstream `opencode.ai/inference/v1/chat/completions` or `/responses` calls,
with a free-tier gate (403 `FreeTierError` detection, identity/user-agent
shaping from `identity.js`, tool-fingerprint allowlisting), model discovery
(hourly), session affinity, and a self-updater. Sibling modules: `identity.js`,
`token-budget.js`, `proxy.js`, `panel.js`, `transport-fingerprint.js`,
`transport-baseline.json`. It is **core, not peripheral**: it is the
agent/free-provider path.

### 1.2 Catalogue of dynamic code — exact sites

There are **three** `new Function(...)` call sites and **one** computed-module
loader. There is **no `eval(...)`**, no computed `import(...)`, and no
dynamic dispatch table keyed by untrusted input anywhere in the file.
(The HTTP routing in `handleRequest`, lines 1954+, is a chain of explicit
`if (pathname === "...")` comparisons — that is already an explicit registry
in shape, and ports directly to a Rust `match` on `(method, path)`.)

| # | Site (line) | Code | What it does | Executed? |
|---|---|---|---|---|
| D1 | `loadLocalModule`, 25–34 | `require("./proxy")` / `require("./panel")` selected by `if (name === "proxy") … else if (name === "panel") …` | Loads one of two known sibling modules, or returns a hand-written fallback object (`PROXY_FALLBACK`, `PANEL_FALLBACK`) when the file is missing (2.1.0→2.2.0 updater gap). Only a missing *own* module is tolerated; a present-but-broken module rethrows. | Yes — normal module load. The "dynamic" part is only that the name is a parameter; the set is closed (2 names) and the branch is explicit. |
| D2 | `repairMissingModules`, 105–145, esp. 122 | `new Function(text.replace(/^#!.*\n/, ""))` | Downloads a missing sibling `.js` file from `UPDATE_BASE_URL` (raw.githubusercontent.com), **syntax-checks it by compiling it, then writes it to disk**. The compiled function is discarded — never called. | No — parse/compile only, result thrown away. |
| D3 | `checkAndApplyUpdate`, 239–374, esp. 282 | `new Function(text.replace(/^#!.*\n/, ""))` | Self-update: downloads every file in `UPDATE_FILES` (11 files), syntax-checks each `.js` the same way, JSON-parses `.json`, shebang-checks + `bash -n` for `.sh`, stages newly-required modules (see D5), rename-swaps them into place, exits for restart. | No — parse/compile only. |
| D4 | `checkAndApplyUpdate`, 341 | `new Function(text.replace(/^#!.*\n/, ""))` | Same syntax check as D3, for a module the *incoming* `server.js` newly requires that the running updater's list does not name. | No — parse/compile only. |
| D5 | `localRequires`, 76–99 | regexes over source text: `/\brequire\(\s*["']\.\/([A-Za-z0-9._-]+)["']\s*\)/g` and `/\bloadLocalModule\(\s*["']([A-Za-z0-9._-]+)["']/g` | **Self-inspection**: scans `server.js` source (comments stripped first, because a doc comment once produced a bogus `x.js` dependency) to enumerate the local modules a release needs, so the updater refuses / repairs incomplete releases. | N/A — static analysis of its own source at runtime. |
| D6 | `repairMissingModules` / `checkAndApplyUpdate` (fetch + `fs.renameSync`) | `fetch(UPDATE_BASE_URL + "/" + file)`, write temp file, rename into place | Downloads code over HTTPS and installs it as a runnable module / replaces the running program. This is the *consequence* of D2–D4: the dynamic part is not the compile, it is **fetching code at runtime and promoting it to executable**. | The downloaded code runs after restart (self-update) or on next `loadLocalModule` (repair). |

Also relevant, though not dynamic *code*: the bridge is heavily **data-driven
dispatch**, which ports cleanly:
- Tool fingerprinting (`prepareToolsWithFingerprint`, `getCanonicalTools`,
  `getFingerprintDefinitions`, lines ~811–1020): `Map`s keyed by tool name,
  allowlist sets (`responsesModelSet`, `chatModelSet`), per-model protocol
  lanes — all data, all enumerable at port time.
- `upstreamFetch` (435–443): relay contract via `x-relay-target` /
  `x-relay-path` headers — data, not code.
- `identity.js` (required statically at line 393) derives endpoints, user
  agent, header sets and tool allowlists from the upstream provider catalog
  at refresh time — data fetched over HTTP, parsed as JSON. (Whether
  `identity.js` itself contains dynamic code was out of scope for this file;
  it is a separate unit and must be audited on its own before porting.)

### 1.3 What behaviour the dynamic code serves

1. **Graceful degradation on a half-installed tree (D1).** A missing optional
   sibling must degrade to direct egress + a "not installed" panel, never a
   boot crash loop. This is a real incident (2.1.0 updater), not hypothetical.
2. **Self-repair (D2, D6).** A booted bridge repairs its own missing modules
   from the release host instead of staying degraded.
3. **Self-update with atomicity (D3, D4, D6).** New releases are staged to
   temp files, validated, then rename-swapped; any failure leaves the running
   install intact. The `new Function` check is only a *syntax* gate — it
   proves the download parses, nothing about what it does.
4. **Release completeness (D5).** The updater must never again install a
   `server.js` whose imports are not in the release; scanning the incoming
   file's own `require`s closes that gap.

### 1.4 Explicit-registry design in Rust (server.js)

No JS engine is needed for any of this. The design principle: **the set of
modules, files and routes is closed and known at compile time; only their
*contents* (downloaded bytes) are runtime data — and downloaded bytes must
never become code in the Rust binary.**

```rust
// 1. Route registry — replaces the if/else chain in handleRequest.
//    Exhaustive: the compiler rejects an unhandled (method, path).
enum Route {
    Panel, Health, ListModels, ChatCompletions, ProxyApi, ProxyTest,
}
fn route(method: &Method, path: &str) -> Option<Route> { /* match */ }

// 2. Module registry — replaces loadLocalModule (D1).
//    The name set is closed; the fallback is a real implementation of the
//    same trait, not a JS object literal.
trait EgressProxy { fn net_fetch(&self, …) -> …; fn describe(&self) -> …; /* … */ }
trait AdminPanel { fn render_panel(&self, …) -> String; }
enum ModuleSet { Full { proxy: ProxyModule, panel: PanelModule },
                 Degraded { proxy: DirectEgress, panel: NotInstalledPanel } }
// Presence is detected by a file-existence check at startup; a present but
// broken module is a startup error, exactly as today.

// 3. Update-file registry — replaces UPDATE_FILES + localRequires (D3–D5).
//    The file list is a compile-time constant; localRequires' regex scan of
//    own source becomes unnecessary because the Rust module graph is fixed
//    at compile time — there is no runtime import list to enumerate.
struct UpdateFile { name: &'static str, kind: FileKind }
enum FileKind { Js, Json, Shell }
const UPDATE_FILES: &[UpdateFile] = &[
    UpdateFile { name: "package.json", kind: FileKind::Json },
    // … the other 10 names, verbatim from server.js lines 199–211 …
];
// "Newly required module" (D4) cannot happen: a Rust binary has no
// runtime-importable siblings. The registry is the complete list, by
// construction.

// 4. Downloaded bytes stay data. The self-update flow becomes:
//    download → validate (see §1.5) → write temp → rename → exit for restart.
//    The updater must NOT attempt to load, parse-as-code, or execute the
//    download inside the Rust process: the Rust binary cannot run JS, and
//    the update only takes effect after an external restart anyway.
```

What stays data vs code:

| Item | In Rust |
|---|---|
| Route table, module names (`proxy`, `panel`), update file list, file kinds | **Code** — compile-time constants / enums |
| Downloaded file bytes, version strings, catalog JSON, identity/endpoint data | **Data** — validated, never executed |
| Fallback proxy/panel behaviour | **Code** — trait impls (`DirectEgress`, `NotInstalledPanel`) |
| Tool allowlists, model protocol lanes, fingerprint definitions | **Data** — loaded from the upstream catalog, as today |

### 1.5 The one hard sub-problem: the syntax check (D2–D4)

`new Function(text)` in JS both parses and compiles. Rust has no JS parser
in std. Options, in order of preference:

1. **Drop the syntax gate; replace it with a stronger gate.** The check only
   proves "parses". A SHA-256 / signature check against the release manifest
   proves "exactly the bytes the release published", which is strictly
   stronger for the threat that matters (truncated or tampered download).
   Requires the release host to publish hashes — a change to the bridge's
   own release process, not to the port. **Recommended.**
2. **Parse-only check with an embedded JS parser.** This was **not verified
   from a primary source in this pass** — no parser crate (e.g. an SWC
   parser) was checked against its own docs/repo, so no crate is recommended
   here. If the port wants parse-only validation, verify a parser crate
   separately; do not use a JS *engine* (rquickjs/boa) for it, because
   evaluating the text would execute it.
3. **Keep a JS sidecar just for validation.** Disproportionate: a whole JS
   runtime to answer "does this parse". Reject.

Note the security shape honestly: today the updater downloads code over
HTTPS from a GitHub raw URL and executes it after restart with no signature
check — the `new Function` gate stops truncated downloads, not malicious
ones. The Rust port should not reproduce that trust model unexamined; a
hash/signature gate is the point at which to fix it. (Decision for the
parent/port plan, not taken here.)

## 2. `vendor/captcha-mint/captcha-happy.ts` — happy-dom Aliyun captcha solver

### 2.1 What it is

An in-process solver that mints one Aliyun "traceless" captcha verify param
for the Z.ai billing claim. Flow (`solveTraceless`, lines 2297+;
`createDom`, 1713+): prime cookies from `https://zcode.z.ai/` (5-min cache);
load the Aliyun SDK + rotating `pe.*` / FeiLin bundles from `alicdn.com`
(CDN disk cache `~/.zcode-captcha-cdn-cache/<sha1(url)>`, 16-entry memory
FIFO); run them inside a `happy-dom` `GlobalWindow` with a fully intercepted
network layer, fingerprint masking, guest-side patches and simulated mouse
behaviour; call `initAliyunCaptcha({ SceneId, mode: "popup", region, prefix,
… })` then `getInstance().startTracelessVerification()`; validate the
result (`extractVerifyParam`, 2179+: base64 JSON, ≥200 chars, must contain a
`securityToken` ≥50 chars, else refuse as degraded). Window reuse pool
(max 8 solves / 120 s idle, ~48% CPU saving claimed in comments), stall
detection (no XHR for 6 s → abort, retry with a fresh pe version), lease
(`CaptchaLease`, single in-process solve at a time).

Dependencies (`vendor/captcha-mint/package.json`): happy-dom `^20.11.6`,
undici `^8.10.0`. The file header states the design goal explicitly:
"no external Node.js, no canvas/playwright/Chromium" — the solver was
ported *into* the Bun process to keep the release binary self-contained.

### 2.2 Catalogue of dynamic code — exact sites

The dynamic code here is of a different kind than in `server.js`: the file
does not merely *tolerate* dynamic code, **its entire purpose is to execute
arbitrary remote JavaScript** (Aliyun SDK + rotating pe/FeiLin bundles) in a
fake browser. Catalogue:

**A. The JS engine itself (the load-bearing dynamic behaviour).**

| Site | Code | Behaviour served |
|---|---|---|
| 17, 1774–1860 (`createDom`) | `new Window({ url: "https://zcode.z.ai/", settings: { enableJavaScriptEvaluation: true, … fetch: { interceptor } } })` — `GlobalWindow as Window` | happy-dom parses the HTML, loads `<script>`s and **evaluates the remote Aliyun SDK, pe.* VM bundles and FeiLin scripts inside a VM realm**. Without evaluation there is no `initAliyunCaptcha` and no solve. (Note: happy-dom v20 disables JS evaluation by default; this file explicitly enables it.) |
| 1857 | `w.eval(GUEST_EVAL_PATCH)` | Evaluates a ~100-line guest-side patch string (792–892: `window.onerror` capture into `window.__capErrs`, `Event.isTrusted`, `HTMLDocument` naming, `btoa`, …) inside the guest realm before the SDK runs. |
| 1860 | `w.document.write(HTML)` | Writes the harness HTML (`<div id="cap">`, `<button id="btn">`, SDK `<script>` tags) into the window, triggering script fetch + evaluation. |

**B. Host-side `new Function` / `Function` / `eval` — parse checks and scope surgery.**

| # | Site (line) | Code | Behaviour served | Executed? |
|---|---|---|---|---|
| B1 | 353, 434 (`makeInterceptor`, async + sync paths) | `new Function(body.toString("utf8"))` | Parse-only validation of a cached CDN `.js` body; on `SyntaxError` the cache entry is deleted and the body refetched. Identical pattern to server.js D2–D4. | No — compile only, result discarded. |
| B2 | 568–600 (`makeScopedFunction`) | `Function(source)()` where `source` is a generated string wrapping the guest body in `with(globalThis.__capGuestScopes[id]){…}` | A `Function` stand-in installed as the guest scope's `Function`: code the pe VM generates at runtime via `new Function(body)` must inherit the *window's* timers, not the host's (measured bug: a generated heartbeat outlived window close and crashed the TUI). Depends on JS `Function` constructor + `with`. | Yes — the generated wrapper is invoked to produce the function. |
| B3 | 610–622 (`wrapGuestSource`) | String wrap: `` `with(${scopeRef}){\n${code}\n}` `` | Every guest script is evaluated inside a `with` scope carrying the window's timer methods, so bare `setTimeout`/`setInterval` resolve to the window registry (happy-dom clears it on `close()`). `with` (not an IIFE) is load-bearing: guest top-level `var`/`function` declarations must still escape to the global object or `initAliyunCaptcha` never appears (measured: ok=0 fail=3). Falls back to unwrapped evaluation on `SyntaxError` (e.g. top-level `"use strict"` makes `with` illegal). | Yes — as source text handed to the evaluator. |
| B4 | 624–690 (`installEvalInstrumentation`) | Wraps `w[PropertySymbol.evaluateScript]` | Hooks happy-dom's internal VM eval funnel — the single entry point for every script tag / compiled module / dynamic chunk — to apply B3 and to dump URL+length+SHA-1+head/tail on parse failure, re-validating the disk cache against a fresh CDN fetch. happy-dom-internal API (`PropertySymbol`), not a public contract. | N/A — a hook around evaluation. |
| B5 | 52 (`ensureSyncFetchWorker`) | `new Worker(SYNC_WORKER_SRC, { eval: true, … })` | happy-dom's sync XHR is implemented by spawning `process.argv[0] -e <script>`, which fails inside a compiled Bun binary; replaced by a worker thread + `SharedArrayBuffer` + `Atomics.wait` blocking fetch (see §2.3). | Yes — the worker source string is evaluated as a worker script. |
| B6 | `captcha-sync-worker.ts` (SYNC_WORKER_SRC) | `` `… const run = (${runSyncFetchMessage.toString()}); …` `` + `await import(workerData.undiciURL)` inside the worker | Serialises a host function to source text (`Function.prototype.toString`) and rehydrates it inside the worker; dynamic `import()` of undici for proxied fetch. | Yes — function source is re-parsed in the worker. |
| B7 | guest code itself (comments 843, 502) | guest-side `eval()` / `new Function()` inside the pe.* / FeiLin bundles | The remote SDK's own dynamic code generation (the pe VM generates functions at runtime; dynamic chunks are evaluated this way in some SDK paths). Not host code — but the host must *permit* it, which is why B2/B3 exist. | Yes, inside the guest realm. |

**C. Realm / prototype surgery with no Rust analogue (not `eval`, but equally
dynamic and equally load-bearing).**

| Site | Code | Behaviour served |
|---|---|---|
| 692+ (`installNativeToString`) | Replaces `Function.prototype.toString` results / masks JS-implemented platform APIs so their `toString()` reads `function name() { [native code] }` | Defeats the FeiLin fingerprint sweep that enumerates platform builtins by name/`toString`. Requires a live JS realm with mutable intrinsics. |
| 1977–2066 (`installGlobalWindowAlias` / `removeGlobalWindowAlias`) | Copies ~100 window props onto Node's `globalThis` as forwarding accessors (plus `window/self/top/parent/__capWindowFor`), with a 30 s tombstone after teardown | Under Bun, happy-dom's VM-realm isolation does not apply, so guest code must see window globals on the host global and vice versa; a torn-down window's stragglers must not crash the host. Pure JS-realm aliasing. |
| 792–892 (`GUEST_EVAL_PATCH`), 893+ (`applyPolyfills`), 1568 (`createNavigatorPlugins`), 1439+ | Guest-side patch strings, polyfills for `navigator` sub-objects, `document.fonts`, `alert/prompt/confirm/open/close` stubs, `Event.isTrusted` | Supplies browser globals the Aliyun SDK probes that happy-dom lacks, and silences/fakes the ones it must not have. All are JS objects/functions installed into the guest realm. |
| 1640–1686 (`simulateBehavior`) | Dispatches synthetic `mousemove`/`mousedown`/`mouseup`/`click`/`keyup` events (22 steps, ~600 ms) on `document`/`document.body` | Behavioural fingerprint: the SDK observes mouse movement before verification. Requires a DOM event system. |
| 203–216 (`patchPeBundle`) | Regex `peVmCallRegex` match + string splice injecting a hook that records `btoa`/`atob` calls, stack, locals into `window.__DBT` | Forensics/instrumentation of the pe VM's internal call protocol (pe bundles are a bytecode VM: the hook intercepts its dispatch). This one is *string surgery on data* — portable as string ops (see §2.4). |
| 340–515 (`makeInterceptor`) | happy-dom fetch interceptor (`beforeAsyncRequest` / `beforeSyncRequest`) | Complete replacement of the guest network layer: header injection (client hints, UA, origin/referer), CDN cache serving, cookie priming/storage, per-solve proxy route, bounded bodies, 503 on failure. The interceptor *contract* (return a `Response` / plain object with `Buffer` body) is happy-dom-specific. |

**D. What is *not* dynamic.** Cookie handling (`captcha-cookies.ts`),
deadlines (`captcha-deadline.ts`), leases, the CDN cache (SHA-1 filenames,
FIFO eviction), `extractVerifyParam` validation, stall detection, window
reuse pooling, request logging — all plain data/control flow, portable.

### 2.3 What behaviour the dynamic code serves (summary)

The solver's job is to **convince a remote risk engine (Aliyun/FeiLin) that
a real browser, operated by a human, solved a captcha** — by actually running
that engine's own JavaScript in an environment faithful enough to pass its
fingerprinting: real JS evaluation of rotating, obfuscated bundles; a DOM
with events, timers, XHR/fetch, cookies; navigator/screen/font/plugin
fingerprints; native-looking `toString()` on platform APIs; human-like mouse
movement; and a network layer that injects the right headers/cookies per
solve. Every item in §2.2 exists because the risk engine probes for it or
because a previous version of the solver crashed without it (the comments
record measured failures: timer escapes killing the TUI, `initAliyunCaptcha`
never appearing, stalls across pe rotations). The dynamic code is not a
convenience — it is the product.

### 2.4 Explicit-registry design in Rust — what *can* be a registry

For the host-side pieces, registries are straightforward. For the guest
execution itself, there is no registry that helps: **a registry maps names to
implementations; the guest code is arbitrary remote code whose names are not
known until it arrives.** The registry design below therefore covers the
host side, and §3 decides the guest side.

```rust
// 1. Guest-API registry — replaces installGlobalWindowAlias / applyPolyfills /
//    createNavigatorPlugins / installNativeToString as far as they are
//    *enumerable*. Each host-provided global is an explicit entry; nothing
//    is copied by sweeping property names at runtime.
struct GuestApi { name: &'static str, value: GuestValue }
enum GuestValue { Str(&'static str), Num(f64), Bool(bool), Func(GuestFn) }
type GuestFn = fn(&mut GuestCtx, &[GuestValue]) -> Result<GuestValue, GuestError>;
// Entries (from captcha-happy.ts): timers (setTimeout/setInterval/
// clearTimeout/clearInterval bound to the window registry), console,
// btoa/atob, alert/prompt/confirm/open/close stubs, navigator sub-objects,
// document.fonts, Event.isTrusted, … The registry is the complete list —
// a probe for a name not in it fails closed instead of leaking a host value.

// 2. Timer-scope registry — replaces installGuestScope / makeScopedFunction /
//    wrapGuestSource *as a concept*. In a JS-engine host this is a struct:
//    per-window timer table owned by the window, dropped with it; guest code
//    resolves timer names only through this table. The `with`-scope hack
//    disappears because name resolution is explicit, not lexical.
//    (Only realisable if a JS engine is embedded — see §3.)

// 3. Interceptor registry — replaces makeInterceptor's inline conditionals.
enum Intercept { ServeCached, Passthrough, Fail(u16) }
fn intercept(url: &Url, kind: RequestKind) -> Intercept {
    match () {
        _ if url.host_ends_with("alicdn.com") && is_js(url) => Intercept::ServeCached,
        _ => Intercept::Passthrough, // via the solve's explicit route only
    }
}
// Header injection is a static list of (name, value-template) pairs;
// cookie priming/storage is the existing cookie-jar code.

// 4. pe-patch registry — replaces patchPeBundle's inline regex + hook string.
//    The patch is DATA: a list of (pattern, replacement-template) pairs
//    applied to fetched bundle bytes before execution.
struct BundlePatch { pattern: &'static str /* regex */, hook: &'static str }
const PE_PATCHES: &[BundlePatch] = &[
    BundlePatch { pattern: PE_VM_CALL, hook: PE_BTOA_HOOK }, // lines 201–216
];
// A bundle that matches no patch passes through unchanged; a bundle that
// fails to parse after patching is discarded like a bad cache entry (B1).

// 5. Cache-validation registry — replaces B1's new Function check.
//    Cached JS bodies are validated by SHA-256 against the CDN manifest /
//    by re-fetch comparison (installEvalInstrumentation already does the
//    re-fetch comparison on parse failure). Parse-checking remote JS in Rust
//    needs a JS parser; see server.js §1.5 — same answer, same caveat
//    (unverified crate, do not assume).
```

What stays data vs code:

| Item | In Rust |
|---|---|
| Guest-API list, timer table, interceptor rules, pe-patch patterns, header templates, scene/region/prefix defaults (`11xygtvd`, `sgp`, `no8xfe`) | **Code (registry) + data (values)** — explicit tables |
| CDN bundle bytes, cookies, verify param, `__DBT` traces | **Data** — never executed by Rust |
| The Aliyun SDK / pe.* / FeiLin bundles | **Code, but not Rust code** — remote JS that must run in a JS engine *somewhere* (§3). It cannot be a registry entry because its contents rotate per release and are not known at compile time. |

## 3. happy-dom replacement options in Rust

**Short answer: there is no Rust equivalent of happy-dom.** happy-dom is a
JavaScript DOM implementation *plus* a JavaScript engine (Node `vm` / global
realm) *plus* fetch/XHR/timers/event loop in one embeddable library. No Rust
crate provides that combination. Each candidate below supplies at most one
of the three legs, and the gaps are the whole product (§2.3).

| Option | What it is (primary source) | What it gives | What is missing for this solver | Verdict |
|---|---|---|---|---|
| **A. Keep happy-dom as a sidecar** (Bun/Node process, IPC to the Rust gateway) | happy-dom `^20.11.6` is the current dependency (`vendor/captcha-mint/package.json`); happy-dom is "a JavaScript implementation of a web browser without its graphical user interface", goal "to emulate enough of a web browser to be useful for testing, scraping web sites and server-side rendering" — https://github.com/capricorn86/happy-dom (README, via cdn.jsdelivr.net/npm/@curefatih-jf/hdom@0.1.3/README.md mirror). `GlobalWindow` "evaluates document scripts in the global scope rather than in a Node.js VM context" — https://github.com/capricorn86/happy-dom/wiki/GlobalWindow. v20 disables JS evaluation by default; enable with `settings: { enableJavaScriptEvaluation: true }` — verified against happy-dom@20.14.0, https://pmcp.build/skills/happy-dom/20/. | Everything the solver does today, unchanged. | Not a Rust port of this unit; the Tauri binary would ship/run a JS sidecar (the thing the file header says the in-process port was done to avoid). | **Recommended interim** — see §4. |
| **B. Headless Chromium via `chromiumoxide`** | "A high-level API for programmatically interacting with the Chrome DevTools Protocol. This crate uses the Chrome DevTools protocol to drive/launch a Chromium or Chrome (potentially headless) browser." `chromiumoxide` 0.8.0, https://docs.rs/crate/chromiumoxide/0.8.0/source/README.md. Async, tokio by default; `Browser::launch(BrowserConfig::builder()…)`, `Page::execute` for arbitrary CDP commands. | Real JS engine (V8), real DOM, real events/timers/fetch, CDP request interception (replaces `makeInterceptor`), real mouse input (replaces `simulateBehavior`). | Needs a Chromium/Chrome binary on the target machine (the `Fetcher` can download one — same docs page); ~100 MB+ and a full browser process per solve/pool — the opposite of the file's "no Chromium" design goal. **Fingerprint changes**: the risk engine would see a real Chrome, not happy-dom's emulated one — whether Aliyun accepts that, and whether the SDK's happy-dom-specific workarounds (sync XHR worker, `with` scope, global aliasing) even apply, is **unverified** and can only be settled by running solves against it. No anti-bot stealth tooling comparable to the Python ecosystem exists for the Rust CDP crates (secondary claim — not relied on here; the primary-source fact is only that `chromiumoxide` is a CDP driver, nothing more). | Viable **research spike**, not a port. Only option that runs the remote JS faithfully without a JS sidecar. |
| **C. `headless_chrome`** | Rust CDP driver, simpler sync API (`Browser::new(LaunchOptions { headless: true, … })`). https://docs.rs (crate `headless_chrome`, v1) — described in the same primary docs as B. | Same leg as B (real Chromium). | Same Chromium dependency as B; less actively maintained than `chromiumoxide` (that maintenance comparison comes from secondary write-ups, not a primary source — treat as unverified). | B is preferred over C; C only if B proves unusable. |
| **D. `rquickjs` + `html5ever`/`scraper` + hand-written DOM/Web APIs** | `rquickjs-core` 0.8.1: "high level bindings [to] the QuickJS JavaScript engine. **QuickJS** is a small and embeddable JavaScript engine. It supports the *ES2020* specification including modules, asynchronous generators, proxies and BigInt." https://docs.rs/crate/rquickjs-core/0.8.1. `html5ever`: Servo's HTML5 parser crate (parses HTML to a tree; no JS, no events, no layout — per its own docs and the Rust users forum primary thread, "To get DOM without JavaScript support … you can use Rust's `html5ever` crate. To get DOM with JavaScript support … you need a full web browser."). | A JS engine (ES2020, async via Rust futures) + an HTML parser. In principle the *pieces* from which a happy-dom could be rebuilt. | **Everything else, and it is most of the work**: a DOM implementation (elements, events, timers, XHR/fetch, cookies, `document.write`, canvas-adjacent APIs), the guest-API registry (§2.4), the network interceptor, and — critically — fidelity to whatever the Aliyun/FeiLin bundles probe (native `toString`, timer ownership, realm aliasing). That is re-implementing happy-dom in Rust: a project in its own right, with the risk engine as an adversarial conformance test that changes its bundles on rotation. QuickJS is ES2020; the SDK bundles may use newer syntax — **unverified**. | **Not recommended.** Only if the captcha flow is strategically essential *and* a multi-month DOM-engine effort is acceptable. |
| **E. Pure-Rust JS engine (`quickjs` crate, `boa_engine`)** | `quickjs` (pure-Rust QuickJS reimplementation) 0.16.0: "an embeddable JavaScript engine written in pure Rust", `Context::eval` runs a script; but "performance is **0.04×–0.18×** the C reference" and `setTimeout` is undefined in a bare `Context` — https://docs.rs/quickjs-pure/latest/quickjs/. | No C toolchain dependency. | Same DOM gap as D, plus a slower, less complete engine. `boa_engine` was **not checked against its own docs/repo in this pass** — no claim is made about it here. | Reject (D dominates it). |
| **F. Playwright (Rust)** | `playwright` Rust crate 0.1 is a thin wrapper around the Playwright **Node.js** binary (secondary descriptions; the crate's own docs were not read in this pass — treat as unverified). | Real browsers, mature API. | Reintroduces a Node.js runtime + browser download — contradicts the self-contained goal more than option A does, for no benefit over A. | Reject. |
| **G. Tauri's webview** | Not checked against a primary source in this pass — **no claim made**. A webview could in principle run the SDK JS, but whether the Tauri webview exposes the interception, cookie, timer and fingerprint control this solver needs was not verified. | — | — | Do not assume; verify separately if it is ever proposed. |

**Statement required by the task: no Rust equivalent of happy-dom exists.**
The three legs (JS engine + DOM + browser networking/events) are only
available together in happy-dom (JS), jsdom (JS), or a real browser
(Chromium/Firefox via CDP). In Rust you can have any one leg from a mature
crate; assembling all three is a browser-engine project, not a port.

## 4. Recommendation

1. **Do not port `captcha-happy.ts` to Rust in Wave 3.** Keep the solver as
   a JS sidecar (option A): the existing `captcha-happy.ts` (+ its sibling
   modules) running under Bun/Node next to the Tauri binary, speaking to the
   Rust gateway over localhost IPC/HTTP. Port the *registry* pieces around
   it (§2.4: interceptor rules, pe-patch patterns, guest-API list,
   cache/cookie/deadline/lease logic) so the boundary is explicit and the
   sidecar shrinks to "JS engine + DOM" only.
2. **Spike option B (headless Chromium via `chromiumoxide` 0.8.0) in
   parallel, time-boxed, before committing to it.** The spike must answer
   one question only: do Aliyun traceless solves succeed against a real
   Chromium driven over CDP with the same interceptor/header/cookie contract,
   at acceptable CPU/latency, without the happy-dom-specific workarounds?
   If the spike fails, the sidecar (A) is the answer and the question is
   closed; do not start option D.
3. **Port `server.js` in Wave 3 as designed in §1.4** — it needs no JS engine
   at all. Its only hard decision is the update-validation gate (§1.5):
   prefer a hash/signature check over the release manifest; do not embed a
   JS parser merely to reproduce `new Function` as a syntax check.
4. **Do not start option D** (rquickjs + hand-rolled DOM) without a separate,
   explicit decision: it is a re-implementation of happy-dom, not a port of
   one file, and its conformance test is a third-party risk engine that
   rotates its bundles.

## 5. Semantic traps

1. **`new Function` ≠ `eval` ≠ "runs code".** In both files most
   `new Function(...)` sites are *parse-only* syntax checks whose result is
   discarded (server.js D2–D4, captcha-happy B1). The dangerous ones are
   the ones whose result is *called* (captcha-happy B2) or whose output is
   *written to disk and later loaded* (server.js D6). A port that treats
   all of them as "execute" will over-engineer; one that treats all as
   "validate" will miss the real execution.
2. **`loadLocalModule` looks dynamic, is closed.** Two names, explicit
   branches, typed fallbacks. The registry is a 2-variant enum, not a
   plugin system. Do not build a plugin loader for it.
3. **`localRequires` must not be transliterated.** Scanning your own source
   with regexes is a workaround for JS having no compile-time module graph.
   Rust has one. The function disappears; the *invariant* (a release is
   complete) becomes a compile-time property plus a release-manifest check.
4. **happy-dom's `GlobalWindow` is not `Window`.** The solver uses
   `GlobalWindow` (scripts run in the global scope, not a Node `vm` context)
   — the realm aliasing in §2.2C exists because of that choice. Any
   replacement must reproduce *global-scope* evaluation, not just "a DOM".
5. **happy-dom v20 changed the default.** JS evaluation is disabled by
   default since v20; the solver enables it explicitly. A future happy-dom
   upgrade that drops the flag, or a replacement that evaluates eagerly,
   changes the security posture — pin and note the flag.
6. **Sync XHR is the hidden coupling.** The solver's blocking fetch exists
   only because happy-dom implements sync XHR by spawning
   `process.argv[0] -e`. A Chromium/CDP replacement has no sync XHR at all;
   a QuickJS replacement must implement blocking fetch from scratch. The
   sync/async split is load-bearing, not incidental.
7. **The pe bundles rotate.** Any registry that names a specific pe version,
   bundle hash, or VM-call shape will rot. Registries must match on
   *patterns* (`dynamicJS/…/pe.\d+.`), with a pass-through default and a
   stall detector — exactly as the current code does.
8. **Fingerprinting is adversarial.** `installNativeToString`, the guest
   scope, the mouse simulation and the header injection are not polish;
   they are responses to specific probes. A "cleaner" re-implementation
   that drops one will fail solves in ways that look like flakiness, not
   like a missing feature. Any replacement must be validated by *successful
   solves*, not by unit tests.

## Sources

- Polygate (reference copy, read-only):
  `~/workspace/polygate-port/original/vendor/bridge/server.js` (3,442 lines),
  `~/workspace/polygate-port/original/vendor/bridge/package.json`,
  `~/workspace/polygate-port/original/vendor/captcha-mint/captcha-happy.ts`
  (2,471 lines),
  `~/workspace/polygate-port/original/vendor/captcha-mint/captcha-sync-worker.ts`,
  `~/workspace/polygate-port/original/vendor/captcha-mint/package.json`,
  `~/workspace/polygate-port/rust/DECISIONS.md` (ADR-008).
- happy-dom: https://github.com/capricorn86/happy-dom — "a JavaScript
  implementation of a web browser without its graphical user interface";
  https://github.com/capricorn86/happy-dom/wiki/GlobalWindow —
  `GlobalWindow` evaluates document scripts in the global scope;
  https://pmcp.build/skills/happy-dom/20/ — verified against
  happy-dom@20.14.0 (2026-09-07): JS evaluation disabled by default in v20,
  enable with `settings: { enableJavaScriptEvaluation: true }`.
- `chromiumoxide` 0.8.0: https://docs.rs/crate/chromiumoxide/0.8.0/source/README.md —
  "high-level API for programmatically interacting with the Chrome DevTools
  Protocol … drive/launch a Chromium or Chrome (potentially headless)
  browser"; tokio default; `Browser::launch`, `Page::execute`; Fetcher can
  download Chromium.
- `rquickjs-core` 0.8.1: https://docs.rs/crate/rquickjs-core/0.8.1 — "high
  level bindings [to] the QuickJS JavaScript engine … supports the *ES2020*
  specification including modules, asynchronous generators, proxies and
  BigInt"; async Rust integration; custom module loaders.
- `quickjs` (pure Rust) 0.16.0: https://docs.rs/quickjs-pure/latest/quickjs/ —
  "an embeddable JavaScript engine written in pure Rust"; measured
  0.04×–0.18× C-reference performance; `setTimeout` undefined in a bare
  `Context`.
- `html5ever` / DOM without JS: https://users.rust-lang.org/t/getting-a-web-pages-final-html-with-rust/19309/2 —
  "To get DOM without JavaScript support … you can use Rust's `html5ever`
  crate. To get DOM with JavaScript support … you need a full web browser."
- Not verified from a primary source in this pass (stated in the text, not
  relied on): `boa_engine`; a JS parser crate for parse-only validation
  (server.js §1.5 option 2); the Playwright Rust crate's exact shape;
  `headless_chrome` maintenance status; Tauri webview capabilities for this
  solver; `rmcp`-adjacent JS-engine options.
