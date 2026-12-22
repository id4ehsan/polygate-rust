# captcha-happy.ts — happy-dom surface analysis + Rust replacement verdict

Unit: `original/vendor/captcha-mint/captcha-happy.ts` (2,471 lines).
Decision: ADR-016 (Bob, 2026-12-12) — port captcha-happy too, overriding the
research recommendation (`rust/research/blocked-units.md`,
`happy-dom.md`: keep happy-dom as JS sidecar, spike chromiumoxide).
This file records exactly what the unit uses, what was built, and what is
**not** equivalent. No live captcha solving, accounts, or endpoints were
touched; all cases are offline/deterministic.

## 1. What captcha-happy.ts uses from happy-dom

Imports: `GlobalWindow as Window`, `PropertySymbol` from `happy-dom`;
`WindowBrowserContext` from `happy-dom/lib/window/WindowBrowserContext.js`;
plus (via captcha-cookies.ts) `CookieStringUtility` + the frame's
`cookieContainer`.

### Window construction / lifecycle
- `new Window({url: "https://zcode.z.ai/", console: guestConsole, settings:
  {enableJavaScriptEvaluation: true, enableImageFileLoading: true,
  suppressInsecureJavaScriptEnvironmentWarning: true,
  navigator: {userAgent}, viewport: {1280x720, dpr 1},
  fetch: {disableSameOriginPolicy: true, interceptor}}})`
- `w.document.write(HTML)` — fixed page: `#cap` div, `#btn` button, Aliyun
  SDK `<script src>`.
- `w.happyDOM.close()` in destroyDom (clears window timer registry),
  `document.getElementById("cap").replaceChildren()`.
- Window reuse pool across solves (max 8 solves / 120s idle by default).

### Script execution (the hard core)
- Guest SDK scripts execute in the window realm (Node VM) or host realm
  (Bun): script tags, dynamic pe/FeiLin chunks via eval/`new Function`,
  top-level `var`/`function` escaping to the global (`initAliyunCaptcha`
  must appear), completion values flowing out of `evaluateScript`.
- `PropertySymbol.evaluateScript` funnel wrapped for guest-scope timer
  ownership (`with(scope){...}` lexical binding of setTimeout/setInterval/
  clearTimeout/clearInterval/Function/console) + parse-fail diagnostics.
- `w.eval(GUEST_EVAL_PATCH)`: Event.isTrusted, HTMLDocument naming,
  guest error recording, eval/Function parse-fail instrumentation.
- Bun-only `installGlobalWindowAlias`: every window own/proto property
  aliased as getters on host `globalThis`, refcounted, with 30s tombstone
  and host-global save/restore. (Pure Bun-host-realm workaround; no Rust
  equivalent needed or provided.)

### DOM APIs touched host-side
- `document.write`, `getElementById`, `document.body`, `createElement`
  (Option/Video polyfills), `document.hidden`/`visibilityState`/`fonts`.
- Event constructors `MouseEvent`/`KeyboardEvent`/`UIEvent`,
  `document.dispatchEvent`, `body.dispatchEvent` (simulateBehavior),
  `window.addEventListener("error"/"unhandledrejection")` (guest patch).
- Prototype surgery: `HTMLCanvasElement.prototype.getContext/toDataURL`
  (WebGL + 2D mocks, fixed canvas image), `XMLHttpRequest.prototype
  .open/send` (traffic logger), `installNativeToString` sweeping window/
  navigator/document/Document/Element/HTMLElement/Node/EventTarget/
  HTMLCanvasElement/XMLHttpRequest/Event/Window prototypes masking
  JS-implemented APIs as `[native code]`.
- applyPolyfills installs ~40 globals/sub-objects happy-dom lacks or gets
  wrong for the fingerprint SDK: Option, Video, alert/prompt/confirm/open/
  close, print/stop/moveTo/moveBy/showModalDialog/find, EventSource,
  Beacon, RTCPeerConnection, MessageChannel, IntersectionObserver,
  ResizeObserver, DeviceOrientation/MotionEvent, requestIdleCallback,
  matchMedia, visualViewport, indexedDB, speechSynthesis, Worker,
  Notification, OffscreenCanvas, AudioContext/OfflineAudioContext,
  requestAnimationFrame, `window.chrome`, navigator patch (UA/platform/
  languages/vendor/webdriver=false/hardwareConcurrency=12/deviceMemory=8/
  plugins[3 PDF viewers]/mimeTypes/userAgentData/connection/permissions/
  clipboard/geolocation/credentials/storage/usb/mediaDevices/sendBeacon),
  screen patch, outer/inner sizes, devicePixelRatio.

### Networking
- happy-dom fetch interceptor (`beforeAsyncRequest`/`beforeSyncRequest`)
  funnels **all** frame requests (scripts, XHR, fetch, images):
  header injection (sec-ch-ua/UA/accept-language/referer/origin rules),
  alicdn CDN cache (mem cap 16 FIFO + disk `~/.zcode-captcha-cdn-cache/
  <sha1(url)>`, bad-JS revalidation via `new Function` parse check,
  pe-bundle `__DBT` patch), passthrough via deadline route (explicit proxy,
  never ambient), cookie header from frame cookieContainer, Set-Cookie
  storage back into it.
- Sync XHR: `PropertySymbol.bodyBuffer` preservation through a `Request`
  subclass; blocking fetch on a worker thread + SharedArrayBuffer/Atomics
  (8 MiB buffer, `CAPTCHA_SYNC_FETCH_TIMEOUT_MS` default 12s); plain-object
  sync response with Buffer body + `PropertySymbol.virtualServerFile`.
- Cookie priming of https://zcode.z.ai/ (5-min cache) + synthetic
  visitor/device cookies via happy-dom's cookie parser/container.

### Timers / events / misc
- Window-registry timers for guest code + simulateBehavior + rAF/idle
  callbacks; host timers for waitFor polling (40–50ms), stall detector
  (500ms tick, 6s default), alias tombstone.
- Solve contract: wait for `w.initAliyunCaptcha`, simulateBehavior(600ms),
  `initAliyunCaptcha({SceneId, mode:"popup", region, prefix, language,
  element:"#cap", button:"#btn", getInstance→startTracelessVerification,
  success/fail/onError})`, stall/timeout diagnostics from request log
  (cap 256), verify-param strict validation (≥200 chars base64-JSON with
  ≥50-char securityToken).

## 2. Chromium/CDP feasibility (checked 2026-12-12)

- No `chromium`/`chromium-browser`/`google-chrome*`/`chrome` on PATH; no
  Playwright cache. The only Chrome on this VM is `/opt/meta-chromium/
  chrome` — "Muse Browser 158.0.8127.123", 295 MB binary / 460 MB tree.
  That is the agent's browser install: not shippable with Polygate, not
  present on user machines, and branded differently from the Chrome/127
  fingerprint the solver presents.
- `chromiumoxide` is not in the offline cargo cache; adding it needs
  network + a bundled/system Chromium decision (size ~150–300 MB per
  platform) that is Bob's to make.
- Even with Chromium, CDP changes the fingerprint the risk engine sees
  (real browser vs happy-dom+polyfills): solve success is **unproven
  without a live test**, which this task forbids.

Verdict: CDP backend is the plausible real-solve path *if* Bob accepts
shipping/finding Chromium, but it is not feasible offline here. Built the
purpose-built shim instead, per task fallback.

## 3. What was built (`rust/captcha-happy-rs/`)

Pure/logic port + host-side shim; see crate docs for the list. Highlights:
fingerprint, header injection, sniffMime, sha1 disk paths, pe patch hook
(hand-scanned regex), extractVerifyParam/handleCaptchaResult with exact
error strings, guest-error log/summary, request-log/CDN-cache/stall/
cookie-cache/reuse-pool state machines, interceptor routing decisions,
guest-scope source wrapping, polyfill manifest (all navigator/screen/
plugins/WebGL/canvas values pinned as data), deterministic
behavioral-priming sequence, waitFor, stall/timeout error formatting,
env config with JS Number semantics, solve orchestration over a
`CaptchaBackend` trait using native deadline+lease, Chromium probe
(env/PATH only), minimal DOM/event/timer shim (`src/dom.rs`).

`ShimBackend::solve_param` and `WindowShim::eval` return explicit
unsupported errors. **No solve is faked.**

## 4. Fidelity gaps (explicit, not equivalence)

1. **No JavaScript execution.** Guest SDK (AliyunCaptcha.js, pe bytecode
   VM, FeiLin) cannot run. This alone means no solves from this crate.
2. **DOM completeness:** mini parser for the fixed page/simple fragments;
   no HTML5 tree construction, layout, CSS, canvas rendering, or the
   hundreds of APIs the SDK probes (only the host-side surface + polyfill
   *values* are modelled).
3. **Networking:** interceptor *decisions* ported; actual frame-request
   funnel and image loading are not. Cookie container/parser and the
   sync-XHR worker protocol were ported natively in the final-gaps wave
   (`src/cookies.rs`, `src/sync_worker.rs`); the blocking
   SharedArrayBuffer/worker host glue and real Bun/undici fetch remain
   explicit unsupported behind `SyncFetchHost`. Deadline
   `fetch_with`/`fetch` (http feature) covers the host-side fetch race
   only. Cookie divergences (no host-only flag, prefix path match,
   SameSite unenforced, `serializeCookies` isSecure=false quirk) are
   documented in `src/cookies.rs`; happy-dom was not installed offline,
   so its source could not be diffed directly.
4. **Fingerprinting:** values pinned in the manifest, but nothing presents
   them to guest code; `installNativeToString` masking, Event.isTrusted,
   guest timer/console lexical scoping are modelled as data/source
   transforms, not enforced in a realm.
5. **Bad-JS cache revalidation** (`new Function(body)` parse check) needs
   a JS parser; decision API takes the check result from the caller.
6. **Solve success unproven** for any future backend (CDP or JS-engine)
   without a live test against Aliyun — forbidden here, required before
   cutover.
7. Bun global-alias/tombstone machinery intentionally not ported (host-
   realm workaround with no Rust analogue); GC heap reclaim
   (`Bun.gc`) not ported (no equivalent need in Rust).

## 5. What remains for a real solve backend

- Bob decision: bundle/find Chromium (~150–300 MB/platform) for a
  chromiumoxide/CDP backend, or fund a JS-engine+DOM build (QuickJS +
  happy-dom-surface reimplementation), or keep happy-dom sidecar despite
  ADR-016.
- Then: live solve test (real endpoint/account — needs Bob approval),
  fingerprint comparison vs happy-dom baseline, sync-XHR behaviour in
  Chromium (native), cookie priming via CDP, reuse-pool mapping to pages.
