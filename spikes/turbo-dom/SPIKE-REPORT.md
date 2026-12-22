# Turbo-dom captcha-backend spike — report (2026-12-19)

Bob approved: turbo-dom spike after the rebuild landed; chromiumoxide
spike already done (../chromiumoxide/SPIKE-REPORT.md). Isolated spike
only: `rust/spikes/turbo-dom/` (Cargo.toml, Cargo.lock, src/main.rs,
this report). No release artifacts, Drive, DECISIONS/HANDOFF/MAP,
backend-rs, captcha-happy-rs, or frontend touched. `original/` clean.

## 1. Build — Linux works, archive supply is the catch

- `turbo-dom-browser-env = 0.8.11` + `v8 = { package = "turbo-dom-v8",
  version = "158.0.0" }` from crates.io. Cargo.lock: **231 packages**
  (chromiumoxide spike: 200).
- Plain `cargo build` **fails by design**: turbo-dom-v8 build.rs panics
  requiring four explicit inputs — `RUSTY_V8_ARCHIVE`,
  `RUSTY_V8_ARCHIVE_SHA256`, `RUSTY_V8_SRC_BINDING_PATH`,
  `RUSTY_V8_SRC_BINDING_SHA256`. No download fallback, upstream
  prebuilt V8 explicitly incompatible.
- Supply found: permanent SDK bundles are GitHub release assets
  (`turbo-dom-v8-158.0.0` tag, 8 target/variant bundles, ~41–42 MB
  .tar.gz each) with `assets.json` pinning bundle + archive + binding
  SHA-256. Downloaded Linux x64 default bundle (42,431,988 bytes),
  verified bundle/archive/binding hashes against assets.json — all
  match. Bundle contents: `librusty_v8.a` (**201 MB** uncompressed),
  `src_binding.rs` (39 KB), `sdk.json`. Reproducible if we pin
  tag + hashes in our build scripts and cache/vendor the bundle;
  it is a large trusted binary input from a single-maintainer repo.
- With the four vars set: release build succeeds. Cold build 6m58s
  wall on shared sandbox CPU (other agents building concurrently);
  incremental spike-only rebuild 17s.
- Spike binary: **93.5 MB** unstripped, **70 MB stripped**, **26 MB
  gzip**. That is roughly the size delta if linked into
  backend/desktop (V8 + DOM + layout + ICU etc.), vs chromiumoxide
  route +125 MB zip / 301 MB extracted headless-shell on Windows.
  Portable zip would grow by roughly the compressed delta (~26 MB),
  NSIS similar; no sidecar folder, signing unchanged (our exe).
- Install cost: `install_with_html(SOLVER_HTML)` measured 1.3–4.7 s
  under shared-CPU load (unreliable absolute; upstream snapshot
  install claims ~5 ms on darwin-arm64, not tested here). Realm
  reuse pool / snapshot install would matter for solve latency.

## 2. Windows — main packaging risk

- SDK bundles exist only for **x86_64-pc-windows-msvc** (rusty_v8.lib
  234 MB, bundle 42.3 MB, hashes verified). There is **no
  windows-gnu bundle**. Our release builds cross-compile
  x86_64-pc-windows-gnu (MinGW, no MSVC SDK/licence).
- `cargo check --target x86_64-pc-windows-gnu` with the MSVC SDK vars
  set did not finish within ~6 minutes of shared-CPU time-box
  (still checking browser-env); link was not attempted. Even if
  check passes, linking an MSVC-CRT V8 archive into a MinGW binary
  is unproven and likely incompatible.
- Production on Windows therefore probably requires switching
  release builds to MSVC target (xwin/MSVC SDK licensing + Tauri
  bundling rework) or building the patched V8 archive for
  windows-gnu ourselves (V8-from-source, hours, own maintenance).
  This is the single biggest cost difference vs chromiumoxide,
  whose payload is just files beside the exe.

## 3. Offline Aliyun SDK — loads, init fails on host seams

Downloaded `AliyunCaptcha.js` (229,613 bytes, same size as
chromiumoxide spike, sha256 714ce0b8…), evaluated in turbo-dom
window realm over `SOLVER_HTML` from captcha-happy-rs:

- SDK eval **ok**, `typeof window.initAliyunCaptcha === "function"`.
  Guest JS execution in a V8 window realm works — shim gap closed
  in principle, same as chromiumoxide offline result.
- Bare env init: `onError INIT_FAIL "TypeError: H(...) is not a
  function"`, no network attempted.
- With spike host polyfills (timers queue, crypto, geometry,
  navigator/screen patch to pinned Chrome/127 values, chrome,
  RTC/Audio/indexedDB/speech/Notification/EventSource/WebSocket
  stubs, fetch/XHR recording): init progresses further, instance
  callback fires, then `INIT_FAIL "Cannot read properties of
  undefined (reading 'call')"` after timer flush; still **zero
  recorded network attempts**, `#cap` stays empty. Something the
  SDK expects from the host (dynamic script/chunk loading seam,
  document.currentScript, or another missing API) is absent;
  identifying it needs SDK tracing / more host seams, not done in
  time-box. No ticket, no Aliyun rejection — viability unproven.

## 4. Fingerprint surface (bare env probe)

Present natively, Chrome-shaped: XHR, Worker, OffscreenCanvas,
Intersection/Resize/MutationObserver, matchMedia, visualViewport,
requestAnimationFrame, MessageChannel, canvas 2d (toDataURL works),
canvas WebGL (`WebGL 1.0 (OpenGL ES 2.0 Chromium)`, vendor WebKit),
iframe contentWindow/contentDocument, document.cookie,
performance.now, eval/new Function, Event.isTrusted=false.
Native `[native code]` toString for document.createElement and
HTMLCanvasElement.getContext — masking largely unnecessary for
native APIs (JS polyfills we inject still show source).

Missing/wrong in bare env (host must supply, as happy-dom polyfills
did): `setTimeout/setInterval` **absent**, `fetch` absent,
`crypto` absent, `innerWidth` etc. absent, screen 0x0,
`location.href = about:blank` (no URL seeding in install_with_html
path used), navigator.userAgent=`turbo-test`, platform=`rust`,
webdriver/vendor/hardwareConcurrency/deviceMemory/plugins/
mimeTypes/userAgentData/connection/permissions/mediaDevices/
sendBeacon all undefined, window.chrome undefined, WebSocket/
EventSource/RTCPeerConnection/AudioContext/indexedDB/
speechSynthesis/Notification/requestIdleCallback/document.fonts/
localStorage absent, getBoundingClientRect all zeros (no layout).
Default prototype profile is Chrome 156 (158 opt-in) vs solver's
pinned Chrome/127 fingerprint: re-pinning UA/sec-ch-ua/polyfills
to a coherent 156/158 story is required either way, same as
chromiumoxide re-pin. Spike polyfills successfully overrode
navigator/screen/geometry values (probe after SDK shows pinned
values), so prototype surgery works.

## 5. Host seams still ours

Networking funnel (fetch/XHR/script loading with header/cookie
control, alicdn cache, pe-bundle patch, exit-plan egress), timers/
event-loop ownership (bare env has none — host must drive),
sync-XHR blocking semantics (unproven; native XHR exists but no
network behind it), cookie container integration (document.cookie
works standalone), realm lifecycle/reuse pool, canvas/WebGL pinned
values, behavioral priming with trusted events, deadline hard-kill
(isolate terminate). Decision logic already ported in
captcha-happy-rs; glue is new work, comparable to chromiumoxide
CDP Fetch funnel but without a browser process to lean on.

## 6. Live solve

Not attempted: offline init does not reach network, so a live
attempt would prove nothing beyond the INIT_FAIL above; also
sandbox egress blocked chromiumoxide live attempts. Bob-side test
that would prove viability: productionised backend on his Windows
machine, one solve with real SceneId/prefix, ticket accepted by
Z.ai claim flow. Neither route is proven until then.

## 7. Verdict vs chromiumoxide and happy-dom sidecar

- **Turbo-dom**: Linux build proven with pinned SDK bundle; SDK
  executes; native toString; ~26 MB compressed delta, no sidecar,
  best port-everything fit. Costs: Windows MSVC-only SDK vs our
  MinGW release toolchain (toolchain switch or V8-from-source),
  0.8.x maturity/single-maintainer patched-V8 supply chain,
  bare-env host seams (timers/fetch/crypto/geometry/navigator all
  ours), init currently INIT_FAILs on an unidentified host seam,
  fingerprint re-pin, live solve unproven. Effort to production:
  est. 3–6 weeks including Windows toolchain decision and SDK
  tracing, excluding live-validation iterations — more than
  chromiumoxide's 2–4 weeks, mostly Windows + host seams.
- **Chromiumoxide**: build + offline SDK proven, real browser
  realm, fewer missing APIs; costs 125 MB zip/301 MB extracted,
  CfT redistribution licence grey (runtime download instead),
  headless tells, monthly browser updates.
- **Happy-dom sidecar**: known-working solve/fingerprint, violates
  port-everything.

**Recommendation: no-go for turbo-dom as the primary route now;
keep chromiumoxide as the production candidate** (runtime-downloaded
pinned Chromium + CDP Fetch funnel + fingerprint re-pin), because
Windows is Bob's primary target and turbo-dom's MSVC-only SDK
collides with our MinGW release builds while its init still fails
offline. Revisit turbo-dom if upstream ships a windows-gnu SDK
(or we move release builds to MSVC for other reasons) and after a
follow-up spike identifies the INIT_FAIL host seam. If Bob prefers
port-everything purity over size/toolchain cost, the decision to
fund is specifically: MSVC toolchain switch + 3–6 weeks.
