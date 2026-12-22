# Chromiumoxide captcha-backend spike — report (2026-12-19)

Bob approved: chromiumoxide spike now, turbo-dom spike after current rebuild.
Isolated spike only: `rust/spikes/chromiumoxide/` (new dir). No release
artifacts, Drive, DECISIONS/HANDOFF/MAP, backend-rs, or frontend touched.
No files in captcha-happy-rs changed; backend implemented from outside
against the existing `CaptchaBackend` trait.

## 1. Build

- `chromiumoxide = "0.7"` resolved to **0.7.0** (+ chromiumoxide_cdp/types/
  pdl 0.7.0). crates.io reachable from sandbox (unlike Dec 12 offline cache).
- Cargo.lock: 200 packages total (incl. captcha crates + tokio/futures).
- Spike binary (release, includes tokio + captcha-happy-rs): **9.8 MB**.
  Trivial empty main with same deps declared but unused: 428 KB (dead-code
  eliminated), so chromiumoxide+tokio real delta is roughly the 9.8 MB.
- First build 6m08s cold; spike code compiled first try, incremental ~20s.

## 2. Chromium source / size

- No system chromium/chrome on PATH. `/opt/meta-chromium` = Muse browser
  158, 460 MB tree — not shippable, wrong branding/fingerprint (unchanged).
- Downloaded official **Chrome for Testing 159.0.8154.112** (stable):
  - `chrome-headless-shell` linux64 zip **126 MB**, extracted **282 MB**
    (binary alone 207 MB); win64 zip **125 MB**, extracted **301 MB**.
  - Full `chrome` zip: linux64 209 MB, win64 218 MB (HEAD content-length).
  - Headless-shell runs here: `Google Chrome for Testing 159.0.8154.112`.
- **Licence trap**: CfT binaries are Google Chrome builds under Google's
  terms; no redistribution grant published, multiple projects treat
  bundling CfT in distributed packages as not permitted. Options:
  (a) runtime download of pinned CfT on user machine (Puppeteer model,
  ~126 MB download, needs pin-bump process, no published checksums —
  pin our own SHA-256), (b) bundle Chromium **snapshot** builds
  (BSD-3-Clause, redistributable, older/less polished), (c) use system
  Chrome/Edge/Chromium if present (fingerprint variance). Bundling CfT
  directly in portable zip/NSIS is the legally grey path.

## 3. Spike backend

`CdpBackend: CaptchaBackend` in `src/main.rs`: launch headless Chromium,
UA override to pinned Chrome/127 fingerprint, 1280x720 device metrics,
navigate origin, `set_content(SOLVER_HTML)`, poll `initAliyunCaptcha`,
DOM-event priming, `initAliyunCaptcha({...original contract...})`,
poll success/fail/onError callbacks, return param value. Modes:
`probe`, `solve`, `offline`.

### Fingerprint probe (headless-shell 159, UA overridden to Chrome/127)

Matches pinned values: UA string, platform `Linux x86_64`, screen/inner/
outer 1280x720, dpr 1, vendor `Google Inc.`, native `[native code]`
toString for real APIs, Worker/RTC/AudioContext/indexedDB/observers/
matchMedia/EventSource/OffscreenCanvas/speechSynthesis all present
(no polyfills needed for those).

Differs from happy-dom pinned fingerprint:
- `navigator.webdriver`: **true** by default; **false** with
  `--disable-blink-features=AutomationControlled` (verified).
- `plugins`/`mimeTypes`: **0/0** vs pinned 3 PDF viewers.
- `userAgentData`: **null** (UA override without client-hints metadata;
  sec-ch-ua headers would mismatch UA unless metadata supplied via CDP).
- `hardwareConcurrency`: 4 (host) vs pinned 12; `deviceMemory`: null vs 8.
- `languages`: ["en-US"] only; `window.chrome`: undefined (headless-shell).
- WebGL: null context in headless-shell here (no GPU; swiftshader flags
  tried) vs pinned ANGLE/SwiftShader vendor+renderer strings.
- Real Chrome 159 engine presenting Chrome/127 UA: feature/API surface
  is 159-era, UA claims 127 — mismatch itself is a risk-engine signal.
  Re-pinning fingerprint to actual bundled version is required either way.

### Offline SDK execution — proven

Downloaded `AliyunCaptcha.js` (229,613 bytes, HTTP 200 via sandbox proxy
with zcode referer), injected inline into solver page:
`eval-ok`, `typeof window.initAliyunCaptcha === "function"`.
Guest JS execution + SDK init surface work in real Chromium realm —
the shim's core gap is closed by this route.

### Live solve — not proven, sandbox-blocked (not backend-blocked)

Two attempts, both failed before SDK load for sandbox-network reasons:
1. `net::ERR_TUNNEL_CONNECTION_FAILED` navigating to https://zcode.z.ai/
   (Chromium does not inherit env proxy).
2. With `--proxy-server=<env proxy>`: `net::ERR_NO_SUPPORTED_PROXIES`
   (sandbox egress proxy requires auth; Chromium rejects credentials
   embedded in proxy URL; CDP Fetch.authRequired handling is production
   funnel work, not done in spike).
SDK script never loaded live; `initAliyunCaptcha` never appeared; no
ticket, no rejection from Aliyun, no account/credential used. This
distinguishes sandbox reachability from backend viability: viability
of the solve itself remains **unproven** until run on a machine with
direct/route-planned egress (Bob's Windows machine or production
exit-plan funnel via CDP Fetch interception).

## 4. What's missing for production

- Request funnel: CDP Fetch domain interception for header injection
  (sec-ch-ua/UA/referer/origin), cookie priming/container, alicdn CDN
  cache + pe-bundle patch, route/exit-plan egress (proxy per route,
  auth), request log + stall detector wiring. Decision logic already
  ported in captcha-happy-rs; CDP glue is new work (~1-2 weeks est.).
- Fingerprint re-pin to bundled Chromium version + client-hints metadata,
  plugins/mimeTypes, hardwareConcurrency/deviceMemory, languages,
  window.chrome, WebGL (full chrome vs headless-shell choice affects this).
- Behavioral priming via CDP Input (trusted events) vs DOM dispatch.
- Window/page reuse pool mapping (browser process reuse, page per solve),
  crash recovery, deadline hard-kill of browser process.
- Chromium acquisition: runtime download vs snapshot bundle vs system
  browser; pinning, hash verification, update cadence (monthly Chrome
  security releases), per-platform builds (win64/linux64/mac; linux-arm64
  CfT exists since v153).
- Live solve validation on Bob's machine / real egress; Aliyun risk
  engine may still reject headless-shell fingerprint.

## 5. Windows packaging

- Portable zip currently ~61 MB; adding headless-shell win64 (+125 MB zip
  payload, 301 MB extracted) roughly triples it; NSIS similar growth.
  Full chrome win64 +218 MB. Runtime-download model keeps packages small
  but adds first-run download + failure modes.
- Location: exe-anchored `chromium/` folder beside desktop exe (portable)
  / install dir (NSIS), same pattern as Psiphon sidecar decision.
- WebView2 is **not** a substitute: it's the Tauri UI webview (Edge
  runtime, user-profile-bound, no CDP automation surface for a second
  isolated solver realm, fingerprint is Edge/Windows), and driving it
  would couple solver to UI process/profile.
- Signing: our self-signed Authenticode covers Polygate exes only;
  Chromium binaries carry their own (Google) signatures in full Chrome,
  headless-shell signing/reputation should be verified before shipping;
  SmartScreen/AV may flag a large unsigned-ish browser payload in a
  portable zip regardless.

## 6. Verdict vs turbo-dom (queued) and happy-dom sidecar

- **Chromiumoxide**: proven buildable today, real browser realm, SDK
  executes, native toString, no polyfill surface. Costs: 125-218 MB per
  platform, licence-grey bundling (runtime download or Chromium
  snapshots instead), fingerprint re-pin + headless tells, monthly
  browser update burden, live solve still unproven.
- **Turbo-dom** (eval 2026-12-19, spike queued): tens of MB, no sidecar,
  best port-everything fit, but 0.8.x maturity, patched-V8 archive,
  Windows cross-compile unproven, host networking funnel still ours.
- **Happy-dom sidecar**: known-working fingerprint/solve behaviour,
  but violates port-everything and ships JS runtime + DOM.

Recommendation: keep chromiumoxide as the **fallback with a working
spike**; run the queued turbo-dom spike next and compare on build
(Windows), size, and offline SDK surface. Whichever wins, the deciding
test is one live solve on real egress — neither route is proven until
then. If turbo-dom fails on build/maturity, productionise this spike
with runtime-downloaded pinned Chromium (not bundled CfT) + CDP Fetch
funnel + fingerprint re-pin; estimate 2-4 weeks to production quality
excluding live-validation iterations.
