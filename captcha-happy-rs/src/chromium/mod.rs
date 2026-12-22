//! Production chromiumoxide captcha backend (Bob decision 2026-12-19:
//! "Proceed with chromiumoxide as captcha backend"; turbo-dom no-go as
//! primary, happy-dom sidecar rejected).
//!
//! Promoted from `rust/spikes/chromiumoxide/` (read-only spike: build +
//! offline Aliyun SDK execution proven, live solve sandbox-blocked) and
//! productionised with:
//! - runtime acquisition of pinned Chrome-for-Testing headless-shell
//!   ([`acquire`], no bundling/redistribution),
//! - a CDP Fetch request funnel preserving the original header/cookie/
//!   CDN-cache shaping and explicit-route egress ([`funnel`]),
//! - fingerprint re-pin to the actual Chromium version + shim surface,
//! - trusted-input (CDP Input) behavioral priming,
//! - browser reuse with crash detection/relaunch, per-solve deadline +
//!   stall detection, and the existing lease orchestration
//!   ([`crate::solve_traceless_with_backend`] is unchanged).
//!
//! # Fingerprint: what is pinned, what still differs
//!
//! Pinned to the original happy-dom fingerprint values, except the
//! Chrome major/full version, which is re-pinned to the *actual*
//! Chromium build (UA, `sec-ch-ua`, `navigator.userAgentData` brands +
//! high-entropy values all agree with the engine; presenting Chrome/127
//! from a Chrome/159 engine is itself a risk signal). Platform stays
//! `Linux x86_64` and screen/viewport 1280x720, as in the proven
//! original, on every OS.
//!
//! - `--disable-blink-features=AutomationControlled` =>
//!   `navigator.webdriver === false` (spike-verified).
//! - CDP `Emulation.setUserAgentOverride` with full client-hints
//!   metadata => `userAgentData` present and consistent (the spike's
//!   bare UA override left it `null`).
//! - `Emulation.setDeviceMetricsOverride` 1280x720, dpr 1, screen
//!   1280x720; accept-language `en-US,en`.
//! - Injected shim (before any page script): `hardwareConcurrency=12`,
//!   `deviceMemory=8`, `maxTouchPoints=0`, `languages=[en-US,en]`,
//!   3 PDF-viewer plugins / 0 mimeTypes, `window.chrome` app/csi/
//!   loadTimes surface — all matching the original polyfill manifest.
//!
//! Residual differences from a desktop Chrome (documented, not hidden):
//! - Headless-shell has no GPU: WebGL is SwiftShader-backed or absent
//!   depending on host flags (`--use-angle=swiftshader` requested);
//!   unmasked vendor/renderer strings are the real SwiftShader ones,
//!   not the original's pinned ANGLE strings. Canvas/WebGL hashes will
//!   differ from happy-dom's canned values.
//! - Shimmed navigator properties are JS getters on
//!   `Navigator.prototype`; a probe comparing descriptor shapes or
//!   `Function.prototype.toString` of the getters can tell they are not
//!   native. Real APIs remain native (unlike happy-dom).
//! - `window.chrome.runtime` is a minimal stub; extension APIs absent.
//! - inner/outer window size equals the 1280x720 viewport (headless,
//!   no browser chrome), not the original's 1264x600 inner / 1280x680
//!   outer.
//! - Fonts, media devices, battery, sensors, speech voices are the
//!   headless-shell host's, not a desktop profile's.
//! - TLS/HTTP2 fingerprint of funnel traffic is reqwest/rustls, not
//!   Chromium's (the original's was undici/Bun — also not Chromium).
//!
//! Whether Aliyun's risk engine accepts this profile is exactly what
//! the first live solve on Bob's Windows machine must establish; it is
//! **unproven** until then (sandbox egress blocked the spike's live
//! attempts before SDK load).

pub mod acquire;
pub mod funnel;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use captcha_deadline_rs::{CaptchaDeadline, CaptchaError, Result as CapResult};
use chromiumoxide::cdp::browser_protocol::emulation::{
    SetDeviceMetricsOverrideParams, SetUserAgentOverrideParams, UserAgentBrandVersion,
    UserAgentMetadata,
};
use chromiumoxide::cdp::browser_protocol::input::{
    DispatchKeyEventParams, DispatchKeyEventType, DispatchMouseEventParams, DispatchMouseEventType,
    MouseButton,
};
use chromiumoxide::cdp::browser_protocol::page::AddScriptToEvaluateOnNewDocumentParams;
use chromiumoxide::{Browser, BrowserConfig, Page};
use futures::StreamExt;
use serde_json::Value;

use crate::{
    behavior_sequence, env_config, now_epoch_ms, solve_stall_error, solve_timeout_error,
    CaptchaBackend, Fingerprint, RequestLog, SolveOptions, ORIGIN,
};
use acquire::CFT_VERSION;
use funnel::{Egress, Funnel, FunnelShared};

pub use acquire::{
    cancel_install, chromium_dir, chromium_status, start_install, InstallState, InstallStatus,
    PinnedBuild, PINNED_BUILDS,
};
pub use acquire::ready_exe;
pub use funnel::Egress as CaptchaEgress;

fn err(message: impl std::fmt::Display) -> CaptchaError {
    CaptchaError::new(format!("chromium captcha backend: {message}"))
}

/// Fingerprint for a given Chromium full version: original values with
/// the Chrome version re-pinned to the real engine.
pub fn chromium_fingerprint(full_version: &str) -> Fingerprint {
    // Leak is avoided by only ever constructing from 'static-ish data:
    // Fingerprint fields are &'static str (original design), so the
    // versioned strings are interned once per distinct version.
    use std::collections::HashMap;
    use std::sync::OnceLock;
    static INTERNED: OnceLock<Mutex<HashMap<String, Fingerprint>>> = OnceLock::new();
    let cache = INTERNED.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if let Some(fp) = guard.get(full_version) {
        return fp.clone();
    }
    let major = full_version
        .split('.')
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or("159")
        .to_string();
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let fp = Fingerprint {
        user_agent: leak(format!(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
        )),
        ua_major: leak(major),
        ua_full: leak(full_version.to_string()),
        platform: "Linux x86_64",
        screen_w: 1280,
        screen_h: 720,
        screen_aw: 1280,
        screen_ah: 720,
        webgl_unmasked_vendor: "Google Inc. (Google)",
        webgl_unmasked_renderer:
            "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
        canvas_image: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    };
    guard.insert(full_version.to_string(), fp.clone());
    fp
}

/// Solver page: original `SOLVER_HTML` plus `AliyunCaptchaConfig`
/// (region/prefix) set before the SDK script, as `createDom` did.
pub fn solver_html(region: &str, prefix: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head></head><body>\n<div id=\"cap\"></div><button id=\"btn\"></button>\n<script>window.AliyunCaptchaConfig={{region:{},prefix:{}}};</script>\n<script src=\"https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js\"></script>\n</body></html>",
        serde_json::to_string(region).unwrap(),
        serde_json::to_string(prefix).unwrap(),
    )
}

/// Pre-page-script fingerprint shim. Values mirror
/// [`crate::polyfill_manifest`]. Each patch is isolated in try/catch so
/// one failure cannot break SDK load.
pub fn fingerprint_shim_js() -> &'static str {
    r#"
(() => {
  const def = (obj, key, value) => {
    try { Object.defineProperty(obj, key, { get: () => value, configurable: true, enumerable: true }); } catch (e) {}
  };
  const navProto = Object.getPrototypeOf(navigator);
  def(navProto, 'hardwareConcurrency', 12);
  def(navProto, 'deviceMemory', 8);
  def(navProto, 'maxTouchPoints', 0);
  def(navProto, 'languages', Object.freeze(['en-US', 'en']));
  def(navProto, 'language', 'en-US');
  def(navProto, 'vendor', 'Google Inc.');
  def(navProto, 'platform', 'Linux x86_64');
  // Plugins / mimeTypes: original pinned 3 PDF viewers / 0 mime types.
  try {
    const mkPlugin = (name, filename, description) => {
      const p = { name, filename, description, length: 0,
        item: () => null, namedItem: () => null };
      return p;
    };
    const plugins = [
      mkPlugin('PDF Viewer', 'internal-pdf-viewer', 'Portable Document Format'),
      mkPlugin('Chrome PDF Viewer', 'mhjfbmdgcfjbbpaeojofohoefgiehjai', ''),
      mkPlugin('Chromium PDF Viewer', 'mhjfbmdgcfjbbpaeojofohoefgiehjai', ''),
    ];
    const pluginArray = { length: plugins.length,
      item: (i) => plugins[i] || null,
      namedItem: (n) => plugins.find(p => p.name === n) || null,
      refresh: () => {} };
    plugins.forEach((p, i) => { pluginArray[i] = p; pluginArray[p.name] = p; });
    pluginArray[Symbol.iterator] = function* () { yield* plugins; };
    const mimeArray = { length: 0, item: () => null, namedItem: () => null };
    mimeArray[Symbol.iterator] = function* () {};
    def(navProto, 'plugins', pluginArray);
    def(navProto, 'mimeTypes', mimeArray);
  } catch (e) {}
  // window.chrome surface (headless-shell has none).
  try {
    if (!window.chrome) {
      Object.defineProperty(window, 'chrome', { configurable: true, enumerable: true, value: {
        runtime: {},
        app: {
          isInstalled: false,
          InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
          RunningState: { CANNOT_RUN: 'cannot_run', CAN_RUN: 'can_run', RUNNING: 'running' },
          getDetails: () => null,
          getIsInstalled: () => false,
          installState: (cb) => { if (cb) cb('not_installed'); },
          runningState: (cb) => { if (cb) cb('cannot_run'); },
        },
        csi: () => { const now = Date.now(); return { startE: now - 100, onloadT: now, pageT: 100, tran: 15 }; },
        loadTimes: () => { const now = Date.now() / 1000; return {
          requestTime: now - 0.1, startLoadTime: now - 0.1, commitLoadTime: now - 0.05,
          finishDocumentLoadTime: now, finishLoadTime: now, firstPaintTime: now - 0.02,
          firstPaintAfterLoadTime: 0, navigationType: 'Other', wasFetchedViaSpdy: true,
          wasNpnNegotiated: true, npnNegotiatedProtocol: 'h2',
          wasAlternateProtocolAvailable: false, connectionInfo: 'h2' }; },
      }});
    }
  } catch (e) {}
  // Document visibility: solver page is "visible" (original polyfill).
  try {
    Object.defineProperty(document, 'hidden', { get: () => false, configurable: true });
    Object.defineProperty(document, 'visibilityState', { get: () => 'visible', configurable: true });
  } catch (e) {}
})();
"#
}

/// Small deterministic PRNG for behavior priming / synthetic ids
/// (seeded from time+pid; not cryptographic, never used for secrets).
pub struct SimpleRng(u64);

impl SimpleRng {
    pub fn new_seeded() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15);
        Self(nanos ^ ((std::process::id() as u64) << 32) ^ 0xa0761d6478bd642f)
    }
    pub fn next_u64(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545f4914f6cdd1d)
    }
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// UUID-shaped id for synthetic visitor/device cookies
    /// (original used `crypto.randomUUID()`).
    pub fn uuid(&mut self) -> String {
        let a = self.next_u64();
        let b = self.next_u64();
        format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            (a >> 32) as u32,
            (a >> 16) as u16,
            (a & 0xfff) as u16,
            0x8000 | ((b >> 48) as u16 & 0x3fff),
            b & 0xffffffffffff
        )
    }
}

struct LiveBrowser {
    browser: Browser,
    handler_task: tokio::task::JoinHandle<()>,
    profile_dir: PathBuf,
    exe: PathBuf,
    full_version: String,
    solves: u64,
    last_used: Instant,
}

impl LiveBrowser {
    fn is_alive(&mut self) -> bool {
        if self.handler_task.is_finished() {
            return false;
        }
        // try_wait: Ok(Some(_)) = exited, Ok(None) = running.
        !matches!(self.browser.try_wait(), Ok(Some(_)))
    }

    async fn shutdown(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.browser.close()).await;
        let _ = self.browser.kill().await;
        self.handler_task.abort();
        // Profile is per-browser scratch (cookies/cache of the solver
        // realm); do not accumulate profiles under the state dir.
        let _ = std::fs::remove_dir_all(&self.profile_dir);
    }
}

/// Production backend. One instance owns at most one Chromium process,
/// reused across solves (original window-reuse semantics: max solves /
/// max idle from env config, destroy on failure, keep on success).
/// The lease in `solve_traceless_with_backend` serialises solves, so
/// no internal solve lock is needed; the struct is still `&mut` per
/// the trait.
pub struct ChromiumBackend {
    /// Explicit exe (tests / operator); `None` = resolve via acquire
    /// (env override or downloaded pinned build) on each solve.
    exe: Option<PathBuf>,
    /// CDN cache dir override (tests); default `<state>/captcha-cdn-cache`
    /// — note the original used `~/.zcode-captcha-cdn-cache`; the port
    /// keeps cache state under the Polygate state dir instead.
    cdn_cache_dir: Option<PathBuf>,
    shared: Option<Arc<FunnelShared>>,
    live: Option<LiveBrowser>,
    rng: SimpleRng,
}

impl Default for ChromiumBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ChromiumBackend {
    pub fn new() -> Self {
        Self {
            exe: None,
            cdn_cache_dir: None,
            shared: None,
            live: None,
            rng: SimpleRng::new_seeded(),
        }
    }

    /// Backend pinned to a specific executable (tests with the spike
    /// cache; production code should use [`ChromiumBackend::new`] so
    /// install state is honoured).
    pub fn with_exe(exe: PathBuf) -> Self {
        Self {
            exe: Some(exe),
            ..Self::new()
        }
    }

    pub fn with_cdn_cache_dir(mut self, dir: PathBuf) -> Self {
        self.cdn_cache_dir = Some(dir);
        self
    }

    fn shared(&mut self) -> Arc<FunnelShared> {
        if let Some(shared) = &self.shared {
            return shared.clone();
        }
        let dir = self
            .cdn_cache_dir
            .clone()
            .unwrap_or_else(|| acquire::state_dir().join("captcha-cdn-cache"));
        let shared = Arc::new(FunnelShared::new(dir));
        self.shared = Some(shared.clone());
        shared
    }

    fn resolve_exe(&self) -> CapResult<PathBuf> {
        match &self.exe {
            Some(exe) => {
                if exe.is_file() {
                    Ok(exe.clone())
                } else {
                    Err(err(format!(
                        "configured chromium executable {} does not exist",
                        exe.display()
                    )))
                }
            }
            None => ready_exe().map_err(CaptchaError::new),
        }
    }

    /// Launch (or reuse) the browser. Reuse honours the original
    /// `CAPTCHA_REUSE_MAX_SOLVES` / `CAPTCHA_REUSE_MAX_IDLE_MS` /
    /// `CAPTCHA_WINDOW_REUSE=0` env semantics; a crashed/exited
    /// browser is detected and relaunched transparently.
    async fn ensure_browser(&mut self, exe: &PathBuf, want_reuse: bool) -> CapResult<()> {
        let cfg = env_config(&|k| std::env::var(k).ok());
        if let Some(live) = &mut self.live {
            let expired = live.solves >= cfg.reuse_max_solves as u64
                || live.last_used.elapsed() > Duration::from_millis(cfg.reuse_max_idle_ms as u64)
                || live.exe != *exe
                || !want_reuse;
            if expired || !live.is_alive() {
                let old = self.live.take().unwrap();
                old.shutdown().await;
            }
        }
        if self.live.is_some() {
            return Ok(());
        }
        self.live = Some(launch_browser(exe).await?);
        Ok(())
    }

    async fn discard_browser(&mut self) {
        if let Some(live) = self.live.take() {
            live.shutdown().await;
        }
    }
}

async fn launch_browser(exe: &PathBuf) -> CapResult<LiveBrowser> {
    let profile_dir = acquire::chromium_dir().join(format!(
        "profile-{}-{:x}",
        std::process::id(),
        now_epoch_ms() as u64
    ));
    let config = BrowserConfig::builder()
        .chrome_executable(exe)
        // Headless-shell is already headless; chromiumoxide adds its
        // own headless flags. Sandbox: keep Chromium's sandbox where
        // the OS allows it; --no-sandbox is required in containers /
        // some Windows portable contexts and matches the spike. This
        // is a local solver realm loading Aliyun SDK code, so the
        // trade-off is documented rather than hidden.
        .arg("--no-sandbox")
        .arg("--disable-dev-shm-usage")
        .arg("--disable-blink-features=AutomationControlled")
        .arg("--use-angle=swiftshader")
        .arg("--lang=en-US")
        .arg("--mute-audio")
        .arg("--no-first-run")
        .arg("--disable-extensions")
        .arg("--disable-background-networking")
        .arg("--disable-sync")
        .window_size(1280, 720)
        .user_data_dir(&profile_dir)
        .launch_timeout(Duration::from_secs(30))
        .build()
        .map_err(err)?;
    let (browser, mut handler) = Browser::launch(config)
        .await
        .map_err(|e| err(format!("launch chromium {} failed: {e}", exe.display())))?;
    let handler_task = tokio::spawn(async move { while handler.next().await.is_some() {} });
    // Actual engine version drives the fingerprint re-pin.
    let full_version = match browser.version().await {
        Ok(version) => {
            parse_product_version(&version.product).unwrap_or_else(|| CFT_VERSION.to_string())
        }
        Err(_) => CFT_VERSION.to_string(),
    };
    Ok(LiveBrowser {
        browser,
        handler_task,
        profile_dir,
        exe: exe.clone(),
        full_version,
        solves: 0,
        last_used: Instant::now(),
    })
}

/// `HeadlessChrome/159.0.8154.112` / `Chrome/159.0.8154.112` -> version.
pub fn parse_product_version(product: &str) -> Option<String> {
    let version = product.rsplit('/').next()?.trim();
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(version.to_string())
    } else {
        None
    }
}

async fn configure_page(page: &Page, fp: &Fingerprint) -> CapResult<()> {
    let metadata = UserAgentMetadata::builder()
        .brands(vec![
            UserAgentBrandVersion::builder()
                .brand("Chromium")
                .version(fp.ua_major)
                .build()
                .map_err(err)?,
            UserAgentBrandVersion::builder()
                .brand("Not)A;Brand")
                .version("24")
                .build()
                .map_err(err)?,
        ])
        .full_version_lists(vec![
            UserAgentBrandVersion::builder()
                .brand("Chromium")
                .version(fp.ua_full)
                .build()
                .map_err(err)?,
            UserAgentBrandVersion::builder()
                .brand("Not)A;Brand")
                .version("24.0.0.0")
                .build()
                .map_err(err)?,
        ])
        .platform("Linux")
        .platform_version("6.5.0")
        .architecture("x86")
        .model("")
        .mobile(false)
        .bitness("64")
        .wow64(false)
        .build()
        .map_err(err)?;
    page.execute(
        SetUserAgentOverrideParams::builder()
            .user_agent(fp.user_agent)
            .accept_language("en-US,en")
            .platform(fp.platform)
            .user_agent_metadata(metadata)
            .build()
            .map_err(err)?,
    )
    .await
    .map_err(err)?;
    let mut metrics =
        SetDeviceMetricsOverrideParams::new(fp.screen_w as i64, fp.screen_h as i64, 1.0, false);
    metrics.screen_width = Some(fp.screen_aw as i64);
    metrics.screen_height = Some(fp.screen_ah as i64);
    page.execute(metrics).await.map_err(err)?;
    page.execute(AddScriptToEvaluateOnNewDocumentParams {
        source: fingerprint_shim_js().to_string(),
        world_name: None,
        include_command_line_api: None,
        run_immediately: None,
    })
    .await
    .map_err(err)?;
    Ok(())
}

async fn eval_json(page: &Page, expr: &str) -> CapResult<Value> {
    eval_json_timeout(page, expr, Duration::from_secs(10)).await
}

/// Evaluate with a hard budget. A renderer wedged by a sync XHR (paused
/// by the Fetch funnel) can otherwise block Runtime.evaluate forever,
/// defeating the solve deadline — observed on the first live attempt
/// in the sandbox (2026-12-19), which hung past its 60s deadline.
async fn eval_json_timeout(page: &Page, expr: &str, budget: Duration) -> CapResult<Value> {
    let result = tokio::time::timeout(budget, page.evaluate(expr))
        .await
        .map_err(|_| err(format!("page evaluate timed out after {budget:?}")))?
        .map_err(err)?;
    result.into_value().map_err(err)
}

/// Trusted-input behavioral priming via CDP Input (events are
/// `isTrusted=true`, unlike DOM dispatch): the original
/// `simulateBehavior` mouse path + click + keyup, with the same
/// timing shape (26-58 ms steps, ~600 ms total).
async fn prime_behavior(page: &Page, rng: &mut SimpleRng) {
    let events = behavior_sequence(600.0, &mut || rng.next_f64());
    for item in events {
        if item.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(item.delay_ms)).await;
        }
        let ev = &item.event;
        match ev.event_type.as_str() {
            "mousemove" | "mousedown" | "mouseup" | "click" => {
                let (kind, button, click_count) = match ev.event_type.as_str() {
                    "mousemove" => (DispatchMouseEventType::MouseMoved, MouseButton::None, 0),
                    "mousedown" => (DispatchMouseEventType::MousePressed, MouseButton::Left, 1),
                    "mouseup" => (DispatchMouseEventType::MouseReleased, MouseButton::Left, 1),
                    _ => continue, // click is synthesised by press+release
                };
                let mut params =
                    DispatchMouseEventParams::new(kind, ev.client_x as f64, ev.client_y as f64);
                params.button = Some(button);
                params.buttons = Some(ev.buttons);
                params.click_count = Some(click_count);
                let _ = page.execute(params).await;
            }
            "keyup" => {
                for kind in [DispatchKeyEventType::KeyDown, DispatchKeyEventType::KeyUp] {
                    let mut params = DispatchKeyEventParams::new(kind);
                    params.key = Some("a".to_string());
                    params.code = Some("KeyA".to_string());
                    params.windows_virtual_key_code = Some(65);
                    params.native_virtual_key_code = Some(65);
                    let _ = page.execute(params).await;
                }
            }
            _ => {}
        }
    }
}

impl CaptchaBackend for ChromiumBackend {
    fn name(&self) -> &'static str {
        "chromiumoxide"
    }

    async fn solve_param(
        &mut self,
        opts: &SolveOptions,
        deadline: &CaptchaDeadline,
        log: &Mutex<RequestLog>,
        solve_start_ms: f64,
    ) -> CapResult<Value> {
        deadline.remaining()?;
        // Egress first: an invalid explicit proxy fails closed before
        // any browser launch or network dial.
        let egress = Egress::from_env(&deadline.route.proxy_url)?;
        let exe = self.resolve_exe()?;
        let cfg = env_config(&|k| std::env::var(k).ok());
        let want_reuse = opts.reuse_window.unwrap_or(cfg.window_reuse);
        let shared = self.shared();
        let bypass_pe_cache = shared.stall.lock().unwrap().take_bypass();

        // Hard cap: deadline + grace, whatever CDP does. On expiry the
        // browser is discarded (kill unblocks any wedged CDP call).
        let hard_budget = Duration::from_millis(deadline.remaining()? as u64 + 15_000);
        let outcome = tokio::time::timeout(hard_budget, async {
            self.ensure_browser(&exe, want_reuse).await?;
            self.solve_on_fresh_page(
                opts,
                deadline,
                solve_start_ms,
                &egress,
                shared.clone(),
                bypass_pe_cache,
                log,
            )
            .await
        })
        .await
        .unwrap_or_else(|_| {
            Err(solve_timeout_error(
                &last_pe(&shared),
                &log.lock().unwrap(),
                solve_start_ms,
            ))
        });

        match &outcome {
            Ok(_) => {
                // Success: keep browser for reuse (original semantics),
                // clear stall history for this pe.
                let pe = shared.last_pe_url.lock().unwrap().clone();
                shared.stall.lock().unwrap().note_success(pe.as_deref());
                if let Some(live) = &mut self.live {
                    live.solves += 1;
                    live.last_used = Instant::now();
                    if !want_reuse {
                        self.discard_browser().await;
                    }
                }
            }
            Err(_) => {
                // Failure: destroy the browser (stalled/poisoned realm
                // must not serve the next solve), record stall state.
                self.discard_browser().await;
            }
        }
        outcome
    }
}

impl ChromiumBackend {
    #[allow(clippy::too_many_arguments)]
    async fn solve_on_fresh_page(
        &mut self,
        opts: &SolveOptions,
        deadline: &CaptchaDeadline,
        solve_start_ms: f64,
        egress: &Egress,
        shared: Arc<FunnelShared>,
        bypass_pe_cache: bool,
        caller_log: &Mutex<RequestLog>,
    ) -> CapResult<Value> {
        let (page, full_version) = {
            let live = self
                .live
                .as_ref()
                .ok_or_else(|| err("browser not launched"))?;
            let page = live
                .browser
                .new_page("about:blank")
                .await
                .map_err(|e| err(format!("new page: {e}")))?;
            (page, live.full_version.clone())
        };
        let fp = chromium_fingerprint(&full_version);
        let result = self
            .solve_on_page(
                &page,
                &fp,
                opts,
                deadline,
                solve_start_ms,
                egress,
                shared,
                bypass_pe_cache,
                caller_log,
            )
            .await;
        let _ = page.close().await;
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn solve_on_page(
        &mut self,
        page: &Page,
        fp: &Fingerprint,
        opts: &SolveOptions,
        deadline: &CaptchaDeadline,
        solve_start_ms: f64,
        egress: &Egress,
        shared: Arc<FunnelShared>,
        bypass_pe_cache: bool,
        caller_log: &Mutex<RequestLog>,
    ) -> CapResult<Value> {
        configure_page(page, fp).await?;

        // Funnel first: no page request may escape interception.
        let funnel = Arc::new(
            Funnel::new(egress, fp.clone(), shared.clone(), bypass_pe_cache)
                .map_err(CaptchaError::new)?,
        );
        let visitor_id = self.rng.uuid();
        let device_mid = self.rng.uuid();
        funnel.prime_cookies(&visitor_id, &device_mid).await;
        deadline.remaining()?;
        let funnel_task = funnel
            .clone()
            .attach(page)
            .await
            .map_err(CaptchaError::new)?;

        let outcome = self
            .run_solve(page, opts, deadline, solve_start_ms, &funnel, &shared)
            .await;
        funnel_task.abort();
        // Merge the funnel request log into the caller's log (trait
        // contract: backends record requests for diagnostics).
        {
            let entries = funnel.log.lock().unwrap().snapshot_entries();
            let mut caller = caller_log.lock().unwrap();
            for entry in entries {
                caller.note(entry);
            }
        }
        outcome
    }

    async fn run_solve(
        &mut self,
        page: &Page,
        opts: &SolveOptions,
        deadline: &CaptchaDeadline,
        solve_start_ms: f64,
        funnel: &Arc<Funnel>,
        shared: &Arc<FunnelShared>,
    ) -> CapResult<Value> {
        // Navigate to the origin first so the solver document has the
        // zcode.z.ai origin (original Window url), then replace content
        // with the solver page. Navigation itself goes through the
        // funnel. A navigation failure is not fatal by itself (the
        // SDK script load is the real test), matching the spike, but
        // it is recorded in the request log.
        let remaining = deadline.remaining()?;
        let nav_budget = Duration::from_millis((remaining as u64).min(15_000));
        let _ = tokio::time::timeout(nav_budget, page.goto(ORIGIN)).await;
        deadline.remaining()?;
        page.set_content(solver_html(&opts.region, &opts.prefix))
            .await
            .map_err(err)?;

        // Wait for the SDK (original waitFor, 50 ms poll), bounded by
        // the solve deadline.
        loop {
            deadline.remaining().map_err(|_| {
                solve_timeout_error(
                    &last_pe(shared),
                    &funnel.log.lock().unwrap(),
                    solve_start_ms,
                )
            })?;
            match eval_json_timeout(
                page,
                "typeof window.initAliyunCaptcha",
                Duration::from_secs(5),
            )
            .await
            {
                Ok(v) if v.as_str() == Some("function") => break,
                Ok(_) => {}
                // Wedged renderer (sync XHR in flight): keep polling;
                // deadline/stall checks above bound the wait.
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        deadline.remaining()?;

        prime_behavior(page, &mut self.rng).await;
        deadline.remaining()?;

        let init_js = format!(
            r#"(() => {{
              window.__polygateCaptcha = {{ status: 'pending' }};
              try {{
                window.initAliyunCaptcha({{
                  SceneId: {scene:?}, mode: 'popup', region: {region:?},
                  prefix: {prefix:?}, language: 'en',
                  element: '#cap', button: '#btn', captchaLogoImg: '',
                  showErrorTip: false,
                  getInstance: (inst) => {{
                    try {{ (inst.startTracelessVerification || inst.show).call(inst); }}
                    catch (e) {{ window.__polygateCaptcha = {{status:'start-error', error:String(e && e.message || e)}}; }}
                  }},
                  success: (result) => {{ window.__polygateCaptcha = {{status:'success', result}}; }},
                  fail: (e) => {{ window.__polygateCaptcha = {{status:'fail', error: JSON.stringify(e)}}; }},
                  onError: (e) => {{ window.__polygateCaptcha = {{status:'onError', error: JSON.stringify(e)}}; }},
                }});
                return 'init-called';
              }} catch (e) {{ return 'init-threw: ' + String(e && e.message || e); }}
            }})()"#,
            scene = opts.scene,
            region = opts.region,
            prefix = opts.prefix,
        );
        let init_result = eval_json(page, &init_js).await?;
        if let Some(text) = init_result.as_str() {
            if let Some(thrown) = text.strip_prefix("init-threw: ") {
                return Err(err(format!("initAliyunCaptcha threw: {thrown}")));
            }
        }

        // Poll the callback state with stall + deadline enforcement
        // (original: 500 ms stall timer, CAPTCHA_STALL_MS default 6 s).
        let cfg = env_config(&|k| std::env::var(k).ok());
        let stall_ms = opts.stall_ms.unwrap_or(cfg.stall_ms);
        loop {
            if deadline.remaining().is_err() {
                return Err(solve_timeout_error(
                    &last_pe(shared),
                    &funnel.log.lock().unwrap(),
                    solve_start_ms,
                ));
            }
            {
                let log = funnel.log.lock().unwrap();
                if crate::is_stalled(&log, now_epoch_ms(), stall_ms)
                    && log.last().is_some_and(|l| l.at_ms >= solve_start_ms)
                {
                    let pe = last_pe(shared);
                    drop(log);
                    let action = shared.stall.lock().unwrap().note_stall(Some(&pe));
                    if let crate::StallAction::Evict(url) = action {
                        shared.cdn.lock().unwrap().evict(&url);
                    }
                    return Err(solve_stall_error(
                        &pe,
                        &funnel.log.lock().unwrap(),
                        solve_start_ms,
                    ));
                }
            }
            let state = match eval_json_timeout(
                page,
                "JSON.stringify(window.__polygateCaptcha || null)",
                Duration::from_secs(5),
            )
            .await
            {
                Ok(state) => state,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let text = state.as_str().unwrap_or("null").to_string();
            let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            match parsed.get("status").and_then(Value::as_str) {
                Some("pending") | None => {}
                Some("success") => {
                    return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                }
                Some(other) => {
                    return Err(err(format!("solve {other}: {text}")));
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn last_pe(shared: &Arc<FunnelShared>) -> String {
    shared
        .last_pe_url
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "?".to_string())
}

/// Fingerprint probe (tests / diagnostics): launch the resolved
/// Chromium, apply the production page configuration, and dump the
/// surface the SDK probes. Returns parsed JSON.
pub async fn probe_fingerprint(exe: &PathBuf) -> CapResult<Value> {
    let live = launch_browser(exe).await?;
    let outcome = async {
        let page = live.browser.new_page("about:blank").await.map_err(err)?;
        let fp = chromium_fingerprint(&live.full_version);
        configure_page(&page, &fp).await?;
        // Probe on the real https origin (through the funnel, direct
        // egress): navigator.userAgentData only exists in secure
        // contexts, so about:blank would report null even with
        // client-hints metadata. A 503 fulfilment offline still
        // leaves an https document to probe.
        let shared = Arc::new(FunnelShared::new(
            std::env::temp_dir().join("polygate-captcha-probe-cdn"),
        ));
        let funnel = Arc::new(
            Funnel::new(&Egress::Direct, fp.clone(), shared, false).map_err(CaptchaError::new)?,
        );
        let funnel_task = funnel.attach(&page).await.map_err(CaptchaError::new)?;
        let _ = tokio::time::timeout(Duration::from_secs(15), page.goto(ORIGIN)).await;
        funnel_task.abort();
        let value = eval_json(&page, PROBE_JS).await?;
        let text = value.as_str().unwrap_or("{}").to_string();
        let mut parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if let Value::Object(map) = &mut parsed {
            map.insert(
                "browserVersion".to_string(),
                Value::String(live.full_version.clone()),
            );
        }
        let _ = page.close().await;
        Ok(parsed)
    }
    .await;
    live.shutdown().await;
    outcome
}

pub const PROBE_JS: &str = r#"JSON.stringify({
  ua: navigator.userAgent,
  webdriver: navigator.webdriver,
  platform: navigator.platform,
  languages: navigator.languages,
  hardwareConcurrency: navigator.hardwareConcurrency,
  deviceMemory: navigator.deviceMemory ?? null,
  maxTouchPoints: navigator.maxTouchPoints,
  plugins: navigator.plugins.length,
  pluginNames: [...navigator.plugins].map(p => p.name),
  mimeTypes: navigator.mimeTypes.length,
  vendor: navigator.vendor,
  userAgentData: navigator.userAgentData ? {
    brands: navigator.userAgentData.brands,
    platform: navigator.userAgentData.platform,
    mobile: navigator.userAgentData.mobile
  } : null,
  screen: [screen.width, screen.height, screen.availWidth, screen.availHeight],
  inner: [innerWidth, innerHeight],
  outer: [outerWidth, outerHeight],
  dpr: devicePixelRatio,
  chrome: typeof window.chrome,
  chromeApp: !!(window.chrome && window.chrome.app),
  webgl: (() => { try {
    const gl = document.createElement('canvas').getContext('webgl');
    if (!gl) return null;
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    return ext ? [gl.getParameter(ext.UNMASKED_VENDOR_WEBGL),
                  gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)] : ['no-debug-ext'];
  } catch (e) { return String(e); } })(),
  has: {
    Worker: typeof Worker, RTCPeerConnection: typeof RTCPeerConnection,
    AudioContext: typeof AudioContext, indexedDB: typeof indexedDB,
    IntersectionObserver: typeof IntersectionObserver,
    matchMedia: typeof matchMedia, EventSource: typeof EventSource,
    OffscreenCanvas: typeof OffscreenCanvas,
    speechSynthesis: typeof speechSynthesis,
  }
})"#;
