//! Chromiumoxide captcha-backend spike (2026-12-19).
//! Implements captcha_happy_rs::CaptchaBackend via CDP + headless Chromium.
//! Modes: `probe` (fingerprint surface dump), `solve` (one live attempt).

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use captcha_deadline_rs::{CaptchaDeadline, CaptchaError, Result as CapResult};
use captcha_happy_rs::{
    generate_fingerprint, CaptchaBackend, RequestLog, SolveOptions, ORIGIN, SOLVER_HTML,
};
use chromiumoxide::cdp::browser_protocol::emulation::{
    SetDeviceMetricsOverrideParams, SetUserAgentOverrideParams,
};
use chromiumoxide::{Browser, BrowserConfig};
use futures::StreamExt;
use serde_json::{json, Value};

pub struct CdpBackend {
    pub exe: PathBuf,
}

fn err(msg: impl std::fmt::Display) -> CaptchaError {
    CaptchaError::new(format!("chromiumoxide spike: {msg}"))
}

async fn launch(exe: &PathBuf) -> CapResult<(Browser, chromiumoxide::Page)> {
    let mut builder = BrowserConfig::builder();
    // Spike sandbox egress goes through an env proxy Chromium does not
    // inherit; production must use Polygate's route/exit plan instead.
    if let Ok(proxy) = std::env::var("https_proxy") {
        builder = builder.arg(format!("--proxy-server={proxy}"));
    }
    let config = builder
        .chrome_executable(exe)
        .arg("--no-sandbox")
        .arg("--disable-dev-shm-usage")
        .arg("--disable-blink-features=AutomationControlled")
        .arg("--use-gl=swiftshader")
        .window_size(1280, 720)
        .build()
        .map_err(err)?;
    let (browser, mut handler) = Browser::launch(config).await.map_err(err)?;
    tokio::spawn(async move { while handler.next().await.is_some() {} });
    let page = browser.new_page("about:blank").await.map_err(err)?;
    let fp = generate_fingerprint();
    page.execute(SetUserAgentOverrideParams::new(fp.user_agent))
        .await
        .map_err(err)?;
    page.execute(SetDeviceMetricsOverrideParams::new(
        fp.screen_w as i64,
        fp.screen_h as i64,
        1.0,
        false,
    ))
    .await
    .map_err(err)?;
    Ok((browser, page))
}

async fn eval_json(page: &chromiumoxide::Page, expr: &str) -> CapResult<Value> {
    let result = page.evaluate(expr).await.map_err(err)?;
    let v: Value = result.into_value().map_err(err)?;
    Ok(v)
}

const PROBE_JS: &str = r#"JSON.stringify({
  ua: navigator.userAgent,
  webdriver: navigator.webdriver,
  platform: navigator.platform,
  languages: navigator.languages,
  hardwareConcurrency: navigator.hardwareConcurrency,
  deviceMemory: navigator.deviceMemory ?? null,
  plugins: navigator.plugins.length,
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
  webgl: (() => { try {
    const gl = document.createElement('canvas').getContext('webgl');
    const ext = gl && gl.getExtension('WEBGL_debug_renderer_info');
    return ext ? [gl.getParameter(ext.UNMASKED_VENDOR_WEBGL),
                  gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)] : null;
  } catch (e) { return String(e); } })(),
  toStringChecks: [
    Function.prototype.toString.call(document.createElement),
    Function.prototype.toString.call(window.fetch),
  ],
  has: {
    Worker: typeof Worker, RTCPeerConnection: typeof RTCPeerConnection,
    AudioContext: typeof AudioContext, indexedDB: typeof indexedDB,
    IntersectionObserver: typeof IntersectionObserver,
    matchMedia: typeof matchMedia, EventSource: typeof EventSource,
    OffscreenCanvas: typeof OffscreenCanvas,
    speechSynthesis: typeof speechSynthesis,
  }
})"#;

impl CaptchaBackend for CdpBackend {
    fn name(&self) -> &'static str {
        "chromiumoxide-spike"
    }

    async fn solve_param(
        &mut self,
        opts: &SolveOptions,
        deadline: &CaptchaDeadline,
        _log: &Mutex<RequestLog>,
        _solve_start_ms: f64,
    ) -> CapResult<Value> {
        deadline.remaining()?;
        let (mut browser, page) = launch(&self.exe).await?;
        let outcome = solve_on_page(&page, opts, deadline).await;
        let _ = browser.close().await;
        outcome
    }
}

async fn solve_on_page(
    page: &chromiumoxide::Page,
    opts: &SolveOptions,
    deadline: &CaptchaDeadline,
) -> CapResult<Value> {
    let nav = tokio::time::timeout(Duration::from_secs(15), page.goto(ORIGIN)).await;
    match nav {
        Ok(Ok(_)) => eprintln!("[spike] navigated to {ORIGIN}"),
        Ok(Err(e)) => eprintln!("[spike] origin navigation failed: {e}"),
        Err(_) => eprintln!("[spike] origin navigation timed out (15s)"),
    }
    page.set_content(SOLVER_HTML).await.map_err(err)?;
    eprintln!("[spike] solver page set; waiting for initAliyunCaptcha");

    let wait_deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        deadline.remaining()?;
        let v = eval_json(page, "typeof window.initAliyunCaptcha").await?;
        if v.as_str() == Some("function") {
            break;
        }
        if std::time::Instant::now() > wait_deadline {
            let state = eval_json(
                page,
                "JSON.stringify({href: location.href, ready: document.readyState, scripts: [...document.scripts].map(s=>s.src)})",
            )
            .await
            .unwrap_or(Value::Null);
            return Err(err(format!(
                "initAliyunCaptcha never appeared within 30s; page state: {state}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!("[spike] initAliyunCaptcha present; priming + init");

    let _ = eval_json(
        page,
        r#"(() => { for (let i=0;i<10;i++){ document.dispatchEvent(new MouseEvent('mousemove',{clientX:100+i*20,clientY:100+i*5,bubbles:true})); } return 'primed'; })()"#,
    )
    .await;

    let init_js = format!(
        r#"(() => {{
          window.__spike = {{ status: 'pending' }};
          try {{
            window.initAliyunCaptcha({{
              SceneId: {scene:?}, mode: 'popup', region: {region:?},
              prefix: {prefix:?}, language: 'en',
              element: '#cap', button: '#btn', captchaLogoImg: '',
              showErrorTip: false,
              getInstance: (inst) => {{
                try {{ (inst.startTracelessVerification || inst.show).call(inst); }}
                catch (e) {{ window.__spike = {{status:'start-error', error:String(e && e.message || e)}}; }}
              }},
              success: (result) => {{ window.__spike = {{status:'success', result}}; }},
              fail: (e) => {{ window.__spike = {{status:'fail', error: JSON.stringify(e)}}; }},
              onError: (e) => {{ window.__spike = {{status:'onError', error: JSON.stringify(e)}}; }},
            }});
            return 'init-called';
          }} catch (e) {{ return 'init-threw: ' + String(e && e.message || e); }}
        }})()"#,
        scene = opts.scene,
        region = opts.region,
        prefix = opts.prefix,
    );
    let init_result = eval_json(page, &init_js).await?;
    eprintln!("[spike] init: {init_result}");

    let solve_deadline = std::time::Instant::now() + Duration::from_secs(25);
    loop {
        deadline.remaining()?;
        let v = eval_json(page, "JSON.stringify(window.__spike || null)").await?;
        let text = v.as_str().unwrap_or("null").to_string();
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
        if std::time::Instant::now() > solve_deadline {
            return Err(err(format!(
                "solve timed out after 25s waiting for callback; last state: {text}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::main]
async fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "probe".into());
    let exe = PathBuf::from(std::env::var("SPIKE_CHROME").unwrap_or_else(|_| {
        format!(
            "{}/workspace/.cache/cft/chrome-headless-shell-linux64/chrome-headless-shell",
            std::env::var("HOME").unwrap_or_default()
        )
    }));
    eprintln!("[spike] mode={mode} exe={}", exe.display());
    match mode.as_str() {
        "probe" => {
            let (mut browser, page) = launch(&exe).await.expect("launch");
            let v = eval_json(&page, PROBE_JS).await.expect("probe eval");
            let text = v.as_str().unwrap_or("{}");
            let parsed: Value = serde_json::from_str(text).unwrap_or(json!({}));
            println!("{}", serde_json::to_string_pretty(&parsed).unwrap());
            let _ = browser.close().await;
        }
        "solve" => {
            let mut backend = CdpBackend { exe };
            let opts = SolveOptions::default();
            let deadline = CaptchaDeadline::with_timeout(60_000.0, None).expect("deadline");
            let log = Mutex::new(RequestLog::default());
            match backend.solve_param(&opts, &deadline, &log, 0.0).await {
                Ok(param) => {
                    let s = param.to_string();
                    println!(
                        "SOLVE OK: param {} chars, head: {}",
                        s.len(),
                        &s[..s.len().min(120)]
                    );
                }
                Err(e) => println!("SOLVE FAILED: {e}"),
            }
        }
        "offline" => {
            // Load a locally downloaded SDK bundle inline: proves guest JS
            // execution + init surface without network.
            let sdk_path = std::env::var("SPIKE_SDK").unwrap_or_else(|_| "/tmp/aliyun.js".into());
            let sdk = std::fs::read_to_string(&sdk_path).expect("read sdk");
            let (mut browser, page) = launch(&exe).await.expect("launch");
            page.set_content("<!DOCTYPE html><html><head></head><body><div id=\"cap\"></div><button id=\"btn\"></button></body></html>")
                .await
                .expect("set_content");
            let inject = format!(
                "(() => {{ try {{ (0,eval)({sdk:?}); return 'eval-ok'; }} catch(e) {{ return 'eval-threw: '+String(e && e.message || e); }} }})()"
            );
            println!("inject: {}", eval_json(&page, &inject).await.expect("inject"));
            println!(
                "initAliyunCaptcha: {}",
                eval_json(&page, "typeof window.initAliyunCaptcha").await.expect("typeof")
            );
            let _ = browser.close().await;
        }
        other => eprintln!("unknown mode {other}; use probe|solve|offline"),
    }
}
