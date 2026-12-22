//! One live captcha solve attempt for validation (no credentials;
//! default SceneId/region/prefix, overridable via ZAI_CAPTCHA_SCENE /
//! ZAI_CAPTCHA_REGION / ZAI_CAPTCHA_PREFIX). Prints only the param
//! length, never the param itself.
//!
//! Usage:
//!   POLYGATE_CAPTCHA_CHROMIUM_EXE=/path/to/chrome-headless-shell \
//!     cargo run --example live_solve
//! Egress follows production semantics (ZAI_CAPTCHA_PROXY, empty =
//! direct; POLYGATE_CAPTCHA_USE_ENV_PROXY=1 honours ambient proxies).

use captcha_happy_rs::{solve_traceless_with_backend, ChromiumBackend, SolveOptions};

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let mut backend = ChromiumBackend::new();
    let lease = captcha_lease_rs::CaptchaLease::new();
    let guest_errors = captcha_happy_rs::GuestErrorLog::default();
    let opts = SolveOptions {
        scene: std::env::var("ZAI_CAPTCHA_SCENE").unwrap_or_else(|_| "11xygtvd".into()),
        region: std::env::var("ZAI_CAPTCHA_REGION").unwrap_or_else(|_| "sgp".into()),
        prefix: std::env::var("ZAI_CAPTCHA_PREFIX").unwrap_or_else(|_| "no8xfe".into()),
        timeout_ms: Some(60_000.0),
        ..Default::default()
    };
    eprintln!(
        "[live-solve] scene={} region={} prefix={} chromium={:?}",
        opts.scene,
        opts.region,
        opts.prefix,
        captcha_happy_rs::chromium::chromium_status().to_json()
    );
    let started = std::time::Instant::now();
    match solve_traceless_with_backend(&mut backend, &lease, &opts, &guest_errors).await {
        Ok(param) => println!(
            "LIVE SOLVE OK: param {} chars in {:?}",
            param.len(),
            started.elapsed()
        ),
        Err(e) => println!("LIVE SOLVE FAILED in {:?}: {e}", started.elapsed()),
    }
}
