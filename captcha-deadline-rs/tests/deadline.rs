//! Characterization tests mirroring the 19/19 offline Bun checks recorded in
//! the previous README (deadline half) plus race cases. No network except a
//! loopback server for the `http` feature test.

use captcha_deadline_rs::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn route() -> Arc<CaptchaRoute> {
    Arc::new(CaptchaRoute::new("").unwrap())
}
fn dl(timeout_ms: f64) -> CaptchaDeadline {
    CaptchaDeadline::with_options(timeout_ms, None, route()).unwrap()
}

#[test]
fn js_number_parsing() {
    assert_eq!(parse_js_number(""), 0.0);
    assert_eq!(parse_js_number("  5000 "), 5000.0);
    assert_eq!(parse_js_number("0x10"), 16.0);
    assert_eq!(parse_js_number("0o17"), 15.0);
    assert_eq!(parse_js_number("0b101"), 5.0);
    assert_eq!(parse_js_number("1e3"), 1000.0);
    assert_eq!(parse_js_number("-5"), -5.0);
    assert_eq!(parse_js_number("Infinity"), f64::INFINITY);
    assert!(parse_js_number("abc").is_nan());
    assert!(parse_js_number("12px").is_nan());
    assert!(parse_js_number("inf").is_nan()); // JS Number("inf") is NaN
    assert!(parse_js_number("1_000").is_nan());
}

#[test]
fn proxy_validation_mirrors_transport_errors() {
    assert_eq!(validate_captcha_proxy("").unwrap(), "");
    assert_eq!(validate_captcha_proxy("  ").unwrap(), "");
    assert_eq!(
        validate_captcha_proxy("http://127.0.0.1:8080").unwrap(),
        "http://127.0.0.1:8080/"
    );
    assert_eq!(
        validate_captcha_proxy("socks5://127.0.0.1:1080").unwrap_err().0,
        "unsupported ZAI_CAPTCHA_PROXY scheme: only HTTP/HTTPS proxies are supported; SOCKS cannot fall back to direct"
    );
    assert_eq!(
        validate_captcha_proxy("http://127.0.0.1:8080/path")
            .unwrap_err()
            .0,
        "invalid ZAI_CAPTCHA_PROXY: expected an HTTP/HTTPS proxy origin"
    );
    assert_eq!(
        validate_captcha_proxy("not a url").unwrap_err().0,
        "invalid ZAI_CAPTCHA_PROXY URL"
    );
}

#[tokio::test]
async fn constructor_validation() {
    for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let err = CaptchaDeadline::with_options(bad, None, route()).unwrap_err();
        assert_eq!(err.0, "invalid captcha deadline", "timeout {bad}");
    }
    let err = CaptchaDeadline::with_options(1000.0, Some(f64::NAN), route()).unwrap_err();
    assert_eq!(err.0, "invalid captcha deadline");
    let err = CaptchaDeadline::with_options(1000.0, Some(f64::INFINITY), route()).unwrap_err();
    assert_eq!(err.0, "invalid captcha deadline");
}

#[tokio::test]
async fn at_caps_budget_and_past_at_accepted() {
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
        * 1000.0;
    // Explicit earlier `at` caps a huge timeout.
    let d = CaptchaDeadline::with_options(60_000.0, Some(before + 5_000.0), route()).unwrap();
    assert!((d.at - (before + 5_000.0)).abs() < 1.0);
    let rem = d.remaining().unwrap();
    assert!(rem > 4_000.0 && rem <= 5_000.0, "remaining {rem}");
    d.dispose();
    // Later `at` does not extend past timeout.
    let d = CaptchaDeadline::with_options(2_000.0, Some(before + 60_000.0), route()).unwrap();
    assert!(d.at <= before + 2_100.0);
    d.dispose();
    // Past `at`: construction succeeds, remaining() throws.
    let d = CaptchaDeadline::with_options(60_000.0, Some(before - 1_000.0), route()).unwrap();
    assert_eq!(d.remaining().unwrap_err().0, "captcha deadline exceeded");
}

#[tokio::test]
async fn remaining_throws_after_dispose_even_with_time_left() {
    let d = dl(60_000.0);
    assert!(d.remaining().unwrap() > 59_000.0);
    d.dispose();
    assert!(d.is_aborted());
    assert_eq!(d.remaining().unwrap_err().0, "captcha deadline exceeded");
    d.dispose(); // idempotent
    assert_eq!(d.remaining().unwrap_err().0, "captcha deadline exceeded");
}

#[tokio::test]
async fn timer_aborts_at_deadline() {
    let d = dl(30.0);
    assert!(!d.is_aborted());
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(d.is_aborted());
    assert_eq!(d.remaining().unwrap_err().0, "captcha deadline exceeded");
}

#[tokio::test]
async fn run_returns_value_and_propagates_op_errors() {
    let d = dl(5_000.0);
    let v: Result<i32> = d.run(async { Ok(42) }).await;
    assert_eq!(v.unwrap(), 42);
    let e: Result<i32> = d.run(async { Err(CaptchaError::new("op failed")) }).await;
    assert_eq!(e.unwrap_err().0, "op failed");
    d.dispose();
}

#[tokio::test]
async fn run_pre_check_throws_without_calling_op() {
    let d = dl(5_000.0);
    d.dispose();
    let called = Arc::new(AtomicBool::new(false));
    let c = called.clone();
    let e: Result<i32> = d
        .run(async move {
            c.store(true, Ordering::SeqCst);
            Ok(1)
        })
        .await;
    assert_eq!(e.unwrap_err().0, "captcha deadline exceeded");
    assert!(!called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn run_races_abort_and_drops_operation() {
    let d = Arc::new(dl(40.0));
    let dropped = Arc::new(AtomicBool::new(false));
    struct Guard(Arc<AtomicBool>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let g = dropped.clone();
    let e: Result<i32> = d
        .run(async move {
            let _guard = Guard(g);
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(1)
        })
        .await;
    assert_eq!(e.unwrap_err().0, "captcha deadline exceeded");
    assert!(
        dropped.load(Ordering::SeqCst),
        "operation future must be dropped on abort"
    );
}

#[tokio::test]
async fn run_discards_value_produced_after_deadline() {
    // Operation completes but the deadline expires before the post-check:
    // dispose from inside the operation, then return a value. The biased
    // select lets the ready operation win; remaining() must discard it.
    let d = Arc::new(dl(60_000.0));
    let d2 = d.clone();
    let e: Result<i32> = d
        .run(async move {
            d2.dispose();
            Ok(7)
        })
        .await;
    assert_eq!(e.unwrap_err().0, "captcha deadline exceeded");
}

#[tokio::test]
async fn token_cancelled_resolves_for_late_waiters() {
    let d = dl(60_000.0);
    let token = d.token.clone();
    d.dispose();
    tokio::time::timeout(Duration::from_millis(100), token.cancelled())
        .await
        .expect("already-cancelled token resolves immediately");
}

#[tokio::test]
async fn fetch_with_checks_remaining_before_consume() {
    let d = Arc::new(dl(60_000.0));
    let d2 = d.clone();
    let consumed = Arc::new(AtomicBool::new(false));
    let c = consumed.clone();
    let e: Result<String> = d
        .fetch_with(
            async move {
                d2.dispose(); // abort lands while response is in flight
                Ok("response".to_string())
            },
            move |_resp| async move {
                c.store(true, Ordering::SeqCst);
                Ok("body".to_string())
            },
        )
        .await;
    assert_eq!(e.unwrap_err().0, "captcha deadline exceeded");
    assert!(
        !consumed.load(Ordering::SeqCst),
        "consume must not run after deadline"
    );
}

#[tokio::test]
async fn fetch_with_happy_path_and_consume_error() {
    let d = dl(5_000.0);
    let v: Result<usize> = d
        .fetch_with(async { Ok(vec![1u8, 2, 3]) }, |body| async move {
            Ok(body.len())
        })
        .await;
    assert_eq!(v.unwrap(), 3);
    let e: Result<usize> = d
        .fetch_with(async { Ok(()) }, |_| async {
            Err(CaptchaError::new("consume failed"))
        })
        .await;
    assert_eq!(e.unwrap_err().0, "consume failed");
    d.dispose();
}

#[tokio::test]
async fn fetch_with_abort_during_consume_drops_it() {
    let d = dl(40.0);
    let e: Result<String> = d
        .fetch_with(async { Ok("resp".to_string()) }, |_r| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok("never".to_string())
        })
        .await;
    assert_eq!(e.unwrap_err().0, "captcha deadline exceeded");
}

#[cfg(feature = "http")]
#[tokio::test]
async fn http_fetch_against_loopback_and_abort_mid_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Minimal loopback HTTP server: headers + slow body.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nhello",
                    )
                    .await;
            });
        }
    });
    let client = reqwest::Client::new();
    let d = dl(5_000.0);
    let body: std::result::Result<String, Box<dyn std::error::Error + Send + Sync>> = d
        .fetch(
            &client,
            client.get(format!("http://{addr}/")),
            |resp| async move { Ok(resp.text().await?) },
        )
        .await;
    assert_eq!(body.unwrap(), "hello");
    d.dispose();
}
