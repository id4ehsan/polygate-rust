//! Offline/deterministic cases for the pure/logic surface. No live captcha
//! solving, no real accounts/endpoints: the only URLs are string fixtures,
//! the only filesystem use is a temp cache dir, the only backend exercised
//! end-to-end is a fake returning a synthetic verify param.

use captcha_happy_rs::codec::*;
use captcha_happy_rs::dom::*;
use captcha_happy_rs::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn recorded_cases() {
    let cases = include_str!("../cases.jsonl");
    let mut n = 0;
    for line in cases.lines().filter(|l| !l.trim().is_empty()) {
        let case: Value = serde_json::from_str(line).unwrap();
        let expected = case["expected"].as_str().unwrap();
        let got = match case["fn"].as_str().unwrap() {
            "sniff_mime" => sniff_mime(case["input"].as_str().unwrap()).to_string(),
            "sha1_hex" => sha1_hex(case["input"].as_str().unwrap().as_bytes()),
            "wrap_guest_source" => wrap_guest_source(
                case["input"].as_str().unwrap(),
                case["filename"].as_str(),
                case["scope"].as_str().unwrap(),
            ),
            other => panic!("unknown case fn {other}"),
        };
        assert_eq!(got, expected, "case {line}");
        n += 1;
    }
    assert_eq!(n, 13);
}

#[test]
fn base64_lenient_like_node_buffer() {
    assert_eq!(base64_decode_lenient("aGVsbG8="), b"hello");
    assert_eq!(base64_decode_lenient("aGVsbG8"), b"hello"); // no padding
    assert_eq!(base64_decode_lenient("aGVs bG8=\n"), b"hello"); // junk ignored
    assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    assert_eq!(base64_decode_lenient("!!!"), Vec::<u8>::new());
}

fn valid_verify_param() -> String {
    let payload = json!({
        "certifyId": "70bdb-example",
        "sceneId": "11xygtvd",
        "isSign": true,
        "securityToken": "x".repeat(120),
    });
    base64_encode(serde_json::to_string(&payload).unwrap().as_bytes())
}

#[test]
fn extract_verify_param_accepts_real_shape() {
    let param = valid_verify_param();
    assert!(param.len() >= 200);
    assert_eq!(extract_verify_param(&json!(param)).unwrap(), param);
    assert_eq!(
        extract_verify_param(&json!({"verifyParam": param})).unwrap(),
        param
    );
    assert_eq!(
        extract_verify_param(&json!({"data": param})).unwrap(),
        param
    );
    // Falsy verifyParam falls through to data (JS || chain).
    assert_eq!(
        extract_verify_param(&json!({"verifyParam": "", "data": param})).unwrap(),
        param
    );
}

#[test]
fn extract_verify_param_rejects_degraded() {
    // Empty / short.
    assert!(extract_verify_param(&json!(null))
        .unwrap_err()
        .0
        .starts_with("solver returned empty param:"));
    assert!(extract_verify_param(&json!("short"))
        .unwrap_err()
        .0
        .starts_with("solver returned empty param:"));
    // >=20 but <200 chars.
    let err = extract_verify_param(&json!("a".repeat(76))).unwrap_err();
    assert!(
        err.0.contains("verify param too short (76 chars)"),
        "{}",
        err.0
    );
    // Long base64 JSON without securityToken.
    let no_token = base64_encode(
        serde_json::to_string(&json!({"certifyId": "y".repeat(200), "isSign": true}))
            .unwrap()
            .as_bytes(),
    );
    let err = extract_verify_param(&json!(no_token)).unwrap_err();
    assert!(err.0.contains("missing securityToken"), "{}", err.0);
    // Long non-JSON.
    let err = extract_verify_param(&json!("!".repeat(250))).unwrap_err();
    assert!(err.0.contains("not base64-JSON"), "{}", err.0);
}

#[test]
fn handle_captcha_result_rejection() {
    let err = handle_captcha_result(&json!({
        "verifyResult": false, "verifyCode": "F001", "certifyId": "abc"
    }))
    .unwrap_err();
    assert_eq!(
        err.0,
        "verify rejected: {\"verifyCode\":\"F001\",\"certifyId\":\"abc\"}"
    );
    assert!(handle_captcha_result(&json!({"verifyResult": true})).is_ok());
    assert!(handle_captcha_result(&json!("plain")).is_ok());
}

#[test]
fn header_injection_origin_rules() {
    let fp = generate_fingerprint();
    // Same-origin GET: no origin header.
    let h = inject_request_headers(&fp, "GET", "https://zcode.z.ai/api/x");
    assert!(!h.iter().any(|(k, _)| k == "origin"));
    assert!(h
        .iter()
        .any(|(k, v)| k == "user-agent" && v == fp.user_agent));
    assert!(h
        .iter()
        .any(|(k, v)| k == "sec-ch-ua" && v == "\"Chromium\";v=\"127\", \"Not)A;Brand\";v=\"24\""));
    // Cross-origin GET: origin set.
    let h = inject_request_headers(&fp, "GET", "https://o.alicdn.com/a.js");
    assert!(h
        .iter()
        .any(|(k, v)| k == "origin" && v == "https://zcode.z.ai"));
    // Same-origin POST: origin set.
    let h = inject_request_headers(&fp, "POST", "https://zcode.z.ai/api/x");
    assert!(h.iter().any(|(k, _)| k == "origin"));
    // Unparseable URL: no origin, no panic.
    let h = inject_request_headers(&fp, "GET", "not a url");
    assert!(!h.iter().any(|(k, _)| k == "origin"));
}

#[test]
fn pe_bundle_patch_hook() {
    let url = "https://g.alicdn.com/captcha-frontend/dynamicJS/abc/pe.123.xyz.js";
    let src = "xx55==A?(f=r[n++],l=e.pop(),h=e.pop(),o=[],v(f).forEach(function(){o.unshift(e.pop())}),p=null===h?l.apply(loc,o):h[l].apply(h,o),r[n++]&&e.push(p)):yy";
    let patched = String::from_utf8(patch_pe_bundle(src.as_bytes(), url, true)).unwrap();
    assert!(patched.contains("__DBT"), "{patched}");
    assert!(patched.contains("l.apply(loc,o)"));
    assert!(patched.starts_with("xx55==A?("));
    assert!(patched.ends_with(":yy"));
    // PE_PATCH=off, non-pe URL, already patched, no match: unchanged.
    assert_eq!(patch_pe_bundle(src.as_bytes(), url, false), src.as_bytes());
    assert_eq!(
        patch_pe_bundle(src.as_bytes(), "https://o.alicdn.com/other.js", true),
        src.as_bytes()
    );
    assert_eq!(
        patch_pe_bundle(patched.as_bytes(), url, true),
        patched.as_bytes()
    );
    assert_eq!(patch_pe_bundle(b"plain", url, true), b"plain");
}

#[test]
fn request_log_cap_and_diagnostics() {
    let mut log = RequestLog::default();
    for i in 0..300 {
        log.note(RequestLogEntry {
            at_ms: 1000.0 + i as f64,
            method: "GET".to_string(),
            url: format!("https://example.com/{i}"),
            sync: false,
        });
    }
    assert_eq!(log.len(), REQUEST_LOG_CAP);
    let diag = log.diagnostic_since(1000.0);
    assert_eq!(diag.len(), 12);
    assert!(diag[11].contains("example.com/299"));
    assert!(is_stalled(&log, 1000.0 + 299.0 + 6001.0, 6000.0));
    assert!(!is_stalled(&log, 1000.0 + 299.0 + 100.0, 6000.0));
    let err = solve_stall_error("https://x/dynamicJS/a/pe.001.js", &log, 1000.0);
    assert!(
        err.0
            .starts_with("captcha solve stall pe=pe.001.js lastXhr=299ms reqs="),
        "{}",
        err.0
    );
    let err = solve_timeout_error("https://x/pe.002.js", &log, 1000.0);
    assert!(
        err.0
            .starts_with("captcha solve timeout pe=pe.002.js reqs="),
        "{}",
        err.0
    );
}

#[test]
fn cdn_cache_fifo_and_disk_roundtrip() {
    let dir = std::env::temp_dir().join(format!("captcha-happy-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cache = CdnCache::new(dir.clone());
    for i in 0..20 {
        cache.remember(&format!("https://o.alicdn.com/{i}.js"), vec![i as u8]);
    }
    assert_eq!(cache.mem_len(), MEM_CDN_CACHE_CAP);
    // Oldest evicted from memory (and not on disk).
    assert!(cache.get_cached_body("https://o.alicdn.com/0.js").is_none());
    assert_eq!(
        cache.get_cached_body("https://o.alicdn.com/19.js").unwrap(),
        vec![19]
    );
    // Re-remember existing key: updates in place, no reorder (JS Map).
    cache.remember("https://o.alicdn.com/19.js", vec![99]);
    assert_eq!(cache.mem_len(), MEM_CDN_CACHE_CAP);
    assert_eq!(
        cache.get_cached_body("https://o.alicdn.com/19.js").unwrap(),
        vec![99]
    );
    // Disk store + fresh cache reads it back.
    cache
        .store_body("https://o.alicdn.com/x.js", b"body-bytes")
        .unwrap();
    let mut fresh = CdnCache::new(dir.clone());
    assert_eq!(
        fresh.get_cached_body("https://o.alicdn.com/x.js").unwrap(),
        b"body-bytes"
    );
    fresh.evict("https://o.alicdn.com/x.js");
    assert!(fresh.get_cached_body("https://o.alicdn.com/x.js").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stall_tracker_two_strikes_evict() {
    let mut tracker = StallTracker::default();
    assert_eq!(tracker.note_stall(None), StallAction::Ignored);
    assert_eq!(
        tracker.note_stall(Some("https://x/other.js")),
        StallAction::Ignored
    );
    let pe = "https://g.alicdn.com/dynamicJS/a/pe.001.js";
    assert_eq!(tracker.note_stall(Some(pe)), StallAction::BypassNext);
    assert!(tracker.take_bypass());
    assert!(!tracker.take_bypass());
    assert_eq!(
        tracker.note_stall(Some(pe)),
        StallAction::Evict(pe.to_string())
    );
    // Success clears history: next stall is first again.
    assert_eq!(tracker.note_stall(Some(pe)), StallAction::BypassNext);
    tracker.note_success(Some(pe));
    assert_eq!(tracker.note_stall(Some(pe)), StallAction::BypassNext);
}

#[test]
fn cookie_cache_ttl() {
    let mut cache = CookieCache::default();
    assert!(cache.fresh_cookies(1000.0).is_none());
    cache.store(vec!["a=b".to_string()], 1000.0);
    assert_eq!(cache.fresh_cookies(1000.0 + 60_000.0).unwrap(), ["a=b"]);
    assert!(cache.fresh_cookies(1000.0 + COOKIE_CACHE_TTL_MS).is_none());
}

#[test]
fn interceptor_decisions() {
    let cdn = "https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js";
    assert_eq!(
        interceptor_decision(cdn, false, false, true),
        InterceptorDecision::ServeCached {
            content_type: "application/javascript"
        }
    );
    assert_eq!(
        interceptor_decision(cdn, false, false, false),
        InterceptorDecision::Passthrough
    );
    assert_eq!(
        interceptor_decision("https://captcha-open.example/verify", true, false, false),
        InterceptorDecision::SyncBlocking
    );
    // Bypass-pe-cache: cached pe bundle is skipped on the next solve.
    let pe = "https://g.alicdn.com/dynamicJS/a/pe.001.js";
    assert_eq!(
        interceptor_decision(pe, false, true, true),
        InterceptorDecision::Passthrough
    );
    assert_eq!(
        interceptor_decision(pe, false, false, true),
        InterceptorDecision::ServeCached {
            content_type: "application/javascript"
        }
    );
}

#[test]
fn guest_error_log_dedupe_cap_summary() {
    let mut log = GuestErrorLog::default();
    assert_eq!(log.summary(4), "");
    log.record("WINDOW-ERROR", "boom", "line1\nline2\nline3");
    log.record("WINDOW-ERROR", "boom", "line1\nline2");
    log.record("UH-REASON", "nope", "");
    assert_eq!(
        log.summary(4),
        " guestErrors(3): WINDOW-ERRORx2: boom || UH-REASON: nope"
    );
    for i in 0..20 {
        log.record("E", &format!("m{i}"), "");
    }
    assert_eq!(log.errors.len(), 8);
}

#[test]
fn polyfill_manifest_pins_fingerprint() {
    let fp = generate_fingerprint();
    let manifest = polyfill_manifest(&fp);
    assert_eq!(manifest["navigator"]["webdriver"], json!(false));
    assert_eq!(manifest["navigator"]["hardwareConcurrency"], json!(12));
    assert_eq!(manifest["screen"]["width"], json!(1280));
    assert_eq!(manifest["window"]["innerHeight"], json!(600));
    assert_eq!(
        manifest["webgl"]["unmaskedRenderer"],
        json!(fp.webgl_unmasked_renderer)
    );
    assert_eq!(
        manifest["navigator"]["plugins"].as_array().unwrap().len(),
        3
    );
}

#[test]
fn behavior_sequence_deterministic() {
    let mut state = 0.5f64;
    let mut rand = move || {
        state = (state * 9301.0 + 49297.0) % 233280.0 / 233280.0;
        state
    };
    let events = behavior_sequence(600.0, &mut rand);
    assert_eq!(events[0].event.event_type, "mousemove");
    assert_eq!(events[0].delay_ms, 0);
    let kinds: Vec<&str> = events.iter().map(|e| e.event.event_type.as_str()).collect();
    assert_eq!(
        &kinds[kinds.len() - 4..],
        ["mousedown", "mouseup", "click", "keyup"]
    );
    assert!(events.iter().all(|e| e.event.is_trusted));
    // Moves head toward the target region.
    let last_move = events
        .iter()
        .rev()
        .find(|e| e.event.event_type == "mousemove")
        .unwrap();
    assert!(last_move.event.client_x > 300);
}

#[test]
fn reuse_pool_state_machine() {
    let mut pool: ReusePool<&str> = ReusePool::new(8, 120_000.0);
    assert_eq!(pool.take(0.0), (None, None));
    assert_eq!(pool.stage("w1", 1, 1000.0), None);
    let (taken, discarded) = pool.take(2000.0);
    assert_eq!(taken, Some(("w1", 1)));
    assert_eq!(discarded, None);
    // Max solves reached: discard.
    pool.stage("w1", 8, 3000.0);
    let (taken, discarded) = pool.take(4000.0);
    assert_eq!(taken, None);
    assert_eq!(discarded, Some("w1"));
    // Idle too long: discard.
    pool.stage("w2", 1, 0.0);
    let (taken, discarded) = pool.take(120_001.0);
    assert_eq!(taken, None);
    assert_eq!(discarded, Some("w2"));
    // Staging over a staged window displaces it for destruction.
    pool.stage("w3", 1, 0.0);
    assert_eq!(pool.stage("w4", 1, 0.0), Some("w3"));
    assert!(pool.is_staged());
}

#[test]
fn env_config_js_semantics() {
    let cfg = env_config(&|_| None);
    assert_eq!(cfg.solve_timeout_ms, 20_000.0);
    assert_eq!(cfg.stall_ms, 6_000.0);
    assert!(cfg.window_reuse);
    assert!(!cfg.debug);
    let cfg = env_config(&|k| match k {
        "CAPTCHA_SOLVE_TIMEOUT_MS" => Some("".to_string()), // empty -> default
        "CAPTCHA_STALL_MS" => Some("0x10".to_string()),
        "CAPTCHA_WINDOW_REUSE" => Some("0".to_string()),
        "CAPTCHA_DEBUG" => Some("yes".to_string()),
        _ => None,
    });
    assert_eq!(cfg.solve_timeout_ms, 20_000.0);
    assert_eq!(cfg.stall_ms, 16.0);
    assert!(!cfg.window_reuse);
    assert!(cfg.debug);
}

#[test]
fn dom_shim_fixed_page() {
    let mut window = WindowShim::new("https://zcode.z.ai/");
    window.document.write(SOLVER_HTML);
    assert!(window.document.get_element_by_id("cap").is_some());
    assert!(window.document.get_element_by_id("btn").is_some());
    assert!(window.document.body().is_some());
    // Script element present with src (not executed — no JS engine).
    let script_src = {
        fn find(el: &Element) -> Option<&Element> {
            if el.tag == "script" {
                return Some(el);
            }
            el.children.iter().find_map(find)
        }
        find(&window.document.root).and_then(|s| s.attr("src").map(|v| v.to_string()))
    };
    assert_eq!(
        script_src.as_deref(),
        Some("https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js")
    );
    // Events.
    let seen = Arc::new(AtomicUsize::new(0));
    let s = seen.clone();
    window.document.add_event_listener(
        "mousemove",
        Arc::new(move |_| {
            s.fetch_add(1, Ordering::SeqCst);
        }),
    );
    let mut ev = DomEvent::new("mousemove");
    ev.bubbles = true;
    window.document.dispatch_on_document_and_body(&ev);
    assert!(seen.load(Ordering::SeqCst) >= 1);
    // Eval is explicitly unsupported.
    assert!(window.eval("1+1").unwrap_err().0.contains("not available"));
    window.destroy();
    assert!(window.closed);
    assert!(window.timers.is_closed());
}

#[tokio::test]
async fn timer_registry_dies_with_window() {
    let timers = TimerRegistry::new();
    let fired = Arc::new(AtomicUsize::new(0));
    let f = fired.clone();
    timers.set_timeout(Duration::from_millis(10), move || {
        let f = f.clone();
        async move {
            f.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(fired.load(Ordering::SeqCst), 1);

    let f = fired.clone();
    timers.set_interval(Duration::from_millis(10), move || {
        let f = f.clone();
        async move {
            f.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::time::sleep(Duration::from_millis(35)).await;
    let count_at_close = fired.load(Ordering::SeqCst);
    assert!(count_at_close > 1);
    timers.close();
    // Timers registered after close never fire.
    let f = fired.clone();
    timers.set_timeout(Duration::from_millis(5), move || {
        let f = f.clone();
        async move {
            f.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fired.load(Ordering::SeqCst), count_at_close);
}

struct FakeBackend {
    param: Value,
}
impl CaptchaBackend for FakeBackend {
    fn name(&self) -> &'static str {
        "fake"
    }
    async fn solve_param(
        &mut self,
        _opts: &SolveOptions,
        deadline: &captcha_deadline_rs::CaptchaDeadline,
        log: &Mutex<RequestLog>,
        solve_start_ms: f64,
    ) -> captcha_deadline_rs::Result<Value> {
        deadline.remaining()?;
        log.lock().unwrap().note(RequestLogEntry {
            at_ms: solve_start_ms,
            method: "POST".to_string(),
            url: "https://example.invalid/verify".to_string(),
            sync: false,
        });
        Ok(self.param.clone())
    }
}

#[tokio::test]
async fn orchestration_with_fake_backend_and_shim() {
    let lease = captcha_lease_rs::CaptchaLease::new();
    let opts = SolveOptions::default();
    let errors = GuestErrorLog::default();
    let mut backend = FakeBackend {
        param: json!({"verifyParam": valid_verify_param()}),
    };
    let out = solve_traceless_with_backend(&mut backend, &lease, &opts, &errors)
        .await
        .unwrap();
    assert_eq!(out, valid_verify_param());
    assert!(!lease.is_busy(), "lease released after solve");

    // Shim backend: explicit unsupported, lease still released.
    let mut shim = ShimBackend;
    let err = solve_traceless_with_backend(&mut shim, &lease, &opts, &errors)
        .await
        .unwrap_err();
    assert!(err.0.contains("cannot solve"), "{}", err.0);
    assert!(!lease.is_busy());

    // Guest errors are attached on failure only.
    let mut log = GuestErrorLog::default();
    log.record("WINDOW-ERROR", "boom", "");
    let mut shim = ShimBackend;
    let err = solve_traceless_with_backend(&mut shim, &lease, &opts, &log)
        .await
        .unwrap_err();
    assert!(err.0.contains("guestErrors(1)"), "{}", err.0);
}

#[tokio::test]
async fn wait_for_polls_and_aborts() {
    let deadline = captcha_deadline_rs::CaptchaDeadline::with_timeout(5_000.0, None).unwrap();
    let mut calls = 0;
    wait_for(
        || {
            calls += 1;
            calls >= 3
        },
        &deadline,
        Duration::from_millis(5),
    )
    .await
    .unwrap();
    deadline.dispose();
    let err = wait_for(|| false, &deadline, Duration::from_millis(5))
        .await
        .unwrap_err();
    assert_eq!(err.0, "captcha deadline exceeded");
}

#[test]
fn chromium_probe_env_and_path() {
    assert!(find_chromium(&|_| None).is_none());
    // Explicit env path that does not exist: not returned.
    assert!(find_chromium(&|k| match k {
        "POLYGATE_CHROMIUM_PATH" => Some("/nonexistent/chrome".to_string()),
        _ => None,
    })
    .is_none());
}
