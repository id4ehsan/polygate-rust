//! Startup background loops (main.ts boot wiring): model
//! auto-checks, health notifier/webhooks, exit recheck, proxy-pool
//! maintenance, Z.ai maintenance, DeepAI warm/guard, claim
//! scheduler, Surfshark auto-start/monitor, and the smaller boot
//! items (cooldown release, desktop prunes, generated-account
//! import). Offline: scripted in-process upstream + loopback HTTP
//! mocks, loop intervals injected in milliseconds, every other loop
//! parked on an hour-long interval so each test isolates one loop.
//! Gates are asserted by starting gated-off, then flipping the gate.

use backend_rs::background::BackgroundIntervals;
use backend_rs::config::Config;
use backend_rs::engines::{engines, Candidate, StoredProxy};
use backend_rs::gateway::AppState;
use backend_rs::providers::{
    BoxFuture, CatalogRequest, ChatRequest, ChatResponse, Upstream, UpstreamError,
};
use bytes::Bytes;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("polygate-bg-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(state_dir: &Path, desktop: bool, test_mode: bool) -> Config {
    let state = state_dir.to_string_lossy().into_owned();
    Config::from_lookup(move |k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some(state.clone()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        // Discovery has its own suite; keep it out of these tests.
        "POLYGATE_NO_DISCOVERY" => Some("1".into()),
        "POLYGATE_DESKTOP" if desktop => Some("1".into()),
        "POLYGATE_TEST_MODE" if test_mode => Some("1".into()),
        _ => None,
    })
}

fn base_settings() -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 1, "fallback": true,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": 60, "autoProbe": false,
        "providers": [],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct",
                     "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture",
                   "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
    })
}

fn provider(id: &str, kind: &str, extra: Value) -> Value {
    let mut p = json!({
        "id": id, "name": id, "kind": kind, "enabled": true,
        "baseUrl": "https://api.example/v1", "apiKey": "sk-fixture",
        "models": [], "routeId": "",
    });
    if let (Some(obj), Some(extra)) = (p.as_object_mut(), extra.as_object()) {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    p
}

fn model(id: &str, provider_id: &str, state: &str, checked_at: i64) -> Value {
    json!({
        "id": id, "upstreamId": id.rsplit('/').next().unwrap_or(id),
        "providerId": provider_id, "name": id, "context": 128000,
        "output": 4096, "reasoning": false, "tools": true,
        "state": state, "latency": 100, "score": 80, "priority": 100,
        "failCount": 0, "cooldownUntil": 0, "checkedAt": checked_at,
        "error": "",
    })
}

/// Every loop parked for an hour; tests shorten the one they drive.
fn parked() -> BackgroundIntervals {
    let hour = Duration::from_secs(3600);
    BackgroundIntervals {
        discovery_check: hour,
        auto_check: hour,
        notifier_initial: hour,
        notifier: hour,
        exit_recheck_initial: hour,
        exit_recheck: hour,
        pool_standby: hour,
        pool_warm: hour,
        pool_recheck_check: hour,
        zai_tick: hour,
        qwen_refresh: hour,
        deepai_warm: hour,
        deepai_guard: hour,
        claim_poll: hour,
        surfshark_monitor: hour,
        warp_monitor: hour,
        engine_prune_delay: hour,
        backup_prune_delay: hour,
        reroll_pause: Duration::from_millis(10),
    }
}

const TICK: Duration = Duration::from_millis(10);

fn state_with(settings: Value, upstream: Arc<ChatUpstream>) -> AppState {
    state_in(&temp_dir("state"), settings, upstream, false, true)
}

fn state_in(
    dir: &Path,
    settings: Value,
    upstream: Arc<ChatUpstream>,
    desktop: bool,
    test_mode: bool,
) -> AppState {
    let dyn_upstream: Arc<dyn Upstream> = upstream;
    AppState::new(
        config(dir, desktop, test_mode),
        [7u8; 32],
        "test-admin-token-123".into(),
        settings,
    )
    .with_upstream(dyn_upstream)
}

async fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while !check() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// --- scripted chat upstream ---------------------------------------------------

#[derive(Clone)]
enum ChatMode {
    Ok,
    Status(u16, String, Option<String>),
    Fail,
}

struct ChatUpstream {
    mode: Arc<Mutex<ChatMode>>,
    calls: Arc<Mutex<Vec<(String, String, String)>>>, // provider, model, route
}

impl ChatUpstream {
    fn new(mode: ChatMode) -> Arc<Self> {
        Arc::new(ChatUpstream {
            mode: Arc::new(Mutex::new(mode)),
            calls: Arc::new(Mutex::new(Vec::new())),
        })
    }
    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
    fn routes_called(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, _, r)| r.clone())
            .collect()
    }
}

impl Upstream for ChatUpstream {
    fn chat<'a>(&'a self, req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>> {
        let mode = self.mode.lock().unwrap().clone();
        self.calls.lock().unwrap().push((
            req.provider["id"].as_str().unwrap_or("").to_string(),
            req.model["id"].as_str().unwrap_or("").to_string(),
            req.route["id"].as_str().unwrap_or("").to_string(),
        ));
        Box::pin(async move {
            match mode {
                ChatMode::Ok => Ok(ChatResponse {
                    account_id: None,
                    relay: Default::default(),
                    status: 200,
                    content_type: "text/event-stream".into(),
                    retry_after: None,
                    body: Box::pin(futures::stream::once(async {
                        Ok(Bytes::from(
                            "data: {\"id\":\"x\",\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
                        ))
                    })),
                }),
                ChatMode::Status(status, text, retry_after) => Ok(ChatResponse {
                    account_id: None,
                    relay: Default::default(),
                    status,
                    content_type: "application/json".into(),
                    retry_after,
                    body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(text)) })),
                }),
                ChatMode::Fail => Err(UpstreamError::Transport(
                    "chat mock: connection refused".into(),
                )),
            }
        })
    }
    fn catalog<'a>(
        &'a self,
        _req: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

// --- loopback HTTP mock --------------------------------------------------------

struct HttpMock {
    base: String,
    requests: Arc<Mutex<Vec<(String, String, String)>>>, // method, path, body
}

impl HttpMock {
    /// `routes`: (path substring, status, body), first match wins.
    fn start(routes: Vec<(&'static str, u16, String)>) -> HttpMock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let routes = routes.clone();
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let mut lines = head.lines();
                    let first = lines.next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let content_length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_length {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = String::from_utf8_lossy(
                        &buf[header_end..(header_end + content_length).min(buf.len())],
                    )
                    .into_owned();
                    seen.lock().unwrap().push((method, path.clone(), body));
                    let (status, payload) = routes
                        .iter()
                        .find(|(needle, _, _)| path.contains(needle))
                        .map(|(_, status, body)| (*status, body.clone()))
                        .unwrap_or((404, "{}".to_string()));
                    let reason = if status < 300 { "OK" } else { "Error" };
                    let response = format!(
                        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                });
            }
        });
        HttpMock {
            base: format!("http://{addr}"),
            requests,
        }
    }
    fn count(&self, needle: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, path, _)| path.contains(needle))
            .count()
    }
    fn bodies(&self, needle: &str) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, path, _)| path.contains(needle))
            .map(|(_, _, body)| body.clone())
            .collect()
    }
}

fn b64url(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

fn jwt(claims: Value) -> String {
    format!(
        "{}.{}.{}",
        b64url(br#"{"alg":"none"}"#),
        b64url(claims.to_string().as_bytes()),
        b64url(b"sig")
    )
}

fn notice_titles(state: &AppState) -> Vec<String> {
    state
        .notifications
        .lock()
        .unwrap()
        .iter()
        .filter_map(|n| n["title"].as_str().map(str::to_string))
        .collect()
}

// --- 1. model auto-checks ------------------------------------------------------

#[tokio::test]
async fn auto_check_fires_when_due_and_stays_off_without_gate() {
    // Gated off: no autoProbe, no autoCheckMinutes -> never probes.
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([provider("ac-off", "openai", json!({}))]);
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "ac-off/m1",
        "ac-off",
        "available",
        0,
    )]);
    let mut intervals = parked();
    intervals.auto_check = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(upstream.calls(), 0, "gate off: no auto-check probe");

    // Due: autoCheckMinutes set and the model was never checked.
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([provider(
        "ac-on",
        "openai",
        json!({ "autoCheckMinutes": 1 })
    )]);
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "ac-on/m1",
        "ac-on",
        "available",
        0,
    )]);
    let mut intervals = parked();
    intervals.auto_check = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("auto-check probe", || upstream.calls() >= 1).await;
    wait_until("model marked checked", || {
        state.models_snapshot()[0]["checkedAt"]
            .as_i64()
            .unwrap_or(0)
            > 0
    })
    .await;
    assert_eq!(state.models_snapshot()[0]["state"], "available");
}

#[tokio::test]
async fn auto_check_failure_does_not_crash_loop() {
    let upstream = ChatUpstream::new(ChatMode::Fail);
    let mut settings = base_settings();
    settings["providers"] = json!([provider(
        "ac-fail",
        "openai",
        json!({ "autoCheckMinutes": 1 })
    )]);
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "ac-fail/m1",
        "ac-fail",
        "available",
        0,
    )]);
    let mut intervals = parked();
    intervals.auto_check = TICK;
    // Notifier also fast: it must keep ticking after probe failures.
    intervals.notifier_initial = TICK;
    intervals.notifier = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("failing auto-check probe", || upstream.calls() >= 1).await;
    // Serving/state still readable; flip the route down and the
    // notifier (another loop) still fires.
    tokio::time::sleep(Duration::from_millis(100)).await;
    state.settings.lock().unwrap()["routes"][0]["cooldownUntil"] = json!(now_ms() + 3_600_000);
    wait_until("notifier fires after auto-check failure", || {
        notice_titles(&state)
            .iter()
            .any(|t| t == "No network route available")
    })
    .await;
}

// --- 2. health notifier / webhooks ---------------------------------------------

#[tokio::test]
async fn notifier_baseline_transitions_webhook_and_quiet_dedupe() {
    let hook = HttpMock::start(vec![("/hook", 200, "{}".into())]);
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([provider("nt-p", "openai", json!({}))]);
    settings["notify"] = json!({ "webhookUrl": format!("{}/hook", hook.base) });
    let state = state_with(settings, upstream).with_models(vec![model(
        "nt-p/m1",
        "nt-p",
        "available",
        now_ms(),
    )]);
    let mut intervals = parked();
    intervals.notifier_initial = TICK;
    intervals.notifier = TICK;
    state.start_background_with_intervals(intervals);
    // First tick only sets the baseline.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(notice_titles(&state).is_empty(), "baseline tick is silent");
    assert_eq!(hook.count("/hook"), 0);

    // Routes and models go down: error notices + webhook delivery
    // (error is above the default warning minimum level).
    state.settings.lock().unwrap()["routes"][0]["cooldownUntil"] = json!(now_ms() + 3_600_000);
    state.models.lock().unwrap()[0]["state"] = json!("unavailable");
    wait_until("routes-down notice", || {
        notice_titles(&state)
            .iter()
            .any(|t| t == "No network route available")
    })
    .await;
    wait_until("models-down notice", || {
        notice_titles(&state)
            .iter()
            .any(|t| t == "No model is ready")
    })
    .await;
    wait_until("webhook delivery", || hook.count("/hook") >= 2).await;
    assert!(
        hook.bodies("/hook")
            .iter()
            .any(|b| b.contains("No network route available")),
        "webhook payload carries the notice"
    );

    // Recover, then drop again inside the 10-minute quiet window:
    // the second routes-down notice is deduped by key.
    state.settings.lock().unwrap()["routes"][0]["cooldownUntil"] = json!(0);
    wait_until("routes recovered notice", || {
        notice_titles(&state)
            .iter()
            .any(|t| t == "Routes recovered")
    })
    .await;
    state.settings.lock().unwrap()["routes"][0]["cooldownUntil"] = json!(now_ms() + 3_600_000);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let downs = notice_titles(&state)
        .iter()
        .filter(|t| *t == "No network route available")
        .count();
    assert_eq!(downs, 1, "quiet-period dedupe by key");
}

// --- 3. exit recheck -------------------------------------------------------------

fn exit_settings(routes: Value) -> Value {
    let mut settings = base_settings();
    settings["providers"] = json!([provider("free-exit", "free", json!({}))]);
    settings["routes"] = routes;
    settings
}

#[tokio::test]
async fn exit_recheck_clears_exhausted_and_skips_refused_pool_group() {
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let until = now_ms() + 3_600_000;
    let route = |id: &str, kind: &str, status: &str| {
        json!({ "id": id, "name": id, "kind": kind, "url": "",
                "enabled": true, "models": [],
                "exhaustedUntil": until, "status": status })
    };
    let settings = exit_settings(json!([
        { "id": "direct", "name": "Direct", "kind": "direct", "url": "",
          "enabled": true, "models": [] },
        route("exit-ok", "proxy", "OpenCode Free allowance used up"),
        route("exit-refused", "proxy", "Refused by OpenCode Free; cause unconfirmed"),
        route("proxy-pool", "proxy", "OpenCode Free allowance used up"),
        route("surfshark", "proxy", "OpenCode Free allowance used up"),
    ]));
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "free-exit/deepseek-v4.1-flash",
        "free-exit",
        "available",
        now_ms(),
    )]);
    let mut intervals = parked();
    intervals.exit_recheck_initial = TICK;
    intervals.exit_recheck = Duration::from_secs(3600);
    state.start_background_with_intervals(intervals);
    wait_until("exhausted route cleared", || {
        state.settings_snapshot()["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "exit-ok")
            .map(|r| r["exhaustedUntil"].as_i64().unwrap_or(-1) == 0)
            .unwrap_or(false)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        upstream.routes_called(),
        ["exit-ok"],
        "only the exhausted non-refused, non-pool, non-group route is rechecked"
    );
    let routes = state.settings_snapshot()["routes"].clone();
    let refused = routes
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "exit-refused")
        .unwrap();
    assert_eq!(refused["exhaustedUntil"].as_i64().unwrap(), until);
}

#[tokio::test]
async fn exit_recheck_still_used_up_renews_mark_without_crashing() {
    let upstream = ChatUpstream::new(ChatMode::Status(
        429,
        "{\"error\":{\"message\":\"FreeUsageLimit reached\"}}".into(),
        Some("3600".into()),
    ));
    let until = now_ms() + 60_000;
    let settings = exit_settings(json!([
        { "id": "direct", "name": "Direct", "kind": "direct", "url": "",
          "enabled": true, "models": [] },
        { "id": "exit-used", "name": "exit-used", "kind": "proxy", "url": "",
          "enabled": true, "models": [], "exhaustedUntil": until,
          "status": "OpenCode Free allowance used up" },
    ]));
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "free-exit/deepseek-v4.1-flash",
        "free-exit",
        "available",
        now_ms(),
    )]);
    let mut intervals = parked();
    intervals.exit_recheck_initial = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("recheck canary sent", || upstream.calls() >= 1).await;
    wait_until("exhausted mark renewed from Retry-After", || {
        state.settings_snapshot()["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "exit-used")
            .map(|r| r["exhaustedUntil"].as_i64().unwrap_or(0) > until + 3_000_000)
            .unwrap_or(false)
    })
    .await;
}

// --- 4. proxy-pool maintenance ---------------------------------------------------

/// Pool engine state is process-global; serialize pool tests and
/// swap in an isolated pool, restoring the previous one after.
fn pool_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct PoolSwap {
    stored: Vec<StoredProxy>,
    health: std::collections::HashMap<String, backend_rs::engines::PoolHealth>,
    job: backend_rs::engines::PoolJob,
    api_scan: Value,
}

fn swap_pool(entry: StoredProxy) -> PoolSwap {
    let mut guard = engines().lock().unwrap();
    let swap = PoolSwap {
        stored: std::mem::replace(&mut guard.pool.stored, vec![entry]),
        health: std::mem::take(&mut guard.pool.health),
        job: guard.pool.job.clone(),
        api_scan: guard.pool.api_scan.clone(),
    };
    guard.pool.job = Default::default();
    guard.pool.api_scan = json!({ "running": false, "at": 0 });
    guard.pool.standby_busy = false;
    guard.pool.warming = false;
    guard.pool.stop_requested = false;
    swap
}

fn restore_pool(swap: PoolSwap) {
    let mut guard = engines().lock().unwrap();
    guard.pool.stored = swap.stored;
    guard.pool.health = swap.health;
    guard.pool.job = swap.job;
    guard.pool.api_scan = swap.api_scan;
    guard.pool.standby_busy = false;
    guard.pool.warming = false;
}

fn pool_entry(url: &str, proxy: &str, host: &str, port: u16) -> StoredProxy {
    StoredProxy {
        candidate: Candidate {
            url: url.into(),
            proxy: proxy.into(),
            proto: "http".into(),
            host: host.into(),
            port,
        },
        latency_ms: Some(10),
        exit_ip: Some(format!("198.51.100.{}", port % 250 + 1)),
        added_at: now_ms(),
    }
}

fn pool_settings(pool: Value, route_enabled: bool) -> Value {
    let mut settings = base_settings();
    settings["providers"] = json!([provider("free-pool", "free", json!({}))]);
    settings["routes"] = json!([
        { "id": "direct", "name": "Direct", "kind": "direct", "url": "",
          "enabled": true, "models": [] },
        { "id": "proxy-pool", "name": "Proxy pool", "kind": "proxy", "url": "",
          "enabled": route_enabled, "models": [] },
    ]);
    settings["pool"] = pool;
    settings
}

#[tokio::test]
async fn pool_standby_deep_tests_to_target_and_respects_route_gate() {
    let _serial = pool_lock().lock().await;
    let url = "http://pool-standby.example:18081";
    let swap = swap_pool(pool_entry(url, url, "pool-standby.example", 18081));
    {
        // API-fresh health: the deep test goes straight to the mock
        // free-model chat (no quick catalog dial).
        let mut guard = engines().lock().unwrap();
        let h = guard.pool.entry_health(url);
        h.api_ok = Some(true);
        h.api_latency = 10;
        h.api_at = now_ms();
    }
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let settings = pool_settings(
        json!({ "standby": true, "standbyTarget": 1, "apiCheck": false,
                "deepTest": true, "keepWarm": false }),
        false,
    );
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "free-pool/deepseek-v4.1-flash",
        "free-pool",
        "available",
        now_ms(),
    )]);
    let mut intervals = parked();
    intervals.pool_standby = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(upstream.calls(), 0, "pool route disabled: standby inert");

    state.settings.lock().unwrap()["routes"][1]["enabled"] = json!(true);
    wait_until("standby deep test marks proxy ready", || {
        engines()
            .lock()
            .unwrap()
            .pool
            .health
            .get(url)
            .map(|h| h.status == "ready" && h.deep && h.successes >= 1)
            .unwrap_or(false)
    })
    .await;
    assert!(upstream.calls() >= 1);
    restore_pool(swap);
}

#[tokio::test]
async fn pool_warm_keeps_usable_proxy_warm() {
    let _serial = pool_lock().lock().await;
    // The mock doubles as the HTTP proxy and the API origin.
    let mock = HttpMock::start(vec![("/models", 200, "{\"data\":[{\"id\":\"x\"}]}".into())]);
    let proxy = mock.base.clone();
    let url = "http://pool-warm.example:18082";
    let swap = swap_pool(pool_entry(url, &proxy, "pool-warm.example", 18082));
    {
        let mut guard = engines().lock().unwrap();
        let h = guard.pool.entry_health(url);
        h.status = "ready".into();
        h.deep = true;
        h.latency = 10;
        h.checked_at = now_ms();
    }
    std::env::set_var("POLYGATE_POOL_API_URL", format!("{}/models", mock.base));
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let settings = pool_settings(
        json!({ "standby": false, "keepWarm": true, "apiCheck": false,
                "deepTest": true }),
        true,
    );
    let state = state_with(settings, upstream);
    let mut intervals = parked();
    intervals.pool_warm = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("warm tick records a warm pass", || {
        engines()
            .lock()
            .unwrap()
            .pool
            .health
            .get(url)
            .map(|h| h.warm_at > 0 && h.warm_fails == 0)
            .unwrap_or(false)
    })
    .await;
    assert!(mock.count("/models") >= 1, "catalog read through the proxy");
    std::env::remove_var("POLYGATE_POOL_API_URL");
    restore_pool(swap);
}

#[tokio::test]
async fn pool_scheduled_recheck_runs_test_pool_when_due() {
    let _serial = pool_lock().lock().await;
    let mock = HttpMock::start(vec![("/models", 200, "{\"data\":[{\"id\":\"x\"}]}".into())]);
    let proxy = mock.base.clone();
    let url = "http://pool-recheck.example:18083";
    let swap = swap_pool(pool_entry(url, &proxy, "pool-recheck.example", 18083));
    {
        let mut guard = engines().lock().unwrap();
        let h = guard.pool.entry_health(url);
        h.api_ok = Some(true);
        h.api_latency = 10;
        h.api_at = now_ms();
        guard.pool.job.finished_at = now_ms();
    }
    std::env::set_var("POLYGATE_POOL_CATALOG_URL", format!("{}/models", mock.base));
    let upstream = ChatUpstream::new(ChatMode::Ok);
    // Not due yet: recheckMinutes large and the job just finished.
    let settings = pool_settings(
        json!({ "standby": false, "keepWarm": false, "apiCheck": false,
                "deepTest": true, "recheckMinutes": 600 }),
        true,
    );
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "free-pool/deepseek-v4.1-flash",
        "free-pool",
        "available",
        now_ms(),
    )]);
    let mut intervals = parked();
    intervals.pool_recheck_check = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(upstream.calls(), 0, "recheck not due: no test run");
    assert!(notice_titles(&state).is_empty());

    state.settings.lock().unwrap()["pool"]["recheckMinutes"] = json!(0);
    wait_until("scheduled re-test completes", || {
        let guard = engines().lock().unwrap();
        !guard.pool.job.running && guard.pool.job.phase == "done" && guard.pool.job.finished_at > 0
    })
    .await;
    wait_until("pool tested notice", || {
        notice_titles(&state)
            .iter()
            .any(|t| t == "Proxy pool tested")
    })
    .await;
    let health = engines().lock().unwrap().pool.health.get(url).cloned();
    assert_eq!(health.map(|h| h.status).as_deref(), Some("ready"));
    std::env::remove_var("POLYGATE_POOL_CATALOG_URL");
    restore_pool(swap);
}

// --- 5. Z.ai maintenance ---------------------------------------------------------

fn balance_body() -> String {
    json!({
        "code": 0,
        "data": { "plans": [{
            "user_plan_id": "p1", "name": "Plan", "status": "active",
            "starts_at": 0, "ends_at": 9999999999i64,
        }] }
    })
    .to_string()
}

#[tokio::test]
async fn zai_maintenance_refreshes_token_polls_balance_and_warns_expiry() {
    let new_exp = now_ms() / 1000 + 86_400;
    let new_token = jwt(json!({ "user_id": "zaiacct1", "exp": new_exp }));
    let mock = HttpMock::start(vec![
        (
            "/authenticate",
            200,
            json!({ "access_token": new_token, "refresh_token": "r2" }).to_string(),
        ),
        ("/zcode-plan/billing/balance", 200, balance_body()),
    ]);
    let old_token = jwt(json!({
        "user_id": "zaiacct1", "client_id": "client_x",
        "iss": format!("{}/user_management/client_x", mock.base),
        "exp": now_ms() / 1000 + 60,
    }));
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([provider(
        "zai",
        "zai",
        json!({ "enabled": false, "baseUrl": mock.base })
    )]);
    settings["zai"] = json!({ "accounts": [
        { "id": "zaiacct1", "enabled": true, "token": old_token,
          "refreshToken": "r1", "clientId": "client_x",
          "issuer": format!("{}/user_management/client_x", mock.base),
          "expiresAt": now_ms() + 60_000, "deviceMid": "" },
        { "id": "zaiacct2", "enabled": true,
          "token": jwt(json!({ "user_id": "zaiacct2", "exp": now_ms() / 1000 + 7200 })),
          "expiresAt": now_ms() + 7_200_000, "deviceMid": "" },
    ]});
    let state = state_with(settings, upstream);
    let mut intervals = parked();
    intervals.zai_tick = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(mock.count("/"), 0, "provider disabled: maintenance inert");

    state.settings.lock().unwrap()["providers"][0]["enabled"] = json!(true);
    wait_until("token refreshed via WorkOS grant", || {
        state.settings_snapshot()["zai"]["accounts"][0]["refreshToken"] == "r2"
    })
    .await;
    wait_until("balance polled", || {
        state.settings_snapshot()["zai"]["accounts"][0]["checkedAt"]
            .as_i64()
            .unwrap_or(0)
            > 0
    })
    .await;
    wait_until(
        "expiry warning for the account without a refresh token",
        || {
            notice_titles(&state)
                .iter()
                .any(|t| t == "Z.ai token expiring soon")
        },
    )
    .await;
    let account = state.settings_snapshot()["zai"]["accounts"][0].clone();
    assert!(
        account["token"]
            .as_str()
            .unwrap_or("")
            .starts_with("workos:"),
        "stored token is the refreshed grant"
    );
    assert!(account["expiresAt"].as_i64().unwrap_or(0) > now_ms() + 3_600_000);
    assert!(mock.count("/authenticate") >= 1);
    assert!(mock.count("/zcode-plan/billing/balance") >= 1);
    // Warned once per account, not every tick.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let warnings = notice_titles(&state)
        .iter()
        .filter(|t| *t == "Z.ai token expiring soon")
        .count();
    assert_eq!(warnings, 1);
}

#[tokio::test]
async fn zai_balance_failure_is_recorded_and_loop_continues() {
    let mock = HttpMock::start(vec![("/zcode-plan/billing/balance", 500, "{}".into())]);
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([
        provider("zai", "zai", json!({ "baseUrl": mock.base })),
        provider("ac-iso", "openai", json!({ "autoCheckMinutes": 1 })),
    ]);
    settings["zai"] = json!({ "accounts": [
        { "id": "zaiacct9", "enabled": true, "token": "workos:x",
          "expiresAt": 0, "deviceMid": "" },
    ]});
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "ac-iso/m1",
        "ac-iso",
        "available",
        0,
    )]);
    let mut intervals = parked();
    intervals.zai_tick = TICK;
    intervals.auto_check = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("balance failure recorded on the account", || {
        !state.settings_snapshot()["zai"]["accounts"][0]["quotaCheckError"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    })
    .await;
    wait_until("auto-check loop unaffected", || upstream.calls() >= 1).await;
}

// --- 6. DeepAI maintenance -------------------------------------------------------

#[tokio::test]
async fn deepai_warm_and_guard_probe_due_accounts() {
    let mock = HttpMock::start(vec![("/deepai_code/theos", 200, "{}".into())]);
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([provider(
        "deepai",
        "deepai",
        json!({ "baseUrl": mock.base })
    )]);
    settings["deepai"] = json!({ "accounts": [
        // Warm-due (never checked in), guard-fresh.
        { "id": "da-warm", "enabled": true, "status": "", "apiKey": "k1",
          "checkInAt": 0, "theos": { "checkedAt": now_ms() } },
        // Guard-stale (checked 7 h ago), warm not due (just checked in).
        { "id": "da-guard", "enabled": true, "status": "", "apiKey": "k2",
          "checkInAt": now_ms(),
          "theos": { "checkedAt": now_ms() - 7 * 3_600_000 } },
    ]});
    // DeepAI maintenance is skipped in test mode, so this state runs
    // with test_mode off (generated import sees an empty temp dir).
    let state = state_in(&temp_dir("deepai"), settings, upstream, false, false);
    let mut intervals = parked();
    intervals.deepai_warm = TICK;
    intervals.deepai_guard = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("warm + guard theos probes", || {
        mock.count("/deepai_code/theos") >= 2
    })
    .await;
    wait_until("both accounts rechecked", || {
        let accounts = state.settings_snapshot()["deepai"]["accounts"].clone();
        accounts[0]["checkInAt"].as_i64().unwrap_or(0) > 0
            && accounts[1]["theos"]["checkedAt"].as_i64().unwrap_or(0) > now_ms() - 60_000
    })
    .await;
}

#[tokio::test]
async fn deepai_maintenance_skipped_in_test_mode() {
    let mock = HttpMock::start(vec![("/deepai_code/theos", 200, "{}".into())]);
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["providers"] = json!([provider(
        "deepai",
        "deepai",
        json!({ "baseUrl": mock.base })
    )]);
    settings["deepai"] = json!({ "accounts": [
        { "id": "da-test", "enabled": true, "status": "", "apiKey": "k",
          "checkInAt": 0 },
    ]});
    let state = state_with(settings, upstream); // test_mode = true
    let mut intervals = parked();
    intervals.deepai_warm = TICK;
    intervals.deepai_guard = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(mock.count("/deepai_code/theos"), 0, "test mode gate");
}

// --- 7. claim scheduler ----------------------------------------------------------

#[tokio::test]
async fn claim_scheduler_runs_due_batch_once_and_respects_gate() {
    // Gate off: enabled=false never runs.
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["zai"] = json!({
        "accounts": [],
        "claimSchedule": { "enabled": false, "dailyTime": "00:00",
                           "utcOffsetHours": 0 },
    });
    let state = state_with(settings, upstream.clone());
    let mut intervals = parked();
    intervals.claim_poll = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        state.settings_snapshot()["zai"]["claimSchedule"]["lastRunDate"].is_null(),
        "disabled schedule never runs"
    );

    // Due: daily time already passed at UTC+0, no accounts -> the
    // batch completes empty and the day is marked run.
    let mut settings = base_settings();
    settings["zai"] = json!({
        "accounts": [],
        "claimSchedule": { "enabled": true, "dailyTime": "00:00",
                           "utcOffsetHours": 0, "mode": "direct" },
    });
    let state = state_with(settings, upstream);
    let mut intervals = parked();
    intervals.claim_poll = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("scheduled claim batch marked run", || {
        state.settings_snapshot()["zai"]["claimSchedule"]["lastRunAt"]
            .as_i64()
            .unwrap_or(0)
            > 0
    })
    .await;
    let schedule = state.settings_snapshot()["zai"]["claimSchedule"].clone();
    assert_eq!(schedule["dailyTime"], "00:00");
    assert!(
        !schedule["lastRunDate"].as_str().unwrap_or("").is_empty(),
        "lastRunDate persisted: {schedule}"
    );
    let last_run = schedule["lastRunAt"].as_i64().unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        state.settings_snapshot()["zai"]["claimSchedule"]["lastRunAt"]
            .as_i64()
            .unwrap(),
        last_run,
        "same day is not run twice"
    );
}

// --- 8. Surfshark auto-start / monitor -------------------------------------------

#[tokio::test]
async fn surfshark_autostart_gate_prunes_spent_and_failure_is_isolated() {
    // Not wanted (autoStart off, direct route): spent marks are
    // pruned and the idle Surfshark route is reconciled disabled,
    // but nothing connects.
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut settings = base_settings();
    settings["routes"] = json!([
        { "id": "direct", "name": "Direct", "kind": "direct", "url": "",
          "enabled": true, "models": [] },
        { "id": "surfshark", "name": "Surfshark", "kind": "proxy",
          "url": "surfshark://local", "enabled": true, "models": [] },
    ]);
    settings["surfshark"] = json!({
        "enabled": true, "autoStart": false,
        "spent": { "old-exit": 1, "fresh-exit": now_ms() + 3_600_000 },
    });
    let state = state_with(settings, upstream.clone());
    let mut intervals = parked();
    intervals.surfshark_monitor = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("expired spent mark pruned", || {
        state.settings_snapshot()["surfshark"]["spent"]
            .get("old-exit")
            .is_none()
    })
    .await;
    assert!(
        state.settings_snapshot()["surfshark"]["spent"]
            .get("fresh-exit")
            .is_some(),
        "unexpired spent mark kept"
    );
    wait_until("idle surfshark route reconciled disabled", || {
        state.settings_snapshot()["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "surfshark")
            .map(|r| r["enabled"] == false)
            .unwrap_or(false)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !notice_titles(&state)
            .iter()
            .any(|t| t == "Surfshark disconnected"),
        "monitor baseline does not notify"
    );

    // Wanted but unconfigured (no WireGuard keys): connect fails,
    // is logged, and other loops keep running.
    let mut settings = base_settings();
    settings["providers"] = json!([provider(
        "ac-ss",
        "openai",
        json!({ "autoCheckMinutes": 1 })
    )]);
    settings["surfshark"] = json!({ "enabled": true, "autoStart": true });
    let state = state_with(settings, upstream.clone()).with_models(vec![model(
        "ac-ss/m1",
        "ac-ss",
        "available",
        0,
    )]);
    let mut intervals = parked();
    intervals.surfshark_monitor = TICK;
    intervals.auto_check = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("auto-check runs despite surfshark start failure", || {
        upstream.calls() >= 1
    })
    .await;
}

// --- smaller boot items ------------------------------------------------------------

#[tokio::test]
async fn boot_releases_saved_cooldowns_when_cooldowns_off() {
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let mut cooling = model("cd/m1", "cd", "cooldown", now_ms());
    cooling["cooldownUntil"] = json!(now_ms() + 3_600_000);
    cooling["failCount"] = json!(3);
    let state = state_with(base_settings(), upstream.clone()).with_models(vec![cooling]);
    state.start_background_with_intervals(parked());
    let released = state.models_snapshot()[0].clone();
    assert_eq!(released["state"], "unchecked");
    assert_eq!(released["cooldownUntil"], 0);
    assert_eq!(released["failCount"], 0);

    // Cooldowns switched on: saved pauses survive boot.
    let mut settings = base_settings();
    settings["cooldowns"] = json!(true);
    let mut cooling = model("cd/m2", "cd", "cooldown", now_ms());
    cooling["cooldownUntil"] = json!(now_ms() + 3_600_000);
    let until = cooling["cooldownUntil"].clone();
    let state = state_with(settings, upstream).with_models(vec![cooling]);
    state.start_background_with_intervals(parked());
    assert_eq!(state.models_snapshot()[0]["state"], "cooldown");
    assert_eq!(state.models_snapshot()[0]["cooldownUntil"], until);
}

fn touch_old(path: &Path) {
    // Cross-platform mtime backdating (no Unix `touch` on Windows CI).
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap();
    file.set_modified(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000),
    )
    .unwrap();
}

#[tokio::test]
async fn desktop_prunes_old_engines_and_unreferenced_backups() {
    let dir = temp_dir("prune");
    let agent = dir.join("agent");
    for name in ["2.7.0", "2.3.0", ".download-abc", "keepme"] {
        std::fs::create_dir_all(agent.join("engine").join(name)).unwrap();
    }
    let referenced = "a".repeat(64);
    let orphan_old = "b".repeat(64);
    let orphan_recent = "c".repeat(64);
    std::fs::create_dir_all(agent.join("backups")).unwrap();
    std::fs::create_dir_all(agent.join("turns")).unwrap();
    std::fs::create_dir_all(agent.join("baselines")).unwrap();
    for blob in [&referenced, &orphan_old, &orphan_recent] {
        std::fs::write(agent.join("backups").join(blob), "x").unwrap();
    }
    touch_old(&agent.join("backups").join(&referenced));
    touch_old(&agent.join("backups").join(&orphan_old));
    std::fs::write(
        agent.join("turns").join("t1.json"),
        json!({ "files": [{ "hash": referenced }] }).to_string(),
    )
    .unwrap();
    std::fs::write(agent.join("baselines").join("base1.json"), "{}").unwrap();

    let upstream = ChatUpstream::new(ChatMode::Ok);
    let state = state_in(&dir, base_settings(), upstream, true, true);
    let mut intervals = parked();
    intervals.engine_prune_delay = TICK;
    intervals.backup_prune_delay = TICK;
    state.start_background_with_intervals(intervals);
    wait_until("old engine pruned", || {
        !agent.join("engine").join("2.3.0").exists()
    })
    .await;
    wait_until("old unreferenced backup pruned", || {
        !agent.join("backups").join(&orphan_old).exists()
    })
    .await;
    assert!(
        agent.join("engine").join("2.7.0").exists(),
        "current engine kept"
    );
    assert!(
        agent.join("engine").join("keepme").exists(),
        "non-version dir kept"
    );
    assert!(
        !agent.join("engine").join(".download-abc").exists(),
        "download leftover pruned"
    );
    assert!(
        agent.join("backups").join(&referenced).exists(),
        "referenced blob kept however old"
    );
    assert!(
        agent.join("backups").join(&orphan_recent).exists(),
        "recent blob kept (1 h grace)"
    );
    assert!(
        !agent.join("baselines").join("base1.json").exists(),
        "baselines dropped when agentBackups is off"
    );

    // Server mode: the desktop prunes do not run.
    let dir = temp_dir("prune-server");
    std::fs::create_dir_all(dir.join("agent/engine/2.2.0")).unwrap();
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let state = state_in(&dir, base_settings(), upstream, false, true);
    let mut intervals = parked();
    intervals.engine_prune_delay = TICK;
    intervals.backup_prune_delay = TICK;
    state.start_background_with_intervals(intervals);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        dir.join("agent/engine/2.2.0").exists(),
        "no engine prune outside desktop mode"
    );
}

#[tokio::test]
async fn generated_account_import_at_boot_and_test_mode_gate() {
    let account_id = "123e4567-e89b-12d3-a456-426614174000";
    let token = jwt(json!({
        "user_id": account_id, "sub": account_id,
        "exp": now_ms() / 1000 + 86_400,
    }));
    let mock = HttpMock::start(vec![("/zcode-plan/billing/balance", 200, balance_body())]);
    let seed = |dir: &Path| {
        let results = dir.join("zai-generator/results");
        std::fs::create_dir_all(&results).unwrap();
        std::fs::write(
            results.join("startplan.txt"),
            format!("gen@example.com password {token}\n"),
        )
        .unwrap();
    };
    let settings = || {
        let mut settings = base_settings();
        settings["providers"] = json!([provider("zai", "zai", json!({ "baseUrl": mock.base }))]);
        settings["zai"] = json!({ "accounts": [] });
        settings
    };

    // Test mode: the boot import is skipped entirely.
    let dir = temp_dir("gen-test");
    seed(&dir);
    let upstream = ChatUpstream::new(ChatMode::Ok);
    let state = state_in(&dir, settings(), upstream.clone(), false, true);
    state.start_background_with_intervals(parked());
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(mock.count("/zcode-plan"), 0, "test mode skips boot import");
    assert_eq!(
        state.settings_snapshot()["zai"]["accounts"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Normal boot: the saved result row is imported as an account.
    let dir = temp_dir("gen-boot");
    seed(&dir);
    let state = state_in(&dir, settings(), upstream, false, false);
    state.start_background_with_intervals(parked());
    wait_until("generated account imported at boot", || {
        state.settings_snapshot()["zai"]["accounts"]
            .as_array()
            .map(|a| a.iter().any(|a| a["id"] == account_id))
            .unwrap_or(false)
    })
    .await;
}
