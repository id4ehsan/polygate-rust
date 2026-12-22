//! Automatic catalog discovery (main.ts startup + periodic refresh):
//! a fresh install must populate models without a manual
//! `POST /admin/discover`, in server and desktop mode alike;
//! `POLYGATE_NO_DISCOVERY=1` skips the startup run; the periodic
//! timer re-reads `settings.refreshMinutes`; failures keep existing
//! models and never crash serving; runs never overlap. Offline:
//! the upstream is a scripted in-process mock, the timer-check
//! interval is injected in milliseconds, and the refresh period is
//! driven through fractional `refreshMinutes` (honored by the
//! original's JS arithmetic; the settings API validates 5..=1440).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::{
    BoxFuture, CatalogRequest, ChatRequest, ChatResponse, Upstream, UpstreamError,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

#[derive(Clone)]
enum CatalogMode {
    Catalog(Vec<Value>),
    Fail,
}

/// Scripted catalog upstream: counts calls, tracks peak concurrency,
/// can fail or change its catalog between runs.
struct CatalogUpstream {
    calls: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    mode: Arc<Mutex<CatalogMode>>,
    delay: Duration,
}

impl CatalogUpstream {
    fn new(mode: CatalogMode) -> Arc<Self> {
        Arc::new(CatalogUpstream {
            calls: Arc::new(AtomicUsize::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_concurrent: Arc::new(AtomicUsize::new(0)),
            mode: Arc::new(Mutex::new(mode)),
            delay: Duration::ZERO,
        })
    }
    fn with_delay(mut self: Arc<Self>, delay: Duration) -> Arc<Self> {
        Arc::get_mut(&mut self).unwrap().delay = delay;
        self
    }
    fn set_mode(&self, mode: CatalogMode) {
        *self.mode.lock().unwrap() = mode;
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Upstream for CatalogUpstream {
    fn chat<'a>(&'a self, _req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>> {
        Box::pin(async {
            Err(UpstreamError::Transport(
                "catalog mock: chat not used".into(),
            ))
        })
    }
    fn catalog<'a>(
        &'a self,
        _req: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>> {
        let calls = self.calls.clone();
        let in_flight = self.in_flight.clone();
        let max_concurrent = self.max_concurrent.clone();
        let mode = self.mode.clone();
        let delay = self.delay;
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_concurrent.fetch_max(now, Ordering::SeqCst);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            in_flight.fetch_sub(1, Ordering::SeqCst);
            match &*mode.lock().unwrap() {
                CatalogMode::Catalog(entries) => Ok(entries.clone()),
                CatalogMode::Fail => Err(UpstreamError::Transport(
                    "catalog mock: connection refused".into(),
                )),
            }
        })
    }
}

fn catalog(ids: &[&str]) -> CatalogMode {
    CatalogMode::Catalog(ids.iter().map(|id| json!({ "id": id })).collect())
}

fn test_settings(refresh_minutes: Value) -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 1, "fallback": true,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": refresh_minutes, "autoProbe": false,
        "providers": [
            { "id": "mine", "name": "Mine", "kind": "openai", "enabled": true,
              "baseUrl": "https://api.example/v1", "apiKey": "sk-fixture",
              "models": [], "routeId": "" },
        ],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct",
                     "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture",
                   "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
    })
}

/// Fresh-install state: no models, mock upstream, optional
/// `POLYGATE_NO_DISCOVERY=1` / `POLYGATE_DESKTOP=1` config.
fn test_state(
    upstream: &Arc<CatalogUpstream>,
    settings: Value,
    no_discovery: bool,
    desktop: bool,
) -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        "POLYGATE_NO_DISCOVERY" if no_discovery => Some("1".into()),
        "POLYGATE_DESKTOP" if desktop => Some("1".into()),
        _ => None,
    });
    assert_eq!(config.no_discovery, no_discovery);
    assert_eq!(config.desktop, desktop);
    let dyn_upstream: Arc<dyn Upstream> = upstream.clone();
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
        .with_upstream(dyn_upstream)
}

fn model_ids(state: &AppState) -> Vec<String> {
    state
        .models_snapshot()
        .iter()
        .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string))
        .collect()
}

async fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn call(
    app: axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:4317");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

const ADMIN_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];
const KEY: &[(&str, &str)] = &[("authorization", "Bearer pg_fixture")];
const TICK: Duration = Duration::from_millis(10);

async fn startup_populates_models(desktop: bool) {
    let upstream = CatalogUpstream::new(catalog(&["model-a", "model-b"]));
    let state = test_state(&upstream, test_settings(json!(60)), false, desktop);
    assert!(model_ids(&state).is_empty(), "fresh install: no models");
    state.start_background_with_discovery_check_interval(TICK);
    wait_until("startup discovery to populate models", || {
        model_ids(&state).len() == 2
    })
    .await;
    let mut ids = model_ids(&state);
    ids.sort();
    assert_eq!(ids, ["mine/model-a", "mine/model-b"]);
    // The user-visible symptom: /v1/models is no longer just "auto".
    let (status, body) = call(router(state.clone()), "GET", "/v1/models", KEY, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let listed: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(listed.contains(&"mine/model-a"), "{listed:?}");
    assert!(listed.contains(&"mine/model-b"), "{listed:?}");
    // One startup run only; the 60-minute refresh is not due.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(upstream.calls(), 1, "exactly one startup discovery");
}

#[tokio::test]
async fn startup_discovery_populates_models_server_mode() {
    startup_populates_models(false).await;
}

#[tokio::test]
async fn startup_discovery_populates_models_desktop_mode() {
    // Regression guard: desktop mode must not skip discovery (the
    // integration background work returns early there for HTTPS).
    startup_populates_models(true).await;
}

#[tokio::test]
async fn no_discovery_skips_startup_run() {
    let upstream = CatalogUpstream::new(catalog(&["model-a"]));
    let state = test_state(&upstream, test_settings(json!(60)), true, false);
    state.start_background_with_discovery_check_interval(TICK);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(upstream.calls(), 0, "no startup discovery");
    assert!(model_ids(&state).is_empty());
}

#[tokio::test]
async fn periodic_refresh_fires_and_rereads_refresh_minutes() {
    // no_discovery isolates the periodic timer (in the original,
    // POLYGATE_NO_DISCOVERY=1 skips only the startup run; the timer
    // is installed unconditionally). 0.002 min = 120 ms.
    let upstream = CatalogUpstream::new(catalog(&["model-a"]));
    let state = test_state(&upstream, test_settings(json!(0.002)), true, false);
    state.start_background_with_discovery_check_interval(TICK);
    wait_until("first periodic discovery", || {
        model_ids(&state) == ["mine/model-a"]
    })
    .await;
    // A later periodic run picks up catalog changes.
    upstream.set_mode(catalog(&["model-a", "model-c"]));
    wait_until("periodic refresh to add model-c", || {
        model_ids(&state).contains(&"mine/model-c".to_string())
    })
    .await;
    assert!(upstream.calls() >= 2, "periodic runs: {}", upstream.calls());
    // refreshMinutes is re-read every cycle: raising it to 60 stops
    // the rapid refresh without a restart.
    state.settings.lock().unwrap()["refreshMinutes"] = json!(60);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let settled = upstream.calls();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        upstream.calls(),
        settled,
        "no refresh after interval raised"
    );
}

#[tokio::test]
async fn discovery_failure_keeps_models_and_serving_continues() {
    let upstream = CatalogUpstream::new(CatalogMode::Fail);
    let state =
        test_state(&upstream, test_settings(json!(60)), false, false).with_models(vec![json!({
            "id": "mine/model-a", "upstreamId": "model-a", "providerId": "mine",
            "name": "Model A", "context": 128000, "output": 4096,
            "reasoning": false, "tools": true, "state": "available",
            "latency": 100, "score": 80, "priority": 100,
            "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
        })]);
    state.start_background_with_discovery_check_interval(TICK);
    wait_until("startup discovery attempt", || upstream.calls() >= 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Existing models kept, failure logged like the original.
    assert_eq!(model_ids(&state), ["mine/model-a"]);
    assert_eq!(state.models_snapshot()[0]["state"], "available");
    let events = state.events.lock().unwrap().clone();
    assert!(
        events.iter().any(|e| {
            e["level"] == "warn"
                && e["source"] == "models"
                && e["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Mine catalog could not be read")
        }),
        "warn event logged: {events:?}"
    );
    // Serving continues: manual discover surfaces the failure as a
    // 502 (existing shape) and still keeps the models...
    let app = router(state.clone());
    let (status, body) = call(app.clone(), "POST", "/admin/discover", ADMIN_JSON, "{}").await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(model_ids(&state), ["mine/model-a"]);
    // ...and recovers once the catalog is readable again.
    upstream.set_mode(catalog(&["model-a", "model-b"]));
    let (status, body) = call(app, "POST", "/admin/discover", ADMIN_JSON, "{}").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["count"],
        2,
        "{body}"
    );
    let mut ids = model_ids(&state);
    ids.sort();
    assert_eq!(ids, ["mine/model-a", "mine/model-b"]);
}

#[tokio::test]
async fn manual_discover_never_overlaps_background_run() {
    let upstream =
        CatalogUpstream::new(catalog(&["model-a"])).with_delay(Duration::from_millis(200));
    let state = test_state(&upstream, test_settings(json!(60)), false, false);
    state.start_background_with_discovery_check_interval(TICK);
    // Startup run is in flight; a manual discover must queue behind
    // it instead of running concurrently.
    wait_until("startup discovery in flight", || upstream.calls() >= 1).await;
    let (status, body) = call(
        router(state.clone()),
        "POST",
        "/admin/discover",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        upstream.max_concurrent.load(Ordering::SeqCst),
        1,
        "discovery runs never overlap"
    );
    assert_eq!(upstream.calls(), 2, "startup run + queued manual run");
    assert_eq!(model_ids(&state), ["mine/model-a"]);
}
