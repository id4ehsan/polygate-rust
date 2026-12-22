//! Dashboard payload-parity regression tests (2026-12-19 audit).
//!
//! Bob's Logs crash ("Cannot read properties of undefined (reading
//! 'length')") was `r.entries.length` in logs.tsx against the pre-fix
//! `/admin/events` shape. These tests pin the exact fields/types the
//! dashboard dereferences without guards (`.length`, `.map`,
//! `.toLocaleString()`, `[0]`) for every dashboard-consumed payload,
//! in fresh and seeded states.

use axum::body::Body;
use axum::http::Request;
use backend_rs::activity::LogRow;
use backend_rs::config::Config;
use backend_rs::engines::{engines, CheckRun};
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::MockUpstream;
use backend_rs::settings::initial_settings_with_key;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn seeded_settings() -> Value {
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    settings["providers"].as_array_mut().unwrap().push(json!({
        "id": "mine", "name": "Mine", "kind": "openai", "enabled": true,
        "baseUrl": "https://api.example/v1", "apiKey": "sk-x",
        "models": ["model-a"], "routeId": "", "selected": ["model-a"],
    }));
    settings["routes"] = json!([
        {"id": "direct", "name": "Direct connection", "kind": "direct", "url": "", "enabled": true, "models": []},
        {"id": "relay1", "name": "Vercel relay iad1 (x)", "kind": "relay", "url": "https://relay.example", "token": "t", "enabled": true, "models": [], "deployed": {"platform": "vercel", "name": "x", "region": "iad1"}},
    ]);
    settings["keys"] = json!([
        {"id": "k1", "name": "Local client", "value": "pg_fixture", "enabled": true, "limit": 0, "requests": 3, "used": 100, "budget": 1000, "lastUsed": now(), "models": ["mine/model-a"], "created": now()},
    ]);
    settings["chains"] = json!([{"id": "c1", "name": "my-chain", "enabled": true, "models": ["mine/model-a", "auto"], "created": now()}]);
    settings["mcp"] = json!({"enabled": true, "builtin": true, "builtinKeys": ["k1"], "servers": [
        {"id": "remote", "name": "remote", "enabled": true, "transport": "http", "url": "https://mcp.example/mcp", "headers": {}, "routeId": "direct", "timeoutSec": 60, "keys": [], "disabledTools": [], "created": now()},
    ]});
    settings["zai"] = json!({"active": "a@x.com", "poolMode": "pool", "strategy": "round_robin", "accounts": [
        {"id": "a@x.com", "email": "a@x.com", "name": "A", "token": "tok", "expiresAt": now() + 86_400_000, "enabled": true, "addedAt": now(), "checkedAt": now(), "plans": [{"name": "Pro", "status": "active", "endsAt": now() + 86_400_000}], "quotas": {"GLM-5.4": {"remaining": 10, "total": 100, "used": 90, "resetsAt": now() + 3_600_000}}, "exhausted": {}, "blocked": {}, "errorHistory": [], "hasPlan": true},
    ]});
    settings["deepai"] = json!({"accounts": [
        {"id": "d1", "name": "D One", "apiKey": "dk", "isPro": true, "enabled": true, "addedAt": now(), "status": "ok", "machineId": "mid", "source": "manual"},
    ]});
    settings["proxyLists"] = json!({"builtin": true, "sources": [
        {"id": "s1", "url": "https://example.com/list.txt", "proto": "socks5", "enabled": true, "label": "Mine", "lastAt": now(), "lastCount": 12},
    ]});
    settings["psiphon"] = json!({"enabled": true, "autoStart": false, "regions": ["US"], "mode": "spread", "pinned": "", "skip": true, "renew": true, "available": ["US", "DE"], "updatedAt": now()});
    settings["surfshark"] = json!({"enabled": true, "autoStart": false, "regions": ["de-fra"], "mode": "spread", "pinned": "", "skip": true, "renew": true, "publicKey": "pub", "servers": [], "updatedAt": now()});
    settings
}

fn app(desktop: bool) -> axum::Router {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        "POLYGATE_DESKTOP" if desktop => Some("1".into()),
        _ => None,
    });
    let models = vec![
        json!({"id": "mine/model-a", "upstreamId": "model-a", "providerId": "mine", "name": "Model A", "context": 128000, "output": 4096, "reasoning": true, "tools": true, "state": "available", "latency": 100, "score": 80, "priority": 100, "failCount": 0, "cooldownUntil": 0, "checkedAt": now(), "error": ""}),
    ];
    let state = AppState::new(
        config,
        [7u8; 32],
        "test-admin-token-123".into(),
        seeded_settings(),
    )
    .with_models(models)
    .with_upstream(Arc::new(MockUpstream::ok_chat("hi")));
    {
        let mut ev = state.events.lock().unwrap();
        ev.push(json!({"id": "u1", "time": now() - 2000, "level": "info", "source": "gateway", "message": "started", "detail": {"port": 4317}}));
        ev.push(json!({"id": "u2", "time": now() - 1000, "level": "error", "source": "requests", "message": "boom", "detail": null}));
        ev.push(json!({"id": "u3", "time": now(), "level": "info", "source": "gateway", "message": "ready"}));
        state.notifications.lock().unwrap().push(
            json!({"id": "n1", "title": "T", "message": "M", "type": "warning", "time": now(), "read": false}),
        );
        let mut act = state.activity.lock().unwrap();
        for (id, status, err) in [("r1", 200, ""), ("r2", 500, "boom")] {
            act.record(
                &LogRow {
                    id: id.into(),
                    time: now() - 60_000,
                    model: "mine/model-a".into(),
                    provider: "mine".into(),
                    protocol: "chat".into(),
                    route: "Direct connection".into(),
                    status,
                    ms: 120,
                    input: 10,
                    output: 20,
                    error: err.into(),
                    key_id: "k1".into(),
                    fault: status >= 500,
                    detail: Some(json!({"attempts": []}).to_string()),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        }
    }
    router(state)
}

async fn call(app: axum::Router, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:4317")
        .header(
            "authorization",
            concat!("Bearer ", "test-admin", "-token-123"),
        );
    if !body.is_empty() {
        req = req.header("content-type", "application/json");
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or(json!({"_raw": String::from_utf8_lossy(&bytes).into_owned()})),
    )
}

fn arr<'a>(v: &'a Value, path: &str) -> &'a Vec<Value> {
    v.pointer(path)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("{path} must be an array in {v}"))
}
fn num(v: &Value, path: &str) {
    assert!(
        v.pointer(path).map(Value::is_number).unwrap_or(false),
        "{path} must be a number in {v}"
    );
}
fn string(v: &Value, path: &str) {
    assert!(
        v.pointer(path).map(Value::is_string).unwrap_or(false),
        "{path} must be a string in {v}"
    );
}
fn boolean(v: &Value, path: &str) {
    assert!(
        v.pointer(path).map(Value::is_boolean).unwrap_or(false),
        "{path} must be a bool in {v}"
    );
}
fn object(v: &Value, path: &str) {
    assert!(
        v.pointer(path).map(Value::is_object).unwrap_or(false),
        "{path} must be an object in {v}"
    );
}

/// The Logs crash: logs.tsx dereferences `r.entries.length`,
/// `r.entries[0]?.id`, `counts[l].toLocaleString()`,
/// `s.count.toLocaleString()` and `data.total.toLocaleString()`.
#[tokio::test]
async fn events_payload_matches_logs_ui() {
    let app = app(false);
    let (status, v) = call(app.clone(), "GET", "/admin/events?limit=200", "").await;
    assert_eq!(status, 200, "{v}");
    let entries = arr(&v, "/entries");
    assert_eq!(entries.len(), 3);
    // Newest first, numeric ids (live-poll `after` cursor depends on it).
    assert_eq!(entries[0]["message"], "ready");
    for e in entries {
        num(e, "/id");
        num(e, "/time");
        string(e, "/level");
        string(e, "/source");
        string(e, "/message");
        assert!(
            e.get("detail").is_some(),
            "detail key present (null ok): {e}"
        );
    }
    assert!(entries[0]["id"].as_i64() > entries[2]["id"].as_i64());
    boolean(&v, "/more");
    num(&v, "/total");
    object(&v, "/levels");
    num(&v, "/levels/info");
    num(&v, "/levels/error");
    for s in arr(&v, "/sources") {
        string(s, "/source");
        num(s, "/count");
    }

    // Live poll: only entries newer than the cursor.
    let (status, v) = call(app.clone(), "GET", "/admin/events?after=1&limit=500", "").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(arr(&v, "/entries").len(), 2);
    assert_eq!(v["more"], false);

    // Scroll-back paging + facet filter.
    let (status, v) = call(app.clone(), "GET", "/admin/events?before=3&limit=1", "").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(arr(&v, "/entries").len(), 1);
    assert_eq!(v["more"], true);
    let (status, v) = call(app, "GET", "/admin/events?level=error", "").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(arr(&v, "/entries").len(), 1);
    assert_eq!(v["total"], 1);
    // Facet counts ignore the level filter (original queryEvents).
    num(&v, "/levels/info");
}

/// doctor.tsx: `kilo.modelsMissingFlag.length` / `.join(', ')` and
/// `kilo.gatewayProviders.join(', ')`. Was a number (count) in Rust.
#[tokio::test]
async fn client_sync_models_missing_flag_is_string_array() {
    let (status, v) = call(app(false), "GET", "/admin/zai/client-sync", "").await;
    assert_eq!(status, 200, "{v}");
    for m in arr(&v, "/modelsMissingFlag") {
        assert!(m.is_string(), "{m}");
    }
    for p in arr(&v, "/gatewayProviders") {
        assert!(p.is_string(), "{p}");
    }
    boolean(&v, "/found");
    boolean(&v, "/needsSync");
    num(&v, "/modelsTotal");
    num(&v, "/modelsFlagged");
    string(&v, "/path");
    string(&v, "/error");
}

/// /admin/state: App.tsx `data.ready.issues.length`,
/// `data.ready.checklist.length`; model-checks `data.checks?.[p.id]`
/// (was hardcoded `{}` — check progress never showed).
#[tokio::test]
async fn state_payload_and_check_runs() {
    engines().lock().unwrap().probe.runs.insert(
        "parity-check".into(),
        CheckRun {
            provider_id: "parity-check".into(),
            total: 4,
            done: 2,
            ok: 1,
            failed: 1,
            limited: 0,
            running: true,
            started_at: now(),
            finished_at: None,
            note: None,
        },
    );
    let (status, v) = call(app(false), "GET", "/admin/state", "").await;
    engines().lock().unwrap().probe.runs.remove("parity-check");
    assert_eq!(status, 200, "{v}");
    let run = &v["checks"]["parity-check"];
    num(run, "/total");
    num(run, "/done");
    num(run, "/ok");
    num(run, "/failed");
    boolean(run, "/running");

    arr(&v, "/ready/issues");
    arr(&v, "/ready/checklist");
    num(&v, "/ready/acknowledged");
    num(&v, "/ready/models");
    num(&v, "/ready/routes");
    arr(&v, "/backup");
    arr(&v, "/spread");
    arr(&v, "/logs");
    object(&v, "/routeInfo");
    object(&v, "/checks");
    object(&v, "/queue");
    num(&v, "/stats/total");
    num(&v, "/stats/latency");
    num(&v, "/stats/input");
    num(&v, "/stats/output");
    num(&v, "/notices");
    string(&v, "/version");
    string(&v, "/server/mode");
    for p in arr(&v, "/settings/providers") {
        arr(p, "/models");
        string(p, "/id");
        string(p, "/name");
        boolean(p, "/enabled");
    }
    for r in arr(&v, "/settings/routes") {
        arr(r, "/models");
        string(r, "/id");
    }
    for k in arr(&v, "/settings/keys") {
        string(k, "/value");
        string(k, "/id");
    }
    for c in arr(&v, "/settings/chains") {
        arr(c, "/models");
    }
    for m in arr(&v, "/models") {
        string(m, "/id");
        string(m, "/name");
        string(m, "/providerId");
        num(m, "/context");
        num(m, "/latency");
        num(m, "/cooldownUntil");
    }
    for l in arr(&v, "/logs") {
        string(l, "/model");
        string(l, "/route");
        string(l, "/protocol");
        string(l, "/error");
        num(l, "/status");
        num(l, "/ms");
    }
}

/// Every other dashboard-polled payload: the fields the frontend
/// dereferences unguarded must exist with the right type.
#[tokio::test]
async fn dashboard_payload_shapes() {
    let app = app(false);
    let get = |p: &'static str| {
        let app = app.clone();
        async move {
            let (status, v) = call(app, "GET", p, "").await;
            assert_eq!(status, 200, "GET {p}: {v}");
            v
        }
    };

    let v = get("/admin/metrics").await;
    for f in [
        "hourly",
        "byModel",
        "byRoute",
        "byStatus",
        "byProvider",
        "byLink",
        "byKey",
        "byAccount",
        "failures",
        "keys",
    ] {
        arr(&v, &format!("/{f}"));
    }
    for f in [
        "requests",
        "errors",
        "inputTokens",
        "outputTokens",
        "previousRequests",
        "rangeHours",
        "uptimeSeconds",
    ] {
        num(&v, &format!("/{f}"));
    }
    for h in arr(&v, "/hourly") {
        num(h, "/hour");
        num(h, "/requests");
        num(h, "/errors");
    }
    for f in arr(&v, "/failures") {
        num(f, "/count");
        string(f, "/message");
    }
    for k in arr(&v, "/keys") {
        num(k, "/requests");
        num(k, "/tokens");
        num(k, "/budget");
    }

    let v = get("/admin/usage?days=30").await;
    assert_eq!(arr(&v, "/daily").len(), 30);
    for d in arr(&v, "/daily") {
        num(d, "/day");
        num(d, "/requests");
    }
    for f in [
        "requests",
        "errors",
        "input",
        "output",
        "activeDays",
        "busiestDay",
        "busiestRequests",
    ] {
        num(&v, &format!("/totals/{f}"));
    }
    for group in ["models", "routes", "keys", "accounts"] {
        for row in arr(&v, &format!("/{group}")) {
            string(row, "/name");
            num(row, "/requests");
            arr(row, "/daily");
        }
    }

    let v = get("/admin/pool?tab=all&sort=best&page=1&pageSize=25").await;
    arr(&v, "/entries");
    for f in ["total", "page", "pages", "pageSize", "ready"] {
        num(&v, &format!("/{f}"));
    }
    for f in ["all", "ready", "api", "exhausted", "failed", "untested"] {
        num(&v, &format!("/counts/{f}"));
    }
    for job in ["job", "list"] {
        boolean(&v, &format!("/{job}/running"));
        num(&v, &format!("/{job}/total"));
        num(&v, &format!("/{job}/done"));
        num(&v, &format!("/{job}/finishedAt"));
        string(&v, &format!("/{job}/message"));
    }
    num(&v, "/list/passed");
    num(&v, "/api/gate");
    string(&v, "/api/url");
    boolean(&v, "/api/running");
    string(&v, "/route/previous");
    boolean(&v, "/route/attached");
    boolean(&v, "/route/active");
    object(&v, "/config");
    boolean(&v, "/config/deepTest");
    boolean(&v, "/config/keepWarm");
    for f in ["clean", "ready", "exhausted", "target", "warm"] {
        num(&v, &format!("/standby/{f}"));
    }
    boolean(&v, "/standby/enabled");
    boolean(&v, "/standby/testing");

    let v = get("/admin/deepai/routing").await;
    for p in arr(&v, "/proxies") {
        num(p, "/latencyMs");
        string(p, "/url");
        string(p, "/proto");
    }
    for f in [
        "sourcesTotal",
        "sourcesDone",
        "candidatesTotal",
        "tested",
        "clean",
        "cleanCount",
    ] {
        num(&v, &format!("/{f}"));
    }
    boolean(&v, "/running");
    string(&v, "/phase");
    string(&v, "/message");

    let v = get("/admin/zai/proxies").await;
    for f in [
        "verifiedCount",
        "usedCount",
        "badCount",
        "deadCount",
        "countryCount",
    ] {
        num(&v, &format!("/{f}"));
    }
    object(&v, "/config");
    object(&v, "/verifyJob");
    boolean(&v, "/verifyJob/running");

    let v = get("/admin/https").await;
    boolean(&v, "/job/running");
    arr(&v, "/job/steps");
    string(&v, "/job/url");
    for f in ["mode", "domain", "ip", "email"] {
        string(&v, &format!("/{f}"));
    }
    for f in ["port", "httpPort", "daysLeft", "expiresAt"] {
        num(&v, &format!("/{f}"));
    }

    let v = get("/admin/relays/report?days=7").await;
    for r in arr(&v, "/relays") {
        string(r, "/id");
        string(r, "/name");
        string(r, "/platform");
        string(r, "/advice");
        for f in [
            "ok",
            "refused",
            "usedUp",
            "redirected",
            "failed",
            "activeDays",
        ] {
            num(r, &format!("/{f}"));
        }
    }

    let v = get("/admin/zai").await;
    for a in arr(&v, "/accounts") {
        string(a, "/id");
        string(a, "/email");
        boolean(a, "/enabled");
        boolean(a, "/active");
        arr(a, "/plans");
        object(a, "/quotas");
        object(a, "/exhausted");
        object(a, "/blocked");
        arr(a, "/errorHistory");
        string(a, "/problem");
    }
    object(&v, "/pool");
    object(&v, "/settings");
    object(&v, "/pool/models");
    num(&v, "/pool/total");
    num(&v, "/pool/ready");

    let v = get("/admin/deepai").await;
    for a in arr(&v, "/accounts") {
        for f in [
            "id",
            "name",
            "keyHint",
            "group",
            "status",
            "machineId",
            "machineFp",
            "source",
        ] {
            string(a, &format!("/{f}"));
        }
        for f in ["addedAt", "lastUsed", "inFlight", "failures", "quotaUntil"] {
            num(a, &format!("/{f}"));
        }
        boolean(a, "/ready");
        boolean(a, "/enabled");
    }
    object(&v, "/pool");
    object(&v, "/settings");
    num(&v, "/pool/total");

    let v = get("/admin/zai/availability").await;
    object(&v, "/models");
    object(&v, "/counts");
    object(&v, "/breaker");
    for f in [
        "total",
        "ready",
        "cooling",
        "exhausted",
        "dead",
        "inFlightTotal",
    ] {
        num(&v, &format!("/{f}"));
    }
    let v = get("/admin/deepai/availability").await;
    for f in [
        "total",
        "enabled",
        "ready",
        "degraded",
        "blocked",
        "quotaExhausted",
        "totalTheos",
        "inFlightTotal",
    ] {
        num(&v, &format!("/{f}"));
    }

    let v = get("/admin/zai/doctor").await;
    for c in arr(&v, "/checks") {
        string(c, "/id");
        string(c, "/label");
        boolean(c, "/ok");
        string(c, "/detail");
    }
    boolean(&v, "/ok");
    string(&v, "/platform");
    let v = get("/admin/zai/doctor/repair").await;
    boolean(&v, "/running");
    string(&v, "/output");
    string(&v, "/error");

    let v = get("/admin/zai/captcha-cards").await;
    arr(&v, "/cards");
    num(&v, "/count");
    num(&v, "/counts/manual");
    num(&v, "/counts/autogen");

    let v = get("/admin/zai/claims/status").await;
    arr(&v, "/batch/results");
    boolean(&v, "/batch/running");
    for f in [
        "total",
        "done",
        "succeeded",
        "alreadyClaimed",
        "failed",
        "needsCaptcha",
    ] {
        num(&v, &format!("/batch/{f}"));
    }
    boolean(&v, "/schedule/enabled");
    string(&v, "/schedule/dailyTime");

    let v = get("/admin/zai/generator").await;
    arr(&v, "/workers");
    arr(&v, "/usableDomains");
    arr(&v, "/settings/options/ipSources");
    object(&v, "/settings/aiJudge");
    object(&v, "/autogen");
    arr(&v, "/autogen/events");
    object(&v, "/autogen/counts");
    let v = get("/admin/zai/autogen").await;
    object(&v, "/status");
    object(&v, "/savedConfig");
    arr(&v, "/status/events");
    arr(&v, "/savedConfig/ipSources");

    let v = get("/admin/zai/mail").await;
    arr(&v, "/domains");
    arr(&v, "/blockedDomains");
    arr(&v, "/usableDomains");
    boolean(&v, "/ready");
    string(&v, "/workerName");

    let v = get("/admin/mcp").await;
    arr(&v, "/builtinKeys");
    arr(&v, "/builtinTools");
    boolean(&v, "/enabled");
    boolean(&v, "/builtin");
    boolean(&v, "/canAddLocal");
    for s in arr(&v, "/servers") {
        string(s, "/id");
        string(s, "/name");
        boolean(s, "/enabled");
        arr(s, "/status/tools");
        string(s, "/status/state");
        num(s, "/status/calls");
        num(s, "/status/failures");
        num(s, "/status/avgMs");
    }

    let v = get("/admin/warp/status").await;
    arr(&v, "/tunnels");
    object(&v, "/config");
    object(&v, "/helper");
    boolean(&v, "/helper/installed");
    num(&v, "/progress/percent");
    string(&v, "/progress/message");
    string(&v, "/install/note");
    string(&v, "/state");

    let v = get("/admin/psiphon/status").await;
    arr(&v, "/config/regions");
    arr(&v, "/available");
    arr(&v, "/regions");
    boolean(&v, "/route/exists");
    boolean(&v, "/installed");
    string(&v, "/problem");
    for r in arr(&v, "/regions") {
        string(r, "/region");
        string(r, "/state");
        num(r, "/port");
    }

    let v = get("/admin/surfshark/status").await;
    arr(&v, "/config/regions");
    arr(&v, "/servers");
    arr(&v, "/regions");
    boolean(&v, "/keys/saved");
    boolean(&v, "/route/exists");
    for s in arr(&v, "/servers") {
        string(s, "/id");
        string(s, "/country");
        num(s, "/load");
    }

    let v = get("/admin/notifications").await;
    num(&v, "/unread");
    for n in arr(&v, "/items") {
        string(n, "/id");
        string(n, "/title");
        num(n, "/time");
        boolean(n, "/read");
    }

    let v = get("/admin/updates").await;
    string(&v, "/currentVersion");
    boolean(&v, "/available");
    boolean(&v, "/canInstall");

    let v = get("/admin/proxies/sources").await;
    boolean(&v, "/builtin");
    num(&v, "/builtinCount");
    for s in arr(&v, "/sources") {
        string(s, "/id");
        string(s, "/url");
        boolean(s, "/enabled");
    }

    let v = get("/admin/request?id=r1").await;
    object(&v, "/detail");
    arr(&v, "/detail/attempts");
    string(&v, "/model");

    // POST results the dashboard dereferences.
    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/route-preview",
        r#"{"model":"auto","tools":true,"tokens":1000}"#,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    num(&v, "/needs/tokens");
    boolean(&v, "/needs/tools");
    arr(&v, "/notes");
    for s in arr(&v, "/steps") {
        string(s, "/model");
        string(s, "/status");
        string(s, "/reason");
    }
    string(&v, "/summary");
    boolean(&v, "/sent");

    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/mcp/import",
        r#"{"config":"{\"mcpServers\":{\"a\":{\"url\":\"https://a.example/mcp\"},\"b\":{}}}"}"#,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    arr(&v, "/added");
    for s in arr(&v, "/skipped") {
        string(s, "/name");
        string(s, "/reason");
    }

    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/backup/export",
        r#"{"passphrase":"backup-passphrase"}"#,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    string(&v, "/filename");
    string(&v, "/content");
    num(&v, "/providers");
    num(&v, "/routes");
    num(&v, "/keys");

    let (status, v) = call(app.clone(), "POST", "/admin/keys", r#"{"name":"Second"}"#).await;
    assert_eq!(status, 200, "{v}");
    string(&v, "/key/value");
    string(&v, "/key/id");
    boolean(&v, "/key/enabled");

    let (status, v) = call(
        app,
        "POST",
        "/admin/chains/save",
        r#"{"name":"c2","models":["auto"],"enabled":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    arr(&v, "/chain/models");
    string(&v, "/chain/id");
}

/// Agent MCP catalog is the one agent payload served in desktop mode
/// (engine/sessions/models are the known 501 native-core gap).
#[tokio::test]
async fn agent_mcp_catalog_shape() {
    let (status, v) = call(app(true), "GET", "/admin/agent/mcp", "").await;
    assert_eq!(status, 200, "{v}");
    boolean(&v, "/enabled");
    arr(&v, "/selected");
    for s in arr(&v, "/servers") {
        string(s, "/id");
        string(s, "/name");
        boolean(s, "/available");
        for t in arr(s, "/tools") {
            string(t, "/name");
            boolean(t, "/selected");
        }
    }
}
