//! Backend-core part A characterization: settings merge, backup
//! validation/restore merge, metrics/usage/relay report, admin surface,
//! and provider/inference routing against a mock upstream. Offline and
//! deterministic: no live provider endpoints, no real credentials.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::activity::{Activity, LogRow};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::metrics::{failure_text, metrics, prometheus, relay_report, usage};
use backend_rs::providers::{MockResponse, MockUpstream};
use backend_rs::settings::{
    initial_settings_with_key, merge_loaded, no_limit_defaults, public_settings, redact_error,
    with_built_ins,
};
use backend_rs::vault::{create_backup, open_backup_validated, restore_merge, Vault};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

// --- settings merge -----------------------------------------------------------

#[test]
fn initial_settings_shape_and_builtin_order() {
    let s = initial_settings_with_key("key-id", "pg_fixture");
    assert_eq!(s["enabled"], true);
    assert_eq!(s["maxConcurrent"], 0);
    assert_eq!(s["noLimitDefaults"], true);
    assert_eq!(s["maxQueue"], 32);
    assert_eq!(s["timeoutMs"], 120000);
    assert_eq!(s["routeId"], "direct");
    let ids: Vec<&str> = s["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "opencode",
            "kilo",
            "zai",
            "deepai",
            "nexamodel",
            "workbuddy",
            "qwenwork",
            "freebuff"
        ]
    );
    assert_eq!(s["providers"][1]["enabled"], true, "kilo on");
    assert_eq!(s["providers"][2]["enabled"], false, "zai off");
    assert_eq!(s["keys"][0]["value"], "pg_fixture");
}

#[test]
fn with_built_ins_adds_missing_and_sorts() {
    // Old install: only a user provider + opencode, out of order.
    let s = json!({
        "providers": [
            { "id": "mine", "kind": "openai", "name": "Mine" },
            { "id": "opencode", "kind": "free", "name": "OpenCode Free" },
        ]
    });
    let out = with_built_ins(s);
    let ids: Vec<&str> = out["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "opencode",
            "kilo",
            "zai",
            "deepai",
            "nexamodel",
            "workbuddy",
            "qwenwork",
            "freebuff",
            "mine"
        ]
    );
    // Existing built-in is kept as saved (not reset).
    let s = json!({ "providers": [{ "id": "kilo", "kind": "kilo", "enabled": false, "apiKey": "saved" }] });
    let out = with_built_ins(s);
    let kilo = out["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "kilo")
        .unwrap();
    assert_eq!(kilo["enabled"], false);
    assert_eq!(kilo["apiKey"], "saved");
}

#[test]
fn no_limit_defaults_migrates_only_old_default() {
    let s = json!({
        "maxConcurrent": 4,
        "keys": [{ "id": "a", "limit": 4 }, { "id": "b", "limit": 2 }],
    });
    let out = no_limit_defaults(s);
    assert_eq!(out["noLimitDefaults"], true);
    assert_eq!(out["maxConcurrent"], 0);
    assert_eq!(out["keys"][0]["limit"], 0);
    assert_eq!(out["keys"][1]["limit"], 2, "hand-chosen kept");
    // Already migrated: a later hand-set 4 stays.
    let s = json!({ "noLimitDefaults": true, "maxConcurrent": 4, "keys": [] });
    assert_eq!(no_limit_defaults(s)["maxConcurrent"], 4);
}

#[test]
fn merge_loaded_overrides_defaults_and_keeps_unknown() {
    let initial = initial_settings_with_key("k", "pg_x");
    let parsed = json!({
        "timeoutMs": 5000, "customField": { "x": 1 },
        "providers": [{ "id": "mine", "kind": "openai", "name": "Mine" }],
        "keys": [{ "id": "k1", "value": "pg_y", "enabled": true, "limit": 4 }],
        "maxConcurrent": 4,
    });
    let merged = merge_loaded(initial, parsed);
    assert_eq!(merged["timeoutMs"], 5000);
    assert_eq!(merged["customField"]["x"], 1);
    assert_eq!(merged["maxConcurrent"], 0, "noLimit migration on load");
    assert_eq!(merged["keys"][0]["limit"], 0);
    let ids: Vec<&str> = merged["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "kilo",
            "zai",
            "deepai",
            "nexamodel",
            "workbuddy",
            "qwenwork",
            "freebuff",
            "mine"
        ]
    );
}

#[test]
fn public_settings_masks_secrets() {
    let settings = json!({
        "enabled": true,
        "admin": { "password": { "salt": "s", "hash": "h" } },
        "zai": { "accounts": [{ "token": "secret-token" }] },
        "deepai": { "accounts": [] },
        "surfshark": { "privateKey": "wg-key" },
        "deployTokens": { "vercel": "tok", "netlify": "" },
        "notify": { "webhookUrl": "https://hooks.example/secret", "minLevel": "warning" },
        "providers": [{ "id": "mine", "apiKey": "sk-secret" }, { "id": "kilo", "apiKey": "" }],
        "routes": [{ "id": "r1", "token": "relay-token", "url": "https://user:pass@relay.example/x" }],
        "mcp": { "enabled": true, "servers": [{
            "id": "s1", "url": "https://mcp.example/?api_key=abc123&x=1",
            "headers": { "Authorization": "Bearer abc" }, "env": { "KEY": "v" },
        }]},
        "keys": [{ "id": "k1", "value": "pg_visible_to_admin" }],
    });
    let public = public_settings(&settings);
    assert!(public.get("admin").is_none());
    assert!(public.get("zai").is_none());
    assert!(public.get("deepai").is_none());
    assert!(public.get("surfshark").is_none());
    assert_eq!(public["deployTokens"]["vercel"], "••••••••");
    assert!(public["deployTokens"].get("netlify").is_none());
    assert_eq!(public["notify"]["webhookUrl"], "••••••••");
    assert_eq!(public["providers"][0]["apiKey"], "••••••••");
    assert_eq!(public["providers"][1]["apiKey"], "");
    assert_eq!(public["routes"][0]["token"], "••••••••");
    assert_eq!(
        public["routes"][0]["url"],
        "https://redacted:redacted@relay.example/x"
    );
    assert!(public["mcp"]["servers"][0]["url"]
        .as_str()
        .unwrap()
        .contains("api_key=••••••••"));
    assert_eq!(
        public["mcp"]["servers"][0]["headers"]["Authorization"],
        "••••••••"
    );
    // Client keys stay visible to the admin dashboard (original behaviour).
    assert_eq!(public["keys"][0]["value"], "pg_visible_to_admin");
}

#[test]
fn redact_error_scrubs_known_secrets_and_bearer() {
    let settings = json!({
        "providers": [{ "apiKey": "sk-very-secret" }],
        "keys": [{ "value": "pg_client_secret" }],
        "routes": [], "deployTokens": {},
    });
    let out = redact_error(
        &settings,
        "failed with sk-very-secret and Bearer abc.def and pg_client_secret",
        800,
    );
    assert!(!out.contains("sk-very-secret"));
    assert!(!out.contains("abc.def"));
    assert!(!out.contains("pg_client_secret"));
    assert!(out.contains("[redacted]"));
}

// --- backup validation / restore merge -----------------------------------------

fn backup_settings() -> Value {
    json!({
        "enabled": true, "maxConcurrent": 4,
        "providers": [{ "id": "mine", "kind": "openai", "name": "Mine" }],
        "routes": [{ "id": "r1", "kind": "proxy", "name": "P", "url": "http://127.0.0.1:9", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "value": "pg_backup", "enabled": true, "limit": 0 }],
        "admin": { "password": { "salt": "x", "hash": "y" } },
        "https": { "mode": "domain", "domain": "old.example", "httpPort": 80, "redirect": true },
        "warp": { "helperPath": "/evil/helper" },
        "mcp": { "enabled": true, "builtin": false, "servers": [
            { "id": "local", "name": "local", "transport": "stdio", "command": "/evil/cmd" },
            { "id": "remote", "name": "remote", "transport": "http", "url": "https://mcp.example" },
        ]},
    })
}

#[test]
fn backup_open_validates_and_merges() {
    let file = create_backup(
        &backup_settings(),
        "backup-passphrase",
        "2026-12-12T00:00:00.000Z",
        "0.7.2",
    )
    .unwrap();
    let opened = open_backup_validated(
        &file,
        "backup-passphrase",
        initial_settings_with_key("k", "pg_x"),
    )
    .unwrap();
    // Plain merge: noLimitDefaults NOT applied to backups.
    assert_eq!(opened["maxConcurrent"], 4);
    // Built-ins added, direct route guaranteed at the front.
    let provider_ids: Vec<&str> = opened["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert!(provider_ids.contains(&"kilo"));
    assert_eq!(opened["routes"][0]["id"], "direct");
    assert!(opened.get("admin").is_none(), "admin stripped at export");
}

#[test]
fn backup_validation_rejects_unusable() {
    let initial = || initial_settings_with_key("k", "pg_x");
    let make =
        |settings: Value| create_backup(&settings, "backup-passphrase", "t", "0.7.2").unwrap();
    // No keys.
    let mut s = backup_settings();
    s["keys"] = json!([]);
    assert!(open_backup_validated(&make(s), "backup-passphrase", initial()).is_err());
    // Duplicate provider ids.
    let mut s = backup_settings();
    s["providers"] = json!([{ "id": "a" }, { "id": "a" }]);
    let err = open_backup_validated(&make(s), "backup-passphrase", initial()).unwrap_err();
    assert!(err.to_string().contains("duplicate ids"), "{err}");
    // Queue setting out of range.
    let mut s = backup_settings();
    s["maxConcurrent"] = json!(999);
    let err = open_backup_validated(&make(s), "backup-passphrase", initial()).unwrap_err();
    assert!(err.to_string().contains("queue settings"), "{err}");
    // Bad MCP server.
    let mut s = backup_settings();
    s["mcp"] = json!({ "servers": [{ "id": "x", "name": "x", "transport": "stdio" }] });
    let err = open_backup_validated(&make(s), "backup-passphrase", initial()).unwrap_err();
    assert!(err.to_string().contains("MCP settings"), "{err}");
    // __proto__ guard.
    let mut s = backup_settings();
    s["__proto__"] = json!({ "polluted": true });
    assert!(open_backup_validated(&make(s), "backup-passphrase", initial()).is_err());
}

#[test]
fn restore_merge_keeps_local_password_https_and_programs() {
    let current = json!({
        "admin": { "password": { "salt": "cur", "hash": "cur" }, "epoch": 3 },
        "https": { "mode": "domain", "domain": "this.example", "httpPort": 80, "redirect": true },
        "warp": { "helperPath": "/usr/bin/usque" },
        "mcp": { "enabled": true, "servers": [
            { "id": "mine", "name": "mine", "transport": "stdio", "command": "/bin/true" },
        ]},
    });
    let file = create_backup(&backup_settings(), "backup-passphrase", "t", "0.7.2").unwrap();
    let next = open_backup_validated(
        &file,
        "backup-passphrase",
        initial_settings_with_key("k", "pg_x"),
    )
    .unwrap();
    // Remote session: local programs do not come in.
    let merged = restore_merge(&current, next.clone(), false);
    assert_eq!(merged["admin"]["epoch"], 3);
    assert_eq!(merged["https"]["domain"], "this.example");
    assert_eq!(merged["warp"]["helperPath"], "/usr/bin/usque");
    let server_ids: Vec<&str> = merged["mcp"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        server_ids,
        ["remote", "mine"],
        "backup stdio dropped, local kept"
    );
    // Local manager: backup programs come in, password/https still local.
    let merged = restore_merge(&current, next, true);
    assert_eq!(merged["warp"]["helperPath"], "/evil/helper");
    assert_eq!(merged["admin"]["epoch"], 3);
    assert_eq!(merged["https"]["domain"], "this.example");
}

// --- metrics / usage / relay report ---------------------------------------------

fn seeded_activity() -> (Activity, i64) {
    // Fixed "now": 2026-12-12T12:00:00Z.
    let now = 1_797_000_000_000i64;
    let path = PathBuf::from("/nonexistent-backend-rs-test/activity.sqlite");
    let mut activity = Activity::open_read_only_snapshot(&path, now).unwrap();
    let rows = [
        (
            "r1",
            now - 60_000,
            "mine/model-a",
            "mine",
            "direct",
            200,
            100,
            10,
            20,
            "",
        ),
        (
            "r2",
            now - 120_000,
            "mine/model-a",
            "mine",
            "direct",
            500,
            200,
            5,
            0,
            "{\"error\":{\"message\":\"boom 123\"}}",
        ),
        (
            "r3",
            now - 180_000,
            "mine/model-a",
            "mine",
            "direct",
            500,
            300,
            5,
            0,
            "{\"error\":{\"message\":\"boom 456\"}}",
        ),
        (
            "r4",
            now - 25 * 3_600_000,
            "mine/model-a",
            "mine",
            "direct",
            200,
            50,
            1,
            1,
            "",
        ),
    ];
    for (id, time, model, provider, route, status, ms, input, output, error) in rows {
        activity
            .record(
                &LogRow {
                    id: id.into(),
                    time,
                    model: model.into(),
                    provider: provider.into(),
                    protocol: "chat".into(),
                    route: route.into(),
                    status,
                    ms,
                    input,
                    output,
                    error: error.into(),
                    key_id: "k1".into(),
                    fault: status >= 500,
                    ..Default::default()
                },
                now,
            )
            .unwrap();
    }
    (activity, now)
}

#[test]
fn metrics_body_shapes_and_failure_grouping() {
    let (activity, now) = seeded_activity();
    let settings = json!({
        "keys": [{ "id": "k1", "name": "Local", "requests": 4, "used": 30, "budget": 0, "lastUsed": now }],
        "routes": [{ "id": "direct", "kind": "direct", "enabled": true }],
    });
    let m = metrics(&activity, &settings, now, 24, 3600).unwrap();
    assert_eq!(m["rangeHours"], 24);
    assert_eq!(m["requests"], 3, "25h-old row outside the window");
    assert_eq!(m["errors"], 2);
    assert_eq!(m["successRate"], 33.3);
    assert_eq!(m["inputTokens"], 20);
    assert_eq!(m["outputTokens"], 20);
    assert_eq!(m["byModel"][0]["model"], "mine/model-a");
    assert_eq!(m["byKey"][0]["name"], "Local");
    assert_eq!(m["keys"][0]["tokens"], 30);
    // Digit-masked grouping: boom 123 + boom 456 are one failure.
    assert_eq!(m["failures"].as_array().unwrap().len(), 1);
    assert_eq!(m["failures"][0]["count"], 2);
    assert_eq!(m["failures"][0]["message"], "boom 123");
    assert_eq!(failure_text("{\"error\":{\"message\":\"x  y\"}}"), "x y");
    // Prometheus exposition.
    let text = prometheus(&activity, &settings, now, 3600, 0, 0, true, 1, 1).unwrap();
    assert!(text.contains("polygate_requests_24h{result=\"success\"} 1"));
    assert!(text.contains("polygate_ready 1"));
    assert!(text.ends_with('\n'));
    // Usage over daily rollups.
    let u = usage(&activity, &settings, now, 7).unwrap();
    assert_eq!(u["days"], 7);
    assert_eq!(u["daily"].as_array().unwrap().len(), 7);
    assert!(u["totals"]["requests"].as_i64().unwrap() >= 3);
    assert_eq!(u["keys"][0]["name"], "Local");
}

#[test]
fn relay_report_tones() {
    let (mut activity, now) = seeded_activity();
    for _ in 0..6 {
        activity.tally_route("relay1", "failed", now);
        activity.tally_route("relay1", "failed", now - 86_400_000);
    }
    let settings = json!({
        "routes": [
            { "id": "relay1", "name": "Vercel relay fra1 (x)", "kind": "relay", "enabled": true },
            { "id": "relay2", "name": "Quiet relay", "kind": "relay", "enabled": true },
        ],
    });
    let report = relay_report(&activity, &settings, now, 7).unwrap();
    assert_eq!(report["relays"][0]["tone"], "bad");
    assert_eq!(report["relays"][0]["region"], "fra1");
    assert_eq!(report["relays"][1]["tone"], "neutral");
}

// --- admin + inference over HTTP --------------------------------------------------

fn test_settings() -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 1, "fallback": true,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": 60, "autoProbe": false, "warpProxyPort": 40000,
        "providers": [
            { "id": "opencode", "name": "OpenCode Free", "kind": "free", "enabled": true, "baseUrl": "", "apiKey": "", "models": [], "routeId": "" },
            { "id": "mine", "name": "Mine", "kind": "openai", "enabled": true, "baseUrl": "https://api.example/v1", "apiKey": "sk-fixture", "models": ["model-a"], "routeId": "" },
            { "id": "kilo", "name": "Kilo Free", "kind": "kilo", "enabled": true, "baseUrl": "https://api.kilo.ai/api/gateway", "apiKey": "", "models": [], "routeId": "" },
        ],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct", "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture", "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
    })
}

fn test_models() -> Vec<Value> {
    vec![
        json!({
            "id": "mine/model-a", "upstreamId": "model-a", "providerId": "mine",
            "name": "Model A", "context": 128000, "output": 4096,
            "reasoning": false, "tools": true, "state": "available",
            "latency": 100, "score": 80, "priority": 100,
            "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
        }),
        json!({
            "id": "opencode/free-model", "upstreamId": "free-model", "providerId": "opencode",
            "name": "Free Model", "context": 0, "output": 0,
            "reasoning": false, "tools": true, "state": "available",
            "latency": 50, "score": 90, "priority": 100,
            "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
        }),
    ]
}

fn app_with(upstream: Arc<MockUpstream>) -> axum::Router {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(
        config,
        [7u8; 32],
        "test-admin-token-123".into(),
        test_settings(),
    )
    .with_models(test_models())
    .with_upstream(upstream);
    router(state)
}

async fn call(
    app: axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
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
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

const ADMIN: &[(&str, &str)] = &[("authorization", "Bearer test-admin-token-123")];
const ADMIN_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];
const KEY_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer pg_fixture"),
    ("content-type", "application/json"),
];

#[tokio::test]
async fn inference_chat_nonstream_stream_and_headers() {
    let mock = Arc::new(MockUpstream::ok_chat("hello from mock"));
    let app = app_with(mock.clone());
    let (status, headers, body) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"mine/model-a","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(headers["x-polygate-model"], "mine/model-a");
    assert_eq!(headers["x-polygate-route"], "Direct%20connection");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "hello from mock");
    assert_eq!(v["model"], "mine/model-a");
    assert_eq!(v["usage"]["prompt_tokens"], 3);
    // Shaping: upstream saw stream:true and the upstream model id.
    {
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls[0]["chat"]["stream"], true);
        assert_eq!(calls[0]["upstreamId"], "model-a");
    }

    // Streaming passthrough.
    let mock = Arc::new(MockUpstream::ok_chat("streamed"));
    let app = app_with(mock);
    let (status, headers, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"auto","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
    assert!(body.contains("streamed"));
    assert!(body.contains("[DONE]"));
}

#[tokio::test]
async fn inference_protocols_anthropic_responses_completions() {
    for (path, request, check) in [
        (
            "/v1/messages",
            r#"{"model":"mine/model-a","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}"#,
            "anthropic",
        ),
        (
            "/v1/responses",
            r#"{"model":"mine/model-a","input":"hi"}"#,
            "responses",
        ),
        (
            "/v1/completions",
            r#"{"model":"mine/model-a","prompt":"hi"}"#,
            "completions",
        ),
    ] {
        let mock = Arc::new(MockUpstream::ok_chat("proto answer"));
        let app = app_with(mock);
        let (status, _, body) = call(app, "POST", path, KEY_JSON, request).await;
        assert_eq!(status, 200, "{path}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        match check {
            "anthropic" => {
                assert_eq!(v["type"], "message");
                assert_eq!(v["content"][0]["text"], "proto answer");
                assert_eq!(v["stop_reason"], "end_turn");
            }
            "responses" => {
                assert_eq!(v["object"], "response");
                assert_eq!(v["output"][0]["content"][0]["text"], "proto answer");
            }
            _ => {
                assert_eq!(v["object"], "text_completion");
                assert_eq!(v["choices"][0]["text"], "proto answer");
            }
        }
    }
}

#[tokio::test]
async fn inference_errors_unknown_unsupported_fallback() {
    // Unknown model: 404 model_not_found.
    let app = app_with(Arc::new(MockUpstream::ok_chat("x")));
    let (status, _, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"nope/model","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 404);
    assert!(body.contains("model_not_found"), "{body}");

    // Exact free model: served by the (mock) upstream now that the
    // free bridge is integrated; real bridge coverage is in
    // tests/free_zai_admin.rs.
    let app = app_with(Arc::new(MockUpstream::ok_chat("x")));
    let (status, _, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"opencode/free-model","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Upstream 500 then fallback candidate answers (auto picks both).
    let mock = Arc::new(MockUpstream::new(vec![
        MockResponse::error(500, "provider exploded"),
        MockResponse::error(500, "provider exploded again"),
        MockResponse::sse(
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"second\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        ),
    ]));
    let app = app_with(mock);
    let (status, _, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"mine/model-a","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    // Single exact candidate: retries=1 consumes both 500s, then 500 out.
    assert_eq!(status, 500, "{body}");
    assert!(body.contains("upstream_error"), "{body}");
}

#[tokio::test]
async fn inference_output_limit_retry_learns() {
    let mock = Arc::new(MockUpstream::new(vec![
        MockResponse::error(400, "max_tokens is too large: at most 2048 completion tokens"),
        MockResponse::sse(
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"clamped\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
        ),
    ]));
    let app = app_with(mock.clone());
    let (status, _, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"mine/model-a","max_tokens":4000,"messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1]["chat"]["max_tokens"], 2048);
}

#[tokio::test]
async fn models_list_and_key_gates() {
    let app = app_with(Arc::new(MockUpstream::ok_chat("x")));
    let (status, _, body) = call(
        app.clone(),
        "GET",
        "/v1/models",
        &[("authorization", "Bearer pg_fixture")],
        "",
    )
    .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["auto", "mine/model-a", "opencode/free-model"]);
    // Disabled key: 403 permission_error (after admin disables it).
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/keys/update",
        ADMIN_JSON,
        r#"{"id":"k1","enabled":false}"#,
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, body) = call(
        app,
        "GET",
        "/v1/models",
        &[("authorization", "Bearer pg_fixture")],
        "",
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("disabled"), "{body}");
}

#[tokio::test]
async fn admin_surface_core_routes() {
    let mock = Arc::new(MockUpstream::new(vec![]).with_catalog(vec![
        json!({ "id": "model-a", "name": "Model A", "context_length": 128000 }),
        json!({ "id": "model-b", "name": "Model B" }),
    ]));
    let app = app_with(mock);
    // State: masked provider key, ranked models, readiness.
    let (status, _, body) = call(app.clone(), "GET", "/admin/state", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["settings"]["providers"][1]["apiKey"], "••••••••");
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert_eq!(v["ready"]["ready"], true);
    assert_eq!(v["version"], "0.8.0-beta.3");
    // Metrics + usage + prometheus.
    let (status, _, body) = call(app.clone(), "GET", "/admin/metrics?range=1h", ADMIN, "").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["rangeHours"],
        1
    );
    let (status, _, _) = call(app.clone(), "GET", "/admin/usage?days=7", ADMIN, "").await;
    assert_eq!(status, 200);
    let (status, headers, body) = call(app.clone(), "GET", "/metrics", ADMIN, "").await;
    assert_eq!(status, 200);
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .contains("text/plain"));
    assert!(body.contains("polygate_ready 1"), "{body}");
    // Settings validation.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/settings",
        ADMIN_JSON,
        r#"{"maxConcurrent":999}"#,
    )
    .await;
    assert_eq!(status, 400);
    assert!(body.contains("between 0 and 64"), "{body}");
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/settings",
        ADMIN_JSON,
        r#"{"strategy":"fastest","timeoutMs":60000}"#,
    )
    .await;
    assert_eq!(status, 200);
    // Providers: add + detect + delete built-in refusal.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/providers",
        ADMIN_JSON,
        r#"{"kind":"openai","name":"Second","baseUrl":"https://second.example/v1","apiKey":"sk-2","models":[]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["id"],
        "second"
    );
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/providers/detect",
        ADMIN_JSON,
        r#"{"kind":"openai","baseUrl":"https://api.example/v1","apiKey":"sk-fixture"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["models"],
        json!(["model-a", "model-b"])
    );
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/providers/delete",
        ADMIN_JSON,
        r#"{"id":"kilo"}"#,
    )
    .await;
    assert_eq!(status, 400);
    // Discover via mock catalog adds model-b.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/discover",
        ADMIN_JSON,
        r#"{"providerId":"mine"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = call(app.clone(), "GET", "/admin/state", ADMIN, "").await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["id"] == "mine/model-b"));
    // Keys CRUD.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/keys",
        ADMIN_JSON,
        r#"{"name":"Second key","rpm":10}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let key = serde_json::from_str::<Value>(&body).unwrap()["key"].clone();
    assert!(key["value"].as_str().unwrap().starts_with("pg_"));
    assert_eq!(key["rpm"], 10);
    // Chains.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/chains/save",
        ADMIN_JSON,
        r#"{"name":"my-chain","models":["mine/model-a","auto"]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // Route preview.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/route-preview",
        ADMIN_JSON,
        r#"{"model":"mine/model-a"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["steps"][0]["status"], "try");
    assert_eq!(v["sent"], false);
    // Routes: add proxy, toggle, delete direct refusal.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/routes",
        ADMIN_JSON,
        r#"{"kind":"proxy","name":"P1","url":"socks5://127.0.0.1:1080"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/routes/delete",
        ADMIN_JSON,
        r#"{"id":"direct"}"#,
    )
    .await;
    assert_eq!(status, 409);
    // Unsupported subsystems: explicit 501 after the gate. (MCP/agent/
    // https admin are integrated now; see tests/integration.rs.
    // Zai/deepai core admin is implemented; see tests/providers_pool.rs.)
    // Z.ai captcha status is implemented (admin_zai.rs); DeepAI
    // routing is implemented (admin_deepai.rs).
    let (status, _, body) = call(app.clone(), "GET", "/admin/zai/captcha/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = call(app.clone(), "GET", "/admin/deepai/routing", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["sourcesTotal"], 17, "{body}");
    // Segment boundary: /admin/zaiXYZ is unknown, not the zai subsystem.
    let (status, _, _) = call(app.clone(), "GET", "/admin/zaiXYZ", ADMIN, "").await;
    assert_eq!(status, 404);
    // Key expiry accepts an ISO date string (Date.parse subset).
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/keys",
        ADMIN_JSON,
        r#"{"name":"Expiring","expiresAt":"2999-01-01T00:00:00Z"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["key"]["expiresAt"],
        32_472_144_000_000i64
    );
    // Unknown admin path: original 404 shape.
    let (status, _, body) = call(app.clone(), "GET", "/admin/nope", ADMIN, "").await;
    assert_eq!(status, 404);
    assert!(body.contains("Admin endpoint not found"), "{body}");
    // Backup export/restore round-trip through the admin API.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/backup/export",
        ADMIN_JSON,
        r#"{"passphrase":"backup-passphrase"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let exported: Value = serde_json::from_str(&body).unwrap();
    let restore_body = json!({
        "content": exported["content"],
        "passphrase": "backup-passphrase",
    })
    .to_string();
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/backup/restore",
        ADMIN_JSON,
        &restore_body,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["ok"], true);
}

#[tokio::test]
async fn admin_persists_to_vault() {
    let dir = std::env::temp_dir().join(format!(
        "backend-rs-admin-vault-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let vault = Vault::open(dir.clone(), false).unwrap();
    vault.write_settings(&test_settings()).unwrap();
    let master = vault.master;
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        _ => None,
    });
    let state = AppState::new(
        config,
        master,
        "test-admin-token-123".into(),
        test_settings(),
    )
    .with_vault(vault)
    .with_models(test_models())
    .with_upstream(Arc::new(MockUpstream::ok_chat("x")));
    let app = router(state);
    let (status, _, _) = call(
        app,
        "POST",
        "/admin/settings",
        ADMIN_JSON,
        r#"{"timeoutMs":45000}"#,
    )
    .await;
    assert_eq!(status, 200);
    let vault2 = Vault::open(dir.clone(), true).unwrap();
    let loaded = vault2.load_settings().unwrap().unwrap();
    assert_eq!(loaded["timeoutMs"], 45000);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn admin_pool_and_events_payload_shapes() {
    // Regression: /admin/pool omitted `counts.all` (and `list`), crashing
    // the Proxies page on `counts.all.toLocaleString()`; /admin/events
    // returned `{items,total}` instead of the Logs page's
    // `{entries,more,levels,sources,total}`.
    let app = app_with(Arc::new(MockUpstream::ok_chat("hi")));
    let (status, _, body) = call(
        app.clone(),
        "GET",
        "/admin/pool?tab=all&sort=best&page=1&pageSize=25",
        ADMIN,
        "",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    for key in ["all", "ready", "api", "exhausted", "failed", "untested"] {
        assert!(v["counts"][key].is_number(), "counts.{key}: {v}");
    }
    let stage_sum: i64 = ["ready", "api", "exhausted", "failed", "untested"]
        .iter()
        .map(|k| v["counts"][k].as_i64().unwrap())
        .sum();
    assert_eq!(v["counts"]["all"].as_i64().unwrap(), stage_sum);
    for key in ["total", "done", "passed", "finishedAt"] {
        assert!(v["list"][key].is_number(), "list.{key}: {v}");
    }
    for key in ["total", "done", "finishedAt"] {
        assert!(v["job"][key].is_number(), "job.{key}: {v}");
    }
    assert!(v["api"]["gate"].is_number(), "{v}");
    assert!(v["route"]["previous"].is_string(), "{v}");
    assert!(v["entries"].is_array() && v["total"].is_number(), "{v}");

    let (status, _, body) = call(app, "GET", "/admin/events?limit=200", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["entries"].is_array(), "{v}");
    assert!(v["more"].is_boolean(), "{v}");
    assert!(v["levels"].is_object(), "{v}");
    assert!(v["total"].is_number(), "{v}");
    for source in v["sources"].as_array().unwrap() {
        assert!(source["count"].is_number(), "{source}");
        assert!(source["source"].is_string(), "{source}");
    }
    for entry in v["entries"].as_array().unwrap() {
        assert!(entry["id"].is_number(), "{entry}");
        assert!(entry["time"].is_number(), "{entry}");
    }
}
