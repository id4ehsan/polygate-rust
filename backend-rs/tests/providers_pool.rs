//! Provider surfaces: zai/deepai/opencode inference + catalogs,
//! zai/deepai admin, DeepAI extensions. Offline only: every upstream
//! is a local mock HTTP server on 127.0.0.1; provider base URLs point
//! at it. No live endpoints, no real credentials.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

// --- mock upstream ------------------------------------------------------------

#[derive(Clone)]
struct MockResp {
    status: u16,
    content_type: String,
    body: String,
}

fn resp(status: u16, content_type: &str, body: impl Into<String>) -> MockResp {
    MockResp {
        status,
        content_type: content_type.into(),
        body: body.into(),
    }
}
fn json_resp(body: Value) -> MockResp {
    resp(200, "application/json", body.to_string())
}

type MockRoutes = Arc<Mutex<Vec<(String, VecDeque<MockResp>)>>>;

#[derive(Clone, Default)]
struct Mock {
    routes: MockRoutes,
    seen: Arc<Mutex<Vec<Value>>>,
}

impl Mock {
    fn on(&self, path_prefix: &str, responses: Vec<MockResp>) {
        self.routes
            .lock()
            .unwrap()
            .push((path_prefix.to_string(), responses.into()));
    }
    fn seen(&self) -> Vec<Value> {
        self.seen.lock().unwrap().clone()
    }
    fn seen_paths(&self) -> Vec<String> {
        self.seen()
            .iter()
            .map(|r| {
                format!(
                    "{} {}",
                    r["method"].as_str().unwrap(),
                    r["path"].as_str().unwrap()
                )
            })
            .collect()
    }
}

async fn start_mock(mock: Mock) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mock = mock.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 8192];
                let header_end = loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 1_048_576 {
                                return;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                let mut headers = serde_json::Map::new();
                let mut content_length = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        if key == "content-length" {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                        headers.insert(key, json!(v.trim()));
                    }
                }
                while buf.len() < header_end + content_length {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(
                    &buf[header_end..(header_end + content_length).min(buf.len())],
                )
                .to_string();
                mock.seen.lock().unwrap().push(json!({
                    "method": method, "path": path,
                    "headers": headers, "body": body,
                }));
                let response = {
                    let mut routes = mock.routes.lock().unwrap();
                    let mut found = None;
                    for (prefix, queue) in routes.iter_mut() {
                        if path.starts_with(prefix.as_str()) {
                            found = if queue.len() > 1 {
                                queue.pop_front()
                            } else {
                                queue.front().cloned()
                            };
                            break;
                        }
                    }
                    found.unwrap_or_else(|| {
                        resp(
                            404,
                            "application/json",
                            r#"{"error":{"message":"mock: no route"}}"#,
                        )
                    })
                };
                let reason = match response.status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    402 => "Payment Required",
                    403 => "Forbidden",
                    404 => "Not Found",
                    426 => "Upgrade Required",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let out = format!(
                    "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    response.status,
                    reason,
                    response.content_type,
                    response.body.len(),
                    response.body
                );
                let _ = socket.write_all(out.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

// --- app fixture ----------------------------------------------------------------

fn settings(base: &str) -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 0, "fallback": false,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": 60, "autoProbe": false, "warpProxyPort": 40000,
        "providers": [
            { "id": "opencode", "name": "OpenCode Free", "kind": "free", "enabled": true, "baseUrl": "", "apiKey": "", "models": [], "routeId": "" },
            { "id": "zai", "name": "Z.ai", "kind": "zai", "enabled": true, "baseUrl": base, "apiKey": "", "models": [], "routeId": "" },
            { "id": "deepai", "name": "DeepAI", "kind": "deepai", "enabled": true, "baseUrl": base, "apiKey": "", "models": [], "routeId": "" },
            { "id": "oc", "name": "OC Server", "kind": "opencode", "enabled": true, "baseUrl": base, "apiKey": "oc-fixture-key", "models": ["prov/model-x"], "routeId": "" },
        ],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct", "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture", "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
        "zai": {
            "active": "a1@example.com", "poolMode": "pool", "strategy": "round_robin",
            "accounts": [
                { "id": "a1@example.com", "email": "a1@example.com", "name": "A One",
                  "token": "zai-token-one", "deviceMid": "mid-1", "enabled": true,
                  "expiresAt": 0, "plans": [], "quotas": {}, "password": "pw-one-secret" },
                { "id": "a2@example.com", "email": "a2@example.com", "name": "A Two",
                  "token": "zai-token-two", "deviceMid": "mid-2", "enabled": true,
                  "expiresAt": 0, "plans": [], "quotas": {} },
            ],
        },
        "deepai": {
            "origin": "", "lane": "", "proofMode": "off",
            "accounts": [
                { "id": "d1", "name": "Deep One", "apiKey": "deepai-key-one",
                  "enabled": true, "group": "default", "status": "ok",
                  "machineId": "11111111-2222-4333-8444-555555555555", "failures": 0 },
                { "id": "d2", "name": "Deep Two", "apiKey": "deepai-key-two",
                  "enabled": true, "group": "default", "status": "ok",
                  "machineId": "22222222-3333-4444-8555-666666666666", "failures": 0 },
            ],
        },
    })
}

fn models() -> Vec<Value> {
    let model = |id: &str, upstream: &str, provider: &str| {
        json!({
            "id": id, "upstreamId": upstream, "providerId": provider,
            "name": upstream, "context": 128000, "output": 4096,
            "reasoning": true, "tools": true, "state": "available",
            "latency": 10, "score": 80, "priority": 100,
            "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
        })
    };
    vec![
        model("zai/GLM-5.4", "GLM-5.4", "zai"),
        model("deepai/glm-5.3-flash", "glm-5.3-flash", "deepai"),
        model("oc/prov/model-x", "prov/model-x", "oc"),
        model("opencode/free-model", "free-model", "opencode"),
    ]
}

fn app(base: &str) -> axum::Router {
    app_with_settings(settings(base))
}

fn app_with_settings(settings: Value) -> axum::Router {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
        .with_models(models());
    router(state)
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

const ADMIN: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];
const KEY: &[(&str, &str)] = &[
    ("authorization", "Bearer pg_fixture"),
    ("content-type", "application/json"),
];

const ZAI_SSE: &str = "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":3,\"output_tokens\":0}}}\n\n\
data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello zai\"}}\n\n\
data: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n\
data: {\"type\":\"message_stop\"}\n\n";

const DEEPAI_SSE: &str = "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello deepai\"},\"finish_reason\":null}]}\n\n\
data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n\
data: [DONE]\n\n";

fn balance_body() -> Value {
    json!({ "code": 0, "data": {
        "plans": [{ "user_plan_id": 11, "name": "Start", "status": "active",
                    "starts_at": 0, "ends_at": 4102444800i64 }],
        "balances": [{ "user_plan_id": 11, "entitlement_id": "glm_5p4_window",
                       "available_units": 90, "total_units": 100, "used_units": 10 }],
    } })
}

// --- Z.ai -----------------------------------------------------------------------

#[tokio::test]
async fn zai_admin_state_settings_and_masking() {
    let mock = Mock::default();
    let base = start_mock(mock.clone()).await;
    let app = app(&base);

    let (status, body) = call(app.clone(), "GET", "/admin/zai", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("zai-token-one"), "token leaked: {body}");
    assert!(!body.contains("pw-one-secret"), "password leaked: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["accounts"].as_array().unwrap().len(), 2);
    assert!(v["pool"].is_object());
    assert!(v["settings"].is_object());

    let (status, body) = call(app.clone(), "GET", "/admin/zai/availability", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/settings",
        ADMIN,
        r#"{"poolMode":"single","strategy":"lru","maxAttempts":5}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["settings"]["poolMode"], "single");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/settings",
        ADMIN,
        r#"{"poolMode":"bogus"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // Export without local-direct trust omits password; manager token is
    // the local-trust signal here, forwarded headers revoke it.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/export",
        ADMIN,
        r#"{"id":"a1@example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["format"], "autozcoder-account");
    assert_eq!(v["access_token"], "zai-token-one");

    let forwarded: &[(&str, &str)] = &[
        ("authorization", "Bearer test-admin-token-123"),
        ("content-type", "application/json"),
        ("x-forwarded-for", "203.0.113.9"),
    ];
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/export",
        forwarded,
        r#"{"id":"a1@example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("pw-one-secret"), "{body}");
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/account/password",
        forwarded,
        r#"{"id":"a1@example.com"}"#,
    )
    .await;
    assert_eq!(status, 403);

    // Captcha mint is explicit 501 while the shim backend cannot
    // solve; captcha-cards are ported (solve of unknown card 404).
    let (status, body) = call(app.clone(), "POST", "/admin/zai/captcha/mint", ADMIN, "{}").await;
    assert_eq!(status, 501, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha-cards/solve",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 404, "{body}");
    let (status, body) = call(app, "GET", "/admin/zai/login/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("idle"));
}

#[tokio::test]
async fn zai_import_refresh_and_account_crud() {
    let mock = Mock::default();
    mock.on(
        "/zcode-plan/billing/balance",
        vec![json_resp(balance_body())],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);

    // Bare JWT import (payload: user_id uuid + email + exp).
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoiMTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1IiwiZW1haWwiOiJuZXdAZXhhbXBsZS5jb20iLCJleHAiOjQxMDI0NDQ4MDB9.sig";
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/import",
        ADMIN,
        &json!({ "text": jwt }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains(jwt), "token leaked: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["accounts"].as_array().unwrap().len(), 3);
    assert!(!body.contains("gpt-oss-120b"), "issue #15 filter: {body}");
    assert!(
        mock.seen_paths()
            .iter()
            .any(|p| p.starts_with("GET /zcode-plan/billing/balance")),
        "{:?}",
        mock.seen_paths()
    );

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/refresh",
        ADMIN,
        r#"{"id":"a1@example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/account",
        ADMIN,
        r#"{"id":"a2@example.com","enabled":false,"name":"Renamed"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Renamed"));

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/remove",
        ADMIN,
        r#"{"id":"a2@example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["accounts"].as_array().unwrap().len(), 2);

    let (status, _) = call(
        app,
        "POST",
        "/admin/zai/remove",
        ADMIN,
        r#"{"id":"nope@example.com"}"#,
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn zai_inference_converts_anthropic_sse() {
    let mock = Mock::default();
    mock.on(
        "/zcode-plan/anthropic/v1/messages",
        vec![resp(200, "text/event-stream", ZAI_SSE)],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"zai/GLM-5.4","messages":[{"role":"system","content":"be terse"},{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "hello zai");
    let seen = mock.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["path"], "/zcode-plan/anthropic/v1/messages");
    let sent: Value = serde_json::from_str(seen[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(sent["model"], "glm-5.4", "wire id: {sent}");
    assert!(sent["system"].is_array() || sent["system"].is_string());
}

#[tokio::test]
async fn zai_pool_rotates_on_quota_and_single_does_not() {
    let quota = resp(
        402,
        "application/json",
        r#"{"error":{"code":"11113","message":"quota exhausted"}}"#,
    );
    let mock = Mock::default();
    mock.on(
        "/zcode-plan/anthropic/v1/messages",
        vec![quota.clone(), resp(200, "text/event-stream", ZAI_SSE)],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"zai/GLM-5.4","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(mock.seen().len(), 2, "rotated to second account");

    // Single mode: active account only, quota error surfaces, no switch.
    let mock = Mock::default();
    mock.on("/zcode-plan/anthropic/v1/messages", vec![quota]);
    let base = start_mock(mock.clone()).await;
    let mut s = settings(&base);
    s["zai"]["poolMode"] = json!("single");
    let app = app_with_settings(s);
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"zai/GLM-5.4","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_ne!(status, 200, "{body}");
    assert_eq!(mock.seen().len(), 1, "single mode must not rotate");
}

// --- DeepAI ---------------------------------------------------------------------

#[tokio::test]
async fn deepai_admin_crud_probe_usage_detect_lane() {
    let mock = Mock::default();
    mock.on(
        "/deepai_code/theos",
        vec![json_resp(json!({
            "theos": { "balance": 42.5, "remaining": 42.5 },
            "nonce": "0123456789abcdef0123456789abcdef",
        }))],
    );
    mock.on(
        "/get_usage_summary",
        vec![json_resp(json!({ "total_requests": 7 }))],
    );
    mock.on(
        "/deepai_code/models",
        vec![json_resp(json!({ "models": [{ "id": "glm-5.3-flash" }] }))],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);

    let (status, body) = call(app.clone(), "GET", "/admin/deepai", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("deepai-key-one"), "key leaked: {body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/add",
        ADMIN,
        r#"{"apiKey":"deepai-key-three","name":"Deep Three"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("deepai-key-three"), "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/settings",
        ADMIN,
        r#"{"lane":"9","proofMode":"random"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/settings",
        ADMIN,
        r#"{"lane":"bad lane!"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/probe",
        ADMIN,
        r#"{"id":"d1"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/usage",
        ADMIN,
        r#"{"id":"d1"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("total_requests"), "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/detect-lane",
        ADMIN,
        r#"{"id":"d1"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/remove",
        ADMIN,
        r#"{"id":"d2"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // OAuth/import/routing are real now (tests/deepai_admin_routing.rs);
    // unknown deepai subroutes answer the original 404, never 501.
    let (status, body) = call(app.clone(), "GET", "/admin/deepai/routing", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(app.clone(), "POST", "/admin/deepai/nope", ADMIN, "{}").await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("Endpoint not found"), "{body}");
}

#[tokio::test]
async fn deepai_inference_and_catalog() {
    let mock = Mock::default();
    mock.on(
        "/deepai_code/chat/completions",
        vec![resp(200, "text/event-stream", DEEPAI_SSE)],
    );
    mock.on(
        "/deepai_code/models",
        vec![json_resp(json!({
            "models": [
                { "id": "glm-5.3-flash", "name": "GLM 5.3 Flash",
                  "contextWindow": 320000, "maxTokens": 131072,
                  "input": ["text", "image"] },
                { "id": "hidden-model", "available": false },
                { "id": "gpt-oss-120b" },
            ]
        }))],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"deepai/glm-5.3-flash","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "hello deepai");
    let seen = mock.seen();
    assert_eq!(seen[0]["headers"]["x-deepai-code-theos"], "10"); // issue #15 default lane
    assert!(seen[0]["headers"]["api-key"]
        .as_str()
        .unwrap()
        .starts_with("deepai-key-"));

    // Discover refreshes the deepai catalog (available:false filtered).
    let (status, body) = call(
        app,
        "POST",
        "/admin/discover",
        ADMIN,
        r#"{"providerId":"deepai"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("gpt-oss-120b"), "issue #15 filter: {body}");
    assert!(
        mock.seen_paths()
            .iter()
            .any(|p| p == "GET /deepai_code/models"),
        "{:?}",
        mock.seen_paths()
    );
}

#[tokio::test]
async fn deepai_extensions() {
    let mock = Mock::default();
    mock.on(
        "/deepai_code/web_search",
        vec![json_resp(json!({ "results": [{ "title": "hit" }] }))],
    );
    mock.on(
        "/deepai_code/find_service",
        vec![json_resp(json!({ "service": "found" }))],
    );
    mock.on(
        "/deepai_code/theos",
        vec![json_resp(json!({
            "theos": { "balance": 10, "remaining": 10 },
            "nonce": "0123456789abcdef0123456789abcdef",
        }))],
    );
    mock.on(
        "/get_usage_summary",
        vec![json_resp(json!({ "total_requests": 3 }))],
    );
    mock.on(
        "/speech_to_text",
        vec![json_resp(json!({ "text": "transcribed words" }))],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);

    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/deepai/web_search",
        KEY,
        r#"{"query":"rust"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("hit"));

    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/deepai/find_service",
        KEY,
        r#"{"need":"ocr"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/deepai/web_search",
        KEY,
        r#"["not","object"]"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = call(app.clone(), "GET", "/v1/deepai/theos?force=1", KEY, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["totalRemaining"].is_number(), "{body}");
    assert!(!body.contains("deepai-key-"), "key leaked: {body}");

    let (status, body) = call(app.clone(), "GET", "/v1/deepai/usage", KEY, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("total_requests"));

    // Transcription: multipart file -> voiceRecording upstream.
    let boundary = "----testboundary42";
    let multipart = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rec.webm\"\r\nContent-Type: audio/webm\r\n\r\nFAKEAUDIO\r\n--{boundary}--\r\n"
    );
    let headers: &[(&str, &str)] = &[
        ("authorization", "Bearer pg_fixture"),
        (
            "content-type",
            "multipart/form-data; boundary=----testboundary42",
        ),
    ];
    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/audio/transcriptions",
        headers,
        &multipart,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("transcribed words"), "{body}");
    let seen = mock.seen();
    let stt = seen
        .iter()
        .find(|r| r["path"] == "/speech_to_text")
        .expect("speech_to_text called");
    assert!(stt["body"].as_str().unwrap().contains("voiceRecording"));
    assert!(stt["body"].as_str().unwrap().contains("FAKEAUDIO"));

    // No client key -> auth error, never reaches upstream.
    let before = mock.seen().len();
    let (status, _) = call(app, "GET", "/v1/deepai/theos", &[], "").await;
    assert!(status == 401 || status == 403, "{status}");
    assert_eq!(mock.seen().len(), before);
}

#[tokio::test]
async fn deepai_proof_helper_missing_proceeds_without_proof() {
    // Original semantics: helper mode with a missing/failing helper
    // yields no proof header and the request proceeds — never a 501
    // and never a faked tag. The working-helper protocol is covered
    // in tests/deepai_admin_routing.rs.
    let mock = Mock::default();
    mock.on(
        "/deepai_code/chat/completions",
        vec![resp(200, "text/event-stream", DEEPAI_SSE)],
    );
    let base = start_mock(mock.clone()).await;
    let mut s = settings(&base);
    s["deepai"]["proofMode"] = json!("helper");
    s["deepai"]["proofHelper"] = json!("/nonexistent/proof-helper");
    // Valid check-in nonce so the helper would actually be consulted.
    for account in s["deepai"]["accounts"].as_array_mut().unwrap() {
        account["checkInNonce"] = json!("0123456789abcdef0123456789abcdef");
    }
    let app = app_with_settings(s);
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"deepai/glm-5.3-flash","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("hello deepai"), "{body}");
    let seen = mock.seen();
    let chats: Vec<_> = seen
        .iter()
        .filter(|r| {
            r["path"]
                .as_str()
                .unwrap_or_default()
                .contains("chat/completions")
        })
        .collect();
    assert_eq!(chats.len(), 1, "{seen:?}");
    assert!(
        chats[0]["headers"].get("x-deepai-code-proof").is_none(),
        "no faked proof header: {seen:?}"
    );
}

// --- OpenCode server + free -------------------------------------------------------

#[tokio::test]
async fn opencode_session_inference_and_typed_catalog() {
    let mock = Mock::default();
    mock.on(
        "/session",
        vec![
            json_resp(json!({ "id": "ses_1" })),
            json_resp(json!({
                "info": { "tokens": { "input": 4, "output": 3 } },
                "parts": [{ "type": "text", "text": "hello opencode" }],
            })),
            json_resp(json!({ "ok": true })),
        ],
    );
    let base = start_mock(mock.clone()).await;
    let app = app(&base);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"oc/prov/model-x","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["choices"][0]["message"]["content"], "hello opencode");
    let paths = mock.seen_paths();
    assert!(paths.iter().any(|p| p == "POST /session"), "{paths:?}");
    assert!(
        paths.iter().any(|p| p == "POST /session/ses_1/message"),
        "{paths:?}"
    );
    // Throwaway session deleted afterwards (fire-and-forget; allow lag).
    for _ in 0..50 {
        if mock.seen_paths().iter().any(|p| p.starts_with("DELETE")) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!body.contains("gpt-oss-120b"), "issue #15 filter: {body}");
    assert!(
        mock.seen_paths()
            .iter()
            .any(|p| p == "DELETE /session/ses_1"),
        "{:?}",
        mock.seen_paths()
    );
    let seen = mock.seen();
    let message = seen
        .iter()
        .find(|r| r["path"] == "/session/ses_1/message")
        .unwrap();
    let sent: Value = serde_json::from_str(message["body"].as_str().unwrap()).unwrap();
    assert_eq!(sent["model"]["providerID"], "prov");
    assert_eq!(sent["model"]["modelID"], "model-x");

    // Typed catalog via discover: no upstream catalog call needed.
    let (status, body) = call(
        app,
        "POST",
        "/admin/discover",
        ADMIN,
        r#"{"providerId":"oc"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn free_warp_exit_fails_closed_503() {
    // Free is integrated (tests/free_zai_admin.rs); a WARP exit plan
    // not connected (Aether, ADR-020) fails closed 503 before any dial.
    let mock = Mock::default();
    let base = start_mock(mock.clone()).await;
    let mut s = settings(&base);
    s["routes"] = json!([
        { "id": "direct", "name": "Direct", "kind": "direct", "url": "", "enabled": true, "models": [] },
        { "id": "warp", "name": "WARP", "kind": "warp", "url": "", "enabled": true, "models": [] },
    ]);
    s["routeId"] = json!("warp");
    s["providers"][0]["routes"] = json!({ "ids": ["warp"] });
    let app = app_with_settings(s);
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"opencode/free-model","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 503, "{body}");
    assert!(mock.seen().is_empty());
}

#[tokio::test]
async fn zai_no_account_and_catalog_empty() {
    let mock = Mock::default();
    let base = start_mock(mock.clone()).await;
    let mut s = settings(&base);
    s["zai"]["accounts"] = json!([]);
    s["zai"]["active"] = json!("");
    let app = app_with_settings(s);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"zai/GLM-5.4","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_ne!(status, 200, "{body}");
    assert!(mock.seen().is_empty(), "no account -> no upstream dial");

    // Empty zai catalog is a successful free-catalog discover.
    let (status, body) = call(
        app,
        "POST",
        "/admin/discover",
        ADMIN,
        r#"{"providerId":"zai"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
}
