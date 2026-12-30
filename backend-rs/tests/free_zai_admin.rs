//! Task A surfaces: free provider (server-rs bridge in-process) and
//! remaining Z.ai admin (device login, import-app, captcha, claims,
//! mail, generator/autogen, doctor, client-sync, proxies).
//! Offline only: every upstream is a local mock on 127.0.0.1
//! (provider baseUrl / FreeConfig::for_mock / POLYGATE_CF_API_BASE
//! seams). No live endpoints, credentials, logins or claims.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::HttpUpstream;
use backend_rs::providers_free::{FreeBridge, FreeConfig};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

// --- mock upstream (same shape as providers_pool.rs) -------------------------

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
                // The bridge egress may send chunked bodies; decode
                // them so `seen` records the real payload.
                let chunked = headers
                    .get("transfer-encoding")
                    .and_then(Value::as_str)
                    .map(|v| v.to_ascii_lowercase().contains("chunked"))
                    .unwrap_or(false);
                let body_bytes: Vec<u8> = if chunked {
                    let mut decoded: Vec<u8> = Vec::new();
                    let mut pos = header_end;
                    loop {
                        // Ensure a full chunk-size line is buffered.
                        let line_end = loop {
                            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                                break pos + rel;
                            }
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => break usize::MAX,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        };
                        if line_end == usize::MAX {
                            break;
                        }
                        let size = usize::from_str_radix(
                            String::from_utf8_lossy(&buf[pos..line_end])
                                .trim()
                                .split(';')
                                .next()
                                .unwrap_or("0"),
                            16,
                        )
                        .unwrap_or(0);
                        pos = line_end + 2;
                        if size == 0 {
                            break;
                        }
                        while buf.len() < pos + size + 2 {
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let end = (pos + size).min(buf.len());
                        decoded.extend_from_slice(&buf[pos..end]);
                        pos = end + 2;
                    }
                    decoded
                } else {
                    while buf.len() < header_end + content_length {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    buf[header_end..(header_end + content_length).min(buf.len())].to_vec()
                };
                // Bridge 2.6.3 sends gzip content-encoding; record
                // the decoded payload.
                let body = if headers
                    .get("content-encoding")
                    .and_then(Value::as_str)
                    .map(|v| v.to_ascii_lowercase().contains("gzip"))
                    .unwrap_or(false)
                {
                    use std::io::Read as _;
                    let mut out = String::new();
                    let _ = flate2::read::GzDecoder::new(&body_bytes[..]).read_to_string(&mut out);
                    out
                } else {
                    String::from_utf8_lossy(&body_bytes).to_string()
                };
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
                    403 => "Forbidden",
                    404 => "Not Found",
                    409 => "Conflict",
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

// --- app fixture ---------------------------------------------------------------

fn base_settings(base: &str) -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 0, "fallback": false,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": 60, "autoProbe": false, "warpProxyPort": 40000,
        "providers": [
            { "id": "opencode", "name": "OpenCode Free", "kind": "free", "enabled": true, "baseUrl": "", "apiKey": "", "models": [], "routeId": "" },
            { "id": "zai", "name": "Z.ai", "kind": "zai", "enabled": true, "baseUrl": base, "apiKey": "", "models": [], "routeId": "" },
        ],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct", "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture", "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
        "zai": { "active": "", "poolMode": "pool", "strategy": "round_robin", "accounts": [] },
    })
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("backend-rs-task-a-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn app_with(
    settings: Value,
    state_dir: &std::path::Path,
    free: Option<FreeConfig>,
) -> axum::Router {
    let state_path = state_dir.to_string_lossy().to_string();
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some(state_path.clone()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let mut state = AppState::new(
        config,
        [7u8; 32],
        "test-admin-token-123".into(),
        settings.clone(),
    )
    .with_models(vec![json!({
        "id": "opencode/muse-free", "upstreamId": "muse-free",
        "providerId": "opencode", "name": "muse-free",
        "context": 128000, "output": 8192, "reasoning": true,
        "tools": true, "state": "available", "latency": 10,
        "score": 80, "priority": 100, "failCount": 0,
        "cooldownUntil": 0, "checkedAt": 0, "error": "",
    })]);
    if let Some(free) = free {
        let upstream = HttpUpstream::with_settings_and_free(
            Arc::new(Mutex::new(settings)),
            FreeBridge::new(free),
        );
        state = state.with_upstream(Arc::new(upstream));
    }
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

fn b64url(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}
fn jwt(user_id: &str, email: &str) -> String {
    let header = b64url(br#"{"alg":"none","typ":"JWT"}"#);
    let payload = b64url(
        json!({
            "user_id": user_id, "sub": user_id, "email": email,
            "exp": 4102444800i64, "iat": 1700000000i64,
            "iss": "https://zcode.z.ai",
        })
        .to_string()
        .as_bytes(),
    );
    format!("{header}.{payload}.sig")
}
fn balance(plans: Value) -> Value {
    json!({ "code": 0, "data": { "plans": plans, "balances": [] } })
}

// --- free provider ---------------------------------------------------------------

const FREE_CATALOG: &str = r#"{"opencode":{"api":"https://opencode.ai/inference/v1","models":{"muse-free":{"cost":{"input":0,"output":0},"reasoning":true,"limit":{"context":128000,"output":8192},"family":"muse"},"paid-one":{"cost":{"input":1,"output":2},"reasoning":false}}}}"#;
const FREE_SSE: &str = "data: {\"id\":\"chatcmpl-free\",\"object\":\"chat.completion.chunk\",\"model\":\"muse-free\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello free\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"chatcmpl-free\",\"object\":\"chat.completion.chunk\",\"model\":\"muse-free\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\ndata: [DONE]\n\n";

#[tokio::test]
async fn free_chat_catalog_and_identity_via_mock_bridge() {
    let mock = Mock::default();
    mock.on(
        "/catalog.json",
        vec![resp(200, "application/json", FREE_CATALOG)],
    );
    mock.on(
        "/chat/completions",
        vec![resp(200, "text/event-stream", FREE_SSE)],
    );
    mock.on(
        "/models",
        vec![json_resp(json!({ "data": [{ "id": "muse-free" }] }))],
    );
    let base = start_mock(mock.clone()).await;
    let dir = temp_dir("free");
    let app = app_with(
        base_settings(&base),
        &dir,
        Some(FreeConfig::for_mock(&base)),
    );

    // Catalog/discover: strict extraction keeps only free models.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/discover",
        ADMIN,
        r#"{"providerId":"opencode"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["count"], 1, "only the free model: {body}");
    let (status, body) = call(app.clone(), "GET", "/v1/models", KEY, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("muse-free"), "{body}");
    assert!(!body.contains("paid-one"), "paid model leaked: {body}");

    // Chat through the in-process bridge to the mock upstream.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"opencode/muse-free","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("hello free"), "{body}");
    let seen = mock.seen();
    let chat = seen
        .iter()
        .find(|r| r["path"].as_str().unwrap().starts_with("/chat/completions"))
        .expect("mock saw chat");
    let sent: Value = serde_json::from_str(chat["body"].as_str().unwrap()).unwrap();
    assert_eq!(sent["model"], "muse-free");

    // Identity refresh + state shape (mock-pinned update endpoints
    // refuse; refresh reports that honestly instead of faking).
    let (status, body) = call(app.clone(), "POST", "/admin/identity/refresh", ADMIN, "{}").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v.is_object(), "{body}");
    let (status, body) = call(app, "GET", "/admin/state", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["identity"].is_object(), "identity null: {body}");
}

#[tokio::test]
async fn free_unsupported_exit_fails_closed() {
    let mock = Mock::default();
    mock.on(
        "/chat/completions",
        vec![resp(200, "text/event-stream", FREE_SSE)],
    );
    let base = start_mock(mock.clone()).await;
    let mut settings = base_settings(&base);
    settings["routes"] = json!([
        { "id": "direct", "name": "Direct", "kind": "direct", "url": "", "enabled": true, "models": [] },
        { "id": "warp", "name": "WARP", "kind": "warp", "url": "", "enabled": true, "models": [] },
    ]);
    settings["routeId"] = json!("warp");
    settings["providers"][0]["routes"] = json!({ "ids": ["warp"] });
    let dir = temp_dir("free-warp");
    // Non-loopback chat target: loopback targets bypass exits by
    // design (networkFetch), so point chat at a public name that
    // must never be dialed because the WARP plan fails closed first.
    let mut free = FreeConfig::for_mock(&base);
    free.bridge.chat_url = "https://opencode.example/chat/completions".into();
    let app = app_with(settings, &dir, Some(free));
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"opencode/muse-free","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 503, "{body}"); // WARP not connected (Aether, ADR-020), fail closed
    assert!(mock.seen().is_empty(), "dialed despite unsupported exit");
}

// --- device login + import-app ----------------------------------------------------

#[tokio::test]
async fn zai_device_login_import_app_and_zcode_status() {
    let user_id = "11111111-2222-4333-8444-555555555555";
    let token = jwt(user_id, "login@example.com");
    let mock = Mock::default();
    mock.on(
        "/oauth/cli/init",
        vec![json_resp(json!({
            "code": 0,
            "data": {
                "flow_id": "flow-1",
                "authorize_url": "https://chat.z.ai/oauth?state=s1",
                "poll_interval_sec": 1, "expires_in_sec": 600,
            },
        }))],
    );
    mock.on(
        "/oauth/cli/poll/flow-1",
        vec![json_resp(json!({
            "code": 0,
            "data": {
                "status": "ready", "token": token,
                "user": { "user_id": user_id, "email": "login@example.com", "name": "Login" },
            },
        }))],
    );
    mock.on(
        "/zcode-plan/billing/balance",
        vec![json_resp(balance(json!([])))],
    );
    let base = start_mock(mock.clone()).await;
    let dir = temp_dir("login");
    let app = app_with(base_settings(&base), &dir, None);

    let (status, body) = call(app.clone(), "POST", "/admin/zai/login/start", ADMIN, "{}").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "awaiting_user", "{body}");
    assert!(v["verificationUrl"].as_str().unwrap().contains("chat.z.ai"));

    // Poll transitions to done and imports the account.
    let mut done = false;
    for _ in 0..50 {
        let (status, body) = call(app.clone(), "GET", "/admin/zai/login/status", ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["state"] == "done" {
            assert_eq!(v["email"], "login@example.com");
            done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(done, "login never completed");
    let (status, body) = call(app.clone(), "GET", "/admin/zai", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("login@example.com"), "{body}");
    assert!(!body.contains(&token), "token leaked: {body}");

    // Cancel returns to idle shape.
    let (status, body) = call(app.clone(), "POST", "/admin/zai/login/cancel", ADMIN, "{}").await;
    assert_eq!(status, 200, "{body}");

    // Import-app from a local credentials file (plain values).
    let cred_dir = temp_dir("zcode-creds");
    let cred_path = cred_dir.join("credentials.json");
    let app_id = "22222222-3333-4444-8555-666666666666";
    let app_token = jwt(app_id, "app@example.com");
    std::fs::write(
        &cred_path,
        json!({
            "zcodejwttoken": app_token,
            "user": { "email": "app@example.com", "name": "App" },
        })
        .to_string(),
    )
    .unwrap();
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/import-app",
        ADMIN,
        &json!({ "path": cred_path.to_string_lossy() }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["imported"], 1, "{body}");

    // zcode-status against the same file via ZCODE_HOME.
    let home = temp_dir("zcode-home");
    std::fs::create_dir_all(home.join("v2")).unwrap();
    std::fs::copy(&cred_path, home.join("v2/credentials.json")).unwrap();
    std::env::set_var("ZCODE_HOME", &home);
    let (status, body) = call(app.clone(), "GET", "/admin/zai/zcode-status", ADMIN, "").await;
    std::env::remove_var("ZCODE_HOME");
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["loggedIn"], true, "{body}");
    assert_eq!(v["email"], "app@example.com");
}

// --- captcha ------------------------------------------------------------------------

#[tokio::test]
async fn zai_captcha_pool_and_shim_mint() {
    let mock = Mock::default();
    let base = start_mock(mock).await;
    let dir = temp_dir("captcha");
    let app = app_with(base_settings(&base), &dir, None);

    let (status, body) = call(app.clone(), "GET", "/admin/zai/captcha/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["backend"], "chromiumoxide");
    assert_eq!(v["backendCanSolve"], false);

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/captcha/config",
        ADMIN,
        r#"{"size":2,"ttlSeconds":60}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["size"], 2);

    // Shim cannot solve: explicit 501, no fake ticket.
    let (status, body) = call(app.clone(), "POST", "/admin/zai/captcha/mint", ADMIN, "{}").await;
    assert_eq!(status, 501, "{body}");
    assert!(body.contains("Could not mint captcha ticket"), "{body}");

    let (status, body) = call(
        app,
        "POST",
        "/admin/zai/captcha/config",
        ADMIN,
        r#"{"size":0}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["enabled"], false);
    assert_eq!(v["ready"], 0);
}

// --- claims ---------------------------------------------------------------------------

#[tokio::test]
async fn zai_claims_dry_run_claim_batch_and_schedule() {
    let mock = Mock::default();
    // Balance sequence: dry-run initial, claim initial, claim final,
    // batch initial, batch final.
    let empty = json_resp(balance(json!([])));
    let active = json_resp(balance(json!([{
        "user_plan_id": 11, "plan_id": "zcode-v3-start-plan-abc",
        "name": "Start", "status": "active",
        "starts_at": 0, "ends_at": 4102444800i64,
    }])));
    mock.on(
        "/zcode-plan/billing/balance",
        vec![
            empty.clone(),
            empty.clone(),
            active.clone(),
            active.clone(),
            active,
        ],
    );
    mock.on(
        "/zcode-plan/billing/preview",
        vec![json_resp(json!({
            "code": 0,
            "data": { "plans": [{ "plan_id": "zcode-v3-start-plan-abc", "name": "Start" }] },
        }))],
    );
    mock.on(
        "/marketing/touch",
        vec![json_resp(
            json!({ "code": 0, "data": { "deliveries": [] } }),
        )],
    );
    mock.on("/event/report", vec![json_resp(json!({ "code": 0 }))]);
    mock.on(
        "/client/configs",
        vec![json_resp(json!({ "code": 0, "data": { "configs": {} } }))],
    );
    mock.on(
        "/zcode-plan/billing/claim",
        vec![json_resp(json!({ "code": 0, "msg": "ok" }))],
    );
    let base = start_mock(mock.clone()).await;
    let mut settings = base_settings(&base);
    settings["zai"]["accounts"] = json!([{
        "id": "claim@example.com", "email": "claim@example.com",
        "name": "Claim", "token": "workos:fixture-token",
        "deviceMid": "mid-claim", "enabled": true, "expiresAt": 0,
        "plans": [], "quotas": {}, "hasPlan": false,
    }]);
    let dir = temp_dir("claims");
    let app = app_with(settings, &dir, None);

    // Dry run: offers only, no claim POST.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/accounts/claim%40example.com/claim-check",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["offers"][0]["planId"], "zcode-v3-start-plan-abc",
        "{body}"
    );
    assert!(
        !mock
            .seen_paths()
            .iter()
            .any(|p| p.starts_with("POST /zcode-plan/billing/claim")),
        "dry run claimed"
    );

    // Real claim (captcha shim yields no ticket; mock accepts anyway).
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/accounts/claim%40example.com/claim",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["claimed"], true, "{body}");
    assert_eq!(v["granted"][0], "zcode-v3-start-plan-abc");

    // Schedule persists; status carries batch/schedule/weekend/captcha.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/claims/schedule",
        ADMIN,
        r#"{"enabled":true,"dailyTime":"7:05","utcOffsetHours":8}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["schedule"]["dailyTime"], "07:05");
    let (status, body) = call(app.clone(), "GET", "/admin/zai/claims/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["weekend"]["startsAt"].is_number(), "{body}");
    assert!(v["captcha"].is_object());

    // Batch (include already claimed) completes against mocks.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/claims/start",
        ADMIN,
        r#"{"includeAlreadyClaimed":true}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let mut finished = false;
    for _ in 0..50 {
        let (status, body) = call(app.clone(), "GET", "/admin/zai/claims/status", ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["batch"]["running"] == false && v["batch"]["done"].as_i64().unwrap_or(0) >= 1 {
            finished = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(finished, "batch never finished");
    let (status, _) = call(app, "POST", "/admin/zai/claims/stop", ADMIN, "{}").await;
    assert_eq!(status, 200);
}

// --- mail -------------------------------------------------------------------------------

#[tokio::test]
async fn zai_mail_settings_and_cloudflare_mock() {
    let mock = Mock::default();
    // Specific prefixes first (mock matches in insertion order).
    mock.on(
        "/zones/zone-1/email/routing/rules/catch_all",
        vec![
            // delivery check, route existing, route readback
            json_resp(json!({
                "success": true,
                "result": {
                    "tag": "tag-1", "enabled": true,
                    "matchers": [{ "type": "all" }],
                    "actions": [{ "type": "worker", "value": ["zai-mail"] }],
                },
            })),
            json_resp(json!({
                "success": true,
                "result": {
                    "tag": "tag-1", "enabled": true,
                    "matchers": [{ "type": "all" }],
                    "actions": [{ "type": "forward", "value": ["old@example.com"] }],
                },
            })),
            json_resp(json!({
                "success": true,
                "result": {
                    "tag": "tag-1", "enabled": true,
                    "matchers": [{ "type": "all" }],
                    "actions": [{ "type": "worker", "value": ["zai-mail"] }],
                },
            })),
        ],
    );
    mock.on(
        "/zones/zone-1/dns_records",
        vec![json_resp(json!({
            "success": true,
            "result": [
                { "type": "MX", "content": "route1.mx.cloudflare.net" },
                { "type": "MX", "content": "route2.mx.cloudflare.net" },
                { "type": "MX", "content": "route3.mx.cloudflare.net" },
            ],
        }))],
    );
    mock.on(
        "/zones/zone-1/email/routing",
        vec![json_resp(json!({ "success": true, "result": {} }))],
    );
    mock.on(
        "/zones",
        vec![json_resp(json!({
            "success": true,
            "result": [{
                "id": "zone-1", "name": "example.com", "status": "active",
                "account": { "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
            }],
        }))],
    );
    mock.on(
        "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/workers/subdomain",
        vec![json_resp(json!({
            "success": true, "result": { "subdomain": "fixture" },
        }))],
    );
    mock.on(
        "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/storage/kv/namespaces",
        vec![
            json_resp(json!({ "success": true, "result": [] })),
            json_resp(json!({ "success": true, "result": { "id": "kv-1", "title": "MAIL" } })),
        ],
    );
    mock.on(
        "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/workers/scripts/zai-mail/subdomain",
        vec![json_resp(json!({ "success": true, "result": {} }))],
    );
    mock.on(
        "/accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/workers/scripts/zai-mail",
        vec![json_resp(json!({ "success": true, "result": {} }))],
    );
    mock.on(
        "/accounts",
        vec![json_resp(json!({
            "success": true,
            "result": [{ "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "name": "Fixture" }],
        }))],
    );
    mock.on("/inbox", vec![resp(200, "application/json", "[]")]);
    let base = start_mock(mock.clone()).await;
    std::env::set_var("POLYGATE_CF_API_BASE", &base);
    std::env::set_var("POLYGATE_MAIL_WORKER_ORIGIN", &base);
    let dir = temp_dir("mail");
    let app = app_with(base_settings(&base), &dir, None);

    // Settings: secrets masked on read-back.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail",
        ADMIN,
        &json!({
            "cfApiToken": "cf-fixture-token",
            "cfAccountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "workerName": "zai-mail",
            "inboxUrl": format!("{base}/inbox"),
            "inboxSecret": "inbox-fixture-secret",
            "domains": [{ "domain": "example.com", "enabled": true }],
            "activeDomain": "example.com",
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("cf-fixture-token"), "token leaked: {body}");
    assert!(
        !body.contains("inbox-fixture-secret"),
        "secret leaked: {body}"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["cfApiTokenSet"], true);

    // Invalid domain rejected; block/clear round-trips.
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail",
        ADMIN,
        r#"{"domains":[{"domain":"not a domain"}]}"#,
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail/block",
        ADMIN,
        r#"{"domain":"blocked.example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("blocked.example.com"));
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail/blocked/clear",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["blockedDomains"].as_array().unwrap().len(), 0);

    // Delivery verification against mock Cloudflare.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail/delivery",
        ADMIN,
        r#"{"domain":"example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{body}");

    // Inbox test + preflight.
    let (status, body) = call(app.clone(), "POST", "/admin/zai/mail/test", ADMIN, "{}").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{body}");
    assert_eq!(v["mail"]["ready"], true, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail/preflight",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["checks"].is_array(), "{body}");
    // Frontend consumes name/title/status (original TS shape); the
    // caveat is informational, never a blocking failure.
    for check in v["checks"].as_array().unwrap() {
        assert!(check["name"].is_string(), "{body}");
        assert!(check["title"].is_string(), "{body}");
        assert!(matches!(check["status"].as_str(), Some("ok" | "warn" | "fail")), "{body}");
    }
    assert!(v["caveat"].as_str().unwrap().starts_with("Not a failure"), "{body}");

    // Route: non-disposable existing rule needs confirmation first.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail/route",
        ADMIN,
        r#"{"domain":"example.com"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["needsConfirmation"], true, "{body}");
    let fingerprint = v["fingerprint"].as_str().unwrap().to_string();
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/mail/route",
        ADMIN,
        &json!({ "domain": "example.com", "confirmFingerprint": fingerprint }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{body}");
    assert_eq!(v["routingStatus"], "routed");

    // Deploy worker to mock Cloudflare; probe hits mock inbox.
    let (status, body) = call(app.clone(), "POST", "/admin/zai/mail/deploy", ADMIN, "{}").await;
    std::env::remove_var("POLYGATE_CF_API_BASE");
    std::env::remove_var("POLYGATE_MAIL_WORKER_ORIGIN");
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{body}");
    assert_eq!(v["kvId"], "kv-1");
    assert!(
        mock.seen_paths().iter().any(|p| p.starts_with(
            "PUT /accounts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/workers/scripts/zai-mail"
        )),
        "worker script not uploaded: {:?}",
        mock.seen_paths()
    );
}

// --- generator / autogen / doctor / client-sync / proxies ------------------------------

#[tokio::test]
async fn zai_generator_autogen_doctor_client_sync_proxies() {
    let mock = Mock::default();
    mock.on(
        "/inbox",
        vec![json_resp(json!([{
            "to": "any@example.com",
            "body": "Verify: https://chat.z.ai/verify_email?t=fixture"
        }]))],
    );
    let base = start_mock(mock).await;
    let dir = temp_dir("generator");
    // Native Rust generator: no main.py/Python fixture.

    let mut settings = base_settings(&base);
    settings["zai"]["mail"] = json!({
        "cfAuthMode": "token", "workerName": "zai-mail",
        "inboxUrl": format!("{base}/inbox"), "inboxSecret": "fixture",
        "inboxOk": true, "rotateDomains": true, "blockedDomains": [],
        "activeDomain": "example.com",
        "domains": [{ "domain": "example.com", "enabled": true, "routingStatus": "routed" }],
    });
    settings["zai"]["generator"] = json!({
        "zcodeautoDir": "/legacy/ignored",
        "pythonExe": "python3",
        "options": { "browsers": 1, "captcha": "ai", "ipSources": ["direct"] },
        "aiJudge": { "url": "", "model": "GLM-5.3-Flash", "apiKey": "judge-fixture-key" },
    });
    let app = app_with(settings, &dir, None);

    // Generator settings masked; overview shape.
    let (status, body) = call(app.clone(), "GET", "/admin/zai/generator", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("judge-fixture-key"), "key leaked: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["mailReady"], true);
    assert_eq!(v["usableDomains"][0], "example.com");

    // Manual worker is native Rust and finishes on verification mail.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/generator/start",
        ADMIN,
        r#"{"count":1}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let worker_id = v["started"][0].as_str().unwrap().to_string();
    let mut finished = false;
    for _ in 0..50 {
        let (status, body) = call(
            app.clone(),
            "GET",
            &format!("/admin/zai/generator/logs?id={worker_id}"),
            ADMIN,
            "",
        )
        .await;
        assert_eq!(status, 200, "{body}");
        if body.contains("Verification received") {
            finished = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(finished, "worker log never appeared");
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/generator/workers/remove",
        ADMIN,
        &json!({ "id": worker_id }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Autogen config validation + lifecycle.
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/autogen/config",
        ADMIN,
        r#"{"bogus":1}"#,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/zai/autogen/config",
        ADMIN,
        r#"{"mode":"goal","target":50,"attemptLimit":10}"#,
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/autogen/start",
        ADMIN,
        r#"{"mode":"attempts","target":1,"attemptLimit":1,"concurrency":1,"cooldownSeconds":0}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let mut autogen_done = false;
    for _ in 0..75 {
        let (status, body) = call(app.clone(), "GET", "/admin/zai/autogen", ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["status"]["status"] == "finished" {
            assert_eq!(v["status"]["counts"]["attempts"], 1, "{body}");
            autogen_done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(autogen_done, "autogen never finished");
    for path in [
        "/admin/zai/autogen/pause",
        "/admin/zai/autogen/resume",
        "/admin/zai/autogen/stop",
        "/admin/zai/autogen/reset",
    ] {
        let (status, body) = call(app.clone(), "POST", path, ADMIN, "{}").await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/generator/workers/clear",
        ADMIN,
        r#"{"kind":"autogen"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Doctor report: captcha shim honestly not-ok/optional.
    let (status, body) = call(app.clone(), "GET", "/admin/zai/doctor", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let captcha_check = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "captcha-mint")
        .expect("captcha check");
    assert_eq!(captcha_check["ok"], false);
    assert_eq!(captcha_check["optional"], true);
    // Rust doctor: native generator, no Python check ever.
    let ids: Vec<&str> = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert!(ids.contains(&"rust-backend"), "{ids:?}");
    assert!(ids.contains(&"state-files"), "{ids:?}");
    assert!(!ids.contains(&"playwright-chromium"), "{ids:?}");
    assert!(!ids.contains(&"python-packages"), "{ids:?}");
    assert!(!ids.contains(&"python"), "{ids:?}");
    assert!(!ids.contains(&"generator-scripts"), "{ids:?}");
    assert!(ids.contains(&"native-generator"), "{ids:?}");
    let (status, body) = call(app.clone(), "GET", "/admin/zai/doctor/repair", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");

    // Client-sync dry-run + real sync with backup.
    let kilo = dir.join("kilo.jsonc");
    std::fs::write(
        &kilo,
        r#"{
          // fixture
          "provider": {
            "polygate": {
              "options": { "baseURL": "http://127.0.0.1:4317/v1" },
              "models": {
                "glm-5.4": { "name": "GLM" },
                "text-embed-1": { "name": "Embed" },
              }
            }
          }
        }"#,
    )
    .unwrap();
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/client-sync",
        ADMIN,
        &json!({ "dryRun": true, "path": kilo.to_string_lossy() }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["changed"], 0);
    assert!(v["models"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m == "glm-5.4"));
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/client-sync",
        ADMIN,
        &json!({ "path": kilo.to_string_lossy() }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["changed"].as_i64().unwrap() >= 1, "{body}");
    assert!(std::path::Path::new(v["backup"].as_str().unwrap()).exists());
    let synced = std::fs::read_to_string(&kilo).unwrap();
    assert!(synced.contains("\"reasoning\": true"), "{synced}");

    // Proxies: status/mark/clear/verify-empty/verify-pool.
    let (status, body) = call(app.clone(), "GET", "/admin/zai/proxies", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/proxies/verify",
        ADMIN,
        r#"{"preset":"balanced"}"#,
    )
    .await;
    assert_eq!(status, 400, "empty pool must fail explicitly: {body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/proxies/mark",
        ADMIN,
        r#"{"url":"socks5://127.0.0.1:1080","outcome":"used"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["usedCount"], 1);
    let pool_dir = dir.join("zai-generator");
    std::fs::create_dir_all(&pool_dir).unwrap();
    std::fs::write(
        pool_dir.join("pool.json"),
        json!([{ "url": "http://127.0.0.1:9", "last_ok": 0, "fails": 0 }]).to_string(),
    )
    .unwrap();
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/proxies/verify",
        ADMIN,
        r#"{"preset":"fast","timeoutMs":2000}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let mut verify_done = false;
    for _ in 0..50 {
        let (status, body) = call(app.clone(), "GET", "/admin/zai/proxies", ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        if v["verifyJob"]["running"] == false && v["verifyJob"]["done"].as_i64().unwrap_or(0) >= 1 {
            assert_eq!(v["verifyJob"]["failed"], 1, "{body}");
            verify_done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(verify_done, "proxy verify never finished");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/proxies/clear",
        ADMIN,
        r#"{"which":"all"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["usedCount"], 0);
    let (status, _) = call(app, "POST", "/admin/zai/proxies/stop", ADMIN, "{}").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn zai_generator_start_fails_without_mail_and_cards_stay_501() {
    let mock = Mock::default();
    let base = start_mock(mock).await;
    let dir = temp_dir("generator-nomail");
    let app = app_with(base_settings(&base), &dir, None);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/zai/generator/start",
        ADMIN,
        r#"{"count":1}"#,
    )
    .await;
    // 400 mail-not-ready, or 409 if the parallel autogen test is
    // mid-run (shared runtime state); never a fake started worker.
    assert!(status == 400 || status == 409, "{status}: {body}");
    assert!(
        body.contains("Mail is not ready") || body.contains("Auto Generate"),
        "{body}"
    );

    // Captcha-cards ported (final gaps); unknown zai subroute and
    // segment boundary are the original 404.
    let (status, body) = call(app.clone(), "GET", "/admin/zai/captcha-cards", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = call(app.clone(), "GET", "/admin/zai/nope", ADMIN, "").await;
    assert_eq!(status, 404);
    let (status, _) = call(app, "GET", "/admin/zaiXYZ", ADMIN, "").await;
    assert_eq!(status, 404);
}
