//! DeepAI OAuth login, desktop import/app-status, Fix Routing and
//! proof-helper protocol. Offline only: mock DeepAI upstream + mock
//! HTTP proxies on 127.0.0.1, temp state/credential dirs, a local
//! shell-script proof helper. One sequential test: login/routing/
//! proof workers are process-global runtime state.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::admin_deepai::start_fix_with_candidates;
use backend_rs::config::Config;
use backend_rs::engines::Candidate;
use backend_rs::gateway::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

// --- mock servers ---------------------------------------------------------------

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
    fn seen_matching(&self, needle: &str) -> Vec<Value> {
        self.seen()
            .into_iter()
            .filter(|r| r["path"].as_str().unwrap_or_default().contains(needle))
            .collect()
    }
}

/// Plain mock upstream (origin-form paths).
async fn start_mock(mock: Mock) -> String {
    start_server(mock, false).await
}

/// Mock HTTP proxy: answers absolute-form requests itself (clean) or
/// with a WAF page (dirty), recording every request line it receives.
async fn start_proxy(clean: bool) -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sink = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let sink = sink.clone();
            tokio::spawn(async move {
                let (line, _headers, _body) = read_request(&mut socket).await;
                sink.lock().unwrap().push(line.clone());
                let (status, ct, body) = if !clean {
                    (
                        403,
                        "text/html",
                        "<html><title>403 Forbidden</title></html>".to_string(),
                    )
                } else if line.contains("/deepai_code/chat/completions") {
                    (
                        200,
                        "application/json",
                        json!({ "choices": [{ "message": { "content": "OK" } }] }).to_string(),
                    )
                } else {
                    (
                        200,
                        "application/json",
                        json!({ "enabled": true }).to_string(),
                    )
                };
                write_response(&mut socket, status, ct, &body).await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> (String, Value, String) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return (String::new(), json!({}), String::new()),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 1_048_576 {
                    return (String::new(), json!({}), String::new());
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default().to_string();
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
    let body =
        String::from_utf8_lossy(&buf[header_end..(header_end + content_length).min(buf.len())])
            .to_string();
    (request_line, Value::Object(headers), body)
}

async fn write_response(socket: &mut tokio::net::TcpStream, status: u16, ct: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let out = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {ct}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = socket.write_all(out.as_bytes()).await;
    let _ = socket.shutdown().await;
}

async fn start_server(mock: Mock, _proxy: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mock = mock.clone();
            tokio::spawn(async move {
                let (line, headers, body) = read_request(&mut socket).await;
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                mock.seen.lock().unwrap().push(json!({
                    "method": method, "path": path, "headers": headers, "body": body,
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
                write_response(
                    &mut socket,
                    response.status,
                    &response.content_type,
                    &response.body,
                )
                .await;
            });
        }
    });
    format!("http://{addr}")
}

// --- app fixture ------------------------------------------------------------------

const ADMIN: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];
const KEY: &[(&str, &str)] = &[
    ("authorization", "Bearer pg_fixture"),
    ("content-type", "application/json"),
];
const NONCE: &str = "0123456789abcdef0123456789abcdef";
const PROOF: &str = "abcdef0123456789abcdef0123456789";

fn settings(base: &str) -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 0, "fallback": false,
        "strategy": "single", "routeId": "direct",
        "providers": [
            { "id": "deepai", "name": "DeepAI", "kind": "deepai", "enabled": true,
              "baseUrl": base, "apiKey": "", "models": [], "routeId": "" },
        ],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct",
                     "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture",
                   "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
        "deepai": {
            "origin": "", "lane": "", "proofMode": "off", "proofHelper": "",
            "accounts": [
                { "id": "d1", "name": "Deep One", "apiKey": "deepai-key-one",
                  "enabled": true, "group": "default", "status": "ok",
                  "machineId": "11111111-2222-4333-8444-555555555555",
                  "checkInNonce": NONCE, "failures": 0 },
            ],
        },
    })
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

fn query_param(url: &str, name: &str) -> String {
    url.split('?')
        .nth(1)
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .unwrap_or_default()
}

#[tokio::test]
async fn deepai_oauth_import_routing_proof() {
    // Isolated dirs + deterministic exchange backoff.
    let root = std::env::temp_dir().join(format!("polygate-deepai-test-{}", std::process::id()));
    let state_dir = root.join("state");
    let cred_dir = root.join("creds");
    let home_dir = root.join("home");
    for dir in [&state_dir, &cred_dir, &home_dir] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::env::set_var("POLYGATE_DEEPAI_EXCHANGE_BACKOFF_MS", "0");
    std::env::set_var("T3CODE_HOME", &cred_dir);
    std::env::set_var("DEEPAI_CODE_HOME", &cred_dir);
    std::env::set_var("HOME", &home_dir);

    let mock = Mock::default();
    // Exchange: manual flow succeeds on v2; loopback flow 404s on v2
    // and falls back to the v1 endpoint.
    mock.on(
        "/deepai_code/desktop_auth/exchange/v2/",
        vec![
            json_resp(
                json!({ "api_key": "oauth-secret-key", "username": "OAuth User", "is_pro": true }),
            ),
            resp(404, "application/json", r#"{"error":"not found"}"#),
        ],
    );
    mock.on(
        "/deepai_code/desktop_auth/exchange/",
        vec![json_resp(
            json!({ "apiKey": "oauth-secret-key", "username": "OAuth User", "isPro": true }),
        )],
    );
    mock.on(
        "/deepai_code/theos",
        vec![json_resp(json!({
            "theos": { "balance": 42.5, "remaining": 42.5 },
            "nonce": NONCE,
        }))],
    );
    mock.on(
        "/deepai_code/chat/completions",
        vec![resp(
            200,
            "text/event-stream",
            "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"hello deepai\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"c1\",\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\ndata: [DONE]\n\n",
        )],
    );
    let base = start_mock(mock.clone()).await;

    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some(state_dir.to_string_lossy().into_owned()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(
        config,
        [7u8; 32],
        "test-admin-token-123".into(),
        settings(&base),
    )
    .with_models(vec![json!({
        "id": "deepai/glm-5.3-flash", "upstreamId": "glm-5.3-flash",
        "providerId": "deepai", "name": "glm-5.3-flash", "context": 128000,
        "output": 4096, "reasoning": true, "tools": true,
        "state": "available", "latency": 10, "score": 80, "priority": 100,
        "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
    })]);
    let app = router(state.clone());

    // Gate + unknown subroute: 401 unauthenticated, 404 (never 501).
    let (status, _) = call(app.clone(), "GET", "/admin/deepai/routing", &[], "").await;
    assert_eq!(status, 401);
    let (status, body) = call(app.clone(), "POST", "/admin/deepai/nope", ADMIN, "{}").await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("Endpoint not found"), "{body}");

    // --- OAuth: manual callback -------------------------------------------
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/start",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "pending", "{v}");
    assert_eq!(v["running"], true);
    assert_eq!(v["callbackListening"], true, "{v}");
    let auth_url = v["authUrl"].as_str().unwrap().to_string();
    assert!(
        auth_url.contains("/deepai_code/desktop_auth/?"),
        "{auth_url}"
    );
    assert!(
        auth_url.contains("code_challenge_method=S256"),
        "{auth_url}"
    );
    assert!(!query_param(&auth_url, "code_challenge").is_empty());
    let login_state = query_param(&auth_url, "state");
    assert_eq!(login_state.len(), 64, "{auth_url}");
    assert!(
        v["redirectUri"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:"),
        "{v}"
    );
    assert!(!body.contains("code_verifier"), "verifier leaked: {body}");

    // Wrong state -> 400, session stays pending.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/callback",
        ADMIN,
        &json!({ "code": "auth-code-1", "state": "deadbeef" }).to_string(),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let callback_url = format!(
        "{}?code=auth-code-1&state={login_state}",
        v["redirectUri"].as_str().unwrap()
    );
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/callback",
        ADMIN,
        &json!({ "url": callback_url }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("oauth-secret-key"), "key leaked: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "succeeded", "{v}");
    assert_eq!(v["account"]["source"], "oauth", "{v}");
    assert_eq!(v["account"]["name"], "OAuth User", "{v}");
    assert_eq!(v["account"]["isPro"], true, "{v}");

    // Exchange carried code + PKCE verifier to the mock origin only.
    let exchanges = mock.seen_matching("desktop_auth/exchange");
    assert_eq!(exchanges.len(), 1);
    let sent: Value = serde_json::from_str(exchanges[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(sent["code"], "auth-code-1");
    assert_eq!(sent["code_verifier"].as_str().unwrap().len(), 43);

    // Repeat callback -> 409 conflict.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/callback",
        ADMIN,
        &json!({ "code": "auth-code-1", "state": login_state }).to_string(),
    )
    .await;
    assert_eq!(status, 409, "{body}");

    // Public account list never carries the key.
    let (status, body) = call(app.clone(), "GET", "/admin/deepai", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("oauth-secret-key"), "{body}");

    // --- OAuth: loopback callback + v1 fallback ----------------------------
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/start",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let redirect = v["redirectUri"].as_str().unwrap().to_string();
    let login_state = query_param(v["authUrl"].as_str().unwrap(), "state");
    let addr = redirect
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let mut sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
    sock.write_all(
        format!(
            "GET /auth-callback?code=auth-code-2&state={login_state} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut reply = String::new();
    sock.read_to_string(&mut reply).await.unwrap();
    assert!(reply.contains("200"), "{reply}");
    assert!(reply.contains("Signed in to DeepAI Code"), "{reply}");
    let (status, body) = call(app.clone(), "GET", "/admin/deepai/login/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "succeeded", "{v}");
    // Same key re-enrolled: updated in place, still one oauth account.
    let settings_now = state.settings_snapshot();
    let oauth_accounts = settings_now["deepai"]["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["apiKey"] == "oauth-secret-key")
        .count();
    assert_eq!(oauth_accounts, 1);
    assert_eq!(
        mock.seen_matching("desktop_auth/exchange").len(),
        3,
        "v2 404 -> v1"
    );

    // Cancel is truthful runtime state.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/start",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/login/cancel",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "cancelled", "{v}");
    assert_eq!(v["running"], false);

    // --- Import-app / app-status -------------------------------------------
    let (status, body) = call(app.clone(), "GET", "/admin/deepai/app-status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["found"], false, "{v}");
    let (status, body) = call(app.clone(), "POST", "/admin/deepai/import-app", ADMIN, "{}").await;
    assert_eq!(status, 404, "{body}");

    std::fs::write(
        cred_dir.join("deepai-account.bin"),
        json!({ "apiKey": "app-secret-key", "username": "App User", "isPro": false }).to_string(),
    )
    .unwrap();
    let (status, body) = call(app.clone(), "GET", "/admin/deepai/app-status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("app-secret-key"), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["found"], true, "{v}");
    assert_eq!(v["username"], "App User");
    assert_eq!(v["isPro"], false);

    // Forwarded headers break the local-direct trust gate.
    let forwarded: &[(&str, &str)] = &[
        ("authorization", "Bearer test-admin-token-123"),
        ("content-type", "application/json"),
        ("x-forwarded-for", "203.0.113.9"),
    ];
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/import-app",
        forwarded,
        "{}",
    )
    .await;
    assert_eq!(status, 403, "{body}");

    let (status, body) = call(app.clone(), "POST", "/admin/deepai/import-app", ADMIN, "{}").await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("app-secret-key"), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["imported"], true, "{v}");
    assert_eq!(v["account"]["source"], "app", "{v}");
    assert_eq!(v["account"]["name"], "App User", "{v}");

    // --- Fix Routing ---------------------------------------------------------
    let (status, body) = call(app.clone(), "GET", "/admin/deepai/routing", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["running"], false, "{v}");
    assert_eq!(v["sourcesTotal"], 17, "{v}");
    assert_eq!(v["cleanCount"], 0, "{v}");
    assert_eq!(v["routeAttached"], false, "{v}");

    // Empty pool -> original 400 (no public download in tests).
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/fix",
        ADMIN,
        r#"{"fromPool":true}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    // No stored proxies and no explicit proxy -> 400.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/test",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (clean_proxy, clean_seen) = start_proxy(true).await;
    let (dirty_proxy, _dirty_seen) = start_proxy(false).await;
    let candidate = |url: &str| {
        let parsed = url.trim_start_matches("http://");
        let (host, port) = parsed.split_once(':').unwrap();
        Candidate {
            url: url.to_string(),
            proxy: url.to_string(),
            proto: "http".into(),
            host: host.to_string(),
            port: port.parse().unwrap(),
        }
    };
    let started = start_fix_with_candidates(
        &state,
        vec![candidate(&clean_proxy), candidate(&dirty_proxy)],
        Some("glm-5.3-flash".into()),
        Some(format!("{base}/deepai_code/theos")),
    )
    .expect("fix starts");
    assert_eq!(started["running"], true, "{started}");
    let mut routing = json!({});
    for _ in 0..200 {
        let (status, body) = call(app.clone(), "GET", "/admin/deepai/routing", ADMIN, "").await;
        assert_eq!(status, 200, "{body}");
        routing = serde_json::from_str(&body).unwrap();
        if routing["running"] == false {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(routing["running"], false, "{routing}");
    assert_eq!(routing["cleanCount"], 1, "{routing}");
    assert_eq!(routing["dirty"], 1, "{routing}");
    assert_eq!(routing["chatVerified"], 1, "{routing}");
    assert_eq!(routing["routeAttached"], true, "{routing}");
    assert_eq!(routing["proxies"][0]["url"], clean_proxy, "{routing}");
    // Candidate + chat probes really went through the clean proxy.
    let seen = clean_seen.lock().unwrap().clone();
    assert!(
        seen.iter().any(|l| l.contains("/deepai_code/theos")),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|l| l.contains("/deepai_code/chat/completions")),
        "{seen:?}"
    );
    // Stored clean file + managed route sync.
    let stored_file = state_dir.join("proxies/deepai_clean_proxies.json");
    let stored = std::fs::read_to_string(&stored_file).expect("clean file written");
    assert!(stored.contains(&clean_proxy), "{stored}");
    assert!(!stored.contains(&dirty_proxy), "{stored}");
    let settings_now = state.settings_snapshot();
    let route = settings_now["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "deepai-proxy-pool")
        .expect("managed route")
        .clone();
    assert_eq!(route["enabled"], true, "{route}");
    assert_eq!(route["only"], "deepai", "{route}");
    assert_eq!(route["poolUrls"][0], clean_proxy, "{route}");
    let provider = settings_now["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "deepai")
        .unwrap()
        .clone();
    assert_eq!(
        provider["routes"]["ids"][0], "deepai-proxy-pool",
        "{provider}"
    );

    // routing/test explicit proxy, then retest, then remove (last -> clear).
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/test",
        ADMIN,
        &json!({ "proxyUrl": clean_proxy }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["reply"], "OK", "{v}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/retest",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["cleanCount"], 1, "{v}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/remove",
        ADMIN,
        &json!({ "url": clean_proxy }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["cleanCount"], 0, "{v}");
    assert_eq!(v["routeAttached"], false, "{v}");
    assert!(!stored_file.exists(), "clean file removed with last proxy");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/stop",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/routing/clear",
        ADMIN,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .contains("Cleared DeepAI clean proxy"),
        "{v}"
    );

    // --- Proof helper ---------------------------------------------------------
    let payloads = root.join("proof-payloads.log");
    let spawns = root.join("proof-spawns.log");
    let helper = root.join("proof-helper.sh");
    std::fs::write(
        &helper,
        format!(
            "#!/bin/sh\necho spawn >> {}\nwhile IFS= read -r line; do\n  echo \"$line\" >> {}\n  echo {PROOF}\ndone\n",
            spawns.display(),
            payloads.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/settings",
        ADMIN,
        &json!({ "proofMode": "helper", "proofHelper": helper.to_string_lossy() }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Probe: check-in proof payload carries hashes only.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/probe",
        ADMIN,
        r#"{"id":"d1"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let theos = mock.seen_matching("/deepai_code/theos");
    let last = theos.last().unwrap();
    assert_eq!(last["headers"]["x-deepai-code-proof"], PROOF, "{last}");
    let recorded = std::fs::read_to_string(&payloads).unwrap();
    let payload: Value = serde_json::from_str(recorded.lines().last().unwrap()).unwrap();
    assert_eq!(payload["n"], NONCE, "{payload}");
    let key_hash = backend_rs::vault::to_hex(&Sha256::digest(b"deepai-key-one"));
    assert_eq!(payload["a"], key_hash, "{payload}");
    assert!(payload["m"].is_string() && payload["i"].is_string() && payload["v"].is_string());
    assert!(!recorded.contains("deepai-key-one"), "key in proof payload");

    // Inference: per-call tag over the serialized body hash.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"deepai/glm-5.3-flash","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("hello deepai"), "{body}");
    let chats = mock.seen_matching("/deepai_code/chat/completions");
    let last = chats.last().unwrap();
    assert_eq!(last["headers"]["x-deepai-code-proof"], PROOF, "{last}");
    let recorded = std::fs::read_to_string(&payloads).unwrap();
    let payload: Value = serde_json::from_str(recorded.lines().last().unwrap()).unwrap();
    assert_eq!(payload["n"], NONCE, "{payload}");
    let body_hash =
        backend_rs::vault::to_hex(&Sha256::digest(last["body"].as_str().unwrap().as_bytes()));
    assert_eq!(payload["b"], body_hash, "{payload}");
    assert_eq!(
        std::fs::read_to_string(&spawns).unwrap().lines().count(),
        1,
        "one long-lived helper process"
    );

    // Proof settings change closes helpers: next probe respawns.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/settings",
        ADMIN,
        r#"{"proofMode":"off"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/settings",
        ADMIN,
        r#"{"proofMode":"helper"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/deepai/probe",
        ADMIN,
        r#"{"id":"d1"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        std::fs::read_to_string(&spawns).unwrap().lines().count(),
        2,
        "helper respawned after settings change"
    );

    // Invalid helper output / timeout -> "" (no faked tag).
    let bad = root.join("proof-bad.sh");
    std::fs::write(
        &bad,
        "#!/bin/sh\nwhile IFS= read -r line; do echo not-hex; done\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let value = backend_rs::providers_deepai::proof_helper_ask(
        bad.to_str().unwrap(),
        &json!({ "n": NONCE }),
        std::time::Duration::from_secs(2),
    )
    .await;
    assert_eq!(value, "");
    backend_rs::providers_deepai::close_proof_helpers();

    std::env::remove_var("POLYGATE_DEEPAI_EXCHANGE_BACKOFF_MS");
    let _ = std::fs::remove_dir_all(&root);
}
