//! Streaming inference relay, MCP built-in execution, sidecar
//! control + updates surface. Offline only: mock upstreams, loopback
//! TCP, no live endpoints or credentials.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::{
    BoxFuture, CatalogRequest, ChatRequest, ChatResponse, MockResponse, MockUpstream, Upstream,
    UpstreamError,
};
use backend_rs::streaming::{relay_stream, StreamOptions};
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

fn settings() -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 0, "routeId": "direct",
        "warpProxyPort": 40000,
        "providers": [
            { "id": "mine", "name": "Mine", "kind": "openai", "enabled": true,
              "baseUrl": "https://api.example/v1", "apiKey": "sk-fixture",
              "models": ["model-a"], "routeId": "" },
        ],
        "routes": [
            { "id": "direct", "name": "Direct connection", "kind": "direct",
              "url": "", "enabled": true, "models": [] },
            { "id": "warp", "name": "WARP", "kind": "warp",
              "url": "", "enabled": true, "models": [] },
        ],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture",
                   "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
        "mcp": { "enabled": true, "builtin": true, "servers": [
            { "id": "s1", "name": "files", "enabled": false,
              "transport": "stdio", "command": "true" }
        ]},
    })
}

fn models() -> Vec<Value> {
    vec![json!({
        "id": "mine/model-a", "upstreamId": "model-a", "providerId": "mine",
        "name": "Model A", "context": 128000, "output": 4096,
        "reasoning": false, "tools": true, "state": "available",
        "latency": 100, "score": 80, "priority": 100,
        "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
    })]
}

fn state_with(upstream: Arc<dyn Upstream>) -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings())
        .with_models(models())
        .with_upstream(upstream)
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

const ADMIN: &[(&str, &str)] = &[("authorization", "Bearer test-admin-token-123")];
const ADMIN_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];
const KEY_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer pg_fixture"),
    ("content-type", "application/json"),
];

// --- streaming relay unit behaviour -------------------------------------------

type SettleLog = Arc<Mutex<Vec<(u16, String)>>>;

fn settle_log() -> (SettleLog, backend_rs::streaming::SettleFn) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    (
        log,
        Arc::new(move |status, _text, message| {
            sink.lock().unwrap().push((status, message.to_string()));
        }),
    )
}

#[tokio::test]
async fn relay_is_incremental_and_truncation_is_502() {
    // First chunk is yielded before the upstream produces the rest:
    // poll once with a stalled tail and expect the chunk, not a hang.
    let (log, settle) = settle_log();
    let upstream = Box::pin(
        stream::once(async {
            Ok::<_, String>(Bytes::from(
                "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n",
            ))
        })
        .chain(stream::pending()),
    );
    let mut relay = Box::pin(relay_stream(
        upstream,
        StreamOptions {
            idle_timeout: Duration::from_millis(80),
            ..Default::default()
        },
        None,
        settle,
    ));
    let first = tokio::time::timeout(Duration::from_secs(2), relay.next())
        .await
        .expect("first chunk must not wait for the whole upstream")
        .unwrap()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&first),
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"
    );
    // Idle wall: terminal error + [DONE], outcome 502.
    let mut rest = String::new();
    while let Some(chunk) = relay.next().await {
        rest.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
    }
    assert!(
        rest.contains("upstream stalled past the relay wall"),
        "{rest}"
    );
    assert!(rest.ends_with("data: [DONE]\n\n"), "{rest}");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [(502, "upstream stalled past the relay wall".to_string())]
    );
}

#[tokio::test]
async fn relay_truncated_close_and_disconnect_drop() {
    // Truncated close (no [DONE]/finish): error + [DONE], 502.
    let (log, settle) = settle_log();
    let upstream = Box::pin(stream::iter(vec![Ok::<_, String>(Bytes::from(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
    ))]));
    let mut relay = Box::pin(relay_stream(
        upstream,
        StreamOptions::default(),
        None,
        settle,
    ));
    let mut body = String::new();
    while let Some(chunk) = relay.next().await {
        body.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
    }
    assert!(
        body.contains("Upstream stream ended before a terminal event"),
        "{body}"
    );
    assert!(body.ends_with("data: [DONE]\n\n"));
    assert_eq!(log.lock().unwrap()[0].0, 502);

    // Disconnect: dropping the relay drops upstream and settles 499.
    let (log, settle) = settle_log();
    let dropped = Arc::new(Mutex::new(false));
    struct Guard(Arc<Mutex<bool>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            *self.0.lock().unwrap() = true;
        }
    }
    let guard = Guard(dropped.clone());
    let upstream = Box::pin(stream::unfold((Some(guard), 0), |(guard, n)| async move {
        if n == 0 {
            Some((
                Ok::<_, String>(Bytes::from("data: {\"choices\":[]}\n\n")),
                (guard, 1),
            ))
        } else {
            std::future::pending::<Option<(_, _)>>().await
        }
    }));
    let mut relay = Box::pin(relay_stream(
        upstream,
        StreamOptions::default(),
        None,
        settle,
    ));
    let _ = relay.next().await.unwrap().unwrap();
    drop(relay);
    assert!(
        *dropped.lock().unwrap(),
        "upstream must be dropped on disconnect"
    );
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [(499, "Client disconnected".to_string())]
    );
}

// --- inference integration ------------------------------------------------------

#[tokio::test]
async fn inference_streaming_truncated_records_502() {
    let mock = Arc::new(MockUpstream::new(vec![MockResponse::sse(
        "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"part\"},\"finish_reason\":null}]}\n\n",
    )]));
    let state = state_with(mock);
    let events = state.events.clone();
    let app = router(state);
    let (status, body) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY_JSON,
        r#"{"model":"mine/model-a","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    // Status line is 200 (streaming already started); the terminal
    // event and the recorded outcome carry the 502.
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("part"), "{body}");
    assert!(body.contains("upstream_error"), "{body}");
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    let events = events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e["message"].as_str().is_some_and(|m| m.starts_with("502 "))),
        "recorded 502 expected: {events:?}"
    );
}

/// Upstream that emits one chunk then stalls; records its own drop.
struct StallUpstream {
    dropped: Arc<Mutex<bool>>,
}
impl Upstream for StallUpstream {
    fn chat<'a>(&'a self, _req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>> {
        let dropped = self.dropped.clone();
        Box::pin(async move {
            struct Guard(Arc<Mutex<bool>>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    *self.0.lock().unwrap() = true;
                }
            }
            let guard = Guard(dropped);
            let body = stream::unfold((Some(guard), 0), |(guard, n)| async move {
                if n == 0 {
                    Some((
                        Ok::<_, String>(Bytes::from(
                            "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"first\"},\"finish_reason\":null}]}\n\n",
                        )),
                        (guard, 1),
                    ))
                } else {
                    std::future::pending::<Option<(_, _)>>().await
                }
            });
            Ok(ChatResponse {
                account_id: None,
                relay: Default::default(),
                status: 200,
                content_type: "text/event-stream".into(),
                retry_after: None,
                body: Box::pin(body),
            })
        })
    }
    fn catalog<'a>(
        &'a self,
        _req: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

#[tokio::test]
async fn inference_real_tcp_hangup_cancels_upstream_499() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dropped = Arc::new(Mutex::new(false));
    let state = state_with(Arc::new(StallUpstream {
        dropped: dropped.clone(),
    }));
    let events = state.events.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let payload =
        r#"{"model":"mine/model-a","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let request = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nhost: 127.0.0.1:{}\r\nauthorization: Bearer pg_fixture\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
        addr.port(),
        payload.len(),
        payload
    );
    sock.write_all(request.as_bytes()).await.unwrap();
    // Read until the first streamed chunk arrives, then hang up.
    let mut buf = vec![0u8; 4096];
    let mut seen = String::new();
    for _ in 0..50 {
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect("first chunk over TCP")
            .unwrap();
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        if seen.contains("first") {
            break;
        }
    }
    assert!(seen.contains("200"), "{seen}");
    assert!(seen.contains("first"), "incremental chunk over TCP: {seen}");
    drop(sock);
    // Upstream dropped + 499 recorded, without awaiting the stall.
    for _ in 0..100 {
        if *dropped.lock().unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        *dropped.lock().unwrap(),
        "upstream must be cancelled on hangup"
    );
    for _ in 0..100 {
        let recorded = events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e["message"].as_str().is_some_and(|m| m.starts_with("499 ")));
        if recorded {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e["message"].as_str().is_some_and(|m| m.starts_with("499 "))),
        "recorded 499 expected"
    );
    server.abort();
}

// --- MCP builtins -----------------------------------------------------------------

async fn mcp_call(app: axum::Router, name: &str, args: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": args },
    })
    .to_string();
    let (status, text) = call(app, "POST", "/mcp", KEY_JSON, &body).await;
    assert_eq!(status, 200, "{text}");
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn mcp_builtins_execute_over_gateway_state() {
    let mock = Arc::new(MockUpstream::ok_chat("pong").with_catalog(vec![json!({"id": "model-a"})]));
    let state = state_with(mock);
    state.log_event("warn", "routes", "route wobbled");
    state.log_event("info", "mcp", "hub ready");
    let app = router(state);

    let v = mcp_call(app.clone(), "polygate__gateway_status", json!({})).await;
    let data = &v["result"]["structuredContent"];
    assert_eq!(data["version"], backend_rs::config::VERSION, "{v}");
    assert_eq!(data["usableModels"], 1, "{v}");
    assert_eq!(data["models"]["available"], 1);
    assert_eq!(data["routes"]["enabled"], 2);
    assert_eq!(data["mcpServers"]["total"], 1);

    let v = mcp_call(app.clone(), "polygate__list_models", json!({})).await;
    let items = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["id"], "mine/model-a");
    assert_eq!(items[0]["provider"], "mine");

    let v = mcp_call(app.clone(), "polygate__list_routes", json!({})).await;
    let items = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(items.len(), 2, "{v}");
    assert_eq!(items[0]["default"], true);

    let v = mcp_call(app.clone(), "polygate__recent_errors", json!({})).await;
    let items = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["message"], "route wobbled");

    let v = mcp_call(
        app.clone(),
        "polygate__read_logs",
        json!({ "search": "hub" }),
    )
    .await;
    let items = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["source"], "mcp");

    let v = mcp_call(app.clone(), "polygate__list_mcp_servers", json!({})).await;
    let items = v["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["name"], "files");
    assert_eq!(items[0]["state"], "off");

    // test_route: direct route really tests via the mock upstream.
    let v = mcp_call(
        app.clone(),
        "polygate__test_route",
        json!({ "route": "direct" }),
    )
    .await;
    let data = &v["result"]["structuredContent"];
    assert_eq!(data["ok"], true, "{v}");
    assert_eq!(data["chat"], "ok", "{v}");
    assert_eq!(data["provider"], "Mine");

    // Non-direct route: explicit tool error, never rerouted.
    let v = mcp_call(
        app.clone(),
        "polygate__test_route",
        json!({ "route": "warp" }),
    )
    .await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not ported"),
        "{v}"
    );

    // Unknown route: original wording.
    let v = mcp_call(app, "polygate__test_route", json!({ "route": "nope" })).await;
    assert_eq!(v["result"]["isError"], true, "{v}");
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("list_routes"),
        "{v}"
    );
}

// --- sidecar control + updates ------------------------------------------------------

#[tokio::test]
async fn sidecar_status_settings_and_explicit_unsupported() {
    let state = state_with(Arc::new(MockUpstream::ok_chat("x")));
    let app = router(state);

    let (status, body) = call(app.clone(), "GET", "/admin/warp/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "not_installed");
    assert_eq!(v["connected"], false);
    assert_eq!(v["canSetHelper"], true);
    assert_eq!(v["install"]["automatic"], false);

    let (status, body) = call(app.clone(), "POST", "/admin/warp/connect", ADMIN_JSON, "{}").await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("warp_not_installed"), "{body}");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/warp/settings",
        ADMIN_JSON,
        r#"{"engine":"disabled","pool":3,"port":40001}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["engine"], "disabled");
    assert_eq!(v["state"], "disabled");
    assert_eq!(v["pool"], 3);
    assert_eq!(v["port"], 40001);
    // Connect while disabled: original 400.
    let (status, _) = call(app.clone(), "POST", "/admin/warp/connect", ADMIN_JSON, "{}").await;
    assert_eq!(status, 400);
    // Disconnect is a truthful no-op status.
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/warp/disconnect",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 200);

    let (status, body) = call(app.clone(), "GET", "/admin/psiphon/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["installed"], false);
    assert_eq!(v["running"], false);
    assert!(v["available"].as_array().unwrap().iter().any(|r| r == "US"));
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/psiphon/settings",
        ADMIN_JSON,
        r#"{"regions":["US","DE"],"mode":"single","pinned":"US"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["config"]["regions"], json!(["US", "DE"]));
    assert_eq!(v["regions"][0]["state"], "stopped");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/psiphon/connect",
        ADMIN_JSON,
        "{}",
    )
    .await;
    // No bundled client in the test environment: fail closed 503,
    // never a fake connect (ADR-018).
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("psiphon_not_installed"), "{body}");

    // Surfshark keys: saved, never returned.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/surfshark/keys",
        ADMIN_JSON,
        r#"{"privateKey":"secret-private","publicKey":"pubkey"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("secret-private"), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["keys"]["saved"], true);
    assert_eq!(v["keys"]["publicKey"], "pubkey");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/surfshark/keys/remove",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["keys"]["saved"], false);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/surfshark/connect",
        ADMIN_JSON,
        "{}",
    )
    .await;
    // Wired to the netstack engine: no keys/regions is a truthful
    // 400 validation error now, not a 501 stub.
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("keys") || body.contains("location"), "{body}");

    // Unknown sidecar subpath: original 404, not 501.
    let (status, _) = call(app.clone(), "GET", "/admin/warp/nope", ADMIN, "").await;
    assert_eq!(status, 404);
    // Gate first.
    let (status, _) = call(app, "GET", "/admin/warp/status", &[], "").await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn updates_checker_shape_and_can_install_false() {
    use backend_rs::sidecars::{ReleaseFetcher, UpdateChecker};
    struct MockFetcher;
    #[async_trait::async_trait]
    impl ReleaseFetcher for MockFetcher {
        async fn fetch_latest(&self) -> Result<Value, String> {
            backend_rs::sidecars::release_info(&json!({
                "draft": false, "prerelease": false, "tag_name": "v99.0.0",
                "assets": [],
            }))
        }
    }
    let checker = UpdateChecker::new(Arc::new(MockFetcher));
    let idle = checker.state();
    assert_eq!(idle["status"], "idle");
    assert_eq!(idle["canInstall"], false);
    assert_eq!(idle["currentVersion"], backend_rs::config::VERSION);
    let checked = checker.check(false).await;
    assert_eq!(checked["status"], "available");
    assert_eq!(checked["latestVersion"], "99.0.0");
    assert_eq!(checked["available"], true);
    assert_eq!(checked["canInstall"], false);
    // Cached within the retry window.
    let again = checker.check(false).await;
    assert_eq!(again["checkedAt"], checked["checkedAt"]);
}

#[tokio::test]
async fn psiphon_surfshark_route_toggle_is_control_not_501_regression_2026_12_21() {
    // Bob: toggling Psiphon in Routing returned "Psiphon control is
    // not ported in backend-rs yet". Original admin.ts: toggle =
    // connect/disconnect. No bundled client here, so connect fails
    // closed 503 psiphon_not_installed — never 501 not_ported.
    let mut s = settings();
    s["routes"].as_array_mut().unwrap().push(json!({
        "id": "psiphon", "name": "Psiphon", "kind": "psiphon",
        "url": "psiphon://local", "enabled": false, "managed": true, "models": []
    }));
    s["routes"].as_array_mut().unwrap().push(json!({
        "id": "surfshark", "name": "Surfshark", "kind": "surfshark",
        "url": "surfshark://local", "enabled": false, "managed": true, "models": []
    }));
    s["psiphon"] = json!({"enabled": true, "regions": ["US"]});
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), s)
        .with_models(models())
        .with_upstream(Arc::new(MockUpstream::new(vec![])));
    let app = router(state);
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/routes/toggle",
        ADMIN_JSON,
        r#"{"id":"psiphon","enabled":true}"#,
    )
    .await;
    assert_ne!(status, 501, "{body}");
    assert!(!body.contains("not ported"), "{body}");
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("psiphon_not_installed"), "{body}");
    // Disconnect toggle is a truthful ok (nothing running).
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/routes/toggle",
        ADMIN_JSON,
        r#"{"id":"psiphon","enabled":false}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // Surfshark toggle likewise: validation error, not 501.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/routes/toggle",
        ADMIN_JSON,
        r#"{"id":"surfshark","enabled":true}"#,
    )
    .await;
    assert_ne!(status, 501, "{body}");
    assert!(!body.contains("not ported"), "{body}");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/routes/toggle",
        ADMIN_JSON,
        r#"{"id":"surfshark","enabled":false}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // Status shape keys the dashboard panel reads.
    let (status, body) = call(app.clone(), "GET", "/admin/psiphon/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    for key in [
        "installed",
        "problem",
        "platform",
        "busy",
        "lastError",
        "running",
        "live",
        "config",
        "available",
        "updatedAt",
        "regions",
        "spent",
        "route",
    ] {
        assert!(v.get(key).is_some(), "missing {key}: {body}");
    }
    for key in [
        "enabled",
        "autoStart",
        "regions",
        "mode",
        "pinned",
        "skip",
        "renew",
    ] {
        assert!(
            v["config"].get(key).is_some(),
            "missing config.{key}: {body}"
        );
    }
}

#[tokio::test]
async fn tor_exit_opt_in_status_settings_toggle_regression_2026_12_22() {
    // Tor prototype: disabled by default, status/settings shapes,
    // Routing toggle delegates to connect/disconnect (never 501
    // not_ported), managed route row semantics, and exclusion from
    // auto-rotation spread + failover candidates.
    let mut s = settings();
    s["routes"].as_array_mut().unwrap().push(json!({
        "id": "tor", "name": "Tor", "kind": "proxy",
        "url": "socks5://127.0.0.1:47300", "enabled": false,
        "managed": true, "models": []
    }));
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), s)
        .with_models(models())
        .with_upstream(Arc::new(MockUpstream::new(vec![])));
    let app = router(state);

    // Default: opt-in off, tor-only, bridges auto, autoStart off.
    let (status, body) = call(app.clone(), "GET", "/admin/tor/status", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    for key in [
        "installed",
        "problem",
        "platform",
        "busy",
        "lastError",
        "running",
        "live",
        "ready",
        "state",
        "mode",
        "port",
        "exitIp",
        "location",
        "bootstrap",
        "config",
        "route",
    ] {
        assert!(v.get(key).is_some(), "missing {key}: {body}");
    }
    assert_eq!(v["config"]["enabled"], false);
    assert_eq!(v["config"]["autoStart"], false);
    assert_eq!(v["config"]["mode"], "tor-only");
    assert_eq!(v["config"]["bridges"], "auto");
    assert_eq!(v["running"], false);

    // Connect while disabled: explicit refusal.
    let (status, body) = call(app.clone(), "POST", "/admin/tor/connect", ADMIN_JSON, "{}").await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("tor_disabled"), "{body}");

    // Settings: both modes + bridges validate; tor-reverse refused.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/tor/settings",
        ADMIN_JSON,
        r#"{"enabled":true,"mode":"warp-tor","bridges":"always"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["config"]["mode"], "warp-tor");
    assert_eq!(v["config"]["bridges"], "always");
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/tor/settings",
        ADMIN_JSON,
        r#"{"mode":"tor-reverse"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    // Back to tor-only for the toggle check.
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/tor/settings",
        ADMIN_JSON,
        r#"{"mode":"tor-only","bridges":"auto"}"#,
    )
    .await;
    assert_eq!(status, 200);

    // Routing toggle on: delegates to connect. In this test env the
    // bundled helper may or may not be discoverable from cwd; either
    // a running Tor (200) or an explicit 503 tor_not_installed /
    // tor_helper_changed is truthful — never 501 not_ported.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/routes/toggle",
        ADMIN_JSON,
        r#"{"id":"tor","enabled":true}"#,
    )
    .await;
    assert_ne!(status, 501, "{body}");
    assert!(!body.contains("not ported"), "{body}");
    assert!(
        status == 200 || (status == 503 && body.contains("tor_")),
        "{status} {body}"
    );
    // Toggle off / disconnect is a truthful ok and disables the row.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/admin/tor/disconnect",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["running"], false);

    // Auto-rotation exclusion: even enabled+ready-shaped, tor is in
    // neither the spread nor failover candidates.
    let cfg = json!({
        "routeId": "direct", "rotate": true, "allowDirect": true,
        "routes": [
            {"id": "direct", "kind": "direct", "url": "", "enabled": true, "models": []},
            {"id": "tor", "kind": "proxy", "url": "socks5://127.0.0.1:47300",
             "enabled": true, "managed": true, "models": []},
            {"id": "p1", "kind": "proxy", "url": "socks5://127.0.0.1:1080",
             "enabled": true, "models": []},
        ],
    });
    let spread: Vec<String> = backend_rs::transport::spread_routes(&cfg)
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    assert!(!spread.contains(&"tor".to_string()), "spread {spread:?}");
    assert!(spread.contains(&"p1".to_string()));
    let ready = backend_rs::transport::Readiness {
        warp_ready: false,
        warp_free_ready: false,
        group_ready: [("tor".to_string(), 1)].into_iter().collect(),
        group_live: Default::default(),
        pool_clean_standby: false,
    };
    let router_state = backend_rs::transport::RouterState::default();
    let failover: Vec<String> = backend_rs::transport::failover_routes(
        &router_state,
        &cfg,
        "p1",
        Some("openai"),
        1000,
        &ready,
    )
    .iter()
    .map(|r| r["id"].as_str().unwrap().to_string())
    .collect();
    assert!(
        !failover.contains(&"tor".to_string()),
        "failover {failover:?}"
    );
}
