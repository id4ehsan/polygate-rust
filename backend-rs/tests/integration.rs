//! Integration: mcp-rs hub + admin, agent-rs routes, acme-rs HTTPS
//! admin, wired into the backend gateway. Offline only: downstream
//! MCP servers are disabled or loopback-refused, no live ACME.
use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

fn state_with(desktop: bool, extra: Value) -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        "POLYGATE_DESKTOP" => desktop.then(|| "1".into()),
        _ => None,
    });
    let mut settings = json!({
        "enabled": true,
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct",
                     "url": "", "enabled": true, "models": [] }],
        "keys": [
            { "id": "k1", "name": "Local client", "value": "pg_fixture", "enabled": true },
            { "id": "agent-key", "name": "Polygate Agent", "value": "pg_agent",
              "enabled": true, "agent": true }
        ],
        "providers": [],
        "admin": { "epoch": 0 }
    });
    if let (Some(dst), Some(src)) = (settings.as_object_mut(), extra.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
}

fn state() -> AppState {
    state_with(false, json!({}))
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

const KEY: &[(&str, &str)] = &[("authorization", "Bearer pg_fixture")];
const KEY_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer pg_fixture"),
    ("content-type", "application/json"),
];
const ADMIN: &[(&str, &str)] = &[("authorization", "Bearer test-admin-token-123")];
const ADMIN_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer test-admin-token-123"),
    ("content-type", "application/json"),
];

#[tokio::test]
async fn mcp_hub_methods_and_builtins_wired() {
    let app = router(state());
    // Gate first (recorded shape): no key -> 401 authentication_error + CORS.
    let (status, h, body) = call(app.clone(), "GET", "/mcp", &[], "").await;
    assert_eq!(status, 401);
    assert!(!h.contains_key("access-control-max-age"));
    assert_eq!(h["content-type"], "application/json; charset=utf-8");
    assert!(body.contains("authentication_error"), "{body}");
    // Valid key: GET is 405 (no server-initiated stream), DELETE 204.
    let (status, h, _) = call(app.clone(), "GET", "/mcp", KEY, "").await;
    assert_eq!(status, 405);
    assert_eq!(h["allow"], "POST, DELETE");
    let (status, _, _) = call(app.clone(), "DELETE", "/mcp", KEY, "").await;
    assert_eq!(status, 204);
    let (status, _, _) = call(app.clone(), "OPTIONS", "/mcp", &[], "").await;
    assert_eq!(status, 204);
    // initialize issues a session id; ping and tools/list answer.
    let (status, h, body) = call(
        app.clone(),
        "POST",
        "/mcp",
        KEY_JSON,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1"}}}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(h.contains_key("mcp-session-id"));
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(v["result"]["serverInfo"]["name"], "polygate");
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/mcp",
        KEY_JSON,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"polygate__gateway_status"), "{names:?}");
    assert_eq!(names.len(), 25); // 7 gateway + 8 native Files + 10 native browser
                                 // Built-in execution is wired to gateway state: real status data.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/mcp",
        KEY_JSON,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"polygate__gateway_status","arguments":{}}}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(v["result"]["isError"], true, "{body}");
    assert_eq!(
        v["result"]["structuredContent"]["version"],
        backend_rs::config::VERSION
    );
    // Unknown method / unknown scope / multi-segment scope.
    let (_, _, body) = call(
        app.clone(),
        "POST",
        "/mcp",
        KEY_JSON,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
    )
    .await;
    assert!(body.contains("-32601"), "{body}");
    let (status, _, body) = call(app.clone(), "POST", "/mcp/nope", KEY_JSON, "{}").await;
    assert_eq!(status, 404);
    assert!(body.contains("No MCP server named"), "{body}");
    let (status, _, _) = call(app.clone(), "POST", "/mcp/a/b", KEY_JSON, "{}").await;
    assert_eq!(status, 404);
    // Batch works.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/mcp",
        KEY_JSON,
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn mcp_hub_disabled_is_404_before_auth() {
    let app = router(state_with(
        false,
        json!({ "mcp": { "enabled": false, "builtin": true, "servers": [] } }),
    ));
    let (status, _, body) = call(app, "GET", "/mcp", &[], "").await;
    assert_eq!(status, 404);
    assert!(body.contains("mcp_disabled"), "{body}");
}

#[tokio::test]
async fn admin_mcp_management_round_trip() {
    let st = state();
    let app = router(st.clone());
    // Admin gate.
    let (status, _, _) = call(app.clone(), "GET", "/admin/mcp", &[], "").await;
    assert_eq!(status, 401);
    let (status, _, body) = call(app.clone(), "GET", "/admin/mcp", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["enabled"], true);
    assert_eq!(v["builtinTools"].as_array().unwrap().len(), 25);
    assert_eq!(v["servers"].as_array().unwrap().len(), 0);
    // Add a disabled remote server; status shape + persisted settings.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/mcp/servers",
        ADMIN_JSON,
        r#"{"name":"docs","transport":"http","url":"https://mcp.example.com/mcp","enabled":false}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["name"], "docs");
    assert_eq!(v["status"]["state"], "off");
    let id = v["id"].as_str().unwrap().to_string();
    assert_eq!(st.settings_snapshot()["mcp"]["servers"][0]["name"], "docs");
    // Validation errors come from cleanServer.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/mcp/servers",
        ADMIN_JSON,
        r#"{"name":"Bad Name","transport":"http","url":"https://x.example"}"#,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    // Settings: stale builtin key refused before anything changes.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/mcp/settings",
        ADMIN_JSON,
        r#"{"builtinKeys":["deleted-key"]}"#,
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("stale_keys"), "{body}");
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/mcp/settings",
        ADMIN_JSON,
        r#"{"builtinKeys":["k1"]}"#,
    )
    .await;
    assert_eq!(status, 200);
    // Toggle on against a refused loopback address: settle waits for the
    // attempt, state reports the error honestly (never "ready").
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/mcp/servers",
        ADMIN_JSON,
        &format!(
            r#"{{"id":"{id}","name":"docs","transport":"http","url":"http://127.0.0.1:9/mcp","enabled":true}}"#
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_ne!(v["status"]["state"], "ready", "{body}");
    // Dashboard call of a built-in: wired, returns real status.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/mcp/call",
        ADMIN_JSON,
        r#"{"server":"polygate","tool":"gateway_status","arguments":{}}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("usableModels"), "{body}");
    // Import + delete + unknown route.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/mcp/import",
        ADMIN_JSON,
        r#"{"config":{"mcpServers":{"imported":{"url":"https://mcp.example.com/sse"}}}}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("imported"), "{body}");
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/mcp/servers/delete",
        ADMIN_JSON,
        &format!(r#"{{"id":"{id}"}}"#),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, body) = call(app.clone(), "POST", "/admin/mcp/nope", ADMIN_JSON, "{}").await;
    assert_eq!(status, 404);
    assert!(body.contains("Endpoint not found"), "{body}");
    let (status, _, _) = call(app, "GET", "/admin/mcp/servers", ADMIN, "").await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn admin_agent_desktop_gate_and_sidecar_status() {
    // Server install: desktop-only 404 after the admin gate.
    let app = router(state());
    let (status, _, _) = call(app.clone(), "GET", "/admin/agent/engine", &[], "").await;
    assert_eq!(status, 401);
    let (status, _, body) = call(app.clone(), "GET", "/admin/agent/engine", ADMIN, "").await;
    assert_eq!(status, 404, "{body}");
    assert!(body.contains("desktop app only"), "{body}");
    // Desktop: sidecar engine status is real (ADR-019; on this
    // non-Windows test host the engine is not installed/running),
    // session create fails explicit engine-not-running, catalog real.
    let app = router(state_with(true, json!({})));
    let (status, _, body) = call(app.clone(), "GET", "/admin/agent/engine", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"version\":\"2.6.6\""), "{body}");
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/agent/session/create",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert!(body.contains("agent_engine_not_running"), "{body}");
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/agent/engine/stop",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = call(app.clone(), "GET", "/admin/agent/nope", ADMIN, "").await;
    assert_eq!(status, 404);
    let (status, _, body) = call(app.clone(), "GET", "/admin/agent/events?id=x", ADMIN, "").await;
    assert_eq!(status, 409, "{body}");
    // MCP catalog + selection round-trip through mcp-rs.
    let (status, _, body) = call(app.clone(), "GET", "/admin/agent/mcp", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["enabled"], true);
    let tool = &v["servers"][0]["tools"][0];
    let selection = json!({ "tools": [{
        "server": "polygate",
        "tool": tool["name"],
        "fingerprint": tool["fingerprint"],
    }]});
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/agent/mcp",
        ADMIN_JSON,
        &selection.to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["selected"].as_array().unwrap().len(), 1);
    assert_eq!(v["servers"][0]["tools"][0]["selected"], true);
    // A stale fingerprint is refused.
    let (status, _, _) = call(
        app,
        "POST",
        "/admin/agent/mcp",
        ADMIN_JSON,
        r#"{"tools":[{"server":"polygate","tool":"gateway_status","fingerprint":"stale"}]}"#,
    )
    .await;
    assert_eq!(status, 409);
}

#[tokio::test]
async fn admin_https_status_and_honest_failures() {
    // Desktop: HTTPS admin is a 404, as in the original.
    let app = router(state_with(true, json!({})));
    let (status, _, body) = call(app, "GET", "/admin/https", ADMIN, "").await;
    assert_eq!(status, 404);
    assert!(body.contains("server install"), "{body}");

    let app = router(state());
    let (status, _, _) = call(app.clone(), "GET", "/admin/https", &[], "").await;
    assert_eq!(status, 401);
    let (status, _, body) = call(app.clone(), "GET", "/admin/https", ADMIN, "").await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["mode"], "off");
    assert_eq!(v["httpPort"], 80);
    assert_eq!(v["challengeServer"], false);
    // Renew with no Let's Encrypt mode: 400. Bad apply mode: 400.
    let (status, _, _) = call(app.clone(), "POST", "/admin/https/renew", ADMIN_JSON, "{}").await;
    assert_eq!(status, 400);
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/https/apply",
        ADMIN_JSON,
        r#"{"mode":"bogus"}"#,
    )
    .await;
    assert_eq!(status, 400);
    // Custom cert with garbage PEM: validation error, nothing switched on.
    let (status, _, _) = call(
        app.clone(),
        "POST",
        "/admin/https/apply",
        ADMIN_JSON,
        r#"{"mode":"custom","cert":"not a pem","key":"also not"}"#,
    )
    .await;
    assert_eq!(status, 400);
    // Disable while off is a truthful no-op.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/https/disable",
        ADMIN_JSON,
        "{}",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = call(app, "GET", "/admin/https/nope", ADMIN, "").await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn shutdown_hook_and_501_without() {
    let app = router(state());
    let (status, _, body) = call(app, "POST", "/admin/shutdown", ADMIN_JSON, "{}").await;
    assert_eq!(status, 501, "{body}");
    let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = fired.clone();
    let st = state().with_shutdown_hook(std::sync::Arc::new(move || {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    }));
    let app = router(st);
    let (status, _, _) = call(app, "POST", "/admin/shutdown", ADMIN_JSON, "{}").await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
}
