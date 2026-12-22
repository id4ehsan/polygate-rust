//! Recorded-surface cases (rust/app-cases/http inputs + trap shapes).
use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

fn state() -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let settings = json!({
        "enabled": true,
        "routes": [{ "id": "direct" }],
        "keys": [{ "id": "k1", "value": "pg_fixture", "enabled": true }],
        "admin": { "epoch": 0 }
    });
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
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

#[tokio::test]
async fn health_and_healthz_recorded_shape() {
    for path in ["/health", "/healthz"] {
        let (status, headers, body) = call(router(state()), "GET", path, &[], "").await;
        assert_eq!(status, 200);
        assert_eq!(headers["content-type"], "application/json; charset=utf-8");
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["referrer-policy"], "no-referrer");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["app"], "Polygate");
        assert_eq!(v["version"], "0.8.0-beta.3");
        assert_eq!(v["enabled"], true);
        assert!(v["uptime"].is_number());
    }
}

#[tokio::test]
async fn readyz_not_ready_recorded_shape() {
    let (status, _, body) = call(router(state()), "GET", "/readyz", &[], "").await;
    assert_eq!(status, 503);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "not_ready");
    assert_eq!(v["ready"], false);
    // Computed readiness: no provider/model/route is usable in this
    // fixture, so the state is "attention" with blocking issues.
    assert_eq!(v["state"], "attention");
    assert_eq!(v["routes"], 0);
    assert!(!v["issues"].as_array().unwrap().is_empty());
    assert_eq!(v["queue"], json!({ "active": 0, "waiting": 0 }));
}

#[tokio::test]
async fn v1_gate_cors_and_404_shapes() {
    // No key / wrong key on /v1/models: recorded 401 + CORS.
    for headers in [&[][..], &[("authorization", "Bearer wrong")][..]] {
        let (status, h, body) = call(router(state()), "GET", "/v1/models", headers, "").await;
        assert_eq!(status, 401);
        assert_eq!(h["access-control-allow-origin"], "*");
        assert_eq!(
            h["access-control-allow-headers"],
            "authorization, content-type, x-api-key, anthropic-version, anthropic-beta, x-session-id, x-session-affinity, x-zcode-affinity-scope, x-deepai-group, x-freebuff-workspace-id"
        );
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"]["type"], "authentication_error");
        assert_eq!(v["error"]["message"], "Invalid gateway API key");
    }
    // OPTIONS preflight: recorded 204, empty body.
    let (status, h, body) = call(router(state()), "OPTIONS", "/v1/chat/completions", &[], "").await;
    assert_eq!(status, 204);
    assert_eq!(body, "");
    assert_eq!(h["access-control-allow-methods"], "GET, POST, OPTIONS");
    // Unknown /v1 route: recorded 404 shape (even GET; no UI fallthrough).
    let (status, h, body) = call(router(state()), "GET", "/v1/nope", &[], "").await;
    assert_eq!(status, 404);
    assert_eq!(h["access-control-allow-origin"], "*");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        json!({ "error": { "type": "gateway_error", "message": "Endpoint not found" } })
    );
    // Valid key reaches inference; an empty body is the original's
    // 400 model-required error (toChat), not a stub.
    let (status, _, _) = call(
        router(state()),
        "POST",
        "/v1/chat/completions",
        &[
            ("authorization", "Bearer pg_fixture"),
            ("content-type", "application/json"),
        ],
        "{}",
    )
    .await;
    assert_eq!(status, 400);
    // count_tokens is implemented.
    let (status, _, body) = call(
        router(state()),
        "POST",
        "/v1/messages/count_tokens",
        &[
            ("authorization", "Bearer pg_fixture"),
            ("content-type", "application/json"),
        ],
        "{\"model\":\"auto\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}",
    )
    .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["estimated"], true);
    assert!(v["input_tokens"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn admin_gate_login_and_whoami() {
    let app = router(state());
    let (status, _, body) = call(app.clone(), "GET", "/admin/whoami", &[], "").await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        json!({ "authenticated": false, "mode": "server", "passwordManagedByEnv": false })
    );
    // Admin gate header behaviour: no bearer/session -> 401 Sign in required.
    let (status, _, body) = call(app.clone(), "GET", "/admin/state", &[], "").await;
    assert_eq!(status, 401);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["message"], "Sign in required");
    // Bearer admin token passes the gate and /admin/state is served.
    let (status, _, body) = call(
        app.clone(),
        "GET",
        "/admin/state",
        &[("authorization", "Bearer test-admin-token-123")],
        "",
    )
    .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["settings"].is_object());
    assert!(v["models"].is_array());
    assert!(v["ready"].is_object());
    // Wrong password: recorded 401. Non-JSON: recorded 415.
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/login",
        &[("content-type", "application/json")],
        "{\"password\":\"wrong-password\"}",
    )
    .await;
    assert_eq!(status, 401);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["message"], "Incorrect password");
    let (status, _, body) = call(
        app.clone(),
        "POST",
        "/admin/login",
        &[("content-type", "text/plain")],
        "not json",
    )
    .await;
    assert_eq!(status, 415);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["message"], "JSON content type required");
    // Admin token doubles as password (no stored hash): login sets cookie,
    // cookie then passes whoami + gate.
    let (status, h, _) = call(
        app.clone(),
        "POST",
        "/admin/login",
        &[("content-type", "application/json")],
        "{\"password\":\"test-admin-token-123\"}",
    )
    .await;
    assert_eq!(status, 200);
    let cookie = h["set-cookie"].to_str().unwrap().to_string();
    assert!(cookie.starts_with("polygate_session="));
    assert!(cookie.contains("HttpOnly; SameSite=Strict"));
    let pair = cookie.split(';').next().unwrap().to_string();
    let (status, _, body) = call(
        app.clone(),
        "GET",
        "/admin/whoami",
        &[("cookie", &pair)],
        "",
    )
    .await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["authenticated"], true);
}

#[tokio::test]
async fn ui_503_metrics_mcp_and_no_405() {
    // Recorded: GET / and GET unknown -> 503 UI not built (no type field).
    for path in ["/", "/unknown-route-xyz"] {
        let (status, _, body) = call(router(state()), "GET", path, &[], "").await;
        assert_eq!(status, 503, "{path}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            json!({ "error": { "message": "UI is not built. Run bun run build:ui." } })
        );
    }
    let (status, _, body) = call(router(state()), "GET", "/metrics", &[], "").await;
    assert_eq!(status, 401);
    assert!(body.contains("Sign in required"));
    let (status, h, body) = call(router(state()), "GET", "/mcp", &[], "").await;
    assert_eq!(status, 401);
    assert_eq!(
        h["access-control-allow-headers"],
        "authorization, content-type, x-api-key, mcp-session-id, mcp-protocol-version, last-event-id"
    );
    assert!(body.contains("Invalid gateway API key"));
    // No 405 anywhere in the original: wrong methods fall through.
    let (status, _, _) = call(router(state()), "POST", "/health", &[], "").await;
    assert_eq!(status, 200, "POST /health answers health in the original");
    let (status, _, _) = call(router(state()), "DELETE", "/v1/models", &[], "").await;
    assert_eq!(status, 404);
    let (status, _, _) = call(router(state()), "GET", "/admin/login", &[], "").await;
    assert_eq!(status, 401, "GET /admin/login hits the admin gate");
    let (status, _, _) = call(router(state()), "POST", "/unknown", &[], "").await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn host_pinning_and_cross_origin() {
    let app = router(state());
    let req = Request::builder()
        .method("GET")
        .uri("/health")
        .header("host", "evil.example.com")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 403);
    let (status, _, body) = call(
        app,
        "GET",
        "/admin/whoami",
        &[("origin", "http://evil.example.com")],
        "",
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("Cross-origin request refused"));
}

#[test]
fn config_env_parsing() {
    let cfg = Config::from_lookup(|k| match k {
        "POLYGATE_PORT" => Some("9999".into()),
        "POLYGATE_HOST" => Some("0.0.0.0".into()),
        "POLYGATE_STATE" => Some("/tmp/pg-state".into()),
        "POLYGATE_ADMIN_TOKEN" => Some("tok".into()),
        "POLYGATE_DESKTOP" => Some("1".into()),
        "POLYGATE_READ_ONLY_STATE" => Some("1".into()),
        "POLYGATE_TRUST_PROXY" => Some("99".into()),
        "POLYGATE_DASHBOARD_PATH" => Some("/polygate/".into()),
        "POLYGATE_ALLOWED_HOSTS" => Some("Example.COM, other.test".into()),
        _ => None,
    });
    assert_eq!(cfg.port, 9999);
    assert_eq!(cfg.host, "0.0.0.0");
    assert!(cfg.desktop && cfg.read_only_state);
    assert_eq!(cfg.proxy_hops, 10, "capped at 10");
    assert_eq!(cfg.dashboard_path, "/polygate");
    assert_eq!(cfg.allowed_hosts, vec!["example.com", "other.test"]);
    assert!(cfg.allow_any_host(), "public listener");
    // Defaults + invalid values fall back like the original's || defaults.
    let cfg = Config::from_lookup(|_| None);
    assert_eq!(cfg.port, 4317);
    assert_eq!(cfg.host, "127.0.0.1");
    assert_eq!(cfg.dashboard_path, "");
    assert!(!cfg.allow_any_host());
    let cfg = Config::from_lookup(|k| match k {
        "POLYGATE_DASHBOARD_PATH" => Some("/../etc".into()),
        "POLYGATE_TRUST_PROXY" => Some("yes".into()),
        _ => None,
    });
    assert_eq!(cfg.dashboard_path, "");
    assert_eq!(cfg.proxy_hops, 0);
}

#[tokio::test]
async fn ui_csp_allows_wasm_and_missing_assets_404() {
    // Regression (Windows black window, 2026-12-17): the dashboard
    // compiles inlined WebAssembly at import time; Chromium/WebView2
    // blocks that unless script-src carries 'wasm-unsafe-eval'.
    // Missing asset-like paths must 404, not serve index.html.
    let dir = std::env::temp_dir().join(format!("polygate-ui-csp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), "<div id=\"root\">hi</div>").unwrap();
    std::fs::write(dir.join("assets/app.js"), "console.log(1)").unwrap();
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some(dir.to_string_lossy().into_owned()),
        _ => None,
    });
    let settings = json!({ "enabled": true, "routes": [{ "id": "direct" }], "keys": [], "admin": { "epoch": 0 } });
    let app = router(AppState::new(
        config,
        [7u8; 32],
        "test-admin-token-123".into(),
        settings,
    ));
    let (status, h, body) = call(app.clone(), "GET", "/", &[], "").await;
    assert_eq!(status, 200);
    assert!(body.contains("root"));
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
        "{csp}"
    );
    let (status, h, _) = call(app.clone(), "GET", "/assets/app.js", &[], "").await;
    assert_eq!(status, 200);
    assert_eq!(h["content-type"], "text/javascript");
    let (status, _, _) = call(app.clone(), "GET", "/assets/missing.js", &[], "").await;
    assert_eq!(
        status, 404,
        "missing asset must not fall back to index.html"
    );
    // Extensionless SPA route still falls back to index.
    let (status, _, body) = call(app, "GET", "/some/spa-route", &[], "").await;
    assert_eq!(status, 200);
    assert!(body.contains("root"));
    let _ = std::fs::remove_dir_all(&dir);
}
