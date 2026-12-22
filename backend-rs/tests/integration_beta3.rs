//! 0.8.0-beta.3 integration wiring: Freebuff hosted-tool and
//! workspace agent-turn gateway routes (client-key/paused/disabled
//! gates), admin dispatch for the qwenwork/freebuff/workbuddy
//! surfaces, QwenWork mail scoped operations (no longer 501), and
//! provider dispatch reaching the real qwenwork/freebuff modules.
//! Offline only: every case stops at a gate or a no-account error
//! before any upstream traffic.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::{CatalogRequest, HttpUpstream, Upstream};
use backend_rs::settings::initial_settings_with_key;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

fn state_with(settings: Value) -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
}

fn enable_provider(settings: &mut Value, kind: &str) {
    for p in settings["providers"].as_array_mut().unwrap() {
        if p["kind"] == kind {
            p["enabled"] = json!(true);
        }
    }
}

async fn call(
    app: axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:4317")
        .header("content-type", "application/json");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = app
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const KEY: &[(&str, &str)] = &[("authorization", "Bearer pg_fixture")];
const ADMIN: &[(&str, &str)] = &[("authorization", "Bearer test-admin-token-123")];

#[tokio::test]
async fn freebuff_tool_routes_gates() {
    // No client key: 401 before anything else.
    let settings = initial_settings_with_key("k1", "pg_fixture");
    let (status, v) = call(
        router(state_with(settings)),
        "POST",
        "/v1/freebuff/tools/web-search",
        &[],
        "{}",
    )
    .await;
    assert_eq!(status, 401, "{v}");
    assert_eq!(v["error"]["type"], "authentication_error");

    // Paused gateway: 503 service_unavailable (handleFreebuffToolHttp).
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    settings["enabled"] = json!(false);
    enable_provider(&mut settings, "freebuff");
    let (status, v) = call(
        router(state_with(settings)),
        "POST",
        "/v1/freebuff/title",
        KEY,
        "{}",
    )
    .await;
    assert_eq!(status, 503, "{v}");
    assert_eq!(v["error"]["type"], "service_unavailable");

    // Provider disabled (built-in default): 503 provider_unavailable.
    let settings = initial_settings_with_key("k1", "pg_fixture");
    for path in [
        "/v1/freebuff/tools/web-search",
        "/v1/freebuff/tools/web-fetch",
        "/v1/freebuff/tools/docs-search",
        "/v1/freebuff/tools/generate-image",
        "/v1/freebuff/title",
        "/v1/freebuff/quick-status",
    ] {
        let (status, v) = call(
            router(state_with(settings.clone())),
            "POST",
            path,
            KEY,
            "{}",
        )
        .await;
        assert_eq!(status, 503, "{path} {v}");
        assert_eq!(v["error"]["type"], "provider_unavailable", "{path}");
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("disabled in Providers"),
            "{path} {v}"
        );
    }

    // Provider enabled, no bearer account: the real dispatch's
    // no-account 503, not a 501/404 stub.
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    enable_provider(&mut settings, "freebuff");
    settings["freebuff"] = json!({ "accounts": [] });
    let (status, v) = call(
        router(state_with(settings)),
        "POST",
        "/v1/freebuff/quick-status",
        KEY,
        "{}",
    )
    .await;
    assert_eq!(status, 503, "{v}");
    assert_eq!(v["error"]["type"], "provider_unavailable");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("Bearer"),
        "{v}"
    );
}

#[tokio::test]
async fn freebuff_agent_turn_gates() {
    for path in ["/v1/agent/turns", "/v1/freebuff/agent/turns"] {
        // No key: authenticate(req, true) refuses first.
        let settings = initial_settings_with_key("k1", "pg_fixture");
        let (status, _) = call(router(state_with(settings)), "POST", path, &[], "{}").await;
        assert_eq!(status, 401, "{path}");

        // Paused: gateway_paused.
        let mut settings = initial_settings_with_key("k1", "pg_fixture");
        settings["enabled"] = json!(false);
        let (status, v) = call(router(state_with(settings)), "POST", path, KEY, "{}").await;
        assert_eq!(status, 503, "{path} {v}");
        assert_eq!(v["error"]["type"], "gateway_paused", "{path}");

        // Provider disabled.
        let settings = initial_settings_with_key("k1", "pg_fixture");
        let (status, v) = call(router(state_with(settings)), "POST", path, KEY, "{}").await;
        assert_eq!(status, 503, "{path} {v}");
        assert_eq!(v["error"]["type"], "provider_unavailable", "{path}");

        // Provider enabled, workspace disabled.
        let mut settings = initial_settings_with_key("k1", "pg_fixture");
        enable_provider(&mut settings, "freebuff");
        settings["freebuff"] = json!({ "accounts": [], "workspace": { "enabled": false } });
        let (status, v) = call(router(state_with(settings)), "POST", path, KEY, "{}").await;
        assert_eq!(status, 503, "{path} {v}");
        assert_eq!(v["error"]["type"], "workspace_disabled", "{path}");
    }

    // Workspace enabled: model grant, body shape, prompt validation.
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    enable_provider(&mut settings, "freebuff");
    settings["freebuff"] = json!({
        "accounts": [],
        "workspace": { "enabled": true, "workspaceId": "ws-1", "model": "glm-5.3-flash" }
    });
    // Restricted key cannot use freebuff/<model>.
    let mut restricted = settings.clone();
    restricted["keys"][0]["models"] = json!(["some/other-model"]);
    let (status, v) = call(
        router(state_with(restricted)),
        "POST",
        "/v1/agent/turns",
        KEY,
        r#"{"workspace_id":"ws-1","prompt":"hi"}"#,
    )
    .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["type"], "permission_error");

    // Wrong workspace_id / extra keys: strict shape 400.
    for body in [
        r#"{"workspace_id":"other","prompt":"hi"}"#,
        r#"{"workspace_id":"ws-1","prompt":"hi","extra":1}"#,
        r#"{"workspace_id":"ws-1","prompt":"hi","stream":"yes"}"#,
    ] {
        let (status, v) = call(
            router(state_with(settings.clone())),
            "POST",
            "/v1/agent/turns",
            KEY,
            body,
        )
        .await;
        assert_eq!(status, 400, "{body} {v}");
        assert_eq!(v["error"]["type"], "invalid_request_error");
    }
    // Empty prompt: validatePrompt 400.
    let (status, v) = call(
        router(state_with(settings)),
        "POST",
        "/v1/agent/turns",
        KEY,
        r#"{"workspace_id":"ws-1","prompt":"  "}"#,
    )
    .await;
    assert_eq!(status, 400, "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("prompt"));
}

#[tokio::test]
async fn admin_dispatch_reaches_new_surfaces() {
    let settings = initial_settings_with_key("k1", "pg_fixture");
    let app = router(state_with(settings));

    let (status, v) = call(app.clone(), "GET", "/admin/freebuff", ADMIN, "").await;
    assert_eq!(status, 200, "{v}");
    assert!(v["accounts"].is_array(), "{v}");
    assert!(v["settings"].is_object(), "{v}");

    let (status, v) = call(
        app.clone(),
        "GET",
        "/admin/freebuff/availability",
        ADMIN,
        "",
    )
    .await;
    assert_eq!(status, 200, "{v}");

    let (status, v) = call(app.clone(), "GET", "/admin/qwenwork/mail", ADMIN, "").await;
    assert_eq!(status, 200, "{v}");
    assert!(
        v.get("mailProvider").is_some() || v.get("mail").is_some(),
        "{v}"
    );

    let (status, v) = call(app.clone(), "GET", "/admin/qwenwork/signup", ADMIN, "").await;
    assert_eq!(status, 200, "{v}");

    let (status, v) = call(app.clone(), "GET", "/admin/browser", ADMIN, "").await;
    assert_eq!(status, 200, "{v}");

    // QwenWork mail CF operations are wired (scoped helpers), not
    // the old explicit 501: an invalid domain is a 400 from the
    // real delivery check.
    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/qwenwork/mail/delivery",
        ADMIN,
        r#"{"domain":"not a domain"}"#,
    )
    .await;
    assert_eq!(status, 400, "{v}");
    // Route with an invalid domain likewise reaches validation.
    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/qwenwork/mail/route",
        ADMIN,
        r#"{"domain":""}"#,
    )
    .await;
    assert_eq!(status, 400, "{v}");
}

#[tokio::test]
async fn provider_dispatch_reaches_qwenwork_and_freebuff() {
    // Catalog dispatch: qwenwork with no account is the real
    // module's 400; freebuff with no transport is its empty
    // catalog. Neither is the old TODO-INTEGRATION 501.
    let settings = Arc::new(Mutex::new(initial_settings_with_key("k1", "pg_fixture")));
    let upstream = HttpUpstream::with_settings(settings.clone());
    let route = json!({ "id": "direct", "kind": "direct", "enabled": true });

    let provider = json!({ "id": "qwenwork", "kind": "qwenwork", "enabled": true });
    let err = upstream
        .catalog(CatalogRequest {
            provider,
            route: route.clone(),
        })
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("QwenWork account"),
        "qwen catalog dispatch: {err}"
    );

    let provider = json!({ "id": "freebuff", "kind": "freebuff", "enabled": true });
    let catalog = upstream
        .catalog(CatalogRequest { provider, route })
        .await
        .unwrap();
    assert!(catalog.is_empty(), "freebuff catalog: {catalog:?}");
}

#[test]
fn qwen_alias_resolves_through_gateway_contract() {
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    enable_provider(&mut settings, "qwenwork");
    let models = vec![json!({
        "id": "qwenwork/qwen3.8-flash", "providerId": "qwenwork",
        "upstreamId": "qwen3.8-flash", "name": "Qwen3.8 Flash"
    })];
    let alias = backend_rs::providers_qwenwork::qwen_alias("qwenwork/flash", &settings, &models)
        .expect("flash alias");
    assert_eq!(alias["id"], "qwenwork/qwen3.8-flash");
    assert_eq!(
        backend_rs::providers_freebuff::transport_kind(&settings),
        "bearer"
    );
}

#[tokio::test]
async fn token_limited_key_output_allowance_gate() {
    // Budget key + OpenCode Free candidate: outputAllowance refuses
    // (400) before dispatch; with max_tokens on a qwenwork model the
    // gate passes and the real dispatch's no-account error answers.
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    settings["keys"][0]["budget"] = json!(100_000);
    enable_provider(&mut settings, "qwenwork");
    let models = vec![
        json!({
            "id": "opencode/free-model", "upstreamId": "free-model", "providerId": "opencode",
            "name": "Free Model", "context": 0, "output": 0, "reasoning": false,
            "tools": true, "state": "available", "latency": 50, "score": 90,
            "priority": 100, "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": ""
        }),
        json!({
            "id": "qwenwork/qwen3.8-flash", "upstreamId": "qwen3.8-flash", "providerId": "qwenwork",
            "name": "Qwen3.8 Flash", "context": 128000, "output": 0, "reasoning": false,
            "tools": true, "state": "available", "latency": 50, "score": 90,
            "priority": 100, "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": ""
        }),
    ];
    let app = router(state_with(settings).with_models(models));

    let (status, v) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"opencode/free-model","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 400, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("OpenCode Free"),
        "{v}"
    );

    // No output bound establishable (output 0, no max_tokens): 400.
    let (status, v) = call(
        app.clone(),
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"qwenwork/qwen3.8-flash","messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 400, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("output token bound"),
        "{v}"
    );

    // max_tokens establishes the bound; dispatch proceeds to the
    // real qwenwork module (no account configured).
    let (status, v) = call(
        app,
        "POST",
        "/v1/chat/completions",
        KEY,
        r#"{"model":"qwenwork/flash","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_ne!(status, 400, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("QwenWork account"),
        "{status} {v}"
    );
}
