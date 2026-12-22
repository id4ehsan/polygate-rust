//! 0.8.0-beta.3 core surface: pool counts, inbox warnings, built-in
//! pool provider save/delete rules, ephemeral route guards and
//! notification dismissal. Offline; no live endpoints.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::settings::initial_settings_with_key;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

fn app() -> axum::Router {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let mut settings = initial_settings_with_key("k1", "pg_fixture");
    settings["workbuddy"] = json!({
        "accounts": [
            { "uid": "a", "site": "intl", "token": "t-a", "credits": 20, "paused": false, "disabled": false, "models": ["global:example"] },
            { "uid": "b", "credits": 0, "paused": false, "disabled": false },
            { "uid": "c", "credits": null, "paused": true, "disabled": false },
        ],
        "strategy": "weighted",
    });
    settings["qwenwork"] = json!({
        "accounts": [
            { "uid": "q1", "credits": 10, "paused": false, "disabled": false,
              "exceeded": false, "cooldownUntil": 0 },
            { "uid": "q2", "credits": 10, "paused": false, "disabled": false,
              "exceeded": true, "cooldownUntil": 0 },
        ],
        "strategy": "failover",
        "mail": { "inboxUrl": "https://qwen.example/inbox", "inboxOk": false },
    });
    settings["zai"] = json!({
        "accounts": [],
        "mail": { "inboxUrl": "https://zai.example/inbox", "inboxOk": true },
    });
    settings["routes"].as_array_mut().unwrap().push(json!({
        "id": "signup-exit", "name": "Signup exit", "kind": "http",
        "url": "http://127.0.0.1:9", "enabled": true, "models": [],
        "ephemeral": true,
    }));
    let state = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings);
    router(state)
}

async fn call(app: axum::Router, method: &str, path: &str, body: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:4317")
        .header("authorization", "Bearer test-admin-token-123")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn admin_state_pool_counts_and_inbox_warnings() {
    let (status, v) = call(app(), "GET", "/admin/state", "").await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        v["poolCounts"]["workbuddy"], 1,
        "credits 0 / paused excluded"
    );
    assert_eq!(v["poolCounts"]["workbuddyTotal"], 3);
    assert_eq!(v["poolCounts"]["qwenwork"], 1, "exceeded excluded");
    assert_eq!(v["poolCounts"]["qwenTotal"], 2);
    assert_eq!(v["inboxWarnings"], json!(["qwenwork"]));
    // Ephemeral signup route is hidden from the admin route list.
    let routes = v["settings"]["routes"].as_array().unwrap();
    assert!(routes.iter().all(|r| r["id"] != "signup-exit"));
    // Pool secrets never reach the public settings payload.
    assert!(v["settings"].get("workbuddy").is_none());
    assert!(v["settings"].get("qwenwork").is_none());
}

#[tokio::test]
async fn pool_provider_save_delete_rules() {
    let app = app();
    // A second WorkBuddy provider cannot be created by hand.
    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/providers",
        &json!({
            "id": "buddy2", "name": "Buddy 2", "kind": "workbuddy",
            "enabled": true, "baseUrl": "https://www.codebuddy.ai",
            "apiKey": "", "models": [],
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 400, "{v}");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("built-in WorkBuddy"));

    // Saving the built-in forces baseUrl and clears key/models.
    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/providers",
        &json!({
            "id": "workbuddy", "name": "WorkBuddy", "kind": "workbuddy",
            "enabled": true, "baseUrl": "https://evil.example",
            "apiKey": "sk-nope", "models": ["x"],
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = call(app.clone(), "GET", "/admin/state", "").await;
    assert_eq!(status, 200, "{v}");
    let saved = v["settings"]["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "workbuddy")
        .unwrap()
        .clone();
    assert_eq!(saved["baseUrl"], "https://www.codebuddy.ai");
    assert_eq!(saved["apiKey"], "");
    assert_eq!(saved["models"], json!([]));

    // Built-in pool providers are disabled, never deleted.
    for id in ["workbuddy", "qwenwork", "freebuff"] {
        let (status, v) = call(
            app.clone(),
            "POST",
            "/admin/providers/delete",
            &json!({ "id": id }).to_string(),
        )
        .await;
        assert_eq!(status, 400, "{id}: {v}");
    }
}

#[tokio::test]
async fn ephemeral_route_guards() {
    let app = app();
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/routes/toggle",
        &json!({ "id": "signup-exit", "enabled": false }).to_string(),
    )
    .await;
    assert_eq!(status, 409);
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/routes/delete",
        &json!({ "id": "signup-exit" }).to_string(),
    )
    .await;
    assert_eq!(status, 409);
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/routes",
        &json!({
            "id": "signup-exit", "name": "x", "kind": "proxy",
            "url": "http://127.0.0.1:9", "enabled": true,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, 409);
}

#[tokio::test]
async fn notifications_dismiss_validates_ids() {
    let app = app();
    let (status, v) = call(
        app.clone(),
        "POST",
        "/admin/notifications/dismiss",
        &json!({ "ids": ["nope"] }).to_string(),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["ok"], true);
    let (status, _) = call(
        app.clone(),
        "POST",
        "/admin/notifications/dismiss",
        &json!({ "ids": "nope" }).to_string(),
    )
    .await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn workbuddy_capacity_endpoint() {
    let (status, v) = call(
        app(),
        "POST",
        "/admin/workbuddy/capacity",
        r#"{"id":"global:example"}"#,
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["available"], 1);
    assert_eq!(v["total"], 3);
}

#[test]
fn output_allowance_pool_kinds() {
    use backend_rs::gateway::{explain_upstream, is_text_content_part, output_allowance};
    // WorkBuddy: requested clamped to the model ceiling.
    assert_eq!(
        output_allowance(
            "workbuddy",
            "workbuddy/example",
            4096,
            &json!({ "messages": [], "max_tokens": 99999 }),
            "bearer",
            0,
        )
        .unwrap(),
        4096
    );
    // Responses-only field rejected for chat kinds.
    assert!(output_allowance(
        "workbuddy",
        "workbuddy/example",
        4096,
        &json!({ "messages": [], "max_output_tokens": 10 }),
        "bearer",
        0,
    )
    .is_err());
    // Freebuff bearer honours the request; workspace charges the ceiling.
    let chat = json!({ "messages": [], "max_tokens": 100 });
    assert_eq!(
        output_allowance("freebuff", "freebuff/x", 8192, &chat, "bearer", 0).unwrap(),
        100
    );
    assert_eq!(
        output_allowance("freebuff", "freebuff/x", 8192, &chat, "workspace", 0).unwrap(),
        8192
    );
    assert_eq!(
        output_allowance(
            "freebuff",
            "freebuff/x",
            0,
            &json!({ "messages": [] }),
            "bearer",
            0
        )
        .unwrap(),
        16384
    );
    // Tool results with text parts stay text-only.
    assert!(is_text_content_part(&json!({
        "type": "tool_result",
        "content": [{ "type": "text", "text": "ok" }],
    })));
    assert!(!is_text_content_part(&json!({
        "type": "tool_result",
        "content": [{ "type": "image", "source": {} }],
    })));
    // String-error upstream shape explains as chat_moved / free mode.
    let (code, _) = explain_upstream(
        409,
        r#"{"error":"chat_moved","code":409,"message":"moved"}"#,
    )
    .unwrap();
    assert_eq!(code, "chat_moved");
    let (code, _) = explain_upstream(
        403,
        r#"{"error":"free_mode_cli_required","message":"use the CLI"}"#,
    )
    .unwrap();
    assert_eq!(code, "free_mode_cli_required");
}
