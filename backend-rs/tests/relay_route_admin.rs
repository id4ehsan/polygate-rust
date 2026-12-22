//! Regression (Bob 2026-12-22): "Route kind relay is not ported in
//! backend-rs yet; only direct routes can carry provider traffic" —
//! admin_providers had a stale direct-only gate while inference
//! already rode RouteClient::planned. DeepAI probe through a relay
//! route must reach the relay with x-relay-target, never 501.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

#[tokio::test]
async fn deepai_probe_rides_relay_route() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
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
                let mut buf = vec![0u8; 16384];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                sink.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let body = json!({"theos":{"balance":42.5,"remaining":42.5},
                    "nonce":"0123456789abcdef0123456789abcdef"})
                .to_string();
                let resp = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body);
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    let root = std::env::temp_dir().join(format!("polygate-relay-admin-{}", std::process::id()));
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let settings = json!({
        "enabled": true, "strategy": "single", "routeId": "relay1",
        "providers": [{ "id": "deepai", "name": "DeepAI", "kind": "deepai",
            "enabled": true, "baseUrl": "https://deepai.example", "apiKey": "",
            "models": [], "routeId": "relay1",
            "routes": { "ids": ["relay1"], "spread": false, "backups": [] } }],
        "routes": [
            { "id": "direct", "name": "Direct", "kind": "direct", "url": "", "enabled": true },
            { "id": "relay1", "name": "Vercel relay fra1 (x)", "kind": "relay",
              "url": format!("http://{addr}/relay"), "token": "relay-token", "enabled": true,
              "deployed": { "platform": "vercel", "name": "x" } }],
        "keys": [{ "id": "k1", "name": "Local", "value": "pg_fixture", "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
        "deepai": { "origin": "", "lane": "", "proofMode": "off", "proofHelper": "",
            "accounts": [{ "id": "d1", "name": "Deep One", "apiKey": "deepai-key-one",
                "enabled": true, "group": "default", "status": "ok",
                "machineId": "11111111-2222-4333-8444-555555555555",
                "checkInNonce": "0123456789abcdef0123456789abcdef", "failures": 0 }] },
    });
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some(state_dir.to_string_lossy().into_owned()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let state = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings);
    let app = router(state);
    let req = Request::builder()
        .method("POST")
        .uri("/admin/deepai/probe")
        .header("host", "127.0.0.1:4317")
        .header("authorization", "Bearer test-admin-token-123")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"id":"d1"}"#))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!body.contains("not ported"), "{body}");
    let hits = seen.lock().unwrap().clone();
    assert!(!hits.is_empty(), "relay never hit; body={body}");
    let hit = hits.join("\n").to_ascii_lowercase();
    assert!(hit.contains("x-relay-target"), "{hit}");
    assert!(hit.contains("deepai.example"), "{hit}");
    let _ = std::fs::remove_dir_all(&root);
    let _: Value = json!(null);
}
