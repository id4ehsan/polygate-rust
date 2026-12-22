//! Final gaps Task D: MCP routed fetcher, shutdown host hook, free
//! SSE disconnect-abort/truncation. Offline mocks only (loopback
//! TCP mocks; non-loopback names are used only where the request
//! must fail closed before any dial).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::integration::{
    shutdown_hook_from, HostShutdownHook, RoutedMcpTransport, ShutdownSignal,
};
use backend_rs::providers::{ChatRequest, RouteClient};
use backend_rs::providers_free::{FreeBridge, FreeConfig};
use backend_rs::vault::Vault;
use futures::StreamExt;
use http_body_util::BodyExt;
use mcp_rs::channel::{HttpRequest, HttpTransport};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

// --- tiny HTTP mock: records request lines, answers 200 JSON ------

async fn start_recording_mock() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let header_end = loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                seen.lock()
                    .unwrap()
                    .push(head.lines().next().unwrap_or_default().to_string());
                let content_length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_length {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
                let out = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(out.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

fn mcp_req(url: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".into(),
        url: url.to_string(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: Some(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec()),
    }
}

#[tokio::test]
async fn mcp_downstream_routes_through_exit_plans_fail_closed() {
    let (proxy_base, proxy_seen) = start_recording_mock().await;
    let (target_base, target_seen) = start_recording_mock().await;
    let settings = json!({
        "routes": [
            { "id": "direct", "name": "Direct", "kind": "direct", "url": "", "enabled": true },
            { "id": "proxy1", "name": "Proxy", "kind": "proxy", "url": proxy_base, "enabled": true },
            { "id": "warp", "name": "WARP", "kind": "warp", "url": "", "enabled": true },
            { "id": "psiphon", "name": "Psiphon", "kind": "psiphon", "url": "", "enabled": true },
            { "id": "relay1", "name": "Relay", "kind": "relay", "url": "https://relay.example", "enabled": true },
        ]
    });
    let transport = RoutedMcpTransport::new(Arc::new(Mutex::new(settings)));
    let timeout = Duration::from_secs(5);

    // Proxy route: the proxy mock receives the absolute-URI request;
    // the target name is never dialed directly.
    let resp = transport
        .execute("proxy1", mcp_req("http://mcp.example/mcp"), timeout)
        .await
        .expect("proxy route carries MCP traffic");
    assert_eq!(resp.status, 200);
    let mut body = resp.body;
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    assert!(String::from_utf8_lossy(&bytes).contains("jsonrpc"));
    assert_eq!(proxy_seen.lock().unwrap().len(), 1);
    assert!(
        proxy_seen.lock().unwrap()[0].contains("http://mcp.example/mcp"),
        "{:?}",
        proxy_seen.lock().unwrap()
    );
    assert!(target_seen.lock().unwrap().is_empty());

    // Direct route dials the loopback target.
    let resp = transport
        .execute("direct", mcp_req(&format!("{target_base}/mcp")), timeout)
        .await
        .expect("direct route");
    assert_eq!(resp.status, 200);
    assert_eq!(target_seen.lock().unwrap().len(), 1);

    // WARP (ADR-020 Aether sidecar): not connected, explicit 503.
    // Psiphon (ADR-018 bundled sidecar): not
    // connected here, so explicit 503 with the original unavailable
    // wording. Nothing dialed either way (no silent direct).
    let err = transport
        .execute("warp", mcp_req("https://mcp.example/mcp"), timeout)
        .await
        .err()
        .expect("unsupported exit must fail closed");
    assert!(err.starts_with("503"), "warp: {err}");
    assert!(err.contains("WARP is not connected"), "warp: {err}");
    assert!(err.contains("not sent directly"), "warp: {err}");
    let err = transport
        .execute("psiphon", mcp_req("https://mcp.example/mcp"), timeout)
        .await
        .err()
        .expect("disconnected psiphon must fail closed");
    assert!(err.starts_with("503"), "psiphon: {err}");
    assert!(err.contains("Psiphon is not connected"), "psiphon: {err}");
    // Relay: original refusal. Unknown route: refused, not direct.
    let err = transport
        .execute("relay1", mcp_req("https://mcp.example/mcp"), timeout)
        .await
        .err()
        .unwrap();
    assert!(err.starts_with("400"), "{err}");
    assert!(err.contains("Relays only forward"), "{err}");
    let err = transport
        .execute("no-such-route", mcp_req("https://mcp.example/mcp"), timeout)
        .await
        .err()
        .unwrap();
    assert!(err.starts_with("501"), "{err}");
    assert_eq!(proxy_seen.lock().unwrap().len(), 1, "fail-closed dialed");
    assert_eq!(target_seen.lock().unwrap().len(), 1, "fail-closed dialed");
}

// --- shutdown host hook --------------------------------------------

fn state_with(settings: Value) -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
}

fn base_settings() -> Value {
    json!({
        "enabled": true,
        "routes": [{ "id": "direct", "name": "Direct", "kind": "direct", "url": "", "enabled": true }],
        "keys": [{ "id": "k1", "name": "Local", "value": "pg_fixture", "enabled": true }],
        "providers": [],
        "admin": { "epoch": 0 },
        "shutdownMarker": "flush-me"
    })
}

async fn post_shutdown(app: axum::Router) -> (StatusCode, String) {
    let req = Request::builder()
        .method("POST")
        .uri("/admin/shutdown")
        .header("host", "127.0.0.1:4317")
        .header("authorization", "Bearer test-admin-token-123")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn shutdown_without_hook_is_501_with_hook_flushes_and_trips() {
    // No host hook: explicit 501, never fake success.
    let (status, body) = post_shutdown(router(state_with(base_settings()))).await;
    assert_eq!(status, 501, "{body}");
    assert!(body.contains("no host shutdown hook"), "{body}");

    // With a host hook (ShutdownSignal trait object): 200, state
    // flushed to the vault before the hook trips, idempotent.
    let dir = std::env::temp_dir().join(format!("backend-rs-shutdown-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let vault = Vault::open(dir.clone(), false).unwrap();
    let signal = ShutdownSignal::new();
    let hook: Arc<dyn HostShutdownHook> = Arc::new(signal.clone());
    let state = state_with(base_settings())
        .with_vault(vault)
        .with_shutdown_hook(shutdown_hook_from(hook));
    let (status, body) = post_shutdown(router(state)).await;
    assert_eq!(status, 200, "{body}");
    tokio::time::timeout(Duration::from_secs(2), signal.wait())
        .await
        .expect("shutdown hook tripped");
    assert!(signal.is_tripped());
    signal.request_shutdown(); // idempotent second call
    let reopened = Vault::open(dir.clone(), false).unwrap();
    let loaded = reopened.load_settings().unwrap().expect("flushed settings");
    assert_eq!(loaded["shutdownMarker"], "flush-me");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn graceful_shutdown_stops_listener() {
    let state = state_with(base_settings());
    let factory_state = state.clone();
    let factory = Arc::new(move || router(factory_state.clone()));
    let addr = state
        .integration
        .listener
        .serve_initial(factory, "127.0.0.1", 0)
        .await
        .unwrap();
    assert!(state.integration.listener.current().is_some());
    // Real TCP connect works before, refused after graceful shutdown.
    tokio::net::TcpStream::connect(addr).await.unwrap();
    state.integration.graceful_shutdown();
    assert!(state.integration.listener.current().is_none());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    state.integration.graceful_shutdown(); // idempotent
}

// --- free SSE: disconnect abort + truncated contract ----------------

const FREE_CATALOG: &str = r#"{"opencode":{"api":"https://opencode.ai/inference/v1","models":{"muse-free":{"cost":{"input":0,"output":0},"reasoning":true,"limit":{"context":128000,"output":8192},"family":"muse"}}}}"#;
const FREE_CHUNK: &str = "data: {\"id\":\"chatcmpl-free\",\"object\":\"chat.completion.chunk\",\"model\":\"muse-free\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello free\"},\"finish_reason\":null}]}\n\n";
const FREE_DONE: &str = "data: {\"id\":\"chatcmpl-free\",\"object\":\"chat.completion.chunk\",\"model\":\"muse-free\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\ndata: [DONE]\n\n";

#[derive(Clone, Default)]
struct FreeMock {
    hang_chat: Arc<AtomicBool>,
    truncate_chat: Arc<AtomicBool>,
    chat_started: Arc<AtomicBool>,
    chat_closed_early: Arc<AtomicBool>,
}

async fn start_free_mock(mock: FreeMock) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mock = mock.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let header_end = loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let path = head
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let content_length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_length {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                if path.starts_with("/catalog.json") {
                    let out = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        FREE_CATALOG.len(),
                        FREE_CATALOG
                    );
                    let _ = socket.write_all(out.as_bytes()).await;
                    return;
                }
                if path.starts_with("/models") {
                    let body = r#"{"data":[{"id":"muse-free"}]}"#;
                    let out = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(out.as_bytes()).await;
                    return;
                }
                // Chat SSE, connection-close framed so chunks can be
                // held open mid-stream.
                mock.chat_started.store(true, Ordering::SeqCst);
                let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
                if socket.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                if socket.write_all(FREE_CHUNK.as_bytes()).await.is_err() {
                    mock.chat_closed_early.store(true, Ordering::SeqCst);
                    return;
                }
                let _ = socket.flush().await;
                if mock.truncate_chat.load(Ordering::SeqCst) {
                    let _ = socket.shutdown().await;
                    return;
                }
                if mock.hang_chat.load(Ordering::SeqCst) {
                    // Hold the stream open; observe the client abort.
                    let mut probe = [0u8; 64];
                    loop {
                        match tokio::time::timeout(Duration::from_secs(10), socket.read(&mut probe))
                            .await
                        {
                            Ok(Ok(0)) | Ok(Err(_)) => {
                                mock.chat_closed_early.store(true, Ordering::SeqCst);
                                return;
                            }
                            Ok(Ok(_)) => continue,
                            Err(_) => return,
                        }
                    }
                }
                let _ = socket.write_all(FREE_DONE.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

fn free_chat_req() -> ChatRequest {
    ChatRequest {
        protocol: String::new(),
        raw_body: Value::Null,
        workspace_id: String::new(),
        client_stream: false,
        provider: json!({ "id": "opencode", "kind": "free", "enabled": true }),
        model: json!({ "id": "opencode/muse-free", "upstreamId": "muse-free" }),
        chat: json!({ "messages": [{ "role": "user", "content": "hi" }] }),
        route: json!({ "id": "direct", "kind": "direct", "enabled": true }),
        session: "test-session".into(),
        request_id: "test-request".into(),
    }
}

async fn collect_body(resp: backend_rs::providers::ChatResponse) -> String {
    let mut stream = resp.body;
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.unwrap());
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn free_disconnect_aborts_upstream_and_releases_gate() {
    let mock = FreeMock::default();
    mock.hang_chat.store(true, Ordering::SeqCst);
    let base = start_free_mock(mock.clone()).await;
    let bridge = Arc::new(FreeBridge::new(FreeConfig::for_mock(&base)));

    // Start a chat whose upstream hangs mid-SSE, then drop the
    // future (client disconnect before the bridge head exists).
    let task_bridge = bridge.clone();
    let task = tokio::spawn(async move {
        task_bridge
            .chat(RouteClient::direct(), free_chat_req())
            .await
    });
    for _ in 0..100 {
        if mock.chat_started.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        mock.chat_started.load(Ordering::SeqCst),
        "chat never started"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    task.abort();
    let _ = task.await;
    // The egress connection must be dropped promptly, not consumed
    // to the end of the hung stream.
    for _ in 0..60 {
        if mock.chat_closed_early.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        mock.chat_closed_early.load(Ordering::SeqCst),
        "upstream connection not aborted on disconnect"
    );

    // Gate released: a following chat completes normally.
    mock.hang_chat.store(false, Ordering::SeqCst);
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        bridge.chat(RouteClient::direct(), free_chat_req()),
    )
    .await
    .expect("bridge gate released")
    .expect("second chat succeeds");
    assert_eq!(resp.status, 200);
    assert!(collect_body(resp).await.contains("hello free"));
}

#[tokio::test]
async fn free_truncated_sse_settles_502_with_error_and_done() {
    let mock = FreeMock::default();
    mock.truncate_chat.store(true, Ordering::SeqCst);
    let base = start_free_mock(mock).await;
    let bridge = FreeBridge::new(FreeConfig::for_mock(&base));
    let resp = bridge
        .chat(RouteClient::direct(), free_chat_req())
        .await
        .expect("bridge returns a head");
    // Whatever head the bridge shaped, the gateway relay contract is
    // truncated -> in-band error + [DONE], settle 502 exactly once.
    let settles = Arc::new(Mutex::new(Vec::new()));
    let settles2 = settles.clone();
    let settle: backend_rs::streaming::SettleFn =
        Arc::new(move |status: u16, _text: &str, _message: &str| {
            settles2.lock().unwrap().push(status);
        });
    let mut stream = Box::pin(backend_rs::streaming::relay_stream(
        resp.body,
        backend_rs::streaming::StreamOptions::default(),
        None,
        settle,
    ));
    let mut out = Vec::new();
    while let Some(frame) = stream.next().await {
        out.extend_from_slice(&frame.unwrap());
    }
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(text.contains("[DONE]"), "{text}");
    assert_eq!(
        settles.lock().unwrap().clone(),
        vec![502],
        "truncated must settle 502 once; body: {text}"
    );
}
