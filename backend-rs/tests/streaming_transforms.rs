//! Incremental anthropic/responses/completions streaming transforms.
//! Offline only: in-memory upstream streams + MockUpstream + loopback
//! TCP hangup. Contract mirrors the chat relay: truncated/stalled ->
//! in-band error + [DONE] + settle 502; disconnect -> upstream
//! dropped + settle 499; settle exactly once.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::{
    BoxFuture, CatalogRequest, ChatRequest, ChatResponse, MockResponse, MockUpstream, Upstream,
    UpstreamError,
};
use backend_rs::streaming::{transform_stream, SettleFn, StreamOptions, TransformProtocol};
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

type SettleLog = Arc<Mutex<Vec<(u16, String)>>>;

fn settle_log() -> (SettleLog, SettleFn) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    (
        log,
        Arc::new(move |status, _text, message| {
            sink.lock().unwrap().push((status, message.to_string()));
        }),
    )
}

fn upstream(chunks: Vec<&str>) -> backend_rs::providers::ByteStream {
    Box::pin(stream::iter(
        chunks
            .into_iter()
            .map(|c| Ok::<_, String>(Bytes::from(c.to_string())))
            .collect::<Vec<_>>(),
    ))
}

async fn drain<S>(s: S) -> String
where
    S: futures::Stream<Item = Result<Bytes, std::io::Error>>,
{
    let mut s = Box::pin(s);
    let mut out = String::new();
    while let Some(chunk) = s.next().await {
        out.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
    }
    out
}

const TEXT1: &str = "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hel\"},\"finish_reason\":null}]}\n\n";
const TEXT2: &str = "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\"},\"finish_reason\":null}]}\n\n";
const FINISH: &str =
    "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n";
const USAGE: &str = "data: {\"id\":\"c1\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n";
const DONE: &str = "data: [DONE]\n\n";

#[tokio::test]
async fn anthropic_transform_is_incremental_and_closes_clean() {
    let (log, settle) = settle_log();
    // First delta, then a stall: envelope + block + delta must arrive
    // without waiting for the rest of the upstream.
    let up = Box::pin(
        stream::once(async { Ok::<_, String>(Bytes::from(TEXT1)) }).chain(stream::pending()),
    );
    let mut s = Box::pin(transform_stream(
        up,
        TransformProtocol::Anthropic,
        "model-a".into(),
        StreamOptions {
            idle_timeout: Duration::from_millis(120),
            ..Default::default()
        },
        None,
        settle,
    ));
    let mut head = String::new();
    for _ in 0..3 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), s.next())
            .await
            .expect("frame must not wait for upstream completion")
            .unwrap()
            .unwrap();
        head.push_str(&String::from_utf8_lossy(&chunk));
        if head.contains("hel") {
            break;
        }
    }
    assert!(head.contains("event: message_start"), "{head}");
    assert!(head.contains("content_block_start"), "{head}");
    assert!(head.contains("hel"), "{head}");
    // Idle wall -> error + [DONE], no message_stop, settle 502 once.
    let rest = drain(s).await;
    assert!(rest.contains("event: error"), "{rest}");
    assert!(rest.ends_with("data: [DONE]\n\n"), "{rest}");
    assert!(!rest.contains("message_stop"), "{rest}");
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(log.lock().unwrap()[0].0, 502);

    // Clean close: thinking, text, buffered tool call, usage.
    let (log, settle) = settle_log();
    let think = "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"hmm\"},\"finish_reason\":null}]}\n\n";
    let tool1 = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"get\",\"arguments\":\"{\\\"x\\\":\"}}]},\"finish_reason\":null}]}\n\n";
    let tool2 = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]},\"finish_reason\":null}]}\n\n";
    let fin = "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";
    let body = drain(transform_stream(
        upstream(vec![think, TEXT1, TEXT2, tool1, tool2, fin, USAGE, DONE]),
        TransformProtocol::Anthropic,
        "model-a".into(),
        StreamOptions::default(),
        None,
        settle,
    ))
    .await;
    for needle in [
        "event: message_start",
        "\"type\":\"thinking\"",
        "hmm",
        "hel",
        "lo",
        "\"type\":\"tool_use\"",
        "input_json_delta",
        "{\\\"x\\\":1}",
        "\"stop_reason\":\"tool_use\"",
        "\"input_tokens\":3",
        "\"output_tokens\":2",
        "event: message_stop",
    ] {
        assert!(body.contains(needle), "missing {needle}: {body}");
    }
    assert!(
        body.ends_with("data: [DONE]\n\n"),
        "anthropic [DONE] after message_stop: {body}"
    );
    assert_eq!(log.lock().unwrap().as_slice(), [(200, String::new())]);
}

#[tokio::test]
async fn responses_and_completions_transforms() {
    let (log, settle) = settle_log();
    let tool = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_9\",\"function\":{\"name\":\"get\",\"arguments\":\"{}\"}}]},\"finish_reason\":null}]}\n\n";
    let fin = "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n";
    let body = drain(transform_stream(
        upstream(vec![TEXT1, tool, fin, USAGE, DONE]),
        TransformProtocol::Responses,
        "model-a".into(),
        StreamOptions::default(),
        None,
        settle,
    ))
    .await;
    for needle in [
        "event: response.created",
        "response.output_item.added",
        "response.output_text.delta",
        "hel",
        "response.function_call_arguments.delta",
        "response.function_call_arguments.done",
        "response.output_item.done",
        "event: response.completed",
        "\"status\":\"completed\"",
        "\"input_tokens\":3",
    ] {
        assert!(body.contains(needle), "missing {needle}: {body}");
    }
    assert!(!body.contains("[DONE]"), "{body}");
    assert_eq!(log.lock().unwrap().as_slice(), [(200, String::new())]);

    let (log, settle) = settle_log();
    let body = drain(transform_stream(
        upstream(vec![TEXT1, TEXT2, FINISH, USAGE, DONE]),
        TransformProtocol::Completions,
        "model-a".into(),
        StreamOptions::default(),
        None,
        settle,
    ))
    .await;
    assert!(body.contains("\"object\":\"text_completion\""), "{body}");
    assert!(body.contains("hel") && body.contains("lo"), "{body}");
    assert!(body.contains("\"finish_reason\":\"stop\""), "{body}");
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    assert_eq!(log.lock().unwrap().as_slice(), [(200, String::new())]);
}

#[tokio::test]
async fn transform_truncation_error_event_and_disconnect() {
    // Truncated close (no finish/[DONE]).
    let (log, settle) = settle_log();
    let body = drain(transform_stream(
        upstream(vec![TEXT1]),
        TransformProtocol::Anthropic,
        "model-a".into(),
        StreamOptions::default(),
        None,
        settle,
    ))
    .await;
    assert!(body.contains("hel"), "{body}");
    assert!(body.contains("event: error"), "{body}");
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    assert!(!body.contains("message_stop"), "{body}");
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(log.lock().unwrap()[0].0, 502);

    // Upstream error event then EOF: surfaced once, then [DONE].
    let (log, settle) = settle_log();
    let err = "data: {\"error\":{\"message\":\"boom upstream\",\"type\":\"server_error\"}}\n\n";
    let body = drain(transform_stream(
        upstream(vec![TEXT1, err]),
        TransformProtocol::Completions,
        "model-a".into(),
        StreamOptions::default(),
        None,
        settle,
    ))
    .await;
    assert_eq!(body.matches("boom upstream").count(), 1, "{body}");
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    assert_eq!(log.lock().unwrap()[0].0, 502);

    // Disconnect: dropping the transform drops upstream, settles 499.
    let (log, settle) = settle_log();
    let dropped = Arc::new(Mutex::new(false));
    struct Guard(Arc<Mutex<bool>>);
    impl Drop for Guard {
        fn drop(&mut self) {
            *self.0.lock().unwrap() = true;
        }
    }
    let guard = Guard(dropped.clone());
    let up = Box::pin(stream::unfold((Some(guard), 0), |(guard, n)| async move {
        if n == 0 {
            Some((Ok::<_, String>(Bytes::from(TEXT1)), (guard, 1)))
        } else {
            std::future::pending::<Option<(_, _)>>().await
        }
    }));
    let mut s = Box::pin(transform_stream(
        up,
        TransformProtocol::Responses,
        "model-a".into(),
        StreamOptions::default(),
        None,
        settle,
    ));
    let _ = s.next().await.unwrap().unwrap();
    drop(s);
    assert!(*dropped.lock().unwrap(), "upstream dropped on disconnect");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        [(499, "Client disconnected".to_string())]
    );
}

// --- gateway integration --------------------------------------------------------

fn settings() -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "maxQueue": 32,
        "timeoutMs": 120000, "retries": 0, "routeId": "direct",
        "providers": [
            { "id": "mine", "name": "Mine", "kind": "openai", "enabled": true,
              "baseUrl": "https://api.example/v1", "apiKey": "sk-fixture",
              "models": ["model-a"], "routeId": "" },
        ],
        "routes": [
            { "id": "direct", "name": "Direct connection", "kind": "direct",
              "url": "", "enabled": true, "models": [] },
        ],
        "keys": [{ "id": "k1", "name": "Local client", "value": "pg_fixture",
                   "enabled": true, "limit": 0 }],
        "admin": { "epoch": 0 },
    })
}

fn state_with(upstream: Arc<dyn Upstream>) -> AppState {
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings())
        .with_models(vec![json!({
            "id": "mine/model-a", "upstreamId": "model-a", "providerId": "mine",
            "name": "Model A", "context": 128000, "output": 4096,
            "reasoning": false, "tools": true, "state": "available",
            "latency": 100, "score": 80, "priority": 100,
            "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
        })])
        .with_upstream(upstream)
}

const KEY_JSON: &[(&str, &str)] = &[
    ("authorization", "Bearer pg_fixture"),
    ("content-type", "application/json"),
];

async fn call(app: axum::Router, path: &str, body: &str) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "127.0.0.1:4317");
    for (k, v) in KEY_JSON {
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

#[tokio::test]
async fn gateway_streaming_transforms_all_protocols() {
    let sse = format!("{TEXT1}{TEXT2}{FINISH}{USAGE}{DONE}");
    for (path, request, needles) in [
        (
            "/v1/messages",
            r#"{"model":"mine/model-a","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
            vec!["event: message_start", "hel", "event: message_stop"],
        ),
        (
            "/v1/responses",
            r#"{"model":"mine/model-a","stream":true,"input":"hi"}"#,
            vec![
                "event: response.created",
                "response.output_text.delta",
                "event: response.completed",
            ],
        ),
        (
            "/v1/completions",
            r#"{"model":"mine/model-a","stream":true,"prompt":"hi"}"#,
            vec!["text_completion", "hel", "data: [DONE]"],
        ),
    ] {
        let mock = Arc::new(MockUpstream::new(vec![MockResponse::sse(&sse)]));
        let state = state_with(mock);
        let events = state.events.clone();
        let (status, body) = call(router(state), path, request).await;
        assert_eq!(status, 200, "{path}: {body}");
        for needle in needles {
            assert!(body.contains(needle), "{path} missing {needle}: {body}");
        }
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|e| e["message"].as_str().is_some_and(|m| m.starts_with("200 "))),
            "{path} recorded 200"
        );
    }

    // Truncated anthropic stream: 200 status line, in-band error +
    // [DONE], recorded 502.
    let mock = Arc::new(MockUpstream::new(vec![MockResponse::sse(TEXT1)]));
    let state = state_with(mock);
    let events = state.events.clone();
    let (status, body) = call(
        router(state),
        "/v1/messages",
        r#"{"model":"mine/model-a","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("event: error"), "{body}");
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e["message"].as_str().is_some_and(|m| m.starts_with("502 "))),
        "recorded 502"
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
                    Some((Ok::<_, String>(Bytes::from(TEXT1)), (guard, 1)))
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
async fn gateway_anthropic_tcp_hangup_cancels_upstream_499() {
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
    let payload = r#"{"model":"mine/model-a","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let request = format!(
        "POST /v1/messages HTTP/1.1\r\nhost: 127.0.0.1:{}\r\nauthorization: Bearer pg_fixture\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
        addr.port(),
        payload.len(),
        payload
    );
    sock.write_all(request.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let mut seen = String::new();
    for _ in 0..50 {
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect("first frame over TCP")
            .unwrap();
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        if seen.contains("hel") {
            break;
        }
    }
    assert!(seen.contains("message_start"), "{seen}");
    assert!(seen.contains("hel"), "incremental delta over TCP: {seen}");
    drop(sock);
    for _ in 0..100 {
        if *dropped.lock().unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(*dropped.lock().unwrap(), "upstream cancelled on hangup");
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
