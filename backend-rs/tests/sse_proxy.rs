use backend_rs::sse::{proxy_stream, CancelToken, LfNormalizer, ProxyOptions, SseObserver};
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn opts() -> (ProxyOptions, Arc<Mutex<Option<u16>>>, CancelToken) {
    let outcome = Arc::new(Mutex::new(None));
    let cancel = CancelToken::new();
    (
        ProxyOptions {
            idle_timeout: Some(Duration::from_millis(500)),
            cancel: cancel.clone(),
            outcome: outcome.clone(),
        },
        outcome,
        cancel,
    )
}

async fn collect<S>(s: S) -> String
where
    S: futures::Stream<Item = Result<Bytes, std::io::Error>>,
{
    let mut s = Box::pin(s);
    let mut out = Vec::new();
    while let Some(chunk) = s.next().await {
        out.extend_from_slice(&chunk.unwrap());
    }
    String::from_utf8(out).unwrap()
}

#[tokio::test]
async fn verbatim_forwarding_with_crlf_normalisation() {
    let (o, outcome, _) = opts();
    let upstream = stream::iter(vec![
        Ok::<_, std::io::Error>(Bytes::from("data: {\"choices\":[{\"delta\":{}}]}\r")),
        Ok(Bytes::from("\n\r\ndata: [DONE]\r\n\r\n")),
    ]);
    let body = collect(proxy_stream(upstream, o)).await;
    assert_eq!(
        body,
        "data: {\"choices\":[{\"delta\":{}}]}\n\ndata: [DONE]\n\n"
    );
    assert_eq!(*outcome.lock().unwrap(), Some(200));
}

#[tokio::test]
async fn truncated_stream_gets_error_and_done_502() {
    let (o, outcome, _) = opts();
    let upstream = stream::iter(vec![Ok::<_, std::io::Error>(Bytes::from(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
    ))]);
    let body = collect(proxy_stream(upstream, o)).await;
    assert!(body.contains("\"content\":\"hi\""));
    assert!(
        body.ends_with(
            "data: {\"error\":{\"type\":\"upstream_error\",\"message\":\"upstream stream ended mid-reply\"}}\n\ndata: [DONE]\n\n"
        ),
        "got: {body}"
    );
    assert_eq!(*outcome.lock().unwrap(), Some(502));
}

#[tokio::test]
async fn finish_reason_without_done_is_terminal() {
    let (o, outcome, _) = opts();
    let upstream = stream::iter(vec![Ok::<_, std::io::Error>(Bytes::from(
        "data: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\n",
    ))]);
    let body = collect(proxy_stream(upstream, o)).await;
    assert!(!body.contains("error"), "got: {body}");
    assert_eq!(*outcome.lock().unwrap(), Some(200));
}

#[tokio::test]
async fn upstream_error_mid_stream_is_terminal_event() {
    let (o, outcome, _) = opts();
    let upstream = stream::iter(vec![
        Ok(Bytes::from("data: {}\n\n")),
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "boom",
        )),
    ]);
    let body = collect(proxy_stream(upstream, o)).await;
    assert!(body.contains("\"message\":\"boom\""), "got: {body}");
    assert!(body.ends_with("data: [DONE]\n\n"));
    assert_eq!(*outcome.lock().unwrap(), Some(502));
}

#[tokio::test]
async fn idle_stall_gets_error_and_done_502() {
    let (mut o, outcome, _) = opts();
    o.idle_timeout = Some(Duration::from_millis(50));
    let upstream = stream::once(async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        Ok::<_, std::io::Error>(Bytes::from("data: [DONE]\n\n"))
    });
    let body = collect(proxy_stream(upstream, o)).await;
    assert!(
        body.contains("upstream stalled past the relay wall"),
        "got: {body}"
    );
    assert!(body.ends_with("data: [DONE]\n\n"));
    assert_eq!(*outcome.lock().unwrap(), Some(502));
}

/// Mandatory disconnect test (axum-sse T1): dropping the downstream stream
/// mid-flight must abort upstream work and record 499, without awaiting it.
#[tokio::test]
async fn disconnect_drop_aborts_upstream_and_records_499() {
    let (o, outcome, cancel) = opts();
    let upstream_aborted = Arc::new(Mutex::new(false));
    // Mock upstream: emits one chunk, then stalls. Aborting it = dropping
    // its future/stream (reqwest semantics); the guard records the drop.
    struct AbortGuard(Arc<Mutex<bool>>);
    impl Drop for AbortGuard {
        fn drop(&mut self) {
            *self.0.lock().unwrap() = true;
        }
    }
    let guard = AbortGuard(upstream_aborted.clone());
    let upstream = stream::unfold((0, guard), |(step, guard)| async move {
        if step == 0 {
            Some((
                Ok::<_, std::io::Error>(Bytes::from("data: {}\n\n")),
                (1, guard),
            ))
        } else {
            std::future::pending::<()>().await;
            None
        }
    });
    let mut downstream = Box::pin(proxy_stream(upstream, o));
    let first = downstream.next().await.unwrap().unwrap();
    assert_eq!(&first[..], b"data: {}\n\n");
    // Client disconnects: hyper drops the body.
    drop(downstream);
    assert!(cancel.is_cancelled(), "drop trips the cancel token");
    assert_eq!(*outcome.lock().unwrap(), Some(499));
    // The mock upstream observes the abort promptly.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*upstream_aborted.lock().unwrap() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("upstream abort observed");
}

#[tokio::test]
async fn external_cancel_stops_stream_499() {
    let (o, outcome, cancel) = opts();
    let upstream = stream::pending::<Result<Bytes, std::io::Error>>();
    let mut downstream = Box::pin(proxy_stream(upstream, o));
    let poll = tokio::spawn(async move { downstream.next().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    cancel.cancel();
    let first = tokio::time::timeout(Duration::from_secs(2), poll)
        .await
        .expect("stream settles after cancel")
        .unwrap();
    assert!(first.is_none());
    assert_eq!(*outcome.lock().unwrap(), Some(499));
}

/// Real-socket disconnect: serve the SSE body over TCP, read one chunk,
/// hang up, assert the upstream abort + 499 (hyper drop path, T1).
#[tokio::test]
async fn tcp_disconnect_aborts_upstream() {
    use axum::http::StatusCode;
    use backend_rs::gateway::sse_response;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (o, outcome, cancel) = opts();
    let upstream = stream::unfold(0, |step| async move {
        if step == 0 {
            Some((
                Ok::<_, std::io::Error>(Bytes::from("data: {\"x\":1}\n\n")),
                1,
            ))
        } else {
            // Stall: only cancellation/drop ends this.
            std::future::pending::<()>().await;
            None
        }
    });
    let upstream = Arc::new(Mutex::new(Some(upstream)));
    let app = axum::Router::new().route(
        "/stream",
        axum::routing::get(move || {
            let o = ProxyOptions {
                idle_timeout: o.idle_timeout,
                cancel: o.cancel.clone(),
                outcome: o.outcome.clone(),
            };
            let upstream = upstream.lock().unwrap().take().unwrap();
            async move { sse_response(StatusCode::OK, None, proxy_stream(upstream, o)) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET /stream HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let mut received = String::new();
    while !received.contains("data:") {
        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect("first chunk arrives")
            .unwrap();
        assert!(n > 0);
        received.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(received.contains("text/event-stream"), "got: {received}");
    assert!(received.contains("cache-control: no-cache"));
    // Hang up mid-stream.
    drop(sock);
    tokio::time::timeout(Duration::from_secs(5), async {
        while outcome.lock().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("disconnect outcome recorded");
    assert_eq!(*outcome.lock().unwrap(), Some(499));
    assert!(cancel.is_cancelled());
    server.abort();
}

#[test]
fn lf_normalizer_and_observer_units() {
    let mut lf = LfNormalizer::default();
    let mut out = Vec::new();
    lf.push(b"a\r", &mut out);
    assert_eq!(out, b"a");
    lf.push(b"\nb\rc", &mut out);
    assert_eq!(out, b"a\nb\nc");
    lf.push(b"d\r", &mut out);
    lf.finish(&mut out);
    assert_eq!(out, b"a\nb\ncd\n");

    let mut obs = SseObserver::default();
    obs.push(b"data: {\"choices\":[{\"finish_reason\":null}]}\n");
    assert!(!obs.ended());
    obs.push(b"\ndata: [DONE]\n\n");
    assert!(obs.done && obs.ended());
}
