//! SSE proxy primitive: raw streaming Body, NOT `Sse<Event>`
//! (rust/research/axum-sse.md). Upstream bytes are forwarded verbatim after
//! stateful CRLF→LF normalisation; `data:` events are only observed for
//! terminal-state tracking.
//!
//! Invariants:
//! - Backpressure: the response stream is an `unfold`; upstream is polled
//!   only when hyper polls downstream. Nothing is spawned or buffered
//!   unboundedly. The idle timer therefore only runs while waiting on
//!   upstream, never while downstream is slow (T7).
//! - Disconnect: dropping the response stream before a terminal outcome
//!   trips the cancel token and records 499 via the outcome sink (T1/T6).
//!   The upstream future is dropped with the stream state, never awaited.
//! - Truncation: upstream close/error/idle-timeout without `[DONE]` or a
//!   finish_reason yields an in-band error event + `[DONE]`, outcome 502.

use bytes::Bytes;
use futures::stream::{self, Stream, StreamExt};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

/// Minimal cancellation token (tokio-util equivalent for this use).
#[derive(Clone, Default)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

#[derive(Default)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            self.inner.notify.notify_waiters();
        }
    }
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }
    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            // Register before re-checking to avoid a lost wakeup.
            let _ = notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Stateful CRLF→LF normaliser (`lfBody`): a trailing CR is held across
/// chunk boundaries until the next byte decides.
#[derive(Default)]
pub struct LfNormalizer {
    held_cr: bool,
}

impl LfNormalizer {
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for &b in chunk {
            if self.held_cr {
                self.held_cr = false;
                out.push(b'\n');
                if b == b'\n' {
                    continue;
                }
            }
            if b == b'\r' {
                self.held_cr = true;
            } else {
                out.push(b);
            }
        }
    }
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.held_cr {
            self.held_cr = false;
            out.push(b'\n');
        }
    }
}

/// Observes `data:` payloads (`observeSse` semantics): events split on
/// blank lines, one leading space stripped, multi-line data joined.
/// Terminal = `[DONE]` seen, or a non-null `finish_reason` in a data JSON.
#[derive(Default)]
pub struct SseObserver {
    buf: Vec<u8>,
    pub done: bool,
    pub finished: bool,
}

impl SseObserver {
    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
        while let Some(pos) = find_double_lf(&self.buf) {
            let event: Vec<u8> = self.buf.drain(..pos + 2).collect();
            self.observe_event(&event[..event.len() - 2]);
        }
    }
    /// Flush an unterminated final event at end of stream.
    pub fn finish(&mut self) {
        if !self.buf.is_empty() {
            let rest = std::mem::take(&mut self.buf);
            self.observe_event(&rest);
        }
    }
    pub fn ended(&self) -> bool {
        self.done || self.finished
    }
    fn observe_event(&mut self, event: &[u8]) {
        let text = String::from_utf8_lossy(event);
        let mut data = String::new();
        for line in text.split('\n') {
            if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        let data = data.trim();
        if data == "[DONE]" {
            self.done = true;
            return;
        }
        if data.is_empty() {
            return;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(data) {
            if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
                if choices.iter().any(|c| {
                    c.get("finish_reason")
                        .map(|f| !f.is_null())
                        .unwrap_or(false)
                }) {
                    self.finished = true;
                }
            }
            // Anthropic-style terminal events.
            if v.get("type").and_then(|t| t.as_str()) == Some("message_stop") {
                self.finished = true;
            }
        }
    }
}

fn find_double_lf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n")
}

pub const TRUNCATED_MESSAGE: &str = "upstream stream ended mid-reply";

fn terminal_error_event(message: &str) -> Bytes {
    let body = serde_json::json!({
        "error": { "type": "upstream_error", "message": message }
    });
    Bytes::from(format!("data: {body}\n\ndata: [DONE]\n\n"))
}

/// Outcome sink: exactly one terminal status is recorded
/// (200 finished, 502 truncated/stalled, 499 client disconnect).
pub type OutcomeSink = Arc<Mutex<Option<u16>>>;

pub struct ProxyOptions {
    /// Idle deadline while waiting for the next upstream chunk
    /// (settings.timeoutMs; re-armed per chunk). None = no idle wall.
    pub idle_timeout: Option<Duration>,
    /// Tripped on client disconnect (stream drop) so upstream work that
    /// selects on it aborts; also honoured if tripped externally.
    pub cancel: CancelToken,
    pub outcome: OutcomeSink,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        ProxyOptions {
            idle_timeout: Some(Duration::from_millis(120_000)),
            cancel: CancelToken::new(),
            outcome: Arc::new(Mutex::new(None)),
        }
    }
}

struct State<S> {
    upstream: Pin<Box<S>>,
    lf: LfNormalizer,
    observer: SseObserver,
    opts: ProxyOptions,
    settled: bool,
}

impl<S> State<S> {
    fn settle(&mut self, status: u16) {
        if !self.settled {
            self.settled = true;
            if let Ok(mut slot) = self.opts.outcome.lock() {
                if slot.is_none() {
                    *slot = Some(status);
                }
            }
        }
    }
}

impl<S> Drop for State<S> {
    fn drop(&mut self) {
        if !self.settled {
            // Client disconnected (hyper dropped the body) or the stream
            // was abandoned: abort upstream, record 499, never await it.
            self.opts.cancel.cancel();
            self.settle(499);
        }
    }
}

/// Wrap an upstream byte stream as a downstream SSE byte stream.
/// The returned stream is suitable for `axum::body::Body::from_stream`.
pub fn proxy_stream<S, E>(
    upstream: S,
    opts: ProxyOptions,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    let state = State {
        upstream: Box::pin(upstream),
        lf: LfNormalizer::default(),
        observer: SseObserver::default(),
        opts,
        settled: false,
    };
    stream::unfold(state, |mut st| async move {
        if st.settled {
            return None;
        }
        // One upstream chunk per downstream poll: that is the backpressure.
        let next = st.upstream.next();
        let result = match st.opts.idle_timeout {
            Some(d) => {
                tokio::select! {
                    biased;
                    _ = st.opts.cancel.cancelled() => {
                        st.settle(499);
                        return None;
                    }
                    r = tokio::time::timeout(d, next) => r,
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = st.opts.cancel.cancelled() => {
                        st.settle(499);
                        return None;
                    }
                    r = next => Ok(r),
                }
            }
        };
        match result {
            Err(_elapsed) => {
                // Idle wall: upstream stalled. Terminal error + [DONE], 502.
                st.settle(502);
                Some((
                    Ok(terminal_error_event("upstream stalled past the relay wall")),
                    st,
                ))
            }
            Ok(None) => {
                let mut tail = Vec::new();
                st.lf.finish(&mut tail);
                if !tail.is_empty() {
                    st.observer.push(&tail);
                }
                st.observer.finish();
                if st.observer.ended() {
                    st.settle(200);
                    if tail.is_empty() {
                        None
                    } else {
                        Some((Ok(Bytes::from(tail)), st))
                    }
                } else {
                    st.settle(502);
                    let mut out = tail;
                    out.extend_from_slice(&terminal_error_event(TRUNCATED_MESSAGE));
                    Some((Ok(Bytes::from(out)), st))
                }
            }
            Ok(Some(Err(e))) => {
                st.observer.finish();
                if st.observer.ended() {
                    st.settle(200);
                    None
                } else {
                    st.settle(502);
                    Some((Ok(terminal_error_event(&e.to_string())), st))
                }
            }
            Ok(Some(Ok(chunk))) => {
                let mut out = Vec::with_capacity(chunk.len());
                st.lf.push(&chunk, &mut out);
                st.observer.push(&out);
                if out.is_empty() {
                    // Chunk was a lone held CR: pull again within this poll
                    // by recursing through unfold is not possible; emit an
                    // empty frame, which hyper treats as no data.
                    Some((Ok(Bytes::new()), st))
                } else {
                    Some((Ok(Bytes::from(out)), st))
                }
            }
        }
    })
}

/// Future wrapper used by tests to assert a stream is not polled ahead.
pub struct PollCounter<F> {
    pub inner: F,
    pub polls: Arc<Mutex<usize>>,
}

impl<F: Future> Future for PollCounter<F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        *self.polls.lock().unwrap() += 1;
        // SAFETY: structural pinning of `inner`.
        unsafe { self.map_unchecked_mut(|s| &mut s.inner) }.poll(cx)
    }
}
