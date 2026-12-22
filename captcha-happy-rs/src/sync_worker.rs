//! Native port of `vendor/captcha-mint/captcha-sync-worker.ts` (78 lines)
//! plus the host side it pairs with in `captcha-happy.ts`
//! (`syncFetchBlocking` / `ensureSyncFetchWorker` /
//! `shutdownSyncFetchWorker`).
//!
//! The original: sync XHR inside happy-dom blocks the host thread on
//! `Atomics.wait` over an 8 MiB `SharedArrayBuffer` while a worker thread
//! runs the real fetch and writes the result into the buffer. Frame
//! layout (Int32 words, 64-byte header): `[0]=state (0=wait, 1=done,
//! 2=error)`, `[1]=httpStatus`, `[2]=statusTextLen`, `[3]=headersJsonLen`,
//! `[4]=setCookieJsonLen`, `[5]=bodyLen`, then payload bytes
//! `statusText | headersJson | setCookieJson | body` (error frames put
//! the message where the body would start, with words 1-4 zeroed).
//!
//! What is ported natively here:
//! - Request/response framing ([`encode_frame`] / [`decode_frame`]) with
//!   the original's exact error strings (`sync fetch timeout`,
//!   `sync fetch response exceeds shared buffer`, `sync fetch failed`,
//!   `sync fetch error: ...`) and overflow rules (metadata checked
//!   field-by-field, `content-length` pre-check, cumulative body check,
//!   error message truncated to the buffer).
//! - The worker message handler ([`run_sync_fetch_message`]) over an
//!   injectable [`SyncTransport`]: deadline enforcement, header/set-cookie
//!   JSON shaping (duplicate header names: last wins, as in a JS object),
//!   error classification ([`SyncFetchErrorKind`]).
//! - Host-side decision logic: timeout validation, wait-result handling
//!   (timed-out / crashed worker => shutdown + exact error), worker
//!   lifecycle state ([`SyncFetchWorkerState`]), and the worker script's
//!   transport selection (Bun native proxy vs undici dispatcher cache
//!   keyed by proxy URL, closing the replaced dispatcher).
//!
//! What stays behind a trait / explicit unsupported: actually blocking a
//! thread on a shared buffer and spawning the worker
//! ([`SyncFetchHost`] / [`UnsupportedSyncFetchHost`]), and the real
//! Bun/undici fetch. Those are host glue for a solve backend that does
//! not exist yet (ShimBackend cannot solve; Bob's backend decision is
//! pending) — no fake responses are produced.
//!
//! Divergences (hardening, documented): `decode_frame` validates lengths
//! against the buffer instead of trusting them, and a still-waiting
//! (state 0) frame decodes as `sync fetch failed` instead of the
//! original's status-0 response. The deadline also bounds a transport
//! that ignores cancellation (the original relies on the host's
//! `Atomics.wait` timeout + worker termination for that case; the
//! host-visible error is the same `sync fetch timeout`).

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use serde_json::Value;

use crate::{SYNC_FETCH_BUF_BYTES, SYNC_FETCH_HEADER_BYTES};

/// Payload offset inside the frame (`payloadAt`).
pub const PAYLOAD_AT: usize = SYNC_FETCH_HEADER_BYTES;
/// Default frame size: 64-byte header + 8 MiB payload.
pub const FRAME_BYTES: usize = SYNC_FETCH_HEADER_BYTES + SYNC_FETCH_BUF_BYTES;

pub const ERR_TIMEOUT: &str = "sync fetch timeout";
pub const ERR_OVERSIZE: &str = "sync fetch response exceeds shared buffer";
pub const ERR_FAILED: &str = "sync fetch failed";

/// Error classification for sync-fetch failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncFetchErrorKind {
    Timeout,
    Oversize,
    /// Transport/host failure carrying the original message.
    Transport(String),
    /// No host glue / backend exists to perform the fetch.
    Unsupported(String),
}

impl SyncFetchErrorKind {
    pub fn message(&self) -> String {
        match self {
            Self::Timeout => ERR_TIMEOUT.to_string(),
            Self::Oversize => ERR_OVERSIZE.to_string(),
            Self::Transport(m) | Self::Unsupported(m) => m.clone(),
        }
    }

    /// Classify a frame/host error message exactly as produced.
    pub fn classify(message: &str) -> Self {
        match message {
            ERR_TIMEOUT => Self::Timeout,
            ERR_OVERSIZE => Self::Oversize,
            _ => Self::Transport(message.to_string()),
        }
    }
}

/// The `init` half of the worker message (fetch init + proxy routing).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncFetchInit {
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub proxy_url: Option<String>,
}

/// One worker message (`{ sab, url, init, deadlineAt, proxyUrl }`, minus
/// the buffer itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFetchRequest {
    pub url: String,
    pub init: SyncFetchInit,
    /// Absolute epoch-ms deadline (`deadlineAt`).
    pub deadline_at_ms: i64,
}

/// A transport response, pre-framing. `body_chunks` models the streamed
/// reader: chunks are appended (and overflow-checked) one at a time, and
/// a chunk may itself be a transport error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncFetchResponse {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub set_cookie: Vec<String>,
    pub body_chunks: Vec<Result<Vec<u8>, String>>,
}

impl SyncFetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Headers as the JS object the worker JSON-stringifies: names as
    /// delivered by the transport (fetch lowercases them), duplicates
    /// last-wins. `BTreeMap` ordering differs from JS insertion order;
    /// the host parses it back into a map, so order is unobservable.
    fn headers_json(&self) -> String {
        let map: BTreeMap<&str, &str> = self
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Injectable fetch transport (the worker's `transport` parameter; in the
/// original this is Bun's global fetch with a proxy, or undici).
pub trait SyncTransport {
    fn fetch(
        &self,
        request: &SyncFetchRequest,
    ) -> impl Future<Output = Result<SyncFetchResponse, String>> + Send;
}

/// The blocking host glue (worker thread + SharedArrayBuffer +
/// `Atomics.wait`). A real backend implements this; until then
/// [`UnsupportedSyncFetchHost`] fails explicitly.
pub trait SyncFetchHost {
    /// `syncFetchBlocking(url, init, timeoutMs, proxyUrl)`.
    fn fetch_blocking(
        &mut self,
        url: &str,
        init: &SyncFetchInit,
        timeout_ms: f64,
    ) -> Result<DecodedSyncFetch, SyncFetchErrorKind>;
}

/// No worker host exists without a solve backend — explicit unsupported,
/// never a fabricated response.
#[derive(Debug, Default)]
pub struct UnsupportedSyncFetchHost;

impl SyncFetchHost for UnsupportedSyncFetchHost {
    fn fetch_blocking(
        &mut self,
        _url: &str,
        _init: &SyncFetchInit,
        timeout_ms: f64,
    ) -> Result<DecodedSyncFetch, SyncFetchErrorKind> {
        // The original validates the timeout before touching the worker.
        validate_timeout_ms(timeout_ms)?;
        Err(SyncFetchErrorKind::Unsupported(
            "sync fetch host unsupported: no worker/SharedArrayBuffer host glue \
             without a captcha solve backend (see rust/captcha-happy-rs/ANALYSIS.md)"
                .to_string(),
        ))
    }
}

/// `if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return { error:
/// "sync fetch timeout" }`.
pub fn validate_timeout_ms(timeout_ms: f64) -> Result<(), SyncFetchErrorKind> {
    if !timeout_ms.is_finite() || timeout_ms <= 0.0 {
        Err(SyncFetchErrorKind::Timeout)
    } else {
        Ok(())
    }
}

/// A decoded success frame (the host's `{ status, statusText, headers,
/// setCookie, body }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSyncFetch {
    pub status: i32,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub set_cookie: Vec<String>,
    pub body: Vec<u8>,
}

fn write_word(frame: &mut [u8], index: usize, value: i32) {
    frame[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_word(frame: &[u8], index: usize) -> i32 {
    let at = index * 4;
    if at + 4 > frame.len() {
        return 0;
    }
    i32::from_le_bytes(frame[at..at + 4].try_into().unwrap())
}

/// Encode a response into a fresh frame of `frame_bytes`, applying the
/// worker's overflow rules in order: each metadata field, then the
/// `content-length` pre-check, then cumulative body chunks (a chunk
/// error aborts with that error, as a reader error does).
pub fn encode_frame(
    response: &SyncFetchResponse,
    frame_bytes: usize,
) -> Result<Vec<u8>, SyncFetchErrorKind> {
    let mut frame = vec![0u8; frame_bytes];
    let metadata = [
        response.status_text.as_bytes().to_vec(),
        response.headers_json().into_bytes(),
        serde_json::to_string(&response.set_cookie)
            .unwrap_or_else(|_| "[]".to_string())
            .into_bytes(),
    ];
    let mut off = PAYLOAD_AT;
    for (n, bytes) in metadata.iter().enumerate() {
        if bytes.len() > frame.len().saturating_sub(off) {
            return Err(SyncFetchErrorKind::Oversize);
        }
        frame[off..off + bytes.len()].copy_from_slice(bytes);
        write_word(&mut frame, n + 2, bytes.len() as i32);
        off += bytes.len();
    }
    let body_at = off;
    if let Some(length) = response.header("content-length") {
        if !length.is_empty()
            && length.bytes().all(|b| b.is_ascii_digit())
            && length
                .parse::<usize>()
                .is_ok_and(|n| n > frame.len().saturating_sub(off))
        {
            return Err(SyncFetchErrorKind::Oversize);
        }
    }
    for chunk in &response.body_chunks {
        let chunk = chunk
            .as_ref()
            .map_err(|e| SyncFetchErrorKind::classify(e))?;
        if chunk.len() > frame.len().saturating_sub(off) {
            return Err(SyncFetchErrorKind::Oversize);
        }
        frame[off..off + chunk.len()].copy_from_slice(chunk);
        off += chunk.len();
    }
    write_word(&mut frame, 5, (off - body_at) as i32);
    write_word(&mut frame, 1, response.status as i32);
    write_word(&mut frame, 0, 1);
    Ok(frame)
}

/// Encode an error frame: message truncated to the payload, words 1-4
/// zeroed, word 5 = message length, state = 2.
pub fn encode_error_frame(message: &str, frame_bytes: usize) -> Vec<u8> {
    let mut frame = vec![0u8; frame_bytes];
    let capacity = frame_bytes.saturating_sub(PAYLOAD_AT);
    let bytes = &message.as_bytes()[..message.len().min(capacity)];
    if PAYLOAD_AT + bytes.len() <= frame.len() {
        frame[PAYLOAD_AT..PAYLOAD_AT + bytes.len()].copy_from_slice(bytes);
    }
    write_word(&mut frame, 5, bytes.len() as i32);
    for index in 1..=4 {
        write_word(&mut frame, index, 0);
    }
    write_word(&mut frame, 0, 2);
    frame
}

/// Host-side frame decode (`syncFetchBlocking` after `Atomics.wait`).
/// Lengths are validated (the original trusts them); malformed frames
/// and a still-waiting state decode as `sync fetch failed`.
pub fn decode_frame(frame: &[u8]) -> Result<DecodedSyncFetch, SyncFetchErrorKind> {
    let state = read_word(frame, 0);
    let lens = [
        read_word(frame, 2),
        read_word(frame, 3),
        read_word(frame, 4),
        read_word(frame, 5),
    ];
    if state == 2 {
        let len = lens[3].max(0) as usize;
        let end = (PAYLOAD_AT + len).min(frame.len());
        let message = if PAYLOAD_AT <= frame.len() {
            String::from_utf8_lossy(&frame[PAYLOAD_AT..end]).into_owned()
        } else {
            String::new()
        };
        return Err(SyncFetchErrorKind::classify(if message.is_empty() {
            ERR_FAILED
        } else {
            &message
        }));
    }
    if state != 1 || lens.iter().any(|l| *l < 0) {
        return Err(SyncFetchErrorKind::Transport(ERR_FAILED.to_string()));
    }
    let mut off = PAYLOAD_AT;
    let mut slices: Vec<&[u8]> = Vec::with_capacity(4);
    for len in lens {
        let len = len as usize;
        if len > frame.len().saturating_sub(off) {
            return Err(SyncFetchErrorKind::Transport(ERR_FAILED.to_string()));
        }
        slices.push(&frame[off..off + len]);
        off += len;
    }
    let headers: Vec<(String, String)> = if lens[1] == 0 {
        Vec::new()
    } else {
        match serde_json::from_slice::<Value>(slices[1]) {
            Ok(Value::Object(map)) => map
                .into_iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    (k, v)
                })
                .collect(),
            _ => return Err(SyncFetchErrorKind::Transport(ERR_FAILED.to_string())),
        }
    };
    let set_cookie: Vec<String> = if lens[2] == 0 {
        Vec::new()
    } else {
        match serde_json::from_slice::<Value>(slices[2]) {
            Ok(Value::Array(items)) => items
                .into_iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s),
                    _ => None,
                })
                .collect(),
            _ => return Err(SyncFetchErrorKind::Transport(ERR_FAILED.to_string())),
        }
    };
    Ok(DecodedSyncFetch {
        status: read_word(frame, 1),
        status_text: String::from_utf8_lossy(slices[0]).into_owned(),
        headers,
        set_cookie,
        body: slices[3].to_vec(),
    })
}

/// `runSyncFetchMessage(m, transport)`: run one message against the
/// injectable transport and return the finished frame. `now_ms` is
/// injected for the pre-flight deadline check; the remaining budget is
/// enforced with a real timer around the transport (the original's
/// abort timer + per-chunk aborted checks).
pub async fn run_sync_fetch_message<T: SyncTransport>(
    request: &SyncFetchRequest,
    transport: &T,
    frame_bytes: usize,
    now_ms: i64,
) -> Vec<u8> {
    let outcome = async {
        if now_ms >= request.deadline_at_ms {
            return Err(SyncFetchErrorKind::Timeout);
        }
        let remaining = Duration::from_millis((request.deadline_at_ms - now_ms).max(0) as u64);
        let response = tokio::time::timeout(remaining, transport.fetch(request))
            .await
            .map_err(|_| SyncFetchErrorKind::Timeout)?
            .map_err(|e| SyncFetchErrorKind::classify(&e))?;
        encode_frame(&response, frame_bytes)
    }
    .await;
    match outcome {
        Ok(frame) => frame,
        Err(kind) => encode_error_frame(&kind.message(), frame_bytes),
    }
}

// ---------------------------------------------------------------------------
// Host worker lifecycle + wait decisions
// ---------------------------------------------------------------------------

/// `_syncFetchWorker` lifecycle: lazily ensured, shut down on error /
/// wait timeout / crash so a poisoned worker never serves later solves.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SyncFetchWorkerState {
    #[default]
    Absent,
    Running,
}

impl SyncFetchWorkerState {
    /// `ensureSyncFetchWorker`: spawn only when absent. Spawning itself
    /// is host glue; `spawn` returning `Err` propagates as the host's
    /// `sync fetch error: ...` path and leaves the state absent.
    pub fn ensure(&mut self, spawn: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        if *self == Self::Running {
            return Ok(());
        }
        spawn()?;
        *self = Self::Running;
        Ok(())
    }

    /// `shutdownSyncFetchWorker` (also the worker `error` handler).
    pub fn shutdown(&mut self) {
        *self = Self::Absent;
    }
}

/// What the host does after `Atomics.wait` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitOutcome {
    /// Decode the frame.
    Decode,
    /// `waitResult === "timed-out"`: shutdown worker, timeout error.
    TimedOut,
    /// Exception path: shutdown worker, `sync fetch error: <message>`.
    Crashed(String),
}

impl WaitOutcome {
    pub fn error(&self) -> Option<SyncFetchErrorKind> {
        match self {
            Self::Decode => None,
            Self::TimedOut => Some(SyncFetchErrorKind::Timeout),
            Self::Crashed(message) => Some(SyncFetchErrorKind::Transport(format!(
                "sync fetch error: {message}"
            ))),
        }
    }

    pub fn shuts_down_worker(&self) -> bool {
        !matches!(self, Self::Decode)
    }
}

// ---------------------------------------------------------------------------
// Worker-script transport selection (SYNC_WORKER_SRC)
// ---------------------------------------------------------------------------

/// How the worker script reaches the network for one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerTransportAction {
    /// Bun: `globalThis.fetch(url, { ...init, proxy: m.proxyUrl })`.
    NativeProxy { proxy_url: Option<String> },
    /// undici: reuse the cached dispatcher for this proxy URL.
    ReuseDispatcher,
    /// undici: create a dispatcher (`ProxyAgent` when a proxy URL is set,
    /// plain `Agent` otherwise), closing the replaced one first.
    CreateDispatcher {
        proxy_url: Option<String>,
        close_previous: bool,
    },
}

/// The worker script's dispatcher cache (`dispatcher` / `proxyUrl`
/// closure state). Load failure is reported through the frame, never a
/// direct retry — that is the caller's error path, modelled by
/// [`encode_error_frame`].
#[derive(Debug, Default)]
pub struct DispatcherCache {
    proxy_url: Option<Option<String>>,
}

impl DispatcherCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn select(&mut self, native_proxy: bool, proxy_url: Option<&str>) -> WorkerTransportAction {
        if native_proxy {
            return WorkerTransportAction::NativeProxy {
                proxy_url: proxy_url.map(str::to_string),
            };
        }
        let wanted = proxy_url.map(str::to_string);
        if self.proxy_url.as_ref() == Some(&wanted) {
            return WorkerTransportAction::ReuseDispatcher;
        }
        let close_previous = self.proxy_url.is_some();
        self.proxy_url = Some(wanted.clone());
        WorkerTransportAction::CreateDispatcher {
            proxy_url: wanted,
            close_previous,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> SyncFetchResponse {
        SyncFetchResponse {
            status: 200,
            status_text: "OK".to_string(),
            headers: vec![
                ("content-type".to_string(), "text/javascript".to_string()),
                ("x-dup".to_string(), "first".to_string()),
                ("x-dup".to_string(), "last".to_string()),
            ],
            set_cookie: vec!["a=1; Path=/".to_string(), "b=2; Path=/".to_string()],
            body_chunks: vec![Ok(b"hello ".to_vec()), Ok(b"world".to_vec())],
        }
    }

    fn request(deadline_at_ms: i64) -> SyncFetchRequest {
        SyncFetchRequest {
            url: "https://example.invalid/x.js".to_string(),
            init: SyncFetchInit::default(),
            deadline_at_ms,
        }
    }

    struct FixedTransport(Result<SyncFetchResponse, String>);
    impl SyncTransport for FixedTransport {
        async fn fetch(&self, _request: &SyncFetchRequest) -> Result<SyncFetchResponse, String> {
            self.0.clone()
        }
    }

    struct SlowTransport;
    impl SyncTransport for SlowTransport {
        async fn fetch(&self, _request: &SyncFetchRequest) -> Result<SyncFetchResponse, String> {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(response())
        }
    }

    #[test]
    fn frame_round_trip() {
        let frame = encode_frame(&response(), FRAME_BYTES).unwrap();
        assert_eq!(read_word(&frame, 0), 1);
        assert_eq!(read_word(&frame, 1), 200);
        assert_eq!(read_word(&frame, 5), 11);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded.status, 200);
        assert_eq!(decoded.status_text, "OK");
        assert_eq!(decoded.body, b"hello world");
        assert_eq!(
            decoded.set_cookie,
            vec!["a=1; Path=/".to_string(), "b=2; Path=/".to_string()]
        );
        // Duplicate header names: last wins (JS object shaping).
        assert!(decoded
            .headers
            .contains(&("x-dup".to_string(), "last".to_string())));
        assert_eq!(decoded.headers.len(), 2);
    }

    #[test]
    fn oversize_rules() {
        // Metadata alone exceeds a tiny frame.
        assert_eq!(
            encode_frame(&response(), PAYLOAD_AT + 4).unwrap_err(),
            SyncFetchErrorKind::Oversize
        );
        // content-length pre-check (digits only; junk values ignored).
        let mut big = response();
        big.headers
            .push(("content-length".to_string(), "999999999".to_string()));
        assert_eq!(
            encode_frame(&big, FRAME_BYTES).unwrap_err(),
            SyncFetchErrorKind::Oversize
        );
        let mut junk = response();
        junk.headers
            .push(("content-length".to_string(), "12x".to_string()));
        assert!(encode_frame(&junk, FRAME_BYTES).is_ok());
        // Cumulative body overflow across chunks.
        let mut chunked = response();
        chunked.body_chunks = vec![Ok(vec![0u8; 100]), Ok(vec![0u8; 100])];
        let frame_bytes = PAYLOAD_AT + 150;
        assert_eq!(
            encode_frame(&chunked, frame_bytes).unwrap_err(),
            SyncFetchErrorKind::Oversize
        );
        // Mid-body reader error aborts with its own message.
        let mut broken = response();
        broken.body_chunks = vec![Ok(b"part".to_vec()), Err("socket reset".to_string())];
        assert_eq!(
            encode_frame(&broken, FRAME_BYTES).unwrap_err(),
            SyncFetchErrorKind::Transport("socket reset".to_string())
        );
    }

    #[test]
    fn error_frame_shape_and_truncation() {
        let frame = encode_error_frame(ERR_TIMEOUT, FRAME_BYTES);
        assert_eq!(read_word(&frame, 0), 2);
        for index in 1..=4 {
            assert_eq!(read_word(&frame, index), 0);
        }
        assert_eq!(read_word(&frame, 5) as usize, ERR_TIMEOUT.len());
        assert_eq!(
            decode_frame(&frame).unwrap_err(),
            SyncFetchErrorKind::Timeout
        );
        // Long messages truncate to the payload.
        let long = "x".repeat(10_000);
        let frame = encode_error_frame(&long, PAYLOAD_AT + 100);
        assert_eq!(read_word(&frame, 5), 100);
        // Empty error message decodes as the fallback.
        let frame = encode_error_frame("", FRAME_BYTES);
        assert_eq!(
            decode_frame(&frame).unwrap_err(),
            SyncFetchErrorKind::Transport(ERR_FAILED.to_string())
        );
        // Still-waiting / malformed frames never fake a response.
        assert_eq!(
            decode_frame(&vec![0u8; FRAME_BYTES]).unwrap_err(),
            SyncFetchErrorKind::Transport(ERR_FAILED.to_string())
        );
        let mut lying = encode_frame(&response(), FRAME_BYTES).unwrap();
        write_word(&mut lying, 5, i32::MAX);
        assert_eq!(
            decode_frame(&lying).unwrap_err(),
            SyncFetchErrorKind::Transport(ERR_FAILED.to_string())
        );
    }

    #[tokio::test]
    async fn message_deadline_and_transport_errors() {
        let now = crate::now_epoch_ms() as i64;
        // Already past deadline: transport never runs, timeout frame.
        let frame = run_sync_fetch_message(
            &request(now - 1),
            &FixedTransport(Ok(response())),
            FRAME_BYTES,
            now,
        )
        .await;
        assert_eq!(
            decode_frame(&frame).unwrap_err(),
            SyncFetchErrorKind::Timeout
        );
        // Transport error message lands in the error frame verbatim.
        let frame = run_sync_fetch_message(
            &request(now + 60_000),
            &FixedTransport(Err("connect ECONNREFUSED".to_string())),
            FRAME_BYTES,
            now,
        )
        .await;
        assert_eq!(
            decode_frame(&frame).unwrap_err(),
            SyncFetchErrorKind::Transport("connect ECONNREFUSED".to_string())
        );
        // Success path through the message handler.
        let frame = run_sync_fetch_message(
            &request(now + 60_000),
            &FixedTransport(Ok(response())),
            FRAME_BYTES,
            now,
        )
        .await;
        assert_eq!(decode_frame(&frame).unwrap().body, b"hello world");
    }

    #[tokio::test]
    async fn message_timeout_race() {
        let now = crate::now_epoch_ms() as i64;
        // Transport that ignores cancellation: deadline still wins.
        let frame =
            run_sync_fetch_message(&request(now + 30), &SlowTransport, FRAME_BYTES, now).await;
        assert_eq!(
            decode_frame(&frame).unwrap_err(),
            SyncFetchErrorKind::Timeout
        );
    }

    #[test]
    fn host_decisions_and_unsupported() {
        assert_eq!(
            validate_timeout_ms(0.0).unwrap_err(),
            SyncFetchErrorKind::Timeout
        );
        assert_eq!(
            validate_timeout_ms(f64::NAN).unwrap_err(),
            SyncFetchErrorKind::Timeout
        );
        assert!(validate_timeout_ms(12_000.0).is_ok());

        let mut host = UnsupportedSyncFetchHost;
        match host.fetch_blocking("https://zcode.z.ai/", &SyncFetchInit::default(), 12_000.0) {
            Err(SyncFetchErrorKind::Unsupported(m)) => assert!(m.contains("unsupported")),
            other => panic!("expected explicit unsupported, got {other:?}"),
        }
        // Timeout validation precedes the unsupported error, as in the original.
        assert_eq!(
            host.fetch_blocking("https://zcode.z.ai/", &SyncFetchInit::default(), 0.0)
                .unwrap_err(),
            SyncFetchErrorKind::Timeout
        );

        let mut worker = SyncFetchWorkerState::default();
        worker.ensure(|| Ok(())).unwrap();
        worker
            .ensure(|| panic!("must not respawn while running"))
            .unwrap();
        assert!(WaitOutcome::TimedOut.shuts_down_worker());
        assert_eq!(
            WaitOutcome::TimedOut.error(),
            Some(SyncFetchErrorKind::Timeout)
        );
        worker.shutdown();
        assert_eq!(worker, SyncFetchWorkerState::Absent);
        assert_eq!(
            WaitOutcome::Crashed("boom".to_string()).error(),
            Some(SyncFetchErrorKind::Transport(
                "sync fetch error: boom".to_string()
            ))
        );
        assert!(!WaitOutcome::Decode.shuts_down_worker());
    }

    #[test]
    fn dispatcher_cache_selection() {
        let mut cache = DispatcherCache::new();
        assert_eq!(
            cache.select(true, Some("http://proxy:1")),
            WorkerTransportAction::NativeProxy {
                proxy_url: Some("http://proxy:1".to_string())
            }
        );
        assert_eq!(
            cache.select(false, None),
            WorkerTransportAction::CreateDispatcher {
                proxy_url: None,
                close_previous: false
            }
        );
        assert_eq!(
            cache.select(false, None),
            WorkerTransportAction::ReuseDispatcher
        );
        assert_eq!(
            cache.select(false, Some("http://proxy:1")),
            WorkerTransportAction::CreateDispatcher {
                proxy_url: Some("http://proxy:1".to_string()),
                close_previous: true
            }
        );
        assert_eq!(
            cache.select(false, Some("http://proxy:1")),
            WorkerTransportAction::ReuseDispatcher
        );
    }
}
