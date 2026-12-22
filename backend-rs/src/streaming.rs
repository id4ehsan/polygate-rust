//! Incremental inference streaming (rust/research/axum-sse.md):
//! client-streaming paths forward upstream SSE as it arrives through
//! a raw streaming `Body`, instead of collecting the whole answer
//! first — chat verbatim (`relay_stream`), anthropic/responses/
//! completions re-framed event by event (`transform_stream`, tool
//! blocks buffered for contiguity as in the original adapters). The
//! buffered path in `gateway.rs` remains for non-streaming clients
//! and non-SSE upstream bodies.
//!
//! Semantics, mirroring the original `gateway.ts` + `relayFlow`:
//! - Verbatim forwarding after stateful CRLF→LF normalisation
//!   (`lfBody`); `data:` events are only observed, never re-framed.
//! - Backpressure by construction: one upstream chunk is pulled per
//!   downstream poll; nothing is spawned or buffered unboundedly, so
//!   the idle timer only runs while waiting on upstream (T7).
//! - Truncated/stalled/errored upstream (close without `[DONE]` or a
//!   finish_reason, idle wall, absolute ceiling): in-band
//!   `data: {"error":{...}}\n\ndata: [DONE]\n\n`, outcome 502.
//! - Client disconnect: hyper drops the response stream; the drop
//!   guard trips the cancel token, drops the upstream stream (never
//!   awaits it), and settles outcome 499 exactly once (T1/T6).
//! - The settle callback runs exactly once with the terminal status
//!   and the collected upstream text, so the gateway can record the
//!   request / classify the model / charge key usage after the fact
//!   (the response status line is already 200 by then, as in the
//!   original).

use crate::providers::ByteStream;
use crate::sse::{CancelToken, LfNormalizer, SseObserver};
use bytes::Bytes;
use futures::stream::{self, Stream, StreamExt};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Gateway wording for a truncated stream (stream_body in gateway.rs).
pub const TRUNCATED_MESSAGE: &str = "Upstream stream ended before a terminal event";

pub struct StreamOptions {
    /// Idle wall while waiting for the next upstream chunk
    /// (settings.timeoutMs, re-armed per chunk).
    pub idle_timeout: Duration,
    /// Absolute ceiling for the whole relay (original: 1 hour).
    pub ceiling: Duration,
    /// Tripped on client disconnect so upstream work selecting on it
    /// aborts; also honoured if tripped externally.
    pub cancel: CancelToken,
}

impl Default for StreamOptions {
    fn default() -> Self {
        StreamOptions {
            idle_timeout: Duration::from_millis(120_000),
            ceiling: Duration::from_secs(3600),
            cancel: CancelToken::new(),
        }
    }
}

/// Called exactly once: (terminal status 200/502/499, collected
/// upstream text, error message for 502/499 or "").
pub type SettleFn = Arc<dyn Fn(u16, &str, &str) + Send + Sync>;

fn terminal_error_event(message: &str) -> Bytes {
    let body = json!({ "error": { "type": "upstream_error", "message": message } });
    Bytes::from(format!("data: {body}\n\ndata: [DONE]\n\n"))
}

struct State {
    upstream: ByteStream,
    lf: LfNormalizer,
    observer: SseObserver,
    collected: Vec<u8>,
    opts: StreamOptions,
    started: Instant,
    settled: bool,
    settle: SettleFn,
    /// Held for the life of the stream (admission queue guard).
    _hold: Option<Box<dyn Send>>,
}

impl State {
    fn settle(&mut self, status: u16, message: &str) {
        if !self.settled {
            self.settled = true;
            let text = String::from_utf8_lossy(&self.collected).into_owned();
            (self.settle)(status, &text, message);
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.settled {
            // Client disconnected (hyper dropped the body) or the
            // stream was abandoned: abort upstream, record 499,
            // never await the abandoned source.
            self.opts.cancel.cancel();
            self.settle(499, "Client disconnected");
        }
    }
}

/// Relay `upstream` incrementally. Suitable for
/// `axum::body::Body::from_stream` via `gateway::sse_response`.
/// `hold` is dropped when the stream settles/drops (queue guard).
pub fn relay_stream(
    upstream: ByteStream,
    opts: StreamOptions,
    hold: Option<Box<dyn Send>>,
    settle: SettleFn,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send {
    let state = State {
        upstream,
        lf: LfNormalizer::default(),
        observer: SseObserver::default(),
        collected: Vec::new(),
        opts,
        started: Instant::now(),
        settled: false,
        settle,
        _hold: hold,
    };
    stream::unfold(state, |mut st| async move {
        if st.settled {
            return None;
        }
        let remaining_ceiling = st.opts.ceiling.saturating_sub(st.started.elapsed());
        if remaining_ceiling.is_zero() {
            st.observer.finish();
            if st.observer.ended() {
                st.settle(200, "");
                return None;
            }
            let msg = "Upstream stream exceeded the maximum duration";
            st.settle(502, msg);
            return Some((Ok(terminal_error_event(msg)), st));
        }
        let wait = st.opts.idle_timeout.min(remaining_ceiling);
        let ceiling_hit = remaining_ceiling <= st.opts.idle_timeout;
        // One upstream chunk per downstream poll: that is the
        // backpressure. Cancel is checked first (biased, T3).
        let next = st.upstream.next();
        let result = tokio::select! {
            biased;
            _ = st.opts.cancel.cancelled() => {
                st.settle(499, "Client disconnected");
                return None;
            }
            r = tokio::time::timeout(wait, next) => r,
        };
        match result {
            Err(_elapsed) => {
                st.observer.finish();
                if st.observer.ended() {
                    st.settle(200, "");
                    None
                } else {
                    let msg = if ceiling_hit {
                        "Upstream stream exceeded the maximum duration"
                    } else {
                        "upstream stalled past the relay wall"
                    };
                    st.settle(502, msg);
                    Some((Ok(terminal_error_event(msg)), st))
                }
            }
            Ok(None) => {
                let mut tail = Vec::new();
                st.lf.finish(&mut tail);
                if !tail.is_empty() {
                    st.observer.push(&tail);
                    st.collected.extend_from_slice(&tail);
                }
                st.observer.finish();
                if st.observer.ended() {
                    st.settle(200, "");
                    if tail.is_empty() {
                        None
                    } else {
                        Some((Ok(Bytes::from(tail)), st))
                    }
                } else {
                    st.settle(502, TRUNCATED_MESSAGE);
                    let mut out = tail;
                    out.extend_from_slice(&terminal_error_event(TRUNCATED_MESSAGE));
                    Some((Ok(Bytes::from(out)), st))
                }
            }
            Ok(Some(Err(e))) => {
                st.observer.finish();
                if st.observer.ended() {
                    st.settle(200, "");
                    None
                } else {
                    st.settle(502, &e);
                    Some((Ok(terminal_error_event(&e)), st))
                }
            }
            Ok(Some(Ok(chunk))) => {
                let mut out = Vec::with_capacity(chunk.len());
                st.lf.push(&chunk, &mut out);
                st.observer.push(&out);
                st.collected.extend_from_slice(&out);
                // An empty frame (lone held CR) is no data to hyper;
                // the next poll pulls the next upstream chunk.
                Some((Ok(Bytes::from(out)), st))
            }
        }
    })
}

// --- incremental protocol transforms -----------------------------------------
//
// Chat-completions SSE -> anthropic / responses / completions SSE,
// event by event as upstream chunks arrive (the original adapters.mjs
// relays do the same; the previous gateway path collected the whole
// completion and re-framed it, throwing the latency away and dropping
// tool/thinking deltas from the anthropic/responses streams).
//
// Contract preserved from the buffered transform + chat relay:
// - Envelope first (message_start / response.created) before the first
//   upstream chunk is awaited, then one output frame per poll from a
//   bounded pending queue: upstream is only pulled when the queue is
//   empty, so backpressure still holds and nothing buffers unboundedly
//   (tool-call blocks are the one deliberate exception, as in
//   adapters.mjs: arguments are held until the block closes so every
//   anthropic content block stays contiguous).
// - Terminal close (finish_reason or [DONE], incl. a usage-only event
//   after the finish chunk) emits the protocol closing sequence with
//   stop_reason/status + usage and settles 200; anthropic then writes
//   `data: [DONE]` and completions forwards upstream's, as in
//   adapters.mjs (responses ends at response.completed/incomplete).
// - Truncated/stalled/errored upstream (close, idle wall, ceiling or
//   transport error without a terminal event): in-band protocol
//   error frame (`event: error` for anthropic/responses,
//   `data: {"error":{...}}` for completions) + `data: [DONE]`,
//   settles 502. An
//   upstream `{"error":...}` data event is surfaced in-band at once;
//   if the stream then dies without a terminal event the [DONE]
//   still follows but the error is not duplicated.
// - Client disconnect / cancel token: upstream dropped, settles 499
//   exactly once (same drop guard as the chat relay).

use serde_json::Value;
use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransformProtocol {
    Anthropic,
    Responses,
    Completions,
}

impl TransformProtocol {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "anthropic" => Some(Self::Anthropic),
            "responses" => Some(Self::Responses),
            "completions" => Some(Self::Completions),
            _ => None,
        }
    }
}

fn sse_event(event: &str, data: Value) -> Bytes {
    Bytes::from(format!("event: {event}\ndata: {data}\n\n"))
}
fn sse_data(data: Value) -> Bytes {
    Bytes::from(format!("data: {data}\n\n"))
}
fn stop_reason(finish: &str) -> &'static str {
    match finish {
        "tool_calls" => "tool_use",
        "length" => "max_tokens",
        _ => "end_turn",
    }
}

#[derive(Clone)]
enum PendingBlock {
    Text {
        kind: &'static str, // "text" | "thinking"
        index: usize,
        value: String,
    },
    Tool {
        index: usize,
        id: String,
        name: String,
        args: String,
    },
}

#[derive(Clone)]
struct CallItem {
    output_index: usize,
    item_id: String,
    call_id: String,
    name: String,
    args: String,
    emitted: bool,
    pending_args: Vec<String>,
}

struct Transformer {
    protocol: TransformProtocol,
    model: String,
    started: bool,
    closed: bool,
    error_emitted: bool,
    finish: String,
    usage: Option<Value>,
    // anthropic
    msg_id: String,
    active_block: Option<(&'static str, usize)>,
    next_block: usize,
    pending_blocks: Vec<PendingBlock>,
    tool_block_at: HashMap<usize, usize>, // chat tool index -> pending_blocks pos
    // responses
    resp_id: String,
    created_at: i64,
    message_item: Option<(usize, String)>, // (output_index, text)
    calls: HashMap<usize, CallItem>,       // chat tool index -> item
    item_order: Vec<Option<usize>>,        // output_index -> chat tool index (None = message)
}

impl Transformer {
    fn new(protocol: TransformProtocol, model: String) -> Self {
        Transformer {
            protocol,
            model,
            started: false,
            closed: false,
            error_emitted: false,
            finish: String::new(),
            usage: None,
            msg_id: format!(
                "msg_{}",
                &crate::settings::new_uuid().replace('-', "")[..24]
            ),
            active_block: None,
            next_block: 0,
            pending_blocks: Vec::new(),
            tool_block_at: HashMap::new(),
            resp_id: format!(
                "resp_{}",
                &crate::settings::new_uuid().replace('-', "")[..24]
            ),
            created_at: crate::gateway::now_ms() / 1000,
            message_item: None,
            calls: HashMap::new(),
            item_order: Vec::new(),
        }
    }

    /// Envelope emitted before upstream is first polled.
    fn start(&mut self, out: &mut VecDeque<Bytes>) {
        if self.started {
            return;
        }
        self.started = true;
        match self.protocol {
            TransformProtocol::Anthropic => out.push_back(sse_event(
                "message_start",
                json!({ "type": "message_start", "message": {
                    "id": self.msg_id, "type": "message", "role": "assistant",
                    "model": self.model, "content": [], "stop_reason": Value::Null,
                    "stop_sequence": Value::Null,
                    "usage": { "input_tokens": 0, "output_tokens": 0 },
                }}),
            )),
            TransformProtocol::Responses => out.push_back(sse_event(
                "response.created",
                json!({ "type": "response.created", "response": {
                    "id": self.resp_id, "object": "response",
                    "created_at": self.created_at, "status": "in_progress",
                    "model": self.model, "output": [],
                }}),
            )),
            TransformProtocol::Completions => {}
        }
    }

    fn usage_tokens(&self) -> (i64, i64, i64) {
        let get = |field: &str| {
            self.usage
                .as_ref()
                .and_then(|u| u.get(field))
                .and_then(Value::as_i64)
                .unwrap_or(0)
        };
        let input = get("prompt_tokens");
        let output = get("completion_tokens");
        let total = self
            .usage
            .as_ref()
            .and_then(|u| u.get("total_tokens"))
            .and_then(Value::as_i64)
            .unwrap_or(input + output);
        (input, output, total)
    }

    fn anthropic_text(&mut self, kind: &'static str, value: &str, out: &mut VecDeque<Bytes>) {
        if value.is_empty() {
            return;
        }
        // Once a tool block is pending, later text/thinking is buffered
        // behind it so anthropic blocks stay contiguous (adapters.mjs).
        if !self.pending_blocks.is_empty() {
            match self.pending_blocks.last_mut() {
                Some(PendingBlock::Text {
                    kind: last_kind,
                    value: last_value,
                    ..
                }) if *last_kind == kind => {
                    last_value.push_str(value);
                }
                _ => {
                    let index = self.next_block;
                    self.next_block += 1;
                    self.pending_blocks.push(PendingBlock::Text {
                        kind,
                        index,
                        value: value.to_string(),
                    });
                }
            }
            return;
        }
        if self.active_block.map(|(k, _)| k) != Some(kind) {
            self.anthropic_close_active(out);
            let index = self.next_block;
            self.next_block += 1;
            self.active_block = Some((kind, index));
            out.push_back(sse_event(
                "content_block_start",
                json!({ "type": "content_block_start", "index": index,
                    "content_block": if kind == "text" {
                        json!({ "type": "text", "text": "" })
                    } else {
                        json!({ "type": "thinking", "thinking": "", "signature": "" })
                    } }),
            ));
        }
        let index = self.active_block.unwrap().1;
        out.push_back(sse_event(
            "content_block_delta",
            json!({ "type": "content_block_delta", "index": index,
                "delta": if kind == "text" {
                    json!({ "type": "text_delta", "text": value })
                } else {
                    json!({ "type": "thinking_delta", "thinking": value })
                } }),
        ));
    }

    fn anthropic_close_active(&mut self, out: &mut VecDeque<Bytes>) {
        if let Some((_, index)) = self.active_block.take() {
            out.push_back(sse_event(
                "content_block_stop",
                json!({ "type": "content_block_stop", "index": index }),
            ));
        }
    }

    fn anthropic_tool(&mut self, call: &Value, out: &mut VecDeque<Bytes>) {
        let chat_index = call.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
        let pos = match self.tool_block_at.get(&chat_index) {
            Some(pos) => *pos,
            None => {
                self.anthropic_close_active(out);
                let index = self.next_block;
                self.next_block += 1;
                self.pending_blocks.push(PendingBlock::Tool {
                    index,
                    id: String::new(),
                    name: String::new(),
                    args: String::new(),
                });
                let pos = self.pending_blocks.len() - 1;
                self.tool_block_at.insert(chat_index, pos);
                pos
            }
        };
        if let Some(PendingBlock::Tool { id, name, args, .. }) = self.pending_blocks.get_mut(pos) {
            if let Some(cid) = call.get("id").and_then(Value::as_str) {
                if !cid.is_empty() && id.is_empty() {
                    *id = cid.to_string();
                }
            }
            if let Some(n) = call.pointer("/function/name").and_then(Value::as_str) {
                if !n.is_empty() {
                    *name = n.to_string();
                }
            }
            if let Some(a) = call.pointer("/function/arguments").and_then(Value::as_str) {
                args.push_str(a);
            }
        }
    }

    fn responses_text(&mut self, value: &str, out: &mut VecDeque<Bytes>) {
        if value.is_empty() {
            return;
        }
        if self.message_item.is_none() {
            let index = self.item_order.len();
            self.item_order.push(None);
            self.message_item = Some((index, String::new()));
            out.push_back(sse_event(
                "response.output_item.added",
                json!({ "type": "response.output_item.added", "output_index": index,
                    "item": { "type": "message", "role": "assistant",
                              "content": [], "status": "in_progress" } }),
            ));
            out.push_back(sse_event(
                "response.content_part.added",
                json!({ "type": "response.content_part.added", "output_index": index,
                    "content_index": 0,
                    "part": { "type": "output_text", "text": "", "annotations": [] } }),
            ));
        }
        let (index, text) = self.message_item.as_mut().unwrap();
        text.push_str(value);
        let index = *index;
        out.push_back(sse_event(
            "response.output_text.delta",
            json!({ "type": "response.output_text.delta", "output_index": index,
                "content_index": 0, "delta": value }),
        ));
    }

    fn responses_flush_call(&mut self, chat_index: usize, out: &mut VecDeque<Bytes>) {
        let Some(call) = self.calls.get_mut(&chat_index) else {
            return;
        };
        if call.emitted {
            return;
        }
        if call.call_id.is_empty() {
            call.call_id = format!("call_{}", call.output_index);
        }
        if call.name.is_empty() {
            call.name = "unknown".into();
        }
        call.emitted = true;
        let (output_index, item_id, call_id, name) = (
            call.output_index,
            call.item_id.clone(),
            call.call_id.clone(),
            call.name.clone(),
        );
        let pending: Vec<String> = std::mem::take(&mut call.pending_args);
        out.push_back(sse_event(
            "response.output_item.added",
            json!({ "type": "response.output_item.added", "output_index": output_index,
                "item": { "type": "function_call", "id": item_id, "call_id": call_id,
                          "name": name, "arguments": "", "status": "in_progress" } }),
        ));
        for part in pending {
            out.push_back(sse_event(
                "response.function_call_arguments.delta",
                json!({ "type": "response.function_call_arguments.delta",
                    "item_id": item_id, "output_index": output_index, "delta": part }),
            ));
        }
    }

    fn responses_tool(&mut self, call: &Value, out: &mut VecDeque<Bytes>) {
        let chat_index = call.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
        if !self.calls.contains_key(&chat_index) {
            let output_index = self.item_order.len();
            self.item_order.push(Some(chat_index));
            self.calls.insert(
                chat_index,
                CallItem {
                    output_index,
                    item_id: format!("fc_{}", crate::settings::random_hex(8)),
                    call_id: String::new(),
                    name: String::new(),
                    args: String::new(),
                    emitted: false,
                    pending_args: Vec::new(),
                },
            );
        }
        let mut delta: Option<String> = None;
        {
            let entry = self.calls.get_mut(&chat_index).unwrap();
            if let Some(cid) = call.get("id").and_then(Value::as_str) {
                if !cid.is_empty() && entry.call_id.is_empty() {
                    entry.call_id = cid.to_string();
                }
            }
            if let Some(n) = call.pointer("/function/name").and_then(Value::as_str) {
                if !n.is_empty() && !entry.emitted {
                    entry.name = n.to_string();
                }
            }
            if let Some(a) = call.pointer("/function/arguments").and_then(Value::as_str) {
                if !a.is_empty() {
                    entry.args.push_str(a);
                    if entry.emitted {
                        delta = Some(a.to_string());
                    } else {
                        entry.pending_args.push(a.to_string());
                    }
                }
            }
        }
        if let Some(part) = delta {
            let entry = &self.calls[&chat_index];
            out.push_back(sse_event(
                "response.function_call_arguments.delta",
                json!({ "type": "response.function_call_arguments.delta",
                    "item_id": entry.item_id, "output_index": entry.output_index,
                    "delta": part }),
            ));
        } else {
            let ready = self
                .calls
                .get(&chat_index)
                .map(|c| !c.emitted && !c.call_id.is_empty() && !c.name.is_empty())
                .unwrap_or(false);
            if ready {
                self.responses_flush_call(chat_index, out);
            }
        }
    }

    /// One upstream `data:` payload ("[DONE]" handled by the caller via
    /// `done`, which still routes here so completions can forward it).
    fn feed(&mut self, payload: &str, out: &mut VecDeque<Bytes>) {
        if payload == "[DONE]" {
            if self.protocol == TransformProtocol::Completions && !self.closed {
                out.push_back(Bytes::from_static(b"data: [DONE]\n\n"));
            }
            return;
        }
        let Ok(data) = serde_json::from_str::<Value>(payload) else {
            return;
        };
        if let Some(error) = data.get("error").filter(|e| !e.is_null()) {
            if !self.error_emitted {
                self.error_emitted = true;
                match self.protocol {
                    TransformProtocol::Completions => {
                        out.push_back(sse_data(json!({ "error": error })));
                    }
                    _ => out.push_back(sse_event(
                        "error",
                        json!({ "type": "error", "error": error }),
                    )),
                }
            }
            return;
        }
        if let Some(usage) = data.get("usage").filter(|u| !u.is_null()) {
            self.usage = Some(usage.clone());
        }
        let Some(choice) = data.pointer("/choices/0") else {
            // Usage-only terminal chunk: completions forwards it in its
            // own shape (buffered transform did the same); anthropic /
            // responses fold it into the closing sequence.
            if self.protocol == TransformProtocol::Completions {
                if let Some(usage) = data.get("usage").filter(|u| !u.is_null()) {
                    out.push_back(sse_data(json!({
                        "id": data.get("id").and_then(Value::as_str).unwrap_or("")
                            .replacen("chatcmpl-", "cmpl-", 1),
                        "object": "text_completion",
                        "created": data.get("created"),
                        "model": self.model, "choices": [], "usage": usage,
                    })));
                }
            }
            return;
        };
        if let Some(finish) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish = finish.to_string();
        }
        let delta = choice
            .get("delta")
            .or_else(|| choice.get("message"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let content = delta.get("content").and_then(Value::as_str).unwrap_or("");
        let reasoning = ["reasoning_content", "reasoning"]
            .iter()
            .find_map(|f| delta.get(f).and_then(Value::as_str))
            .unwrap_or("");
        match self.protocol {
            TransformProtocol::Completions => {
                out.push_back(sse_data(json!({
                    "id": data.get("id").and_then(Value::as_str).unwrap_or("")
                        .replacen("chatcmpl-", "cmpl-", 1),
                    "object": "text_completion",
                    "created": data.get("created"),
                    "model": self.model,
                    "choices": [{
                        "text": content, "index": 0, "logprobs": Value::Null,
                        "finish_reason": choice.get("finish_reason").cloned()
                            .unwrap_or(Value::Null),
                    }],
                })));
            }
            TransformProtocol::Anthropic => {
                if !reasoning.is_empty() {
                    self.anthropic_text("thinking", reasoning, out);
                }
                if !content.is_empty() {
                    self.anthropic_text("text", content, out);
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for call in calls.clone() {
                        self.anthropic_tool(&call, out);
                    }
                }
            }
            TransformProtocol::Responses => {
                if !reasoning.is_empty() {
                    out.push_back(sse_event(
                        "response.reasoning_text.delta",
                        json!({ "type": "response.reasoning_text.delta",
                                "delta": reasoning }),
                    ));
                }
                if !content.is_empty() {
                    self.responses_text(content, out);
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for call in calls.clone() {
                        self.responses_tool(&call, out);
                    }
                }
            }
        }
    }

    /// Protocol closing sequence on a terminal upstream. Idempotent.
    /// In-band terminal error frame in the client protocol's shape
    /// (adapters.mjs flow.fail); the caller appends [DONE].
    fn fail_event(&self, message: &str) -> Bytes {
        let error = json!({ "type": "upstream_error", "message": message });
        match self.protocol {
            TransformProtocol::Completions => sse_data(json!({ "error": error })),
            _ => sse_event("error", json!({ "type": "error", "error": error })),
        }
    }
    fn close(&mut self, out: &mut VecDeque<Bytes>) {
        if self.closed {
            return;
        }
        self.closed = true;
        let finish_owned = if self.finish.is_empty() {
            "stop".to_string()
        } else {
            self.finish.clone()
        };
        let finish = finish_owned.as_str();
        let (input_tokens, output_tokens, total_tokens) = self.usage_tokens();
        match self.protocol {
            TransformProtocol::Completions => {}
            TransformProtocol::Anthropic => {
                self.anthropic_close_active(out);
                let pending = std::mem::take(&mut self.pending_blocks);
                for block in pending {
                    match block {
                        PendingBlock::Text { kind, index, value } => {
                            out.push_back(sse_event(
                                "content_block_start",
                                json!({ "type": "content_block_start", "index": index,
                                    "content_block": if kind == "text" {
                                        json!({ "type": "text", "text": "" })
                                    } else {
                                        json!({ "type": "thinking", "thinking": "",
                                                "signature": "" })
                                    } }),
                            ));
                            out.push_back(sse_event(
                                "content_block_delta",
                                json!({ "type": "content_block_delta", "index": index,
                                    "delta": if kind == "text" {
                                        json!({ "type": "text_delta", "text": value })
                                    } else {
                                        json!({ "type": "thinking_delta",
                                                "thinking": value })
                                    } }),
                            ));
                            out.push_back(sse_event(
                                "content_block_stop",
                                json!({ "type": "content_block_stop", "index": index }),
                            ));
                        }
                        PendingBlock::Tool {
                            index,
                            id,
                            name,
                            args,
                        } => {
                            out.push_back(sse_event(
                                "content_block_start",
                                json!({ "type": "content_block_start", "index": index,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": if id.is_empty() {
                                            format!("toolu_{}",
                                                crate::settings::random_hex(8))
                                        } else { id },
                                        "name": if name.is_empty() {
                                            "unknown".to_string()
                                        } else { name },
                                        "input": {},
                                    } }),
                            ));
                            out.push_back(sse_event(
                                "content_block_delta",
                                json!({ "type": "content_block_delta", "index": index,
                                    "delta": { "type": "input_json_delta",
                                        "partial_json": if args.is_empty() {
                                            "{}".to_string()
                                        } else { args } } }),
                            ));
                            out.push_back(sse_event(
                                "content_block_stop",
                                json!({ "type": "content_block_stop", "index": index }),
                            ));
                        }
                    }
                }
                out.push_back(sse_event(
                    "message_delta",
                    json!({ "type": "message_delta",
                        "delta": { "stop_reason": stop_reason(finish),
                                   "stop_sequence": Value::Null },
                        "usage": { "input_tokens": input_tokens,
                                   "output_tokens": output_tokens } }),
                ));
                out.push_back(sse_event("message_stop", json!({ "type": "message_stop" })));
                // adapters.mjs writes [DONE] after message_stop.
                out.push_back(Bytes::from_static(b"data: [DONE]\n\n"));
            }
            TransformProtocol::Responses => {
                let chat_indices: Vec<usize> = self.calls.keys().copied().collect();
                for chat_index in chat_indices {
                    self.responses_flush_call(chat_index, out);
                }
                let incomplete = match finish {
                    "length" => Some("max_output_tokens"),
                    "content_filter" => Some("content_filter"),
                    _ => None,
                };
                let status = if incomplete.is_some() {
                    "incomplete"
                } else {
                    "completed"
                };
                if let Some((index, text)) = self.message_item.clone() {
                    out.push_back(sse_event(
                        "response.output_text.done",
                        json!({ "type": "response.output_text.done",
                            "output_index": index, "content_index": 0, "text": text }),
                    ));
                }
                let mut calls: Vec<&CallItem> = self.calls.values().collect();
                calls.sort_by_key(|c| c.output_index);
                for call in &calls {
                    out.push_back(sse_event(
                        "response.function_call_arguments.done",
                        json!({ "type": "response.function_call_arguments.done",
                            "item_id": call.item_id,
                            "output_index": call.output_index,
                            "arguments": call.args }),
                    ));
                }
                let mut output: Vec<Value> = Vec::new();
                for (output_index, item) in self.item_order.iter().enumerate() {
                    let value = match item {
                        None => {
                            let text = self
                                .message_item
                                .as_ref()
                                .map(|(_, t)| t.clone())
                                .unwrap_or_default();
                            json!({ "type": "message",
                                "id": format!("msg_{}", &self.resp_id[5..]),
                                "role": "assistant", "status": status,
                                "content": [{ "type": "output_text", "text": text,
                                              "annotations": [] }] })
                        }
                        Some(chat_index) => {
                            let call = &self.calls[chat_index];
                            json!({ "type": "function_call", "id": call.item_id,
                                "call_id": call.call_id, "name": call.name,
                                "arguments": call.args, "status": status })
                        }
                    };
                    out.push_back(sse_event(
                        "response.output_item.done",
                        json!({ "type": "response.output_item.done",
                            "output_index": output_index, "item": value.clone() }),
                    ));
                    output.push(value);
                }
                let mut response = json!({
                    "id": self.resp_id, "object": "response",
                    "created_at": self.created_at, "status": status,
                    "model": self.model, "output": output,
                    "usage": { "input_tokens": input_tokens,
                               "output_tokens": output_tokens,
                               "total_tokens": total_tokens },
                });
                if let Some(reason) = incomplete {
                    response["incomplete_details"] = json!({ "reason": reason });
                }
                let event = if incomplete.is_some() {
                    "response.incomplete"
                } else {
                    "response.completed"
                };
                out.push_back(sse_event(
                    event,
                    json!({ "type": event, "response": response }),
                ));
            }
        }
    }
}

struct TransformState {
    upstream: ByteStream,
    lf: LfNormalizer,
    observer: SseObserver,
    collected: Vec<u8>,
    /// Normalized upstream bytes not yet split into a complete event.
    partial: Vec<u8>,
    pending: VecDeque<Bytes>,
    transformer: Transformer,
    opts: StreamOptions,
    started: Instant,
    settled: bool,
    settle: SettleFn,
    _hold: Option<Box<dyn Send>>,
}

impl TransformState {
    fn settle(&mut self, status: u16, message: &str) {
        if !self.settled {
            self.settled = true;
            let text = String::from_utf8_lossy(&self.collected).into_owned();
            (self.settle)(status, &text, message);
        }
    }
    /// Split every complete event out of `partial` and feed it.
    fn drain_events(&mut self) {
        while let Some(pos) = self.partial.windows(2).position(|w| w == b"\n\n") {
            let block: Vec<u8> = self.partial.drain(..pos + 2).collect();
            self.feed_block(&block[..block.len() - 2]);
        }
    }
    fn feed_block(&mut self, block: &[u8]) {
        let text = String::from_utf8_lossy(block);
        let mut data = String::new();
        for line in text.split('\n') {
            if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        let payload = data.trim();
        if !payload.is_empty() {
            self.transformer.feed(payload, &mut self.pending);
        }
    }
    /// Flush an unterminated final event (EOF / stall / error).
    fn flush_partial(&mut self) {
        let mut tail = Vec::new();
        self.lf.finish(&mut tail);
        if !tail.is_empty() {
            self.observer.push(&tail);
            self.collected.extend_from_slice(&tail);
            self.partial.extend_from_slice(&tail);
        }
        self.drain_events();
        if !self.partial.is_empty() {
            let rest = std::mem::take(&mut self.partial);
            self.feed_block(&rest);
        }
        self.observer.finish();
    }
    /// Terminal decision shared by EOF/stall/ceiling/error: clean
    /// close + 200 when a terminal event was seen, else in-band
    /// error + [DONE] and 502 (the chat-relay contract).
    fn finish(&mut self, failure: &str) {
        self.flush_partial();
        if self.observer.ended() {
            self.transformer.close(&mut self.pending);
            self.settle(200, "");
        } else {
            if self.transformer.error_emitted {
                self.pending
                    .push_back(Bytes::from_static(b"data: [DONE]\n\n"));
            } else {
                self.pending.push_back(self.transformer.fail_event(failure));
                self.pending
                    .push_back(Bytes::from_static(b"data: [DONE]\n\n"));
            }
            self.settle(502, failure);
        }
    }
}

impl Drop for TransformState {
    fn drop(&mut self) {
        if !self.settled {
            self.opts.cancel.cancel();
            self.settle(499, "Client disconnected");
        }
    }
}

/// Transform an upstream chat SSE stream into `protocol` SSE,
/// incrementally. Same settle/hold/cancel semantics as
/// [`relay_stream`]; suitable for `Body::from_stream`.
pub fn transform_stream(
    upstream: ByteStream,
    protocol: TransformProtocol,
    model: String,
    opts: StreamOptions,
    hold: Option<Box<dyn Send>>,
    settle: SettleFn,
) -> impl Stream<Item = Result<Bytes, std::io::Error>> + Send {
    let mut transformer = Transformer::new(protocol, model);
    let mut pending = VecDeque::new();
    transformer.start(&mut pending);
    let state = TransformState {
        upstream,
        lf: LfNormalizer::default(),
        observer: SseObserver::default(),
        collected: Vec::new(),
        partial: Vec::new(),
        pending,
        transformer,
        opts,
        started: Instant::now(),
        settled: false,
        settle,
        _hold: hold,
    };
    stream::unfold(state, |mut st| async move {
        loop {
            if let Some(frame) = st.pending.pop_front() {
                return Some((Ok(frame), st));
            }
            if st.settled {
                return None;
            }
            let remaining_ceiling = st.opts.ceiling.saturating_sub(st.started.elapsed());
            if remaining_ceiling.is_zero() {
                st.finish("Upstream stream exceeded the maximum duration");
                continue;
            }
            let wait = st.opts.idle_timeout.min(remaining_ceiling);
            let ceiling_hit = remaining_ceiling <= st.opts.idle_timeout;
            // One upstream chunk per downstream poll once the pending
            // queue is empty: that is the backpressure. Cancel first.
            let next = st.upstream.next();
            let result = tokio::select! {
                biased;
                _ = st.opts.cancel.cancelled() => {
                    st.settle(499, "Client disconnected");
                    return None;
                }
                r = tokio::time::timeout(wait, next) => r,
            };
            match result {
                Err(_elapsed) => {
                    st.finish(if ceiling_hit {
                        "Upstream stream exceeded the maximum duration"
                    } else {
                        "upstream stalled past the relay wall"
                    });
                }
                Ok(None) => st.finish(TRUNCATED_MESSAGE),
                Ok(Some(Err(e))) => st.finish(&e),
                Ok(Some(Ok(chunk))) => {
                    let mut out = Vec::with_capacity(chunk.len());
                    st.lf.push(&chunk, &mut out);
                    st.observer.push(&out);
                    st.collected.extend_from_slice(&out);
                    st.partial.extend_from_slice(&out);
                    st.drain_events();
                    // A chunk with no complete event (split mid-event,
                    // lone held CR, comment ping) yields no frame:
                    // loop and pull the next upstream chunk.
                }
            }
        }
    })
}
