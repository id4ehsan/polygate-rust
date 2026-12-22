//! Engine event stream (`GET /api/event?directory=…`, SSE) parsing.
//!
//! Event vocabulary is traced from `backend/agent.ts` `onEvent` and
//! `src/agent-logic.ts` `applyEvent`. Unknown event types are preserved,
//! never dropped silently by the classifier: Polygate forwards most events
//! to the dashboard as-is.

use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct EngineEvent {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub created: Option<f64>,
    #[serde(default)]
    pub location: Option<crate::api::Location>,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub data: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl EngineEvent {
    /// Session this event belongs to: `data.sessionID`, or
    /// `data.form.sessionID` for form events (`agent.ts` `onEvent`).
    pub fn session_id(&self) -> Option<&str> {
        self.data
            .get("sessionID")
            .and_then(Value::as_str)
            .or_else(|| {
                self.data
                    .get("form")
                    .and_then(|f| f.get("sessionID"))
                    .and_then(Value::as_str)
            })
    }

    pub fn classify(&self) -> EventKind {
        EventKind::from_type(&self.kind)
    }
}

/// The event types Polygate's controller/UI actually handle, plus
/// `Unknown` for everything else the engine may emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    ServerConnected,
    ServerHeartbeat,
    SessionCreated,
    SessionAgentSelected,
    InboxEnqueued,
    InboxDelivered,
    InboxCancelled,
    InboxDeliveryChanged,
    ExecutionStarted,
    ExecutionSucceeded,
    ExecutionFailed,
    ExecutionInterrupted,
    RetryScheduled,
    StepEnded,
    TextStarted,
    TextDelta,
    TextEnded,
    ReasoningStarted,
    ReasoningDelta,
    ReasoningEnded,
    ToolInputStarted,
    ToolCalled,
    ToolProgress,
    ToolSuccess,
    ToolFailed,
    UsageUpdated,
    PermissionAsked,
    PermissionReplied,
    FormCreated,
    FormReplied,
    FormCancelled,
    Unknown(String),
}

impl EventKind {
    pub fn from_type(kind: &str) -> Self {
        use EventKind::*;
        match kind {
            "server.connected" => ServerConnected,
            "server.heartbeat" => ServerHeartbeat,
            "session.created" => SessionCreated,
            "session.agent.selected" => SessionAgentSelected,
            "session.inbox.enqueued" => InboxEnqueued,
            "session.inbox.delivered" => InboxDelivered,
            "session.inbox.cancelled" => InboxCancelled,
            "session.inbox.delivery.changed" => InboxDeliveryChanged,
            "session.execution.started" => ExecutionStarted,
            "session.execution.succeeded" => ExecutionSucceeded,
            "session.execution.failed" => ExecutionFailed,
            "session.execution.interrupted" => ExecutionInterrupted,
            "session.retry.scheduled" => RetryScheduled,
            "session.step.ended" => StepEnded,
            "session.text.started" => TextStarted,
            "session.text.delta" => TextDelta,
            "session.text.ended" => TextEnded,
            "session.reasoning.started" => ReasoningStarted,
            "session.reasoning.delta" => ReasoningDelta,
            "session.reasoning.ended" => ReasoningEnded,
            "session.tool.input.started" => ToolInputStarted,
            "session.tool.called" => ToolCalled,
            "session.tool.progress" => ToolProgress,
            "session.tool.success" => ToolSuccess,
            "session.tool.failed" => ToolFailed,
            "session.usage.updated" => UsageUpdated,
            "permission.asked" => PermissionAsked,
            "permission.replied" => PermissionReplied,
            "form.created" => FormCreated,
            "form.replied" => FormReplied,
            "form.cancelled" => FormCancelled,
            other => Unknown(other.to_string()),
        }
    }

    /// Terminal execution events: the controller records the turn and
    /// clears pending approvals/tool state on these.
    pub fn is_execution_terminal(&self) -> bool {
        matches!(
            self,
            EventKind::ExecutionSucceeded
                | EventKind::ExecutionFailed
                | EventKind::ExecutionInterrupted
        )
    }
}

/// Incremental SSE parser matching `watchFolder` in `agent.ts`: frames are
/// separated by a blank line, only `data:` lines count (joined with `\n`),
/// one bad JSON event is skipped, and a multi-byte character split across
/// chunks is joined rather than replaced (bytes are buffered until a whole
/// frame is present, then decoded lossily only at frame boundaries —
/// a split character inside a frame is whole by then).
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    /// Frames whose JSON did not parse (Polygate skips them).
    pub skipped: usize,
}

impl SseParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one chunk; returns the events completed by it.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<EngineEvent> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some((frame_end, sep_len)) = find_frame_boundary(&self.buf) {
            let frame: Vec<u8> = self.buf.drain(..frame_end + sep_len).collect();
            let text = String::from_utf8_lossy(&frame[..frame_end]);
            let data: Vec<&str> = text
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .map(|l| l.trim_start())
                .collect();
            if data.is_empty() {
                continue;
            }
            match serde_json::from_str::<EngineEvent>(&data.join("\n")) {
                Ok(event) => out.push(event),
                Err(_) => self.skipped += 1,
            }
        }
        out
    }
}

fn find_frame_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    // "\n\n" (what the engine emits) or "\r\n\r\n".
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_multibyte_and_bad_event() {
        let mut p = SseParser::new();
        let frame = "data: {\"id\":\"evt_1\",\"type\":\"session.text.delta\",\"data\":{\"sessionID\":\"ses_1\",\"delta\":\"héllo\"}}\n\n";
        let bytes = frame.as_bytes();
        let cut = bytes.iter().position(|b| *b >= 0x80).unwrap() + 1;
        assert!(p.push(&bytes[..cut]).is_empty());
        let events = p.push(&bytes[cut..]);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].classify(), EventKind::TextDelta);
        assert_eq!(events[0].session_id(), Some("ses_1"));
        assert_eq!(events[0].data["delta"], "héllo");

        let events = p.push(
            b"data: not-json\n\n: ping\n\ndata: {\"type\":\"server.heartbeat\",\"data\":{}}\n\n",
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].classify(), EventKind::ServerHeartbeat);
        assert_eq!(p.skipped, 1);
    }

    #[test]
    fn form_session_id_and_unknown() {
        let e: EngineEvent = serde_json::from_str(
            r#"{"type":"form.created","data":{"form":{"id":"frm_1","sessionID":"ses_9"}}}"#,
        )
        .unwrap();
        assert_eq!(e.session_id(), Some("ses_9"));
        assert_eq!(
            EventKind::from_type("session.something.new"),
            EventKind::Unknown("session.something.new".to_string())
        );
        assert!(EventKind::ExecutionSucceeded.is_execution_terminal());
    }
}
