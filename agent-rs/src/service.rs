//! [`AgentService`]: the operation surface behind the routes, shaped
//! against opencode-rs (`api.rs` request shaping, `events.rs` SSE,
//! `engine.rs` supervision, `unsupported::NativeAgentCore`).
//!
//! Two implementations are expected:
//! - coordinator's sidecar-backed service (pinned OpenCode engine via
//!   opencode-rs transport) — the only execution path today;
//! - [`NativeAgentService`] here, which delegates to
//!   `opencode_rs::NativeAgentCore` and therefore returns explicit
//!   `501 agent_unsupported` for every execution operation. It never
//!   fabricates a session, message, approval or event. Bob's funding
//!   decision on a native core is still pending (HANDOFF checkpoint).

use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct AgentError {
    pub status: u16,
    pub code: String,
    pub message: String,
}
impl AgentError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }
    pub fn unsupported(op: &str) -> Self {
        Self::new(
            501,
            "agent_unsupported",
            format!(
                "unsupported: {op} — no native OpenCode execution core; the pinned sidecar is still required (funding decision pending)"
            ),
        )
    }
    pub fn body(&self) -> Value {
        json!({"error": {"type": self.code, "message": self.message}})
    }
}
impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for AgentError {}

/// One call: operation name (see routes::ROUTES), query params, JSON body.
/// Returns (status, JSON body) — 202 for engine install, 200 otherwise,
/// 409 for undo conflicts with a `conflicts` array, per the original.
#[async_trait]
pub trait AgentService: Send + Sync {
    async fn call(
        &self,
        op: &str,
        query: &[(String, String)],
        body: &Value,
    ) -> Result<(u16, Value), AgentError>;
    /// SSE event stream for a session (`GET /admin/agent/events`).
    /// Implementations yield framed SSE text (see events.rs); the router
    /// adds the 15 s `: ping` heartbeat.
    async fn events(
        &self,
        session_id: &str,
        last_event_id: Option<&str>,
    ) -> Result<futures::stream::BoxStream<'static, String>, AgentError>;
}

/// Native-core placeholder: every operation is explicitly unsupported.
pub struct NativeAgentService {
    core: opencode_rs::NativeAgentCore,
}
impl Default for NativeAgentService {
    fn default() -> Self {
        Self {
            core: opencode_rs::NativeAgentCore::new(),
        }
    }
}
impl NativeAgentService {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn can_execute(&self) -> bool {
        self.core.can_execute()
    }
}
#[async_trait]
impl AgentService for NativeAgentService {
    async fn call(
        &self,
        op: &str,
        _query: &[(String, String)],
        _body: &Value,
    ) -> Result<(u16, Value), AgentError> {
        // Route through the core so the Unsupported reason stays in one place.
        let err = match op {
            "session_create" => self.core.create_session().unwrap_err(),
            "session_prompt" => self.core.prompt().unwrap_err(),
            "terminal_run" => self.core.run_tool("shell").unwrap_err(),
            _ => opencode_rs::Unsupported {
                feature: "agent_operation",
                reason: "the model/tool execution loop is not implemented in Rust",
            },
        };
        Err(AgentError::new(501, "agent_unsupported", err.to_string()))
    }
    async fn events(
        &self,
        _session_id: &str,
        _last_event_id: Option<&str>,
    ) -> Result<futures::stream::BoxStream<'static, String>, AgentError> {
        Err(AgentError::unsupported("events"))
    }
}

pub type SharedAgentService = Arc<dyn AgentService>;
