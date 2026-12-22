//! Client-side shaping for the OpenCode `/api/...` subset Polygate calls.
//!
//! Every route here is traced from `backend/agent.ts` (`engine()` helper and
//! its call sites) and `backend/agent-engine.ts` (`selfTest`, health poll).
//! Unknown response fields are preserved (`extra`) because Polygate passes
//! most payloads through to the dashboard largely uninspected.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt;

/// `encodeURIComponent`, as used for ids and directories in `agent.ts`.
pub fn encode_uri_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The engine's Basic-auth header: user name is always `opencode`
/// (`agent-engine.ts` launch: `'Basic ' + base64('opencode:' + password)`).
pub fn basic_auth(password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("opencode:{password}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    Get,
    Post,
    Patch,
    Put,
    Delete,
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Patch => "PATCH",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
        })
    }
}

/// One shaped engine request. `path` includes the query string exactly as
/// Polygate builds it; `body` is `None` when Polygate sends no body (and
/// therefore no `content-type` header).
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub method: Method,
    pub path: String,
    pub body: Option<Value>,
    /// Keep the `{data, cursor}` envelope instead of unwrapping `data`
    /// (message history and child-session listing in `agent.ts`).
    pub envelope: bool,
}

impl Request {
    fn new(method: Method, path: String) -> Self {
        Request {
            method,
            path,
            body: None,
            envelope: false,
        }
    }
    fn with_body(method: Method, path: String, body: Value) -> Self {
        Request {
            method,
            path,
            body: Some(body),
            envelope: false,
        }
    }
    /// Headers Polygate sends: authorization always, JSON content type only
    /// when a body is present.
    pub fn headers(&self, auth: &str) -> Vec<(String, String)> {
        let mut h = vec![("authorization".to_string(), auth.to_string())];
        if self.body.is_some() {
            h.push(("content-type".to_string(), "application/json".to_string()));
        }
        h
    }
}

fn q(directory: &str) -> String {
    format!("?directory={}", encode_uri_component(directory))
}
fn sid(id: &str) -> String {
    encode_uri_component(id)
}

/// A model reference as Polygate pins it: always provider `polygate`,
/// optional reasoning variant (`low|medium|high`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRef {
    #[serde(
        rename = "providerID",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Some engine payloads name the model `modelID` instead of `id`
    /// (`agent.ts` prompt path reads both).
    #[serde(rename = "modelID", default, skip_serializing_if = "Option::is_none")]
    pub model_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ModelRef {
    pub fn polygate(model: &str, effort: Option<&str>) -> Self {
        ModelRef {
            provider_id: Some("polygate".to_string()),
            id: Some(model.to_string()),
            model_id: None,
            variant: effort.filter(|e| !e.is_empty()).map(str::to_string),
            extra: Map::new(),
        }
    }
    pub fn model_name(&self) -> Option<&str> {
        self.id.as_deref().or(self.model_id.as_deref())
    }
}

/// One inline file attachment as sent to the engine (`agent-attachments.ts`
/// `engineFiles`: data URI, never a client-supplied path or URL).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineFile {
    pub name: String,
    pub uri: String,
    pub source: Value,
}

impl EngineFile {
    pub fn inline(name: &str, mime: &str, base64_data: &str) -> Self {
        EngineFile {
            name: name.to_string(),
            uri: format!("data:{};base64,{}", mime.to_lowercase(), base64_data),
            source: json!({ "type": "inline" }),
        }
    }
}

/// A skill attached to a prompt, by the id/name the engine offers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillRef {
    pub id: String,
    pub name: String,
}

/// The request constructors: one per engine call Polygate makes.
pub mod requests {
    use super::*;

    // --- agent-engine.ts: health + self-test (all with ?directory=) ---
    pub fn info(directory: Option<&str>) -> Request {
        // Health poll uses bare /api/info; selfTest appends ?directory=.
        match directory {
            Some(d) => Request::new(Method::Get, format!("/api/info{}", q(d))),
            None => Request::new(Method::Get, "/api/info".to_string()),
        }
    }
    pub fn config(directory: &str) -> Request {
        Request::new(Method::Get, format!("/api/config{}", q(directory)))
    }
    pub fn skill(directory: &str) -> Request {
        Request::new(Method::Get, format!("/api/skill{}", q(directory)))
    }
    pub fn model(directory: &str) -> Request {
        Request::new(Method::Get, format!("/api/model{}", q(directory)))
    }
    pub fn agent(directory: &str) -> Request {
        Request::new(Method::Get, format!("/api/agent{}", q(directory)))
    }

    // --- agent.ts ---
    pub fn mcp(directory: &str) -> Request {
        // Note the different parameter shape: location[directory]=…
        Request::new(
            Method::Get,
            format!(
                "/api/mcp?location[directory]={}",
                encode_uri_component(directory)
            ),
        )
    }
    pub fn event_stream(directory: &str) -> Request {
        Request::new(Method::Get, format!("/api/event{}", q(directory)))
    }
    pub fn session_active() -> Request {
        Request::new(Method::Get, "/api/session/active".to_string())
    }
    pub fn list_sessions(directory: &str) -> Request {
        Request::new(Method::Get, format!("/api/session{}", q(directory)))
    }
    pub fn list_children(parent_id: &str, directory: &str) -> Request {
        let mut r = Request::new(
            Method::Get,
            format!(
                "/api/session?parentID={}&directory={}&limit=100",
                encode_uri_component(parent_id),
                encode_uri_component(directory)
            ),
        );
        r.envelope = true;
        r
    }
    pub fn create_session(title: &str, agent: &str, model: &ModelRef, directory: &str) -> Request {
        Request::with_body(
            Method::Post,
            "/api/session".to_string(),
            json!({
                "title": title,
                "agent": agent,
                "model": model,
                "location": { "directory": directory },
            }),
        )
    }
    pub fn get_session(id: &str) -> Request {
        Request::new(Method::Get, format!("/api/session/{}", sid(id)))
    }
    pub fn rename_session(id: &str, title: &str) -> Request {
        Request::with_body(
            Method::Patch,
            format!("/api/session/{}", sid(id)),
            json!({ "title": title }),
        )
    }
    pub fn delete_session(id: &str) -> Request {
        Request::new(Method::Delete, format!("/api/session/{}", sid(id)))
    }
    /// Message history page. First page: `limit=200&order=asc`; later pages
    /// carry only the cursor (no `order`), exactly as `history()` builds it.
    pub fn messages(id: &str, cursor: Option<&str>) -> Request {
        let tail = match cursor.filter(|c| !c.is_empty()) {
            Some(c) => format!("cursor={}", encode_uri_component(c)),
            None => "order=asc".to_string(),
        };
        let mut r = Request::new(
            Method::Get,
            format!("/api/session/{}/message?limit=200&{}", sid(id), tail),
        );
        r.envelope = true;
        r
    }
    pub fn context(id: &str) -> Request {
        Request::new(Method::Get, format!("/api/session/{}/context", sid(id)))
    }
    pub fn diff(id: &str) -> Request {
        Request::new(Method::Get, format!("/api/session/{}/diff", sid(id)))
    }
    pub fn prompt(
        id: &str,
        text: &str,
        delivery: Delivery,
        files: &[EngineFile],
        skills: &[SkillRef],
    ) -> Request {
        let mut body = Map::new();
        body.insert("text".to_string(), json!(text));
        body.insert("delivery".to_string(), json!(delivery.as_str()));
        if !files.is_empty() {
            body.insert("files".to_string(), json!(files));
        }
        if !skills.is_empty() {
            body.insert("skills".to_string(), json!(skills));
        }
        Request::with_body(
            Method::Post,
            format!("/api/session/{}/prompt", sid(id)),
            Value::Object(body),
        )
    }
    pub fn inbox(id: &str) -> Request {
        Request::new(Method::Get, format!("/api/session/{}/inbox", sid(id)))
    }
    pub fn inbox_cancel(id: &str, inbox_id: &str) -> Request {
        Request::new(
            Method::Delete,
            format!("/api/session/{}/inbox/{}", sid(id), sid(inbox_id)),
        )
    }
    pub fn inbox_steer(id: &str, inbox_id: &str) -> Request {
        Request::with_body(
            Method::Patch,
            format!("/api/session/{}/inbox/{}", sid(id), sid(inbox_id)),
            json!({ "delivery": "steer" }),
        )
    }
    pub fn interrupt(id: &str) -> Request {
        Request::new(Method::Post, format!("/api/session/{}/interrupt", sid(id)))
    }
    pub fn set_agent(id: &str, agent: &str) -> Request {
        Request::with_body(
            Method::Post,
            format!("/api/session/{}/agent", sid(id)),
            json!({ "agent": agent }),
        )
    }
    pub fn set_model(id: &str, model: &ModelRef) -> Request {
        Request::with_body(
            Method::Post,
            format!("/api/session/{}/model", sid(id)),
            json!({ "model": model }),
        )
    }
    pub fn pending_permissions(id: &str) -> Request {
        Request::new(Method::Get, format!("/api/session/{}/permission", sid(id)))
    }
    /// Polygate only ever answers `once` or `reject`; the engine's saved
    /// "always" rule is deliberately never used (`agent.ts` header).
    pub fn permission_reply(
        id: &str,
        request_id: &str,
        decision: PermissionDecision,
        message: Option<&str>,
    ) -> Request {
        let mut body = Map::new();
        body.insert("decision".to_string(), json!(decision.as_str()));
        if let Some(m) = message.filter(|m| !m.is_empty()) {
            body.insert("message".to_string(), json!(m));
        }
        Request::with_body(
            Method::Post,
            format!(
                "/api/session/{}/permission/{}/reply",
                sid(id),
                sid(request_id)
            ),
            Value::Object(body),
        )
    }
    pub fn saved_permissions() -> Request {
        Request::new(Method::Get, "/api/permission/saved".to_string())
    }
    pub fn delete_saved_permission(id: &str) -> Request {
        Request::new(Method::Delete, format!("/api/permission/saved/{}", sid(id)))
    }
    pub fn forms(id: &str) -> Request {
        Request::new(Method::Get, format!("/api/session/{}/form", sid(id)))
    }
    pub fn form_reply(id: &str, form_id: &str, answer: Value) -> Request {
        Request::with_body(
            Method::Post,
            format!("/api/session/{}/form/{}/reply", sid(id), sid(form_id)),
            json!({ "answer": answer }),
        )
    }
    pub fn form_cancel(id: &str, form_id: &str) -> Request {
        Request::new(
            Method::Delete,
            format!("/api/session/{}/form/{}", sid(id), sid(form_id)),
        )
    }
    /// Undo stages history only (`files: false`): Polygate restores file
    /// bytes itself from its own backups.
    pub fn revert_stage(id: &str, message_id: &str) -> Request {
        Request::with_body(
            Method::Post,
            format!("/api/session/{}/revert/stage", sid(id)),
            json!({ "messageID": message_id, "files": false }),
        )
    }
    pub fn revert_commit(id: &str) -> Request {
        Request::new(
            Method::Post,
            format!("/api/session/{}/revert/commit", sid(id)),
        )
    }
    pub fn revert_clear(id: &str) -> Request {
        Request::new(Method::Delete, format!("/api/session/{}/revert", sid(id)))
    }
    /// Experimental instruction entries: `polygate-global` /
    /// `polygate-project`, PUT with text or DELETE when empty.
    pub fn instruction_entry(id: &str, key: &str, value: Option<(&str, &str)>) -> Request {
        let path = format!(
            "/api/experimental/session/{}/instructions/entries/{}",
            sid(id),
            key
        );
        match value {
            Some((text, source)) => Request::with_body(
                Method::Put,
                path,
                json!({ "value": { "text": text, "source": source } }),
            ),
            None => Request::new(Method::Delete, path),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Steer,
    Queue,
}
impl Delivery {
    pub fn as_str(&self) -> &'static str {
        match self {
            Delivery::Steer => "steer",
            Delivery::Queue => "queue",
        }
    }
    /// Polygate's rule: only the literal `"queue"` queues; anything else steers.
    pub fn from_dashboard(raw: Option<&str>) -> Self {
        if raw == Some("queue") {
            Delivery::Queue
        } else {
            Delivery::Steer
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    Once,
    Reject,
}
impl PermissionDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            PermissionDecision::Once => "once",
            PermissionDecision::Reject => "reject",
        }
    }
}

/// Error mapping mirroring `engine()` in `agent.ts`.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineError {
    /// 404 on a session route: "The agent has no such session."
    SessionNotFound,
    /// Other 404; body text truncated to 300 chars.
    NotFound(String),
    /// Any other non-2xx: status + body truncated to 300 chars.
    Engine { status: u16, body: String },
    /// Transport-level failure (not running, timeout, connect).
    Transport(String),
    /// A 2xx body that does not match the expected shape.
    InvalidResponse(String),
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::SessionNotFound => f.write_str("The agent has no such session."),
            EngineError::NotFound(b) => write!(f, "{b}"),
            EngineError::Engine { status, body } => {
                write!(f, "The agent engine answered {status}: {body}")
            }
            EngineError::Transport(m) => write!(f, "{m}"),
            EngineError::InvalidResponse(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for EngineError {}

fn truncate300(s: &str) -> String {
    s.chars().take(300).collect()
}

fn is_session_route(path: &str) -> bool {
    // ^/api/session/[^/?]+(?:/(?:message|prompt|interrupt|abort|revert))?(?:\?|$)
    let Some(rest) = path.strip_prefix("/api/session/") else {
        return false;
    };
    let (head, tail) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if head.is_empty() {
        return false;
    }
    let tail = tail.split('?').next().unwrap_or("");
    matches!(
        tail,
        "" | "/message" | "/prompt" | "/interrupt" | "/abort" | "/revert"
    )
}

/// Interpret one raw HTTP response the way `engine()` does: 204 → `None`,
/// `{data: …}` unwrapped unless the request asked for the envelope,
/// non-JSON 2xx bodies → `None` (Polygate's `.catch(() => undefined)`).
pub fn interpret_response(
    request: &Request,
    status: u16,
    body_text: &str,
) -> Result<Option<Value>, EngineError> {
    if status == 404 && is_session_route(&request.path) {
        return Err(EngineError::SessionNotFound);
    }
    if status == 404 {
        let body = truncate300(body_text);
        return Err(EngineError::NotFound(if body.is_empty() {
            "The requested agent item was not found.".to_string()
        } else {
            body
        }));
    }
    if !(200..300).contains(&status) {
        return Err(EngineError::Engine {
            status,
            body: truncate300(body_text),
        });
    }
    if status == 204 {
        return Ok(None);
    }
    let answer: Option<Value> = serde_json::from_str(body_text).ok();
    Ok(match answer {
        Some(Value::Object(mut map)) if !request.envelope && map.contains_key("data") => {
            map.remove("data")
        }
        other => other,
    })
}

// --- Typed response shapes (fields Polygate actually reads) ---

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Info {
    pub version: String,
    #[serde(default)]
    pub pid: Option<u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ConfigDoc {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub info: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SkillInfo {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub autoinvoke: Option<bool>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Built-in engine skills Polygate recognises (`BUILTIN_ENGINE_SKILLS`):
/// `opencode`, `report`, `browser`, only at their engine-owned URIs.
pub fn is_builtin_engine_skill(skill: &SkillInfo) -> bool {
    matches!(skill.id.as_str(), "opencode" | "report" | "browser")
        && skill.path.as_deref().is_some_and(|p| {
            p == format!("skill://{}/SKILL.md", skill.id)
                || p == format!("/builtin/{}.md", skill.id)
        })
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct EngineModelInfo {
    pub id: String,
    #[serde(rename = "providerID", default)]
    pub provider_id: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    pub action: String,
    pub resource: String,
    pub effect: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct AgentInfo {
    pub id: String,
    #[serde(default)]
    pub permissions: Vec<PermissionRule>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct McpServerInfo {
    pub name: String,
    #[serde(default)]
    pub status: Option<McpStatus>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct McpStatus {
    pub status: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub model: Option<ModelRef>,
    #[serde(default)]
    pub location: Option<Location>,
    #[serde(rename = "parentID", default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub time: Option<SessionTime>,
    #[serde(default)]
    pub tokens: Option<Value>,
    #[serde(default)]
    pub cost: Option<Value>,
    #[serde(default)]
    pub outcome: Option<Value>,
    #[serde(default)]
    pub revert: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Location {
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SessionTime {
    #[serde(default)]
    pub created: Option<f64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One history/context message. Polygate reads `id`, `type` and, per type,
/// `text`/`content`/`files`/`skills`/`outcome`/`error`/`agent`; the rest is
/// passed through, so it stays in `extra`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Message {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub content: Option<Value>,
    #[serde(default)]
    pub files: Option<Value>,
    #[serde(default)]
    pub skills: Option<Value>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub error: Option<Value>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One page of message history (`{data, cursor}` envelope kept).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct MessagePage {
    pub data: Vec<Message>,
    #[serde(default)]
    pub cursor: Option<Cursor>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Cursor {
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct DiffEntry {
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub additions: Option<f64>,
    #[serde(default)]
    pub deletions: Option<f64>,
    #[serde(default)]
    pub patch: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct InboxItem {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub delivery: Option<String>,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PermissionRequest {
    pub id: String,
    #[serde(rename = "sessionID", default)]
    pub session_id: Option<String>,
    pub action: String,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
    /// The engine's suggested permanent rule. Polygate strips it before
    /// showing the approval; it is modelled only so it can be dropped.
    #[serde(default)]
    pub save: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SavedPermission {
    pub id: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `/api/session/active`: map of session id → truthy running marker.
pub type ActiveSessions = BTreeMap<String, Value>;

/// Transport seam: the backend core supplies HTTP (30 s timeout, loopback,
/// Basic auth); tests supply fixtures. No HTTP client is bundled here.
pub trait Transport {
    fn send(&mut self, request: &Request) -> Result<(u16, String), EngineError>;
}

/// Typed client over a [`Transport`], shaping exactly Polygate's calls.
pub struct Client<T: Transport> {
    pub transport: T,
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Self {
        Client { transport }
    }

    fn call(&mut self, request: Request) -> Result<Option<Value>, EngineError> {
        let (status, body) = self.transport.send(&request)?;
        interpret_response(&request, status, &body)
    }

    fn typed<V: serde::de::DeserializeOwned>(
        &mut self,
        request: Request,
    ) -> Result<V, EngineError> {
        let value = self
            .call(request)?
            .ok_or_else(|| EngineError::InvalidResponse("empty engine response".to_string()))?;
        serde_json::from_value(value)
            .map_err(|e| EngineError::InvalidResponse(format!("invalid engine response: {e}")))
    }

    pub fn info(&mut self, directory: Option<&str>) -> Result<Info, EngineError> {
        self.typed(requests::info(directory))
    }
    pub fn config(&mut self, directory: &str) -> Result<Vec<ConfigDoc>, EngineError> {
        self.typed(requests::config(directory))
    }
    pub fn skills(&mut self, directory: &str) -> Result<Vec<SkillInfo>, EngineError> {
        self.typed(requests::skill(directory))
    }
    pub fn models(&mut self, directory: &str) -> Result<Vec<EngineModelInfo>, EngineError> {
        self.typed(requests::model(directory))
    }
    pub fn agents(&mut self, directory: &str) -> Result<Vec<AgentInfo>, EngineError> {
        self.typed(requests::agent(directory))
    }
    pub fn mcp_servers(&mut self, directory: &str) -> Result<Vec<McpServerInfo>, EngineError> {
        self.typed(requests::mcp(directory))
    }
    pub fn active_sessions(&mut self) -> Result<ActiveSessions, EngineError> {
        self.typed(requests::session_active())
    }
    pub fn list_sessions(&mut self, directory: &str) -> Result<Vec<SessionInfo>, EngineError> {
        self.typed(requests::list_sessions(directory))
    }
    pub fn create_session(
        &mut self,
        title: &str,
        agent: &str,
        model: &ModelRef,
        directory: &str,
    ) -> Result<SessionInfo, EngineError> {
        self.typed(requests::create_session(title, agent, model, directory))
    }
    pub fn get_session(&mut self, id: &str) -> Result<SessionInfo, EngineError> {
        self.typed(requests::get_session(id))
    }
    pub fn messages_page(
        &mut self,
        id: &str,
        cursor: Option<&str>,
    ) -> Result<MessagePage, EngineError> {
        self.typed(requests::messages(id, cursor))
    }
    /// Full chronological history, following cursors with Polygate's
    /// repeated-cursor guard.
    pub fn history(&mut self, id: &str) -> Result<Vec<Message>, EngineError> {
        let mut out = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = self.messages_page(id, cursor.as_deref())?;
            out.extend(page.data);
            let next = page.cursor.and_then(|c| c.next).filter(|n| !n.is_empty());
            match next {
                None => return Ok(out),
                Some(n) => {
                    if seen.contains(&n) {
                        return Err(EngineError::InvalidResponse(
                            "The agent repeated a message history page.".to_string(),
                        ));
                    }
                    seen.push(n.clone());
                    cursor = Some(n);
                }
            }
        }
    }
    pub fn prompt(
        &mut self,
        id: &str,
        text: &str,
        delivery: Delivery,
        files: &[EngineFile],
        skills: &[SkillRef],
    ) -> Result<Option<Value>, EngineError> {
        self.call(requests::prompt(id, text, delivery, files, skills))
    }
    pub fn interrupt(&mut self, id: &str) -> Result<Option<Value>, EngineError> {
        self.call(requests::interrupt(id))
    }
    pub fn permission_reply(
        &mut self,
        id: &str,
        request_id: &str,
        decision: PermissionDecision,
        message: Option<&str>,
    ) -> Result<Option<Value>, EngineError> {
        self.call(requests::permission_reply(
            id, request_id, decision, message,
        ))
    }
}
