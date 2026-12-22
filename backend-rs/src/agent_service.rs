//! Sidecar-backed agent controller (ADR-019): drives the pinned
//! OpenCode 2.6.6 engine through [`crate::agent_engine::EngineManager`]
//! and implements the `/admin/agent/*` operations of original
//! `backend/agent.ts` over it. The engine password never leaves this
//! module; the dashboard only sees Polygate-shaped payloads.
//!
//! Deliberate simplifications vs the original's exact-byte undo
//! machinery (documented in HANDOFF): turn backups are an in-memory
//! pre-turn folder snapshot (capped, `.git` skipped) persisted with
//! the turn record; undo refuses on any post-turn drift instead of
//! merging non-overlapping edits. Everything else — sessions, prompt
//! delivery, approvals (once/session/project/deny, never OpenCode
//! "always"), forms, inbox, children, modes incl. Full-access expiry,
//! retry pause, skills/instruction entries, folders/trust/library/
//! project/rules/terminal/git — follows the original.

use crate::agent_engine::{EngineDeps, EngineError, EngineManager};
use crate::agent_local as local;
use crate::config::Config;
use crate::gateway::now_ms;
use crate::settings::new_uuid;
use crate::vault::Vault;
use agent_rs::events::EventJournals;
use agent_rs::routes::{check_mode, mode_of, note_for, FULL_CONSENT};
use agent_rs::service::{AgentError, AgentService};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const EFFORTS: [&str; 3] = ["low", "medium", "high"];
const MAX_RETRIES: u32 = 3;

fn ae(status: u16, code: &str, message: impl Into<String>) -> AgentError {
    AgentError::new(status, code, message)
}
impl From<EngineError> for AgentError {
    fn from(e: EngineError) -> Self {
        AgentError::new(e.status, &e.code, e.message)
    }
}
impl From<local::LocalError> for AgentError {
    fn from(e: local::LocalError) -> Self {
        AgentError::new(e.status, &e.code, e.message)
    }
}
type AResult<T> = Result<T, AgentError>;
/// (folder, mode, busy, pending approvals, paused message)
type SessionSnapshot = (PathBuf, String, bool, Vec<Value>, Option<String>);

fn enc(s: &str) -> String {
    // encodeURIComponent
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'!'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
fn s(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}
fn query_get<'a>(query: &'a [(String, String)], key: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

// --- model catalog shaping (agentModels/agentChains) ------------------------

pub fn agent_models(settings: &Value, models: &[Value]) -> Vec<Value> {
    let providers = settings
        .get("providers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let provider = |id: &str| providers.iter().find(|p| s(p, "id") == id).cloned();
    let tool_models: Vec<&Value> = models
        .iter()
        .filter(|m| {
            m.get("tools").and_then(Value::as_bool).unwrap_or(false)
                && s(m, "state") != "unavailable"
                && provider(&s(m, "providerId"))
                    .map(|p| p.get("enabled").and_then(Value::as_bool).unwrap_or(false))
                    .unwrap_or(false)
        })
        .collect();
    let mut out: Vec<Value> = tool_models
        .iter()
        .map(|m| {
            let p = provider(&s(m, "providerId")).unwrap_or_default();
            let reasoning = m.get("reasoning").and_then(Value::as_bool).unwrap_or(false);
            json!({
                "id": s(m, "id"), "name": if s(m,"name").is_empty() { s(m,"id") } else { s(m,"name") },
                "provider": s(&p, "name"),
                "context": m.get("context").and_then(Value::as_u64).unwrap_or(0),
                "output": m.get("output").and_then(Value::as_u64).unwrap_or(0),
                "reasoning": reasoning,
                "efforts": if reasoning { json!(EFFORTS) } else { json!([]) },
                "usable": true,
            })
        })
        .collect();
    if let Some(chains) = settings.get("chains").and_then(Value::as_array) {
        for c in chains
            .iter()
            .filter(|c| c.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        {
            let members: Vec<String> = c
                .get("models")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let resolved: Vec<&&Value> = members
                .iter()
                .filter_map(|id| tool_models.iter().find(|m| s(m, "id") == *id))
                .collect();
            let limit = |field: &str, fallback: u64| {
                if resolved.is_empty() {
                    fallback
                } else {
                    resolved
                        .iter()
                        .map(|m| {
                            let v = m.get(field).and_then(Value::as_u64).unwrap_or(0);
                            if v > 0 {
                                v
                            } else {
                                fallback
                            }
                        })
                        .min()
                        .unwrap_or(fallback)
                }
            };
            let known_output: Vec<u64> = resolved
                .iter()
                .map(|m| m.get("output").and_then(Value::as_u64).unwrap_or(0))
                .filter(|v| *v > 0)
                .collect();
            let usable = !resolved.is_empty();
            out.push(json!({
                "id": s(c, "name"), "name": s(c, "name"), "provider": "Model chains",
                "context": limit("context", 32000),
                "output": known_output.iter().min().copied().unwrap_or(0),
                "reasoning": false, "efforts": [], "usable": usable,
                "reason": if usable { "" } else { "No enabled, permitted tool-capable models are available in this chain." },
                "members": members, "description": s(c, "description"),
            }));
        }
    }
    out.sort_by(|a, b| {
        s(a, "provider")
            .to_lowercase()
            .cmp(&s(b, "provider").to_lowercase())
            .then(
                s(a, "name")
                    .to_lowercase()
                    .cmp(&s(b, "name").to_lowercase()),
            )
    });
    out
}

fn engine_models(settings: &Value, models: &[Value]) -> Vec<opencode_rs::config::EngineModel> {
    agent_models(settings, models)
        .iter()
        .filter(|m| m.get("usable").and_then(Value::as_bool).unwrap_or(false))
        .map(|m| opencode_rs::config::EngineModel {
            id: s(m, "id"),
            name: s(m, "name"),
            context: m.get("context").and_then(Value::as_u64).unwrap_or(0),
            output: m.get("output").and_then(Value::as_u64).unwrap_or(0),
            reasoning: m.get("reasoning").and_then(Value::as_bool).unwrap_or(false),
        })
        .collect()
}

// --- session state ------------------------------------------------------------

#[derive(Clone, Default)]
struct Backup {
    files: HashMap<String, Vec<u8>>, // rel path -> pre-turn bytes
    limited: bool,
}

#[derive(Default)]
struct SessionState {
    folder: PathBuf,
    parent: Option<String>,
    mode: String,
    full_url: Option<String>,
    allowed: HashSet<String>,
    pending: HashMap<String, Value>,
    busy: bool,
    sending: bool,
    undoing: bool,
    retries: u32,
    paused: Option<String>,
    step_files: HashSet<String>,
    tool_names: HashMap<String, String>,
    turn_message: Option<String>,
    backup: Option<Backup>,
    no_backup: Option<String>,
}

struct Inner {
    sessions: HashMap<String, SessionState>,
    listeners: HashMap<String, Vec<tokio::sync::mpsc::UnboundedSender<String>>>,
    watchers: HashSet<String>, // folder keys with a live event stream task
    stream_connected: HashMap<String, bool>,
    stream_generation: HashMap<String, u64>,
}

pub struct SidecarAgentService {
    engine: Arc<EngineManager>,
    settings: Arc<Mutex<Value>>,
    models: Arc<Mutex<Vec<Value>>>,
    journals: EventJournals,
    inner: Mutex<Inner>,
    terminals: Arc<local::TerminalManager>,
    client: reqwest::Client,
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
}

impl SidecarAgentService {
    pub fn new(
        config: Arc<Config>,
        settings: Arc<Mutex<Value>>,
        models: Arc<Mutex<Vec<Value>>>,
        vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    ) -> Arc<Self> {
        let gateway_url = format!("http://127.0.0.1:{}", config.port);
        let key_settings = settings.clone();
        let key_vault = vault_slot.clone();
        let model_settings = settings.clone();
        let model_models = models.clone();
        let mcp_settings = settings.clone();
        let mut bundled_roots: Vec<PathBuf> = Vec::new();
        for var in ["POLYGATE_APP_DIR", "POLYGATE_RESOURCE_DIR"] {
            if let Ok(dir) = std::env::var(var) {
                if !dir.is_empty() {
                    bundled_roots.push(PathBuf::from(dir));
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                bundled_roots.push(dir.to_path_buf());
                if let Some(parent) = dir.parent() {
                    bundled_roots.push(parent.to_path_buf());
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            bundled_roots.push(cwd);
        }
        let engine = EngineManager::new(EngineDeps {
            state_dir: config.state_dir.clone(),
            desktop: config.desktop,
            gateway_url,
            bundled_roots,
            agent_key: Arc::new(move || ensure_agent_key(&key_settings, &key_vault)),
            models: Arc::new(move || {
                engine_models(
                    &model_settings.lock().unwrap(),
                    &model_models.lock().unwrap(),
                )
            }),
            mcp_enabled: Arc::new(move || {
                mcp_settings
                    .lock()
                    .unwrap()
                    .pointer("/mcp/agentTools")
                    .and_then(Value::as_array)
                    .map(|a| !a.is_empty())
                    .unwrap_or(false)
            }),
            protect: vec![config.state_dir.clone()],
            test_exe: std::env::var_os("POLYGATE_AGENT_TEST_EXE").map(PathBuf::from),
        });
        Arc::new(Self {
            engine,
            settings,
            models,
            journals: EventJournals::new(new_uuid()),
            inner: Mutex::new(Inner {
                sessions: HashMap::new(),
                listeners: HashMap::new(),
                watchers: HashSet::new(),
                stream_connected: HashMap::new(),
                stream_generation: HashMap::new(),
            }),
            terminals: local::TerminalManager::new(),
            self_weak: std::sync::OnceLock::new(),
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_default(),
        })
    }

    pub fn engine(&self) -> &Arc<EngineManager> {
        &self.engine
    }
    fn root(&self) -> PathBuf {
        self.engine.root()
    }
    fn settings(&self) -> Value {
        self.settings.lock().unwrap().clone()
    }
    fn backups_on(&self) -> bool {
        self.settings()
            .get("agentBackups")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn publish(&self, sid: &str, event: Value) {
        let frame = self.journals.publish(sid, event);
        let mut inner = self.inner.lock().unwrap();
        if let Some(list) = inner.listeners.get_mut(sid) {
            list.retain(|tx| tx.send(frame.clone()).is_ok());
        }
    }

    // --- engine HTTP ---------------------------------------------------------
    async fn engine_call(&self, method: &str, route: &str, body: Option<&Value>) -> AResult<Value> {
        Ok(self.engine_call_env(method, route, body).await?.0)
    }
    async fn engine_call_env(
        &self,
        method: &str,
        route: &str,
        body: Option<&Value>,
    ) -> AResult<(Value, Value)> {
        let (url, auth) = self.engine.connection().ok_or_else(|| {
            ae(
                409,
                "agent_engine_not_running",
                "Start the agent engine first.",
            )
        })?;
        let mut req = self
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{url}{route}"),
            )
            .header("authorization", auth);
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await.map_err(|e| {
            ae(
                502,
                "agent_engine_error",
                format!("The agent engine could not be reached: {e}"),
            )
        })?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if status == 404 {
            if route.starts_with("/api/session/")
                && !route.contains("/form")
                && !route.contains("/permission")
                && !route.contains("/inbox")
            {
                return Err(ae(
                    404,
                    "agent_session_not_found",
                    "The agent has no such session.",
                ));
            }
            return Err(ae(
                404,
                "agent_not_found",
                if text.is_empty() {
                    "The requested agent item was not found.".to_string()
                } else {
                    text.chars().take(300).collect()
                },
            ));
        }
        if !(200..300).contains(&status) {
            return Err(ae(
                502,
                "agent_engine_error",
                format!(
                    "The agent engine answered {status}: {}",
                    text.chars().take(300).collect::<String>()
                ),
            ));
        }
        let answer: Value = if status == 204 || text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::Null)
        };
        let data = match answer.get("data") {
            Some(d) if answer.is_object() => d.clone(),
            _ => answer.clone(),
        };
        Ok((data, answer))
    }

    async fn history(&self, sid: &str) -> AResult<Vec<Value>> {
        let mut out = Vec::new();
        let mut cursor = String::new();
        let mut seen = HashSet::new();
        loop {
            let route = if cursor.is_empty() {
                format!("/api/session/{}/message?limit=200&order=asc", enc(sid))
            } else {
                format!(
                    "/api/session/{}/message?limit=200&cursor={}",
                    enc(sid),
                    enc(&cursor)
                )
            };
            let (_, page) = self.engine_call_env("GET", &route, None).await?;
            let data = page.get("data").and_then(Value::as_array).ok_or_else(|| {
                ae(
                    502,
                    "agent_engine_error",
                    "The agent returned an invalid message history.",
                )
            })?;
            out.extend(data.iter().cloned());
            cursor = page
                .pointer("/cursor/next")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if cursor.is_empty() {
                break;
            }
            if !seen.insert(cursor.clone()) {
                return Err(ae(
                    502,
                    "agent_engine_error",
                    "The agent repeated a message history page.",
                ));
            }
        }
        Ok(out)
    }

    fn session_mut<R>(
        &self,
        sid: &str,
        folder: &Path,
        f: impl FnOnce(&mut SessionState) -> R,
    ) -> R {
        let mut inner = self.inner.lock().unwrap();
        let st = inner.sessions.entry(sid.to_string()).or_default();
        if st.folder.as_os_str().is_empty() && !folder.as_os_str().is_empty() {
            st.folder = folder.to_path_buf();
        }
        if st.mode.is_empty() {
            st.mode = "ask".into();
        }
        f(st)
    }
    fn session_snapshot(&self, sid: &str) -> Option<SessionSnapshot> {
        let inner = self.inner.lock().unwrap();
        inner.sessions.get(sid).map(|st| {
            (
                st.folder.clone(),
                st.mode.clone(),
                st.busy,
                st.pending.values().cloned().collect(),
                st.paused.clone(),
            )
        })
    }

    /// Original `known()`: resolve folder/mode from the engine, expire
    /// Full access from a previous engine run, refresh busy/pending.
    async fn known(self: &Arc<Self>, sid: &str) -> AResult<(String, PathBuf)> {
        if sid.is_empty() {
            return Err(ae(400, "agent_session", "Which session?"));
        }
        let info = self
            .engine_call("GET", &format!("/api/session/{}", enc(sid)), None)
            .await?;
        let folder = PathBuf::from(
            info.pointer("/location/directory")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let parent = info
            .get("parentID")
            .and_then(Value::as_str)
            .map(str::to_string);
        let engine_mode = mode_of(&s(&info, "agent")).to_string();
        let mut expire = false;
        self.session_mut(sid, &folder, |st| {
            st.parent = parent;
            if (st.mode.is_empty() || st.mode == "ask" && !engine_mode.is_empty())
                && !engine_mode.is_empty()
            {
                st.mode = engine_mode.clone();
            }
            if st.mode == "full" {
                let url = self.engine.connection().map(|(u, _)| u);
                if st.full_url != url {
                    st.mode = "ask".into();
                    st.full_url = None;
                    st.allowed.clear();
                    expire = true;
                }
            }
            if st.paused.is_none() {
                st.paused = local::paused_agents(&self.root())
                    .iter()
                    .find(|p| s(p, "id") == sid)
                    .and_then(|p| p.get("paused").and_then(Value::as_str).map(str::to_string));
            }
        });
        if expire {
            let _ = self
                .engine_call(
                    "POST",
                    &format!("/api/session/{}/agent", enc(sid)),
                    Some(&json!({"agent": "polygate-ask"})),
                )
                .await;
        }
        if !folder.as_os_str().is_empty() {
            self.watch_folder(&folder);
        }
        if let Ok(active) = self.engine_call("GET", "/api/session/active", None).await {
            let busy = active.get(sid).and_then(Value::as_bool).unwrap_or(false);
            self.session_mut(sid, &folder, |st| st.busy = busy);
        }
        if let Ok(pending) = self
            .engine_call(
                "GET",
                &format!("/api/session/{}/permission", enc(sid)),
                None,
            )
            .await
        {
            if let Some(list) = pending.as_array() {
                let map: HashMap<String, Value> = list
                    .iter()
                    .map(|d| {
                        let resources: Vec<String> = d
                            .get("resources")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut p = json!({
                            "id": s(d, "id"), "action": s(d, "action"),
                            "resources": resources, "note": note_for(&s(d,"action"), &resources),
                        });
                        if s(d, "action").starts_with("polygate_shared_") {
                            if let Some(input) = d.pointer("/metadata/input") {
                                p["input"] = input.clone();
                            }
                        }
                        (s(d, "id"), p)
                    })
                    .collect();
                self.session_mut(sid, &folder, |st| st.pending = map);
            }
        }
        Ok((sid.to_string(), folder))
    }

    fn watch_folder(self: &Arc<Self>, folder: &Path) {
        let key = local::folder_key(folder);
        {
            let mut inner = self.inner.lock().unwrap();
            if !inner.watchers.insert(key.clone()) {
                return;
            }
        }
        let this = self.clone();
        let folder = folder.to_path_buf();
        tokio::spawn(async move {
            loop {
                let Some((url, auth)) = this.engine.connection() else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let route = format!(
                    "{url}/api/event?directory={}",
                    enc(&folder.to_string_lossy())
                );
                let resp = this
                    .client
                    .get(&route)
                    .header("authorization", &auth)
                    .timeout(Duration::from_secs(3600))
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let generation = {
                            let mut inner = this.inner.lock().unwrap();
                            let g = {
                                let e = inner.stream_generation.entry(key.clone()).or_insert(0);
                                *e += 1;
                                *e
                            };
                            inner.stream_connected.insert(key.clone(), true);
                            g
                        };
                        let sids: Vec<String> = {
                            let inner = this.inner.lock().unwrap();
                            inner
                                .sessions
                                .iter()
                                .filter(|(_, st)| local::same_folder(&st.folder, &folder))
                                .map(|(id, _)| id.clone())
                                .collect()
                        };
                        for sid in sids {
                            this.publish(
                                &sid,
                                json!({"type":"agent.stream","data":{"sessionID":sid,"connected":true,"generation":generation}}),
                            );
                        }
                        let mut stream = r.bytes_stream();
                        let mut buf = String::new();
                        while let Some(chunk) = stream.next().await {
                            let Ok(chunk) = chunk else { break };
                            buf.push_str(&String::from_utf8_lossy(&chunk));
                            while let Some(i) = buf.find("\n\n") {
                                let block: String = buf.drain(..i + 2).collect();
                                let data: Vec<&str> = block
                                    .lines()
                                    .filter_map(|l| l.strip_prefix("data:"))
                                    .map(|l| l.trim_start())
                                    .collect();
                                if data.is_empty() {
                                    continue;
                                }
                                if let Ok(event) = serde_json::from_str::<Value>(&data.join("\n")) {
                                    this.on_event(event, &folder).await;
                                }
                            }
                        }
                    }
                    _ => {}
                }
                let (was, generation) = {
                    let mut inner = this.inner.lock().unwrap();
                    let was = inner
                        .stream_connected
                        .insert(key.clone(), false)
                        .unwrap_or(false);
                    let g = inner.stream_generation.get(&key).copied().unwrap_or(0);
                    (was, g)
                };
                if was {
                    let sids: Vec<String> = {
                        let inner = this.inner.lock().unwrap();
                        inner
                            .sessions
                            .iter()
                            .filter(|(_, st)| local::same_folder(&st.folder, &folder))
                            .map(|(id, _)| id.clone())
                            .collect()
                    };
                    for sid in sids {
                        this.publish(
                            &sid,
                            json!({"type":"agent.stream","data":{"sessionID":sid,"connected":false,"generation":generation}}),
                        );
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    }

    async fn reply(
        &self,
        sid: &str,
        request: &str,
        decision: &str,
        message: Option<&str>,
    ) -> AResult<()> {
        let mut body = json!({"decision": decision});
        if let Some(m) = message {
            body["message"] = json!(m);
        }
        self.engine_call(
            "POST",
            &format!(
                "/api/session/{}/permission/{}/reply",
                enc(sid),
                enc(request)
            ),
            Some(&body),
        )
        .await?;
        Ok(())
    }

    async fn on_event(self: &Arc<Self>, event: Value, folder: &Path) {
        let typ = s(&event, "type");
        let d = event.get("data").cloned().unwrap_or_default();
        let sid = {
            let direct = s(&d, "sessionID");
            if direct.is_empty() {
                d.pointer("/form/sessionID")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            } else {
                direct
            }
        };
        if sid.is_empty() || typ == "server.heartbeat" {
            return;
        }
        // Only the session's own folder stream processes it.
        {
            let inner = self.inner.lock().unwrap();
            if let Some(st) = inner.sessions.get(&sid) {
                if !st.folder.as_os_str().is_empty() && !local::same_folder(&st.folder, folder) {
                    return;
                }
            }
        }
        self.session_mut(&sid, folder, |_| {});
        if typ == "session.created" {
            if let Some(parent) = d.get("parentID").and_then(Value::as_str) {
                let parent = parent.to_string();
                self.session_mut(&sid, folder, |st| st.parent = Some(parent));
            }
        }
        if typ == "session.inbox.delivered" {
            if let Some(inbox) = d.get("inboxID").and_then(Value::as_str) {
                let inbox = inbox.to_string();
                self.session_mut(&sid, folder, |st| {
                    if st.turn_message.is_none() {
                        st.turn_message = Some(inbox);
                    }
                });
            }
        }
        if typ == "permission.asked" {
            self.on_permission(&sid, &event, &d, folder).await;
            return;
        }
        if typ == "permission.replied" {
            let rid = s(&d, "requestID");
            self.session_mut(&sid, folder, |st| {
                st.pending.remove(&rid);
            });
        }
        if typ == "session.execution.started" {
            self.session_mut(&sid, folder, |st| {
                st.retries = 0;
                st.paused = None;
                st.busy = true;
            });
            local::set_agent_pause(&self.root(), &sid, None);
        }
        if typ == "session.tool.input.started" {
            let (id, name) = (s(&d, "id"), s(&d, "name"));
            self.session_mut(&sid, folder, |st| {
                st.tool_names.insert(id, name);
            });
        }
        if typ == "session.tool.called" {
            let tool = {
                let inner = self.inner.lock().unwrap();
                inner
                    .sessions
                    .get(&sid)
                    .and_then(|st| st.tool_names.get(&s(&d, "id")).cloned())
                    .unwrap_or_default()
            };
            if matches!(
                tool.as_str(),
                "write" | "edit" | "multiedit" | "patch" | "apply_patch"
            ) {
                let input = d.get("input").cloned().unwrap_or_default();
                let mut targets = Vec::new();
                let mut add = |raw: Option<&Value>| {
                    if let Some(raw) = raw.and_then(Value::as_str) {
                        if let Some(rel) = rel_in_folder(folder, raw) {
                            targets.push(rel);
                        }
                    }
                };
                add(input.get("path").or_else(|| input.get("filePath")));
                if let Some(edits) = input.get("edits").and_then(Value::as_array) {
                    for e in edits {
                        add(e.get("path").or_else(|| e.get("filePath")));
                    }
                }
                if let Some(patch) = input
                    .get("patchText")
                    .or_else(|| input.get("patch"))
                    .and_then(Value::as_str)
                {
                    for line in patch.lines() {
                        for prefix in [
                            "*** Add File: ",
                            "*** Update File: ",
                            "*** Delete File: ",
                            "*** Move to: ",
                        ] {
                            if let Some(rest) = line.strip_prefix(prefix) {
                                add(Some(&json!(rest.trim())));
                            }
                        }
                    }
                }
                self.session_mut(&sid, folder, |st| {
                    for t in targets {
                        st.step_files.insert(t);
                    }
                });
            }
        }
        if typ == "session.step.ended" {
            if let Some(files) = d.get("files").and_then(Value::as_array) {
                let rels: Vec<String> = files
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|f| rel_in_folder(folder, f))
                    .collect();
                self.session_mut(&sid, folder, |st| {
                    for r in rels {
                        st.step_files.insert(r);
                    }
                });
            }
        }
        let terminal = matches!(
            typ.as_str(),
            "session.execution.succeeded"
                | "session.execution.failed"
                | "session.execution.interrupted"
        );
        if terminal {
            self.session_mut(&sid, folder, |st| {
                st.busy = false;
                st.pending.clear();
                st.tool_names.clear();
            });
            self.record_turn(&sid);
        }
        self.publish(&sid, event);
        if typ == "session.retry.scheduled" {
            let (retries, paused) = self.session_mut(&sid, folder, |st| {
                st.retries += 1;
                (st.retries, st.paused.is_some())
            });
            if retries >= MAX_RETRIES && !paused {
                let message = d
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("The model kept failing.")
                    .to_string();
                self.session_mut(&sid, folder, |st| st.paused = Some(message.clone()));
                local::set_agent_pause(&self.root(), &sid, Some(&message));
                let _ = self
                    .engine_call(
                        "POST",
                        &format!("/api/session/{}/interrupt", enc(&sid)),
                        None,
                    )
                    .await;
                self.publish(
                    &sid,
                    json!({"type":"agent.paused","data":{"sessionID":sid,"message":message,
                           "status":d.pointer("/error/status").cloned().unwrap_or(Value::Null)}}),
                );
            }
        }
    }

    async fn on_permission(self: &Arc<Self>, sid: &str, event: &Value, d: &Value, folder: &Path) {
        let action = s(d, "action");
        let resources: Vec<String> = d
            .get("resources")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let request = s(d, "id");
        if let Err(e) = local::require_trust(&self.root(), folder) {
            self.session_mut(sid, folder, |st| {
                st.paused = Some(e.message.clone());
                st.allowed.clear();
                if st.mode == "full" {
                    st.mode = "ask".into();
                    st.full_url = None;
                }
            });
            local::set_agent_pause(&self.root(), sid, Some(&e.message));
            let _ = self
                .reply(
                    sid,
                    &request,
                    "reject",
                    Some("Working folder consent is missing."),
                )
                .await;
            let _ = self
                .engine_call(
                    "POST",
                    &format!("/api/session/{}/interrupt", enc(sid)),
                    None,
                )
                .await;
            self.publish(
                sid,
                json!({"type":"agent.paused","data":{"sessionID":sid,"message":e.message}}),
            );
            return;
        }
        let (mode, full, allowed) = {
            let inner = self.inner.lock().unwrap();
            let st = inner.sessions.get(sid);
            let mode = st.map(|x| x.mode.clone()).unwrap_or_else(|| "ask".into());
            let full = mode == "full"
                && st.and_then(|x| x.full_url.clone()) == self.engine.connection().map(|(u, _)| u);
            let key = format!("{action}\n{}", resources.join("\n"));
            let allowed = st.map(|x| x.allowed.contains(&key)).unwrap_or(false);
            (mode, full, allowed)
        };
        if mode == "full" && !full {
            self.session_mut(sid, folder, |st| {
                st.mode = "ask".into();
                st.full_url = None;
                st.allowed.clear();
            });
            let _ = self
                .engine_call(
                    "POST",
                    &format!("/api/session/{}/agent", enc(sid)),
                    Some(&json!({"agent":"polygate-ask"})),
                )
                .await;
            self.publish(
                sid,
                json!({"type":"agent.mode","data":{"sessionID":sid,"mode":"ask",
                "reason":"Full access ended. Ask for approval is active."}}),
            );
        }
        let decision = match local::permission_decision(
            &self.root(),
            folder,
            if full { "full" } else { &mode },
            &action,
            &resources,
        ) {
            Ok(v) => v,
            Err(e) => {
                self.session_mut(sid, folder, |st| st.paused = Some(e.message.clone()));
                local::set_agent_pause(&self.root(), sid, Some(&e.message));
                let _ = self
                    .engine_call(
                        "POST",
                        &format!("/api/session/{}/interrupt", enc(sid)),
                        None,
                    )
                    .await;
                let _ = self.reply(sid, &request, "reject", None).await;
                self.publish(
                    sid,
                    json!({"type":"agent.paused","data":{"sessionID":sid,"message":e.message}}),
                );
                return;
            }
        };
        if decision == "deny" {
            let _ = self
                .reply(
                    sid,
                    &request,
                    "reject",
                    Some("Blocked by the current permission mode or a saved project rule."),
                )
                .await;
            self.publish(
                sid,
                json!({"type":"agent.approval.blocked","data":{"sessionID":sid,"requestID":request,
                       "action":action,"resources":resources}}),
            );
            return;
        }
        if decision == "allow" || allowed {
            let _ = self.reply(sid, &request, "once", None).await;
            self.publish(
                sid,
                json!({"type":"agent.approval.auto","data":{"sessionID":sid,"requestID":request,
                       "action":action,"resources":resources,
                       "reason": if full { "Full access" } else if decision=="allow" { "Permission rule" } else { "Allowed for this session" }}}),
            );
            return;
        }
        let mut pending = json!({
            "id": request, "action": action, "resources": resources,
            "note": note_for(&action, &resources),
        });
        if action.starts_with("polygate_shared_") {
            if let Some(input) = d.pointer("/metadata/input") {
                pending["input"] = input.clone();
            }
        }
        self.session_mut(sid, folder, |st| {
            st.pending.insert(request.clone(), pending.clone());
        });
        let mut out = event.clone();
        if let Some(data) = out.get_mut("data").and_then(Value::as_object_mut) {
            data.remove("save");
            data.insert("resources".into(), json!(resources));
            data.insert("note".into(), json!(note_for(&action, &resources)));
            if let Some(input) = pending.get("input") {
                data.insert("input".into(), input.clone());
            }
        }
        self.publish(sid, out);
    }

    // --- turns / changes / undo ---------------------------------------------
    fn turns_file(&self, sid: &str) -> PathBuf {
        let safe: String = sid
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        self.root().join("turns").join(format!("{safe}.json"))
    }
    fn load_turns(&self, sid: &str) -> Vec<Value> {
        std::fs::read_to_string(self.turns_file(sid))
            .ok()
            .and_then(|t| serde_json::from_str::<Vec<Value>>(&t).ok())
            .unwrap_or_default()
    }
    fn save_turns(&self, sid: &str, turns: &[Value]) {
        let file = self.turns_file(sid);
        if let Some(parent) = file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(
            &file,
            serde_json::to_string(turns).unwrap_or_else(|_| "[]".into()),
        );
    }
    fn record_turn(&self, sid: &str) {
        let (folder, step_files, backup, message, no_backup) = {
            let mut inner = self.inner.lock().unwrap();
            let Some(st) = inner.sessions.get_mut(sid) else {
                return;
            };
            (
                st.folder.clone(),
                std::mem::take(&mut st.step_files),
                st.backup.take(),
                st.turn_message.take(),
                st.no_backup.take(),
            )
        };
        if folder.as_os_str().is_empty() {
            return;
        }
        let mut files: HashSet<String> = step_files;
        if let Some(b) = &backup {
            for rel in b.files.keys() {
                let now = std::fs::read(folder.join(rel)).ok();
                if now.as_deref() != Some(b.files[rel].as_slice()) {
                    files.insert(rel.clone());
                }
            }
            // files created during the turn
            for rel in walk_files(&folder).keys() {
                if !b.files.contains_key(rel) {
                    files.insert(rel.clone());
                }
            }
        }
        if files.is_empty() && message.is_none() {
            return;
        }
        let mut entries: Vec<Value> = Vec::new();
        let mut sorted: Vec<String> = files.into_iter().collect();
        sorted.sort();
        for rel in sorted {
            let before: Option<Vec<u8>> = backup.as_ref().and_then(|b| b.files.get(&rel).cloned());
            let had_before = backup
                .as_ref()
                .map(|b| b.files.contains_key(&rel))
                .unwrap_or(false);
            let after = std::fs::read(folder.join(&rel)).ok();
            if had_before && before == after {
                continue;
            }
            if !had_before && after.is_none() && backup.is_some() {
                continue;
            }
            let status = match (had_before, after.is_some()) {
                (false, true) => "added",
                (true, false) => "deleted",
                _ => "modified",
            };
            let (additions, deletions, patch) = diff_lines(
                before.as_deref().unwrap_or(&[]),
                after.as_deref().unwrap_or(&[]),
            );
            entries.push(json!({
                "file": rel, "status": status,
                "additions": additions, "deletions": deletions, "patch": patch,
                "before": if had_before { json!(B64.encode(before.as_deref().unwrap_or(&[]))) } else { Value::Null },
                "afterHash": after.as_ref().map(|a| hex(&Sha256::digest(a))),
            }));
        }
        if entries.is_empty() {
            return;
        }
        let mut turns = self.load_turns(sid);
        turns.push(json!({
            "message": message.unwrap_or_default(), "at": now_ms(),
            "files": entries,
            "noBackup": if backup.is_none() { json!(no_backup.unwrap_or_else(|| "off".into())) } else { Value::Null },
            "limited": backup.as_ref().map(|b| b.limited).unwrap_or(false),
        }));
        self.save_turns(sid, &turns);
        self.publish(
            sid,
            json!({"type":"agent.changes","data":{"sessionID":sid}}),
        );
    }

    async fn undo_turn(self: &Arc<Self>, sid: &str, message: &str) -> AResult<Value> {
        let (folder, busy) = {
            let inner = self.inner.lock().unwrap();
            let st = inner.sessions.get(sid);
            (
                st.map(|x| x.folder.clone()).unwrap_or_default(),
                st.map(|x| x.busy || x.sending || x.undoing)
                    .unwrap_or(false),
            )
        };
        if busy {
            return Err(ae(
                409,
                "agent_busy",
                "Wait for the agent to finish before undoing a turn.",
            ));
        }
        local::require_trust(&self.root(), &folder)?;
        let turns = self.load_turns(sid);
        let Some(from) = turns.iter().position(|t| s(t, "message") == message) else {
            return Err(ae(
                404,
                "agent_turn_not_found",
                "That turn is not recorded, so it cannot be undone from Polygate.",
            ));
        };
        // Collect the union of files from `from..`, earliest before-bytes win.
        let mut restore: Vec<(String, Option<Vec<u8>>, Option<String>)> = Vec::new();
        let mut seen = HashSet::new();
        for turn in &turns[from..] {
            if turn.get("noBackup").map(|v| !v.is_null()).unwrap_or(false) {
                return Err(ae(409, "agent_undo_unavailable",
                    "That turn was recorded without a folder backup, so Polygate cannot restore its files. Enable agent backups for future turns."));
            }
            if let Some(files) = turn.get("files").and_then(Value::as_array) {
                for f in files {
                    let rel = s(f, "file");
                    if seen.insert(rel.clone()) {
                        let before = f
                            .get("before")
                            .and_then(Value::as_str)
                            .and_then(|b| B64.decode(b).ok());
                        restore.push((rel, before, None));
                    }
                }
            }
        }
        // Conflict check against the latest recorded after-hash.
        let mut conflicts = Vec::new();
        for (rel, _, _) in &restore {
            let latest_hash = turns[from..]
                .iter()
                .rev()
                .filter_map(|t| t.get("files").and_then(Value::as_array))
                .flatten()
                .find(|f| s(f, "file") == *rel)
                .and_then(|f| {
                    f.get("afterHash")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
            let now = std::fs::read(folder.join(rel)).ok();
            let now_hash = now.as_ref().map(|a| hex(&Sha256::digest(a)));
            if now_hash != latest_hash {
                conflicts.push(json!({"file": rel,
                    "reason": "changed after the agent turn."}));
            }
        }
        if !conflicts.is_empty() {
            let mut err = ae(
                409,
                "agent_undo_conflict",
                format!(
                    "Nothing was undone. {} Undoing would overwrite that.",
                    conflicts
                        .iter()
                        .map(|c| format!("{}: {}", s(c, "file"), s(c, "reason")))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
            );
            err.message = format!("{}\u{1}{}", err.message, json!(conflicts));
            return Err(err);
        }
        self.session_mut(sid, &folder, |st| st.undoing = true);
        let result = async {
            // Stage engine history revert, restore bytes, commit.
            let _ = self
                .engine_call(
                    "POST",
                    &format!("/api/session/{}/revert/stage", enc(sid)),
                    Some(&json!({"messageID": message})),
                )
                .await;
            let mut written = Vec::new();
            for (rel, before, _) in &restore {
                let path = folder.join(rel);
                match before {
                    Some(bytes) => {
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)
                                .map_err(|e| ae(500, "agent_undo", e.to_string()))?;
                        }
                        std::fs::write(&path, bytes)
                            .map_err(|e| ae(500, "agent_undo", e.to_string()))?;
                    }
                    None => {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                written.push(rel.clone());
            }
            let _ = self
                .engine_call(
                    "POST",
                    &format!("/api/session/{}/revert/commit", enc(sid)),
                    None,
                )
                .await;
            Ok::<Vec<String>, AgentError>(written)
        }
        .await;
        self.session_mut(sid, &folder, |st| st.undoing = false);
        let files = result?;
        self.save_turns(sid, &turns[..from]);
        self.publish(
            sid,
            json!({"type":"agent.undone","data":{"sessionID":sid,"message":message,"files":files}}),
        );
        Ok(json!({"ok": true, "files": files, "merged": false}))
    }

    fn summary(&self, info: &Value) -> Value {
        let mode = mode_of(&s(info, "agent"));
        let model = info.get("model").cloned().unwrap_or_default();
        let variant = s(&model, "variant");
        json!({
            "id": s(info, "id"),
            "title": agent_rs::routes::session_title(info.get("title").and_then(Value::as_str), ""),
            "mode": mode,
            "model": if s(&model,"id").is_empty() { s(&model,"modelID") } else { s(&model,"id") },
            "effort": if EFFORTS.contains(&variant.as_str()) { variant } else { String::new() },
            "folder": info.pointer("/location/directory").and_then(Value::as_str).unwrap_or(""),
            "created": info.pointer("/time/created").cloned().unwrap_or(Value::Null),
            "tokens": info.get("tokens").cloned().unwrap_or(Value::Null),
            "cost": info.get("cost").cloned().unwrap_or(Value::Null),
            "outcome": info.get("outcome").cloned().unwrap_or(Value::Null),
        })
    }

    async fn engine_skills(&self, folder: &Path) -> AResult<Vec<Value>> {
        let listed = self
            .engine_call(
                "GET",
                &format!("/api/skill?directory={}", enc(&folder.to_string_lossy())),
                None,
            )
            .await?;
        Ok(listed.as_array().cloned().unwrap_or_default())
    }

    async fn require_engine_model(&self, folder: &Path, model: &str) -> AResult<()> {
        let has = |list: &Value| {
            list.as_array()
                .map(|a| {
                    a.iter()
                        .any(|m| s(m, "providerID") == "polygate" && s(m, "id") == model)
                })
                .unwrap_or(false)
        };
        let list = self
            .engine_call(
                "GET",
                &format!("/api/model?directory={}", enc(&folder.to_string_lossy())),
                None,
            )
            .await?;
        if has(&list) {
            return Ok(());
        }
        let known = agent_models(&self.settings(), &self.models.lock().unwrap())
            .iter()
            .any(|m| s(m, "id") == model);
        if known {
            let _ = self.engine.sync_models();
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(list) = self
                    .engine_call(
                        "GET",
                        &format!("/api/model?directory={}", enc(&folder.to_string_lossy())),
                        None,
                    )
                    .await
                {
                    if has(&list) {
                        return Ok(());
                    }
                }
            }
        }
        Err(ae(
            400,
            "agent_model",
            "The agent engine does not have that model. Pick one from the list, or resync the models.",
        ))
    }

    fn check_effort(&self, model: &str, raw: Option<&Value>) -> AResult<String> {
        let entry = agent_models(&self.settings(), &self.models.lock().unwrap())
            .into_iter()
            .find(|m| s(m, "id") == model);
        let effort = raw.and_then(Value::as_str).unwrap_or("").to_string();
        if !effort.is_empty() {
            let ok = entry
                .as_ref()
                .and_then(|e| e.get("efforts").and_then(Value::as_array))
                .map(|a| a.iter().any(|x| x.as_str() == Some(effort.as_str())))
                .unwrap_or(false);
            if !ok {
                let reasoning = entry
                    .as_ref()
                    .and_then(|e| e.get("reasoning").and_then(Value::as_bool))
                    .unwrap_or(false);
                return Err(ae(
                    400,
                    "agent_effort",
                    if reasoning {
                        "Effort is one of: low, medium, high."
                    } else {
                        "That model does not take a reasoning effort."
                    },
                ));
            }
        }
        Ok(effort)
    }

    async fn create_session(self: &Arc<Self>, b: &Value) -> AResult<Value> {
        if self.engine.connection().is_none() {
            return Err(ae(
                409,
                "agent_engine_not_running",
                "Start the agent engine first.",
            ));
        }
        let mode = check_mode(b.get("mode").and_then(Value::as_str))
            .map_err(|(status, msg, code)| ae(status, code, msg))?;
        let model = s(b, "model");
        if mode == "full" && b.get("confirmFull").and_then(Value::as_bool) != Some(true) {
            return Err(ae(400, "agent_full_consent", FULL_CONSENT));
        }
        let folder = if b.get("noFolder").and_then(Value::as_bool) == Some(true)
            && s(b, "folder").is_empty()
        {
            scratch_folder(&self.root())?
        } else {
            local::check_folder(b.get("folder").and_then(Value::as_str))?
        };
        self.require_engine_model(&folder, &model).await?;
        let entry = agent_models(&self.settings(), &self.models.lock().unwrap())
            .into_iter()
            .find(|m| s(m, "id") == model);
        if let Some(reason) = entry
            .as_ref()
            .and_then(|e| e.get("reason").and_then(Value::as_str))
            .filter(|r| !r.is_empty())
        {
            return Err(ae(400, "agent_model", reason.to_string()));
        }
        let effort = self.check_effort(&model, b.get("effort"))?;
        local::require_trust(&self.root(), &folder)?;
        // Clear any OpenCode-saved "always" permissions (never used).
        if let Ok(saved) = self.engine_call("GET", "/api/permission/saved", None).await {
            if let Some(list) = saved.as_array() {
                for item in list {
                    let _ = self
                        .engine_call(
                            "DELETE",
                            &format!("/api/permission/saved/{}", enc(&s(item, "id"))),
                            None,
                        )
                        .await;
                }
            }
        }
        if !local::is_scratch(&self.root(), &folder) {
            local::remember_folder(&self.root(), &folder);
        }
        self.watch_folder(&folder);
        let title = {
            let t = s(b, "title").trim().chars().take(120).collect::<String>();
            if t.is_empty() {
                "New session".to_string()
            } else {
                t
            }
        };
        let agent_id = agent_rs::routes::ENGINE_MODES
            .iter()
            .find(|(m, _, _)| *m == mode)
            .map(|(_, a, _)| *a)
            .unwrap_or("polygate-ask");
        let mut model_obj = json!({"providerID": "polygate", "id": model});
        if !effort.is_empty() {
            model_obj["variant"] = json!(effort);
        }
        let info = self
            .engine_call(
                "POST",
                "/api/session",
                Some(&json!({
                    "title": title, "agent": agent_id, "model": model_obj,
                    "location": {"directory": folder.to_string_lossy()},
                })),
            )
            .await?;
        let sid = s(&info, "id");
        self.session_mut(&sid, &folder, |st| {
            st.mode = mode.to_string();
            if mode == "full" {
                st.full_url = self.engine.connection().map(|(u, _)| u);
            }
        });
        let mut out = self.summary(&info);
        out["mode"] = json!(mode);
        Ok(out)
    }

    fn engine_status_value(&self) -> Value {
        let mut status = self.engine.status();
        status["backups"] = json!(self.backups_on());
        status["freeIdentity"] = json!({
            "presented": opencode_rs::config::ENGINE_VERSION,
            "engine": opencode_rs::config::ENGINE_VERSION,
            "usable": true,
            "allowDrift": self.settings().get("agentFreeAllowDrift").and_then(Value::as_bool).unwrap_or(false),
        });
        status
    }

    fn clear_sessions_for_stop(&self) {
        self.terminals.stop_all();
        let mut inner = self.inner.lock().unwrap();
        for st in inner.sessions.values_mut() {
            if st.mode == "full" {
                st.mode = "ask".into();
                st.full_url = None;
            }
            st.allowed.clear();
        }
    }

    pub async fn stop_engine(&self) -> Value {
        self.clear_sessions_for_stop();
        let _ = self.engine.stop().await;
        self.engine_status_value()
    }

    /// App-quit termination (bounded, synchronous): terminals and
    /// sessions cleared, engine tree killed and reaped before the
    /// caller exits the process. Unlike `stop_engine`, later starts
    /// are refused. Idempotent.
    pub fn terminate_engine_blocking(&self, timeout: std::time::Duration) -> bool {
        self.clear_sessions_for_stop();
        self.engine.terminate_blocking(timeout)
    }
}

fn ensure_agent_key(
    settings: &Arc<Mutex<Value>>,
    vault_slot: &Arc<Mutex<Option<Arc<Vault>>>>,
) -> Result<String, String> {
    let mut guard = settings.lock().unwrap();
    if let Some(key) = guard
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("agent").and_then(Value::as_bool).unwrap_or(false))
        })
    {
        return Ok(s(key, "value"));
    }
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    let value = format!("pg_{}", hex(&bytes));
    if !guard.get("keys").map(Value::is_array).unwrap_or(false) {
        guard["keys"] = json!([]);
    }
    guard["keys"].as_array_mut().unwrap().push(json!({
        "id": new_uuid(), "name": "Polygate Agent", "value": value,
        "enabled": true, "limit": 0, "agent": true,
    }));
    let snapshot = guard.clone();
    drop(guard);
    if let Some(vault) = vault_slot.lock().unwrap().clone() {
        if !vault.read_only {
            vault.write_settings(&snapshot).map_err(|e| e.to_string())?;
        }
    }
    Ok(value)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn rel_in_folder(folder: &Path, raw: &str) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    let path = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        folder.join(raw)
    };
    let rel = path.strip_prefix(folder).ok()?;
    if rel.as_os_str().is_empty() {
        return None;
    }
    Some(rel.to_string_lossy().replace('\\', "/"))
}

fn walk_files(folder: &Path) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    let mut stack = vec![folder.to_path_buf()];
    let mut total: u64 = 0;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                if name != ".git" && name != "node_modules" && name != "target" {
                    stack.push(path);
                }
            } else if meta.is_file() && meta.len() <= 8 * 1024 * 1024 {
                if out.len() >= 4000 || total + meta.len() > 128 * 1024 * 1024 {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&path) {
                    total += bytes.len() as u64;
                    if let Ok(rel) = path.strip_prefix(folder) {
                        out.insert(rel.to_string_lossy().replace('\\', "/"), bytes);
                    }
                }
            }
        }
    }
    out
}

fn capture_backup(folder: &Path) -> Backup {
    let files = walk_files(folder);
    Backup {
        limited: files.len() >= 4000,
        files,
    }
}

fn diff_lines(before: &[u8], after: &[u8]) -> (usize, usize, String) {
    let b = String::from_utf8_lossy(before);
    let a = String::from_utf8_lossy(after);
    let bl: Vec<&str> = b.lines().collect();
    let al: Vec<&str> = a.lines().collect();
    if bl.len() > 3000 || al.len() > 3000 {
        return (al.len(), bl.len(), String::new());
    }
    // LCS table
    let mut dp = vec![vec![0usize; al.len() + 1]; bl.len() + 1];
    for i in (0..bl.len()).rev() {
        for j in (0..al.len()).rev() {
            dp[i][j] = if bl[i] == al[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let (mut i, mut j, mut add, mut del) = (0, 0, 0, 0);
    let mut patch = String::new();
    while i < bl.len() && j < al.len() {
        if bl[i] == al[j] {
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            patch.push_str(&format!("-{}\n", bl[i]));
            del += 1;
            i += 1;
        } else {
            patch.push_str(&format!("+{}\n", al[j]));
            add += 1;
            j += 1;
        }
    }
    while i < bl.len() {
        patch.push_str(&format!("-{}\n", bl[i]));
        del += 1;
        i += 1;
    }
    while j < al.len() {
        patch.push_str(&format!("+{}\n", al[j]));
        add += 1;
        j += 1;
    }
    if patch.len() > 64 * 1024 {
        patch.truncate(64 * 1024);
    }
    (add, del, patch)
}

fn scratch_folder(root: &Path) -> AResult<PathBuf> {
    let base = local::scratch_root(root);
    let stamp = {
        let secs = now_ms() / 1000;
        format!("session-{secs}")
    };
    let mut folder = base.join(&stamp);
    let mut n = 2;
    while folder.exists() {
        folder = base.join(format!("{stamp} ({n})"));
        n += 1;
    }
    std::fs::create_dir_all(&folder).map_err(|e| ae(500, "agent_folder", e.to_string()))?;
    let report = local::inspect_trust(root, &folder);
    local::grant_trust(root, &folder, &s(&report, "fingerprint"))?;
    Ok(folder)
}

#[async_trait]
impl AgentService for SidecarAgentService {
    async fn call(
        &self,
        op: &str,
        query: &[(String, String)],
        body: &Value,
    ) -> Result<(u16, Value), AgentError> {
        let this = self.self_arc();
        let ok = |v: Value| Ok((200, v));
        match op {
            "engine_status" => ok(this.engine_status_value()),
            "engine_install" => {
                let (status, _) = this.engine.install().await?;
                Ok((status, this.engine_status_value()))
            }
            "engine_install_cancel" => {
                let cancelled = this.engine.cancel_install();
                let mut status = this.engine_status_value();
                if let Some(obj) = cancelled.as_object() {
                    for (k, v) in obj {
                        status[k] = v.clone();
                    }
                }
                ok(status)
            }
            "engine_start" => {
                this.engine.start().await?;
                ok(this.engine_status_value())
            }
            "engine_stop" => ok(this.stop_engine().await),
            "trust_inspect" => {
                let folder = local::check_folder(query_get(query, "folder"))?;
                ok(local::inspect_trust(&this.root(), &folder))
            }
            "trust_allow" => {
                let folder = local::check_folder(body.get("folder").and_then(Value::as_str))?;
                // Original grantTrust ignores the fingerprint and the
                // dashboard posts only {folder}: default to current.
                let fingerprint = body
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .filter(|f| !f.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        local::inspect_trust(&this.root(), &folder)
                            .get("fingerprint")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string()
                    });
                let out = local::grant_trust(&this.root(), &folder, &fingerprint)
                    .map_err(|e| ae(409, "agent_trust_changed", e.message))?;
                local::remember_folder(&this.root(), &folder);
                ok(out)
            }
            "trust_revoke" => {
                let folder = local::check_folder(body.get("folder").and_then(Value::as_str))?;
                local::revoke_trust(&this.root(), &folder)?;
                let sids: Vec<String> = {
                    let mut inner = this.inner.lock().unwrap();
                    let mut out = Vec::new();
                    for (sid, st) in inner.sessions.iter_mut() {
                        if local::same_folder(&st.folder, &folder) {
                            st.allowed.clear();
                            st.paused = Some(
                                "Working folder consent was revoked. Trust the folder again before continuing."
                                    .into(),
                            );
                            if st.mode == "full" {
                                st.mode = "ask".into();
                                st.full_url = None;
                            }
                            out.push(sid.clone());
                        }
                    }
                    out
                };
                for sid in sids {
                    this.terminals.stop(&sid);
                    local::set_agent_pause(
                        &this.root(),
                        &sid,
                        Some("Working folder consent was revoked. Trust the folder again before continuing."),
                    );
                    let _ = this
                        .engine_call(
                            "POST",
                            &format!("/api/session/{}/interrupt", enc(&sid)),
                            None,
                        )
                        .await;
                    this.publish(
                        &sid,
                        json!({"type":"agent.paused","data":{"sessionID":sid,
                            "message":"Working folder consent was revoked. Trust the folder again before continuing."}}),
                    );
                }
                ok(json!({"ok": true}))
            }
            "folders" => {
                let folders: Vec<Value> = local::known_folders(&this.root())
                    .into_iter()
                    .filter(|f| !local::is_scratch(&this.root(), f))
                    .map(|f| {
                        json!({"folder": f.to_string_lossy(),
                               "trusted": local::inspect_trust(&this.root(), &f)
                                   .get("trusted").and_then(Value::as_bool).unwrap_or(false)})
                    })
                    .collect();
                ok(json!({"folders": folders,
                          "scratch": local::scratch_root(&this.root()).to_string_lossy()}))
            }
            "library_get" => {
                let mut lib = local::agent_library(&this.root());
                let builtin = if this.engine.connection().is_some() {
                    this.engine_skills(&this.engine.home())
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|k| {
                            opencode_rs::config::BUILTIN_ENGINE_SKILLS
                                .contains(&s(k, "id").as_str())
                        })
                        .map(|k| {
                            json!({"id": s(&k,"id"), "name": s(&k,"name"),
                                        "description": s(&k,"description")})
                        })
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                lib["builtin"] = json!(builtin);
                ok(lib)
            }
            "library_save" => {
                if body.get("confirm").and_then(Value::as_bool) != Some(true) {
                    return Err(ae(
                        400,
                        "agent_library_consent",
                        "Confirm changes to the Agent system prompt and skills.",
                    ));
                }
                let out = local::save_agent_library(&this.root(), body)
                    .map_err(|e| ae(409, "agent_library", e.message))?;
                ok(out)
            }
            "skills" => {
                let folder = query_get(query, "folder").unwrap_or("");
                let saved = local::agent_library(&this.root())
                    .get("skills")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let listed = if this.engine.connection().is_some() {
                    this.engine_skills(&this.engine.home()).await?
                } else {
                    Vec::new()
                };
                let skills: Vec<Value> = listed
                    .iter()
                    .map(|k| {
                        let own = saved.iter().any(|x| s(x, "id") == s(k, "id"));
                        json!({"id": s(k,"id"), "name": s(k,"name"),
                               "description": s(k,"description"),
                               "auto": k.get("autoinvoke").and_then(Value::as_bool) != Some(false)
                                   && !s(k,"description").is_empty(),
                               "source": if own { "polygate" } else { "builtin" }})
                    })
                    .collect();
                let templates = if !folder.is_empty()
                    && Path::new(folder).is_dir()
                    && local::inspect_trust(&this.root(), Path::new(folder))
                        .get("trusted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                {
                    local::project_preferences(Path::new(folder))
                        .get("templates")
                        .cloned()
                        .unwrap_or(json!([]))
                } else {
                    json!([])
                };
                ok(json!({"running": this.engine.connection().is_some(),
                          "skills": skills, "templates": templates}))
            }
            "models" => {
                let modes: Value = agent_rs::routes::ENGINE_MODES
                    .iter()
                    .map(|(m, _, d)| (m.to_string(), json!(d)))
                    .collect::<serde_json::Map<_, _>>()
                    .into();
                ok(json!({
                    "models": agent_models(&this.settings(), &this.models.lock().unwrap()),
                    "modes": modes,
                }))
            }
            "models_sync" => {
                let count = this.engine.sync_models()?;
                ok(json!({"ok": true, "models": count}))
            }
            "sessions" => {
                let one = query_get(query, "folder");
                let folders: Vec<PathBuf> = match one {
                    Some(f) => vec![local::check_folder(Some(f))?],
                    None => local::known_folders(&this.root()),
                };
                let mut failed = 0;
                let mut seen = HashSet::new();
                let mut all: Vec<Value> = Vec::new();
                for folder in folders {
                    let route =
                        format!("/api/session?directory={}", enc(&folder.to_string_lossy()));
                    match this.engine_call("GET", &route, None).await {
                        Ok(list) => {
                            if let Some(items) = list.as_array() {
                                for item in items {
                                    if seen.insert(s(item, "id"))
                                        && item.get("parentID").map(Value::is_null).unwrap_or(true)
                                    {
                                        all.push(this.summary(item));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            if one.is_some() {
                                return Err(e);
                            }
                            failed += 1;
                        }
                    }
                }
                all.sort_by_key(|x| {
                    std::cmp::Reverse(x.get("created").and_then(Value::as_i64).unwrap_or(0))
                });
                let mut out = json!({"sessions": all});
                if failed > 0 {
                    out["failed"] = json!(failed);
                }
                ok(out)
            }
            "session_create" => ok(this.create_session(body).await?),
            "session_get" => {
                let sid = query_get(query, "id").unwrap_or("");
                let (sid, _folder) = this.known(sid).await?;
                let info = this
                    .engine_call("GET", &format!("/api/session/{}", enc(&sid)), None)
                    .await?;
                let messages = this.history(&sid).await?;
                let inbox = this
                    .engine_call("GET", &format!("/api/session/{}/inbox", enc(&sid)), None)
                    .await
                    .unwrap_or(json!([]));
                let active = this
                    .engine_call("GET", "/api/session/active", None)
                    .await
                    .unwrap_or(json!({}));
                let (_, mode, _, pending, paused) = this.session_snapshot(&sid).unwrap_or_default();
                let mut session = this.summary(&info);
                if !mode.is_empty() {
                    session["mode"] = json!(mode);
                }
                ok(json!({
                    "session": session,
                    "messages": messages,
                    "inbox": inbox.as_array().map(|a| a.iter()
                        .filter(|x| s(x,"type")=="user").cloned().collect::<Vec<_>>())
                        .unwrap_or_default(),
                    "pending": pending,
                    "recording": [],
                    "paused": paused.unwrap_or_default(),
                    "busy": active.get(&sid).and_then(Value::as_bool).unwrap_or(false),
                    "usage": {"requests":0,"errors":0,"input":0,"output":0,"last":0,"routes":[]},
                    "reconnect": {"epoch": this.journals.epoch(),
                                  "before": this.journals.current_seq(&sid),
                                  "after": this.journals.current_seq(&sid),
                                  "stream": 0, "connected": this.engine.connection().is_some(),
                                  "interrupted": false},
                }))
            }
            "session_delete" => {
                let (sid, _) = this.known(&s(body, "id")).await?;
                if this
                    .terminals
                    .state(&sid)
                    .and_then(|t| t.get("running").and_then(Value::as_bool))
                    .unwrap_or(false)
                {
                    return Err(ae(
                        409,
                        "agent_terminal_busy",
                        "Stop the terminal before deleting this session.",
                    ));
                }
                let busy = {
                    let inner = this.inner.lock().unwrap();
                    inner
                        .sessions
                        .get(&sid)
                        .map(|st| st.busy || st.sending || st.undoing)
                        .unwrap_or(false)
                };
                if busy {
                    return Err(ae(
                        409,
                        "agent_busy",
                        "Stop the agent and finish recording before deleting this session.",
                    ));
                }
                this.engine_call("DELETE", &format!("/api/session/{}", enc(&sid)), None)
                    .await?;
                this.inner.lock().unwrap().sessions.remove(&sid);
                local::set_agent_pause(&this.root(), &sid, None);
                let _ = std::fs::remove_file(this.turns_file(&sid));
                this.publish(
                    &sid,
                    json!({"type":"agent.deleted","data":{"sessionID":sid}}),
                );
                ok(json!({"ok": true}))
            }
            "session_forms" => {
                let (sid, _) = this.known(query_get(query, "id").unwrap_or("")).await?;
                let forms = this
                    .engine_call("GET", &format!("/api/session/{}/form", enc(&sid)), None)
                    .await?;
                ok(json!({"forms": forms}))
            }
            "session_form" => {
                let (sid, folder) = this.known(&s(body, "id")).await?;
                let form = s(body, "form");
                if !form.starts_with("frm_")
                    || !form[4..]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    || form.len() <= 4
                {
                    return Err(ae(400, "agent_form", "Choose a pending question."));
                }
                if body.get("cancel").and_then(Value::as_bool) == Some(true) {
                    this.engine_call(
                        "DELETE",
                        &format!("/api/session/{}/form/{}", enc(&sid), enc(&form)),
                        None,
                    )
                    .await?;
                } else {
                    local::require_trust(&this.root(), &folder)?;
                    let answer = body
                        .get("answer")
                        .filter(|a| a.is_object())
                        .ok_or_else(|| ae(400, "agent_form", "Answer the question fields."))?;
                    this.engine_call(
                        "POST",
                        &format!("/api/session/{}/form/{}/reply", enc(&sid), enc(&form)),
                        Some(&json!({"answer": answer})),
                    )
                    .await?;
                }
                ok(json!({"ok": true}))
            }
            "inbox_cancel" | "inbox_steer" => {
                let (sid, folder) = this.known(&s(body, "id")).await?;
                let inbox = s(body, "inbox");
                if inbox.is_empty()
                    || inbox.len() > 128
                    || !inbox
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                {
                    return Err(ae(400, "agent_inbox", "Name the queued message."));
                }
                let route = format!("/api/session/{}/inbox/{}", enc(&sid), enc(&inbox));
                if op == "inbox_cancel" {
                    this.engine_call("DELETE", &route, None).await?;
                } else {
                    local::require_trust(&this.root(), &folder)?;
                    this.engine_call("PATCH", &route, Some(&json!({"delivery":"steer"})))
                        .await?;
                }
                ok(json!({"ok": true}))
            }
            "session_children" => {
                let (sid, folder) = this.known(query_get(query, "id").unwrap_or("")).await?;
                local::require_trust(&this.root(), &folder)?;
                let active = this
                    .engine_call("GET", "/api/session/active", None)
                    .await
                    .unwrap_or(json!({}));
                if let Some(child) = query_get(query, "child") {
                    let info = this
                        .engine_call("GET", &format!("/api/session/{}", enc(child)), None)
                        .await?;
                    if s(&info, "parentID") != sid
                        || !local::same_folder(
                            Path::new(
                                info.pointer("/location/directory")
                                    .and_then(Value::as_str)
                                    .unwrap_or(""),
                            ),
                            &folder,
                        )
                    {
                        return Err(ae(
                            403,
                            "agent_child",
                            "That is not a child of this session in the same working folder.",
                        ));
                    }
                    let mut session = this.summary(&info);
                    session["parentID"] = json!(sid);
                    let pending = this
                        .session_snapshot(child)
                        .map(|x| x.3)
                        .unwrap_or_default();
                    return ok(json!({
                        "session": session,
                        "messages": this.history(child).await?,
                        "pending": pending,
                        "busy": active.get(child).and_then(Value::as_bool).unwrap_or(false),
                    }));
                }
                let (_, page) = this
                    .engine_call_env(
                        "GET",
                        &format!(
                            "/api/session?parentID={}&directory={}&limit=100",
                            enc(&sid),
                            enc(&folder.to_string_lossy())
                        ),
                        None,
                    )
                    .await?;
                let list = page
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let children: Vec<Value> = list
                    .iter()
                    .filter(|c| s(c, "parentID") == sid)
                    .map(|c| {
                        let mut out = this.summary(c);
                        out["parentID"] = json!(sid);
                        out["busy"] = json!(active
                            .get(s(c, "id"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false));
                        out["pending"] = json!(this
                            .session_snapshot(&s(c, "id"))
                            .map(|x| x.3.len())
                            .unwrap_or(0));
                        out
                    })
                    .collect();
                ok(json!({"children": children,
                          "more": page.pointer("/cursor/next").map(|v| !v.is_null()).unwrap_or(false)}))
            }
            "project_get" => {
                let (_, folder) = this.known(query_get(query, "id").unwrap_or("")).await?;
                local::require_trust(&this.root(), &folder)?;
                let mut out = local::project_preferences(&folder);
                out["sources"] = local::project_sources(&folder);
                ok(out)
            }
            "project_source" => {
                let (_, folder) = this.known(&s(body, "id")).await?;
                local::require_trust(&this.root(), &folder)?;
                let out = local::read_project_source(&folder, &s(body, "path"), &s(body, "hash"))
                    .map_err(|e| ae(409, "agent_project_changed", e.message))?;
                ok(out)
            }
            "project_save" => {
                let (sid, folder) = this.known(&s(body, "id")).await?;
                local::require_trust(&this.root(), &folder)?;
                if body.get("confirm").and_then(Value::as_bool) != Some(true) {
                    return Err(ae(
                        400,
                        "agent_project_consent",
                        "Confirm changes to this folder’s Agent instructions and templates.",
                    ));
                }
                let busy = {
                    let inner = this.inner.lock().unwrap();
                    inner
                        .sessions
                        .get(&sid)
                        .map(|st| st.busy || st.sending || st.undoing)
                        .unwrap_or(false)
                } || this.terminals.in_folder(&folder);
                if busy {
                    return Err(ae(
                        409,
                        "agent_busy",
                        "Wait for this folder to be idle before saving project preferences.",
                    ));
                }
                let mut out = local::save_project_preferences(&folder, body)
                    .map_err(|e| ae(409, "agent_project", e.message))?;
                out["sources"] = local::project_sources(&folder);
                ok(out)
            }
            "session_prompt" => this.prompt(body).await.map(|v| (200, v)),
            "session_approve" => this.approve(body).await.map(|v| (200, v)),
            "session_changes" => {
                let (sid, _) = this.known(query_get(query, "id").unwrap_or("")).await?;
                this.record_turn(&sid);
                let turns: Vec<Value> = this
                    .load_turns(&sid)
                    .into_iter()
                    .map(|mut t| {
                        if let Some(files) = t.get_mut("files").and_then(Value::as_array_mut) {
                            for f in files {
                                if let Some(obj) = f.as_object_mut() {
                                    obj.remove("before");
                                    obj.remove("afterHash");
                                }
                            }
                        }
                        t
                    })
                    .collect();
                ok(json!({"turns": turns}))
            }
            "recording_resolve" => Err(ae(
                409,
                "agent_recording_pending",
                "That unidentified completion is no longer pending.",
            )),
            "session_undo" => {
                let (sid, _) = this.known(&s(body, "id")).await?;
                match this.undo_turn(&sid, &s(body, "message")).await {
                    Ok(v) => ok(v),
                    Err(e) => {
                        // conflicts ride in the message after \u{1}
                        if let Some((msg, conflicts)) = e.message.split_once('\u{1}') {
                            let conflicts: Value =
                                serde_json::from_str(conflicts).unwrap_or(json!([]));
                            return Ok((
                                409,
                                json!({"error": {"type": e.code, "message": msg},
                                       "conflicts": conflicts}),
                            ));
                        }
                        Err(e)
                    }
                }
            }
            "session_model" => {
                let (sid, folder) = this.known(&s(body, "id")).await?;
                let model = s(body, "model");
                let entry = agent_models(&this.settings(), &this.models.lock().unwrap())
                    .into_iter()
                    .find(|m| s(m, "id") == model);
                let Some(entry) = entry else {
                    return Err(ae(400, "agent_model",
                        "The agent cannot use that model: it is unknown, cannot call tools, or its provider is switched off."));
                };
                if let Some(reason) = entry
                    .get("reason")
                    .and_then(Value::as_str)
                    .filter(|r| !r.is_empty())
                {
                    return Err(ae(400, "agent_model", reason.to_string()));
                }
                let effort = this.check_effort(&model, body.get("effort"))?;
                this.require_engine_model(&folder, &model).await?;
                let mut model_obj = json!({"providerID": "polygate", "id": model});
                if !effort.is_empty() {
                    model_obj["variant"] = json!(effort);
                }
                this.engine_call(
                    "POST",
                    &format!("/api/session/{}/model", enc(&sid)),
                    Some(&json!({"model": model_obj})),
                )
                .await?;
                this.session_mut(&sid, &folder, |st| {
                    st.paused = None;
                    st.retries = 0;
                });
                local::set_agent_pause(&this.root(), &sid, None);
                ok(json!({"ok": true}))
            }
            "session_rename" => {
                let (sid, _) = this.known(&s(body, "id")).await?;
                let title: String = s(body, "title").trim().chars().take(120).collect();
                if title.is_empty() {
                    return Err(ae(400, "agent_title", "Give the session a name."));
                }
                this.engine_call(
                    "PATCH",
                    &format!("/api/session/{}", enc(&sid)),
                    Some(&json!({"title": title})),
                )
                .await?;
                ok(json!({"ok": true, "title": title}))
            }
            "session_cancel" => {
                let (sid, _) = this.known(&s(body, "id")).await?;
                this.engine_call(
                    "POST",
                    &format!("/api/session/{}/interrupt", enc(&sid)),
                    None,
                )
                .await?;
                ok(json!({"ok": true}))
            }
            "session_mode" => {
                let mode = check_mode(body.get("mode").and_then(Value::as_str))
                    .map_err(|(status, msg, code)| ae(status, code, msg))?;
                let (sid, folder) = this.known(&s(body, "id")).await?;
                local::require_trust(&this.root(), &folder)?;
                let busy = {
                    let inner = this.inner.lock().unwrap();
                    inner
                        .sessions
                        .get(&sid)
                        .map(|st| st.busy || st.sending || st.undoing || !st.pending.is_empty())
                        .unwrap_or(false)
                };
                if busy {
                    return Err(ae(
                        409,
                        "agent_busy",
                        "Stop the turn and resolve pending approvals before changing mode.",
                    ));
                }
                if mode == "full" && body.get("confirmFull").and_then(Value::as_bool) != Some(true)
                {
                    return Err(ae(400, "agent_full_consent", FULL_CONSENT));
                }
                let agent_id = agent_rs::routes::ENGINE_MODES
                    .iter()
                    .find(|(m, _, _)| *m == mode)
                    .map(|(_, a, _)| *a)
                    .unwrap_or("polygate-ask");
                this.engine_call(
                    "POST",
                    &format!("/api/session/{}/agent", enc(&sid)),
                    Some(&json!({"agent": agent_id})),
                )
                .await?;
                this.session_mut(&sid, &folder, |st| {
                    st.full_url = if mode == "full" {
                        this.engine.connection().map(|(u, _)| u)
                    } else {
                        None
                    };
                    st.allowed.clear();
                    st.mode = mode.to_string();
                });
                this.publish(
                    &sid,
                    json!({"type":"agent.mode","data":{"sessionID":sid,"mode":mode}}),
                );
                ok(json!({"ok": true, "mode": mode}))
            }
            "rules" => {
                let (_, folder) = this.known(query_get(query, "id").unwrap_or("")).await?;
                ok(json!({"rules": local::project_rules(&folder),
                          "inspections": local::inspection_commands()}))
            }
            "rules_remove" => {
                let (_, folder) = this.known(&s(body, "id")).await?;
                local::remove_project_rule(&folder, &s(body, "rule"))?;
                ok(json!({"ok": true}))
            }
            "session_git" => {
                let (_, folder) = this.known(&s(body, "id")).await?;
                local::require_trust(&this.root(), &folder)?;
                if body.get("confirm").and_then(Value::as_bool) != Some(true) {
                    return Err(ae(400, "agent_git_consent",
                        "Confirm Git inspection first: repository clean filters may run with your account access."));
                }
                let file = body.get("file").and_then(Value::as_str);
                let out = local::inspect_git(&folder, file)
                    .await
                    .map_err(|e| ae(409, "agent_git_inspection", e.message))?;
                ok(out)
            }
            "terminal_state" => {
                let (sid, _) = this.known(query_get(query, "id").unwrap_or("")).await?;
                ok(json!({"terminal": this.terminals.state(&sid)}))
            }
            "terminal_stop" => {
                let (sid, _) = this.known(&s(body, "id")).await?;
                ok(json!({"terminal": this.terminals.stop(&sid)}))
            }
            "terminal_clear" => {
                let (sid, _) = this.known(&s(body, "id")).await?;
                this.terminals.clear(&sid);
                ok(json!({"terminal": Value::Null}))
            }
            "terminal_run" => {
                let (sid, folder) = this.known(&s(body, "id")).await?;
                local::require_trust(&this.root(), &folder)?;
                if body.get("confirm").and_then(Value::as_bool) != Some(true) {
                    return Err(ae(400, "agent_terminal_consent",
                        "Confirm this terminal command first. It runs with your account access, outside the Agent permission mode."));
                }
                let busy = {
                    let inner = this.inner.lock().unwrap();
                    inner.sessions.values().any(|st| {
                        local::folders_overlap(&st.folder, &folder)
                            && (st.busy || st.sending || st.undoing)
                    })
                };
                if busy {
                    return Err(ae(409, "agent_busy",
                        "Wait for agents in this folder to finish or stop them before running a terminal command."));
                }
                let out = this
                    .terminals
                    .start(&sid, &folder, &s(body, "command"))
                    .map_err(|e| ae(409, "agent_terminal", e.message))?;
                ok(json!({"terminal": out}))
            }
            "mcp_catalog" | "mcp_save_selection" => Err(ae(
                501,
                "agent_unsupported",
                "MCP catalog is served by the gateway integration layer.",
            )),
            _ => Err(ae(404, "not_found", "Admin endpoint not found")),
        }
    }

    async fn events(
        &self,
        session_id: &str,
        last_event_id: Option<&str>,
    ) -> Result<futures::stream::BoxStream<'static, String>, AgentError> {
        let this = self.self_arc();
        let (sid, _folder) = this.known(session_id).await?;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mut frames: Vec<String> = Vec::new();
        match this.journals.replay(&sid, last_event_id) {
            Some(replay) => frames.extend(replay),
            None => frames.push(this.journals.replay_reset_frame(&sid)),
        }
        let (_, _, busy, pending, paused) = this.session_snapshot(&sid).unwrap_or_default();
        frames.push(EventJournals::state_frame(
            &sid,
            &json!(pending),
            paused.as_deref().unwrap_or(""),
            busy,
        ));
        for frame in frames {
            let _ = tx.send(frame);
        }
        this.inner
            .lock()
            .unwrap()
            .listeners
            .entry(sid)
            .or_default()
            .push(tx);
        Ok(futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame, rx))
        })
        .boxed())
    }
}

impl SidecarAgentService {
    /// Trait methods only get `&self`; watcher tasks need an `Arc`.
    /// Integration calls `register_self` right after construction.
    fn self_arc(&self) -> Arc<Self> {
        self.self_weak
            .get()
            .and_then(|w| w.upgrade())
            .expect("SidecarAgentService::register_self not called")
    }
    pub fn register_self(self: &Arc<Self>) {
        let _ = self.self_weak.set(Arc::downgrade(self));
    }

    async fn prompt(self: &Arc<Self>, b: &Value) -> AResult<Value> {
        let (sid, folder) = self.known(&s(b, "id")).await?;
        if self.terminals.in_folder(&folder) {
            return Err(ae(
                409,
                "agent_terminal_busy",
                "Stop the terminal command in this folder or wait for it to finish before sending an agent message.",
            ));
        }
        let text = s(b, "text");
        if text.len() > 1024 * 1024 {
            return Err(ae(413, "request_too_large", "Message text exceeds 1 MiB."));
        }
        let files =
            local::validate_attachments(b).map_err(|e| ae(400, "agent_attachment", e.message))?;
        let delivery = if s(b, "delivery") == "queue" {
            "queue"
        } else {
            "steer"
        };
        let picked: Vec<String> = match b.get("skills") {
            None => Vec::new(),
            Some(v) => {
                let arr = v
                    .as_array()
                    .ok_or_else(|| ae(400, "agent_skill", "Attach up to 10 different skills."))?;
                let ids: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                if ids.len() != arr.len()
                    || ids.len() > 10
                    || ids.iter().collect::<HashSet<_>>().len() != ids.len()
                {
                    return Err(ae(400, "agent_skill", "Attach up to 10 different skills."));
                }
                ids
            }
        };
        if text.trim().is_empty() && files.is_empty() && picked.is_empty() {
            return Err(ae(
                400,
                "agent_prompt",
                "Write a message or attach a file first.",
            ));
        }
        local::require_trust(&self.root(), &folder)?;
        let busy = {
            let mut inner = self.inner.lock().unwrap();
            let st = inner.sessions.entry(sid.clone()).or_default();
            if st.undoing || st.sending {
                return Err(ae(
                    409,
                    "agent_busy",
                    "Wait for the current action to finish before sending another message.",
                ));
            }
            st.sending = true;
            st.busy
        };
        let result = self
            .prompt_inner(&sid, &folder, &text, delivery, files, picked, busy)
            .await;
        self.session_mut(&sid, &folder, |st| st.sending = false);
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn prompt_inner(
        self: &Arc<Self>,
        sid: &str,
        folder: &Path,
        text: &str,
        delivery: &str,
        files: Vec<Value>,
        picked: Vec<String>,
        busy: bool,
    ) -> AResult<Value> {
        self.record_turn(sid);
        // Restore the session's model pin into the engine catalog.
        if let Ok(info) = self
            .engine_call("GET", &format!("/api/session/{}", enc(sid)), None)
            .await
        {
            let pinned = info
                .pointer("/model/id")
                .or_else(|| info.pointer("/model/modelID"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !pinned.is_empty() {
                self.require_engine_model(folder, &pinned).await?;
            }
        }
        // Shared MCP must be connected before work that may call it.
        if self
            .settings()
            .pointer("/mcp/agentTools")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false)
        {
            let mut connected = false;
            for _ in 0..300 {
                let servers = self
                    .engine_call(
                        "GET",
                        &format!(
                            "/api/mcp?location[directory]={}",
                            enc(&folder.to_string_lossy())
                        ),
                        None,
                    )
                    .await?;
                let state = servers
                    .as_array()
                    .and_then(|a| a.iter().find(|x| s(x, "name") == "polygate_shared"))
                    .and_then(|x| x.pointer("/status/status").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string();
                if state == "connected" {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    connected = true;
                    break;
                }
                if !state.is_empty() && state != "pending" {
                    return Err(ae(409, "agent_mcp_unavailable",
                        "Shared MCP tools could not connect. Check the MCP hub and Agent settings, then try again."));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !connected {
                return Err(ae(
                    409,
                    "agent_mcp_unavailable",
                    "Shared MCP tools are still connecting. Check the MCP hub and try again.",
                ));
            }
        }
        let skills: Vec<Value> = if picked.is_empty() {
            Vec::new()
        } else {
            let offered = self.engine_skills(folder).await?;
            let mut out = Vec::new();
            for id in &picked {
                let Some(k) = offered.iter().find(|k| s(k, "id") == *id) else {
                    return Err(ae(
                        409,
                        "agent_skill",
                        format!("The skill {id} is not available. Refresh the skill list."),
                    ));
                };
                out.push(json!({"id": s(k,"id"), "name": s(k,"name")}));
            }
            out
        };
        // Instruction entries: global library + project preferences.
        let entries = [
            (
                "polygate-global",
                local::library_instructions(&self.root()),
                "Polygate Agent system prompt",
            ),
            (
                "polygate-project",
                local::project_preferences(folder)
                    .get("instructions")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                "Polygate project preferences",
            ),
        ];
        for (key, value, source) in entries {
            let route = format!(
                "/api/experimental/session/{}/instructions/entries/{key}",
                enc(sid)
            );
            if value.trim().is_empty() {
                self.engine_call("DELETE", &route, None).await?;
            } else {
                self.engine_call(
                    "PUT",
                    &route,
                    Some(&json!({"value": {"text": value, "source": source}})),
                )
                .await?;
            }
        }
        local::require_trust(&self.root(), folder)?;
        let limited = if !busy && self.backups_on() {
            let backup = capture_backup(folder);
            let limited = backup.limited;
            self.session_mut(sid, folder, |st| {
                st.backup = Some(backup);
                st.no_backup = None;
                st.step_files.clear();
            });
            limited
        } else {
            self.session_mut(sid, folder, |st| {
                st.no_backup = Some(if busy { "busy".into() } else { "off".into() });
                if !busy {
                    st.step_files.clear();
                }
            });
            false
        };
        self.session_mut(sid, folder, |st| {
            st.retries = 0;
            st.paused = None;
        });
        local::set_agent_pause(&self.root(), sid, None);
        let mut body = json!({"text": text, "delivery": delivery});
        if !files.is_empty() {
            body["files"] = json!(files);
        }
        if !skills.is_empty() {
            body["skills"] = json!(skills);
        }
        let message = self
            .engine_call(
                "POST",
                &format!("/api/session/{}/prompt", enc(sid)),
                Some(&body),
            )
            .await?;
        let mut out = json!({"ok": true, "message": message});
        if limited {
            out["limited"] = json!(true);
        }
        Ok(out)
    }

    async fn approve(self: &Arc<Self>, b: &Value) -> AResult<Value> {
        let (sid, folder) = self.known(&s(b, "id")).await?;
        let decision = s(b, "decision");
        if !matches!(decision.as_str(), "once" | "session" | "project" | "deny") {
            return Err(ae(
                400,
                "agent_decision",
                "Answer once, session, project or deny.",
            ));
        }
        let pending = {
            let inner = self.inner.lock().unwrap();
            inner
                .sessions
                .get(&sid)
                .and_then(|st| st.pending.get(&s(b, "request")).cloned())
        };
        let Some(p) = pending else {
            return Err(ae(
                404,
                "agent_request_gone",
                "That request is no longer waiting for an answer.",
            ));
        };
        let action = s(&p, "action");
        let resources: Vec<String> = p
            .get("resources")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if action.starts_with("polygate_shared_")
            && matches!(decision.as_str(), "session" | "project")
        {
            return Err(ae(400, "agent_decision",
                "MCP tool calls can be allowed once or denied. Use Full access explicitly if you want automatic calls."));
        }
        if decision != "deny" {
            local::require_trust(&self.root(), &folder)?;
        }
        let mode = self
            .session_snapshot(&sid)
            .map(|x| x.1)
            .unwrap_or_else(|| "ask".into());
        if mode == "plan"
            && (matches!(action.as_str(), "shell" | "edit" | "subagent")
                || action.starts_with("polygate_shared_"))
            && decision != "deny"
        {
            return Err(ae(
                409,
                "agent_plan",
                "Leave Plan mode before approving changes, commands or MCP calls.",
            ));
        }
        if decision == "deny" {
            let message = b
                .get("message")
                .and_then(Value::as_str)
                .map(|m| m.chars().take(2000).collect::<String>());
            self.reply(&sid, &s(&p, "id"), "reject", message.as_deref())
                .await?;
            self.session_mut(&sid, &folder, |st| {
                st.pending.remove(&s(&p, "id"));
            });
            return Ok(json!({"ok": true}));
        }
        self.reply(&sid, &s(&p, "id"), "once", None).await?;
        self.session_mut(&sid, &folder, |st| {
            st.pending.remove(&s(&p, "id"));
        });
        if decision == "project" {
            if let Err(e) = local::save_project_rule(&folder, &action, &resources, "allow") {
                return Ok(json!({"ok": true, "ruleSaved": false,
                    "warning": format!("Approved this time, but the project rule could not be saved: {}", e.message)}));
            }
        }
        if decision == "session" {
            let key = format!("{action}\n{}", resources.join("\n"));
            let siblings: Vec<Value> = {
                let mut inner = self.inner.lock().unwrap();
                let mut out = Vec::new();
                if let Some(st) = inner.sessions.get_mut(&sid) {
                    st.allowed.insert(key.clone());
                    let ids: Vec<String> = st
                        .pending
                        .values()
                        .filter(|other| {
                            format!(
                                "{}\n{}",
                                s(other, "action"),
                                other
                                    .get("resources")
                                    .and_then(Value::as_array)
                                    .map(|a| a
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .collect::<Vec<_>>()
                                        .join("\n"))
                                    .unwrap_or_default()
                            ) == key
                        })
                        .map(|other| s(other, "id"))
                        .collect();
                    for id in ids {
                        if let Some(other) = st.pending.remove(&id) {
                            out.push(other);
                        }
                    }
                }
                out
            };
            for other in siblings {
                if self
                    .reply(&sid, &s(&other, "id"), "once", None)
                    .await
                    .is_ok()
                {
                    self.publish(
                        &sid,
                        json!({"type":"agent.approval.auto","data":{"sessionID":sid,
                            "requestID":s(&other,"id"),"action":action,"resources":resources}}),
                    );
                }
            }
        }
        Ok(json!({"ok": true}))
    }
}
