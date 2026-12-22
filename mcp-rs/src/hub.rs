//! The hub: live downstream connections, tool registry dispatch, per-key
//! scoping and agent consent (original `live`/`connect`/`ready`/`syncMcp`/
//! `hubTools`/`callTool`/`agentMcpCatalog`/`saveAgentMcpSelection`).

use crate::builtin::{as_result, builtin_defs, tool_error, BuiltinProvider};
use crate::channel::{channel_for, ChannelEvent, HttpTransport, McpClient, RequestError, RpcError};
use crate::naming::{hub_map, hub_name};
use crate::types::{
    AgentMcpSelection, Directory, ManageError, McpServer, McpSettings, McpTool, TransportKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// An authenticated client key, admitted once and revalidated per call.
/// `fingerprint` is SHA-256 of the key value (original `keyFingerprint`).
#[derive(Debug, Clone)]
pub struct Principal {
    pub key_id: String,
    pub key_name: String,
    pub agent: bool,
    pub fingerprint: String,
}
impl Principal {
    pub fn new(key_id: &str, key_name: &str, agent: bool, key_value: &str) -> Self {
        Self {
            key_id: key_id.into(),
            key_name: key_name.into(),
            agent,
            fingerprint: format!("{:x}", Sha256::digest(key_value.as_bytes())),
        }
    }
}

/// Coordinator-implemented auth (original `authenticate` + `checkAccess`
/// minus the hub-enabled check, which the hub does itself). Revalidation
/// must not do quota accounting or notifications.
pub trait AccessControl: Send + Sync {
    /// Authenticate request headers; Err = (status, message) for HTTP layer.
    fn authenticate(&self, headers: &[(String, String)]) -> Result<Principal, (u16, String)>;
    /// Revalidate an admitted principal before every dispatch.
    fn check_access(&self, principal: &Principal) -> Result<(), RpcError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LiveState {
    #[default]
    Off,
    Connecting,
    Ready,
    Error,
}
impl LiveState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Connecting => "connecting",
            Self::Ready => "ready",
            Self::Error => "error",
        }
    }
}

#[derive(Default)]
pub struct Live {
    pub state: LiveState,
    pub error: String,
    pub tools: Vec<McpTool>,
    pub client: Option<Arc<McpClient>>,
    pub signature: String,
    pub server_info: Option<Value>,
    pub protocol: Option<String>,
    pub connected_at: Option<i64>,
    pub retry_at: i64,
    pub calls: u64,
    pub failures: u64,
    pub total_ms: u64,
    pub last_call_at: Option<i64>,
    generation: u64,
}
pub type LogFn = Arc<dyn Fn(&str, String) + Send + Sync>;

pub type ChannelFactory = Arc<
    dyn Fn(
            &McpServer,
            String,
            tokio::sync::mpsc::UnboundedSender<ChannelEvent>,
        ) -> Arc<dyn crate::channel::Channel>
        + Send
        + Sync,
>;

pub struct HubDeps {
    pub directory: Arc<dyn Directory>,
    pub access: Arc<dyn AccessControl>,
    pub builtins: Arc<dyn BuiltinProvider>,
    pub http: Arc<dyn HttpTransport>,
    pub version: String,
    /// (level, message) log sink; arguments are never logged, only names.
    pub log: LogFn,
    /// Test seam: override downstream channel creation (mock servers).
    /// Production leaves this None (real stdio/HTTP/SSE channels).
    pub channel_factory: Option<ChannelFactory>,
}

pub struct Hub {
    deps: HubDeps,
    config: RwLock<McpSettings>,
    live: Mutex<HashMap<String, Live>>,
}

fn allowed(principal: Option<&Principal>, keys: Option<&[String]>) -> bool {
    match (principal, keys) {
        (None, _) => true,
        (_, None) => true,
        (_, Some([])) => true,
        (Some(p), Some(keys)) => keys.iter().any(|k| k == &p.key_id),
    }
}

impl Hub {
    pub fn new(deps: HubDeps, config: McpSettings) -> Arc<Self> {
        Arc::new(Self {
            deps,
            config: RwLock::new(config),
            live: Mutex::new(HashMap::new()),
        })
    }
    pub fn config(&self) -> McpSettings {
        self.config.read().unwrap().clone()
    }
    pub fn deps(&self) -> &HubDeps {
        &self.deps
    }
    fn log(&self, level: &str, message: String) {
        (self.deps.log)(level, message);
    }
    fn signature(&self, server: &McpServer) -> String {
        server.signature(&self.deps.directory.route_of(server))
    }

    fn check_access(&self, principal: &Principal) -> Result<(), RpcError> {
        self.deps.access.check_access(principal)?;
        if !self.config.read().unwrap().enabled {
            return Err(RpcError::new(-32602, "The MCP hub is switched off"));
        }
        Ok(())
    }

    // ------------------------------------------------------------ lifecycle

    /// Bring live connections in line with new settings (original `syncMcp`).
    pub fn sync(self: &Arc<Self>, config: McpSettings) {
        *self.config.write().unwrap() = config.clone();
        let ids: Vec<String> = config.servers.iter().map(|s| s.id.clone()).collect();
        {
            let mut live = self.live.lock().unwrap();
            live.retain(|id, l| {
                if ids.contains(id) {
                    true
                } else {
                    if let Some(c) = l.client.take() {
                        c.close();
                    }
                    false
                }
            });
        }
        for server in &config.servers {
            let needs = {
                let mut live = self.live.lock().unwrap();
                if !server.enabled || !config.enabled {
                    let entry = live.entry(server.id.clone()).or_default();
                    if let Some(c) = entry.client.take() {
                        c.close();
                    }
                    entry.state = LiveState::Off;
                    entry.error = String::new();
                    entry.generation += 1;
                    false
                } else {
                    match live.get(&server.id) {
                        None => true,
                        Some(l) => {
                            l.state == LiveState::Off || l.signature != self.signature(server)
                        }
                    }
                }
            };
            if needs {
                let hub = self.clone();
                let server = server.clone();
                tokio::spawn(async move {
                    let _ = hub.connect(&server).await;
                });
            }
        }
    }

    pub fn stop(&self) {
        let mut live = self.live.lock().unwrap();
        for l in live.values_mut() {
            if let Some(c) = l.client.take() {
                c.close();
            }
            l.generation += 1;
        }
        live.clear();
    }

    pub async fn connect(self: &Arc<Self>, server: &McpServer) -> Result<(), String> {
        let sig = self.signature(server);
        let generation = {
            let mut live = self.live.lock().unwrap();
            let entry = live.entry(server.id.clone()).or_default();
            entry.generation += 1;
            if let Some(c) = entry.client.take() {
                c.close();
            }
            entry.state = LiveState::Connecting;
            entry.error = String::new();
            entry.signature = sig.clone();
            entry.generation
        };
        let started = now_ms();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<ChannelEvent>();
        let route = self.deps.directory.route_of(server);
        let log = self.deps.log.clone();
        let channel = match &self.deps.channel_factory {
            Some(factory) => factory(server, route, tx),
            None => channel_for(
                server,
                route,
                self.deps.http.clone(),
                tx,
                Arc::new(move |line| log("info", line)),
            ),
        };
        let hub = self.clone();
        let server_id = server.id.clone();
        let on_tools_changed: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let hub = hub.clone();
            let server_id = server_id.clone();
            tokio::spawn(async move {
                hub.refresh_tools(&server_id).await;
            });
        });
        let hub = self.clone();
        let server_for_close = server.clone();
        let on_closed: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |why| {
            let mut live = hub.live.lock().unwrap();
            if let Some(entry) = live.get_mut(&server_for_close.id) {
                if entry.generation == generation && entry.state == LiveState::Ready {
                    entry.client = None;
                    entry.state = LiveState::Error;
                    entry.error = why.clone();
                    entry.retry_at = now_ms() + 15_000;
                    drop(live);
                    hub.log(
                        "warn",
                        format!("{} disconnected: {why}", server_for_close.name),
                    );
                }
            }
        });
        let client = McpClient::new(
            channel,
            rx,
            on_tools_changed,
            on_closed,
            self.deps.version.clone(),
        );
        // npx/uvx may download the server first time: stdio gets longer.
        let wait = if server.transport == TransportKind::Stdio {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(30)
        };
        let result = async {
            client.connect(wait).await?;
            client.list_tools(wait).await
        }
        .await;
        match result {
            Ok(tools) => {
                let info = client.info.lock().unwrap().clone();
                let mut live = self.live.lock().unwrap();
                let Some(entry) = live.get_mut(&server.id) else {
                    client.close();
                    return Ok(());
                };
                if entry.generation != generation {
                    client.close();
                    return Ok(());
                }
                entry.client = Some(client);
                entry.state = LiveState::Ready;
                entry.error = String::new();
                entry.server_info = info.as_ref().and_then(|i| i.get("serverInfo").cloned());
                entry.protocol = info
                    .as_ref()
                    .and_then(|i| i.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                entry.connected_at = Some(now_ms());
                entry.retry_at = 0;
                let count = tools.len();
                entry.tools = tools;
                drop(live);
                self.log(
                    "info",
                    format!(
                        "{} connected: {count} tool(s) in {} ms",
                        server.name,
                        now_ms() - started
                    ),
                );
                Ok(())
            }
            Err(e) => {
                client.close();
                let message = e.to_string();
                let mut live = self.live.lock().unwrap();
                if let Some(entry) = live.get_mut(&server.id) {
                    if entry.generation == generation {
                        entry.state = LiveState::Error;
                        entry.error = message.clone();
                        entry.retry_at = now_ms() + 30_000;
                    }
                }
                drop(live);
                self.log(
                    "warn",
                    format!("{} could not connect: {message}", server.name),
                );
                Err(message)
            }
        }
    }

    async fn refresh_tools(self: &Arc<Self>, id: &str) {
        let cfg = self.config();
        let Some(server) = cfg.servers.iter().find(|s| s.id == id) else {
            return;
        };
        let client = {
            let live = self.live.lock().unwrap();
            live.get(id).and_then(|l| l.client.clone())
        };
        let Some(client) = client else { return };
        if let Ok(tools) = client
            .list_tools(Duration::from_millis(server.timeout_ms()))
            .await
        {
            let count = tools.len();
            if let Some(entry) = self.live.lock().unwrap().get_mut(id) {
                entry.tools = tools;
            }
            self.log(
                "info",
                format!("{} now offers {count} tool(s)", server.name),
            );
        }
    }

    /// Ready to use, connecting first when needed. A just-failed server is
    /// not retried for 30 s (original `ready`).
    async fn ready(
        self: &Arc<Self>,
        server: &McpServer,
        wait: Duration,
    ) -> Result<Arc<McpClient>, String> {
        let cfg = self.config();
        if !server.enabled || !cfg.enabled {
            return Err(format!("{} is switched off", server.name));
        }
        {
            let live = self.live.lock().unwrap();
            if let Some(l) = live.get(&server.id) {
                if l.state == LiveState::Ready && l.signature == self.signature(server) {
                    if let Some(c) = &l.client {
                        if !c.is_closed() {
                            return Ok(c.clone());
                        }
                    }
                }
                if l.state == LiveState::Error && l.retry_at > now_ms() {
                    return Err(if l.error.is_empty() {
                        format!("{} is not connected", server.name)
                    } else {
                        l.error.clone()
                    });
                }
            }
        }
        tokio::time::timeout(wait, self.connect(server))
            .await
            .map_err(|_| format!("{} is still connecting", server.name))??;
        let cfg = self.config();
        let current = cfg.servers.iter().find(|s| s.id == server.id);
        let live = self.live.lock().unwrap();
        let entry = live.get(&server.id);
        match (current, entry) {
            (Some(s), Some(l))
                if s.enabled
                    && cfg.enabled
                    && l.state == LiveState::Ready
                    && l.signature == self.signature(s) =>
            {
                l.client
                    .clone()
                    .filter(|c| !c.is_closed())
                    .ok_or_else(|| "The MCP connection changed before dispatch".to_string())
            }
            _ => Err("The MCP connection changed before dispatch".into()),
        }
    }

    pub async fn reconnect(self: &Arc<Self>, id: &str) -> Result<Value, ManageError> {
        let cfg = self.config();
        let server = cfg
            .servers
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| ManageError {
                message: "No such server".into(),
                status: 404,
                code: None,
            })?
            .clone();
        if !server.enabled || !cfg.enabled {
            return Err(ManageError {
                message: "Switch the server and MCP hub on first".into(),
                status: 400,
                code: None,
            });
        }
        if let Some(l) = self.live.lock().unwrap().get_mut(id) {
            l.retry_at = 0;
        }
        let _ = self.connect(&server).await;
        Ok(self.server_status(&server))
    }

    /// Ephemeral connect + list (original `testServer`); never saved.
    pub async fn test_server(&self, server: &McpServer) -> Value {
        let started = now_ms();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<ChannelEvent>();
        let route = self.deps.directory.route_of(server);
        let channel = match &self.deps.channel_factory {
            Some(factory) => factory(server, route, tx),
            None => channel_for(server, route, self.deps.http.clone(), tx, Arc::new(|_| {})),
        };
        let client = McpClient::new(
            channel,
            rx,
            Arc::new(|| {}),
            Arc::new(|_| {}),
            self.deps.version.clone(),
        );
        let wait = if server.transport == TransportKind::Stdio {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(30)
        };
        let result = async {
            client.connect(wait).await?;
            client.list_tools(wait).await
        }
        .await;
        let out = match result {
            Ok(tools) => {
                let info = client.info.lock().unwrap().clone();
                json!({"ok": true, "ms": now_ms() - started,
                    "serverInfo": info.as_ref().and_then(|i| i.get("serverInfo").cloned()),
                    "protocol": info.as_ref().and_then(|i| i.get("protocolVersion").cloned()),
                    "tools": tools.iter().map(|t| json!({"name": t.name, "description": t.description})).collect::<Vec<_>>()})
            }
            Err(e) => json!({"ok": false, "ms": now_ms() - started, "error": e.to_string()}),
        };
        client.close();
        out
    }

    // ------------------------------------------------------------ agent consent

    fn agent_fingerprint(&self, server: Option<&McpServer>, tool: &McpTool) -> String {
        let sig = server
            .map(|s| self.signature(s))
            .unwrap_or_else(|| "polygate-builtin".into());
        let tool_json = serde_json::to_string(tool).unwrap_or_default();
        format!(
            "{:x}",
            Sha256::digest(format!("[{},{}]", json!(sig), tool_json).as_bytes())
        )
    }
    fn agent_tool_allowed(
        &self,
        cfg: &McpSettings,
        principal: Option<&Principal>,
        server: Option<&McpServer>,
        tool: &McpTool,
    ) -> bool {
        if !principal.map(|p| p.agent).unwrap_or(false) {
            return true;
        }
        cfg.agent_tools.as_deref().unwrap_or(&[]).iter().any(|x| {
            x.server == server.map(|s| s.id.as_str()).unwrap_or("polygate")
                && x.tool == tool.name
                && x.fingerprint == self.agent_fingerprint(server, tool)
        })
    }

    /// Original `agentMcpCatalog`. `agent_key` = the agent key's
    /// (id, enabled) if one exists.
    pub fn agent_catalog(&self, agent_key: Option<(&str, bool)>) -> Value {
        let cfg = self.config();
        let agent_allowed = |keys: Option<&[String]>| match keys {
            None | Some([]) => true,
            Some(keys) => agent_key
                .map(|(id, enabled)| enabled && keys.iter().any(|k| k == id))
                .unwrap_or(false),
        };
        let tools_json = |server: Option<&McpServer>, defs: &[McpTool]| -> Vec<Value> {
            defs.iter()
                .map(|t| {
                    let fingerprint = self.agent_fingerprint(server, t);
                    let selected = cfg
                        .agent_tools
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .find(|x| {
                            x.server == server.map(|s| s.id.as_str()).unwrap_or("polygate")
                                && x.tool == t.name
                        });
                    json!({
                        "name": t.name,
                        "title": t.title.clone().or_else(|| t.annotations.as_ref().and_then(|a| a.get("title")).and_then(Value::as_str).map(str::to_string)),
                        "description": t.description,
                        "fingerprint": fingerprint,
                        "selected": selected.is_some(),
                        "changed": selected.map(|s| s.fingerprint != fingerprint).unwrap_or(false),
                        "disabled": server.and_then(|s| s.disabled_tools.as_ref()).map(|d| d.contains(&t.name)).unwrap_or(false),
                    })
                })
                .collect()
        };
        let live = self.live.lock().unwrap();
        let mut servers = vec![json!({
            "id": "polygate", "name": "Polygate tools",
            "available": cfg.enabled && cfg.builtin && agent_allowed(cfg.builtin_keys.as_deref()),
            "state": if cfg.builtin { "ready" } else { "off" },
            "tools": tools_json(None, &builtin_defs()),
        })];
        for s in &cfg.servers {
            let tools = live.get(&s.id).map(|l| l.tools.clone()).unwrap_or_default();
            servers.push(json!({
                "id": s.id, "name": s.title.clone().unwrap_or_else(|| s.name.clone()),
                "available": cfg.enabled && s.enabled && agent_allowed(s.keys.as_deref()),
                "state": live.get(&s.id).map(|l| l.state.as_str()).unwrap_or("off"),
                "tools": tools_json(Some(s), &tools),
            }));
        }
        json!({"enabled": cfg.enabled, "servers": servers,
            "selected": serde_json::to_value(cfg.agent_tools.clone().unwrap_or_default()).unwrap_or_default()})
    }

    /// Original `saveAgentMcpSelection`; returns the new selection for the
    /// coordinator to persist (this crate does not own settings storage).
    pub fn validate_agent_selection(
        &self,
        input: &Value,
        agent_key: Option<(&str, bool)>,
    ) -> Result<Vec<AgentMcpSelection>, ManageError> {
        let Some(items) = input.as_array() else {
            return Err(ManageError {
                message: "Choose up to 500 MCP tools.".into(),
                status: 400,
                code: None,
            });
        };
        if items.len() > 500 {
            return Err(ManageError {
                message: "Choose up to 500 MCP tools.".into(),
                status: 400,
                code: None,
            });
        }
        let catalog = self.agent_catalog(agent_key);
        let mut selections = Vec::new();
        let mut seen = Vec::new();
        for item in items {
            let server_id = item.get("server").and_then(Value::as_str).unwrap_or("");
            let tool_name = item.get("tool").and_then(Value::as_str).unwrap_or("");
            let server = catalog["servers"]
                .as_array()
                .and_then(|a| a.iter().find(|s| s["id"] == server_id));
            let tool = server.and_then(|s| {
                s["tools"]
                    .as_array()
                    .and_then(|a| a.iter().find(|t| t["name"] == tool_name))
            });
            let ok = server.map(|s| s["available"] == true).unwrap_or(false)
                && tool.is_some()
                && tool.map(|t| t["disabled"] != true).unwrap_or(false)
                && item.get("fingerprint").and_then(Value::as_str)
                    == tool.and_then(|t| t["fingerprint"].as_str());
            if !ok {
                return Err(ManageError {
                    message: "An MCP server or tool changed or is unavailable. Refresh the list and review your choices again.".into(),
                    status: 409,
                    code: Some("agent_mcp_changed"),
                });
            }
            let key = format!("{server_id}\n{tool_name}");
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            selections.push(AgentMcpSelection {
                server: server_id.into(),
                tool: tool_name.into(),
                fingerprint: tool.unwrap()["fingerprint"].as_str().unwrap().into(),
            });
        }
        Ok(selections)
    }

    // ------------------------------------------------------------ status shapes

    pub fn server_status(&self, server: &McpServer) -> Value {
        let cfg = self.config();
        let live = self.live.lock().unwrap();
        let l = live.get(&server.id);
        let mut out = serde_json::to_value(server.masked()).unwrap_or_default();
        out["status"] = json!({
            "state": if !cfg.enabled || !server.enabled { "off" } else { l.map(|l| l.state.as_str()).unwrap_or("connecting") },
            "error": l.and_then(|l| if l.error.is_empty() { None } else { Some(l.error.clone()) }),
            "serverInfo": l.and_then(|l| l.server_info.clone()),
            "protocol": l.and_then(|l| l.protocol.clone()),
            "connectedAt": l.and_then(|l| l.connected_at),
            "calls": l.map(|l| l.calls).unwrap_or(0),
            "failures": l.map(|l| l.failures).unwrap_or(0),
            "avgMs": l.filter(|l| l.calls > 0).map(|l| (l.total_ms as f64 / l.calls as f64).round() as u64).unwrap_or(0),
            "lastCallAt": l.and_then(|l| l.last_call_at),
            "tools": l.map(|l| l.tools.iter().map(|t| json!({
                "name": t.name, "hubName": hub_name(&server.name, &t.name),
                "title": t.title.clone().or_else(|| t.annotations.as_ref().and_then(|a| a.get("title")).and_then(Value::as_str).map(str::to_string)),
                "description": t.description, "inputSchema": t.input_schema,
                "readOnly": t.annotations.as_ref().and_then(|a| a.get("readOnlyHint").cloned()),
                "disabled": server.disabled_tools.as_ref().map(|d| d.contains(&t.name)).unwrap_or(false),
            })).collect::<Vec<_>>()).unwrap_or_default(),
        });
        out
    }

    pub fn mcp_state(&self, can_add_local: bool, desktop: bool) -> Value {
        let cfg = self.config();
        json!({
            "enabled": cfg.enabled, "builtin": cfg.builtin,
            "builtinKeys": cfg.builtin_keys.clone().unwrap_or_default(),
            "canAddLocal": can_add_local,
            "mode": if desktop { "desktop" } else { "server" },
            "builtinTools": builtin_defs().iter().map(|t| json!({
                "name": t.name, "hubName": format!("polygate__{}", t.name), "title": t.title,
                "description": t.description, "inputSchema": t.input_schema,
                "readOnly": t.annotations.as_ref().and_then(|a| a.get("readOnlyHint").cloned()),
            })).collect::<Vec<_>>(),
            "servers": cfg.servers.iter().map(|s| self.server_status(s)).collect::<Vec<_>>(),
        })
    }

    // ------------------------------------------------------------ dispatch

    pub async fn list_tools(
        self: &Arc<Self>,
        principal: &Principal,
        scope: &str,
    ) -> Result<Vec<McpTool>, RpcError> {
        self.check_access(principal)?;
        let cfg = self.config();
        let servers: Vec<McpServer> = cfg
            .servers
            .iter()
            .filter(|s| {
                s.enabled
                    && (scope.is_empty() || s.name == scope)
                    && allowed(Some(principal), s.keys.as_deref())
                    && (!principal.agent
                        || cfg
                            .agent_tools
                            .as_deref()
                            .unwrap_or(&[])
                            .iter()
                            .any(|x| x.server == s.id))
            })
            .cloned()
            .collect();
        // Connect in parallel; failures just omit that server's tools.
        let mut joins = Vec::new();
        for s in &servers {
            let hub = self.clone();
            let s = s.clone();
            joins.push(tokio::spawn(async move {
                let _ = hub.ready(&s, Duration::from_secs(15)).await;
            }));
        }
        for j in joins {
            let _ = j.await;
        }
        self.check_access(principal)?;
        let cfg = self.config();
        let mut out = Vec::new();
        if (scope.is_empty() || scope == "polygate")
            && cfg.builtin
            && allowed(Some(principal), cfg.builtin_keys.as_deref())
        {
            for t in builtin_defs() {
                if self.agent_tool_allowed(&cfg, Some(principal), None, &t) {
                    let mut t = t;
                    if scope.is_empty() {
                        t.name = format!("polygate__{}", t.name);
                    }
                    out.push(t);
                }
            }
        }
        let live = self.live.lock().unwrap();
        let named = if scope.is_empty() {
            Some(hub_map(&cfg.servers, |id| {
                live.get(id).map(|l| l.tools.clone()).unwrap_or_default()
            }))
        } else {
            None
        };
        for s in &cfg.servers {
            if !servers.iter().any(|x| x.id == s.id)
                || !s.enabled
                || (!scope.is_empty() && s.name != scope)
                || !allowed(Some(principal), s.keys.as_deref())
            {
                continue;
            }
            let Some(l) = live.get(&s.id) else { continue };
            if l.state != LiveState::Ready
                || l.client.as_ref().map(|c| c.is_closed()).unwrap_or(true)
                || l.signature != self.signature(s)
            {
                continue;
            }
            for t in &l.tools {
                if s.disabled_tools
                    .as_ref()
                    .map(|d| d.contains(&t.name))
                    .unwrap_or(false)
                    || !self.agent_tool_allowed(&cfg, Some(principal), Some(s), t)
                {
                    continue;
                }
                let mut t = t.clone();
                if scope.is_empty() {
                    t.name = named
                        .as_ref()
                        .and_then(|n| {
                            n.iter()
                                .find(|(_, (sid, tool))| sid == &s.id && tool == &t.name)
                                .map(|(name, _)| name.clone())
                        })
                        .unwrap_or_else(|| hub_name(&s.name, &t.name));
                }
                out.push(t);
            }
        }
        Ok(out)
    }

    /// Original `callTool`. Tool failures are `isError` results; unknown
    /// tools are protocol errors (-32602).
    pub async fn call_tool(
        self: &Arc<Self>,
        name: &str,
        args: &Value,
        principal: Option<&Principal>,
        scope: &str,
        _via: &str,
    ) -> Result<Value, RpcError> {
        // Dashboard calls (principal None) skip key checks, as in original.
        if let Some(p) = principal {
            self.check_access(p)?;
        } else if !self.config().enabled {
            return Err(RpcError::new(-32602, "The MCP hub is switched off"));
        }
        let cfg = self.config();
        let started = now_ms();
        let args = if args.is_object() {
            args.clone()
        } else {
            json!({})
        };
        let builtin_name = if scope == "polygate" {
            Some(name)
        } else if scope.is_empty() {
            name.strip_prefix("polygate__")
        } else {
            None
        };
        if let Some(builtin_name) = builtin_name {
            let def = builtin_defs().into_iter().find(|t| t.name == builtin_name);
            let Some(def) = def.filter(|d| {
                cfg.builtin
                    && allowed(principal, cfg.builtin_keys.as_deref())
                    && self.agent_tool_allowed(&cfg, principal, None, d)
            }) else {
                return Err(RpcError::new(-32602, format!("Unknown tool: {name}")));
            };
            let _ = def;
            return Ok(match self.deps.builtins.call(builtin_name, &args).await {
                Ok(data) => {
                    self.log(
                        "info",
                        format!("polygate/{builtin_name} · {} ms", now_ms() - started),
                    );
                    as_result(data)
                }
                Err(message) => {
                    self.log("warn", format!("polygate/{builtin_name} failed: {message}"));
                    tool_error(&message)
                }
            });
        }
        let (server, tool) = if !scope.is_empty() {
            (
                cfg.servers.iter().find(|s| s.name == scope).cloned(),
                name.to_string(),
            )
        } else {
            let named = {
                let live = self.live.lock().unwrap();
                hub_map(&cfg.servers, |id| {
                    live.get(id).map(|l| l.tools.clone()).unwrap_or_default()
                })
            };
            if let Some((sid, tool)) = named.get(name) {
                (
                    cfg.servers.iter().find(|s| &s.id == sid).cloned(),
                    tool.clone(),
                )
            } else {
                let mut found = (None, name.to_string());
                for s in &cfg.servers {
                    if let Some(rest) = name.strip_prefix(&format!("{}__", s.name)) {
                        found = (Some(s.clone()), rest.to_string());
                    }
                }
                found
            }
        };
        let Some(server) = server.filter(|s| {
            s.enabled
                && allowed(principal, s.keys.as_deref())
                && !s
                    .disabled_tools
                    .as_ref()
                    .map(|d| d.contains(&tool))
                    .unwrap_or(false)
        }) else {
            return Err(RpcError::new(-32602, format!("Unknown tool: {name}")));
        };
        if principal.map(|p| p.agent).unwrap_or(false)
            && !cfg
                .agent_tools
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|x| x.server == server.id && x.tool == tool)
        {
            return Err(RpcError::new(
                -32602,
                format!("This MCP tool is not shared with the agent: {name}"),
            ));
        }
        let timeout = Duration::from_millis(server.timeout_ms());
        let check_server = |hub: &Hub| -> Result<(), RpcError> {
            if let Some(p) = principal {
                hub.check_access(p)?;
            }
            let cfg = hub.config();
            let current = cfg.servers.iter().find(|s| s.id == server.id);
            match current {
                Some(s)
                    if s.enabled
                        && allowed(principal, s.keys.as_deref())
                        && !s
                            .disabled_tools
                            .as_ref()
                            .map(|d| d.contains(&tool))
                            .unwrap_or(false) => {}
                _ => {
                    return Err(RpcError::new(
                        -32602,
                        "This MCP server or tool is no longer available to this caller",
                    ))
                }
            }
            Ok(())
        };
        let mut attempt = 0;
        loop {
            check_server(self)?;
            let client = match self
                .ready(&server, timeout.min(Duration::from_secs(60)))
                .await
            {
                Ok(c) => c,
                Err(message) => {
                    // Access-changed style failures are protocol errors.
                    if message.contains("changed before dispatch")
                        || message.contains("switched off")
                    {
                        return Err(RpcError::new(-32602, message));
                    }
                    return Ok(self.finish_call(
                        &server,
                        &tool,
                        started,
                        false,
                        tool_error(&message),
                        Some(&message),
                    ));
                }
            };
            check_server(self)?;
            // Agent consent is re-checked against the live definition.
            if principal.map(|p| p.agent).unwrap_or(false) {
                let definition = {
                    let live = self.live.lock().unwrap();
                    live.get(&server.id)
                        .and_then(|l| l.tools.iter().find(|t| t.name == tool).cloned())
                };
                let cfg = self.config();
                match definition {
                    Some(d) if self.agent_tool_allowed(&cfg, principal, Some(&server), &d) => {}
                    _ => return Err(RpcError::new(
                        -32602,
                        "This MCP tool is no longer shared with the agent. Review Agent settings.",
                    )),
                }
            }
            match client
                .request(
                    "tools/call",
                    json!({"name": tool, "arguments": args}),
                    timeout,
                )
                .await
            {
                Ok(result) => {
                    return Ok(self.finish_call(&server, &tool, started, true, result, None))
                }
                Err(RequestError::SessionExpired) if attempt == 0 => {
                    attempt += 1;
                    check_server(self)?;
                    let _ = self.connect(&server).await;
                    continue;
                }
                Err(e) => {
                    let message = match &e {
                        RequestError::Rpc(rpc) => {
                            format!("{} answered: {}", server.name, rpc.message)
                        }
                        other => other.to_string(),
                    };
                    return Ok(self.finish_call(
                        &server,
                        &tool,
                        started,
                        false,
                        tool_error(&message),
                        Some(&message),
                    ));
                }
            }
        }
        #[allow(unreachable_code)]
        Err(RpcError::new(-32603, "unreachable"))
    }

    fn finish_call(
        &self,
        server: &McpServer,
        tool: &str,
        started: i64,
        ok: bool,
        result: Value,
        error: Option<&str>,
    ) -> Value {
        let ms = (now_ms() - started).max(0) as u64;
        let is_error = result.get("isError") == Some(&json!(true));
        {
            let mut live = self.live.lock().unwrap();
            if let Some(l) = live.get_mut(&server.id) {
                l.calls += 1;
                l.total_ms += ms;
                l.last_call_at = Some(now_ms());
                if !ok || is_error {
                    l.failures += 1;
                }
            }
        }
        self.log(
            if ok && !is_error { "info" } else { "warn" },
            format!(
                "{}/{tool} · {}{}",
                server.name,
                if ms < 1000 {
                    format!("{ms} ms")
                } else {
                    format!("{:.1} s", ms as f64 / 1000.0)
                },
                match error {
                    Some(e) => format!(" · {e}"),
                    None if is_error => " · the tool reported an error".into(),
                    None => String::new(),
                }
            ),
        );
        result
    }
}
