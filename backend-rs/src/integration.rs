//! Integration of the sibling crates into the gateway:
//! - `mcp-rs`: the `/mcp` hub router plus `/admin/mcp/*` management
//!   (original `mcpAdmin` in admin.ts) and the agent MCP catalog.
//! - `agent-rs`: `/admin/agent/*` behind the admin gate, backed by
//!   the sidecar agent service (ADR-019: pinned OpenCode 2.6.6
//!   bundled/runtime-fetched, supervised by `agent_engine`, driven
//!   by `agent_service`). The MCP catalog/selection routes are real.
//! - `acme-rs`: `/admin/https/*` (status/apply/renew/disable), the
//!   port-80 challenge listener seam and the renewal scheduler seam.
//!   Listener *rebinding* (plain <-> TLS swap) is NOT wired: the deps
//!   `rebind` returns an explicit error, so apply/disable of a live
//!   HTTPS configuration fails and rolls back instead of faking it.
//!
//! Built-in MCP tools execute over real gateway state
//! (`crate::builtins`); downstream MCP HTTP uses
//! [`RoutedMcpTransport`], which resolves the server's route through
//! the backend transport exit plans (proxy/pool/Surfshark carry
//! traffic; WARP/Psiphon/relay/unknown routes fail closed with an
//! explicit error, never a silent direct dial).
//! HTTPS listener rebinding delegates to the acme-rs
//! `ListenerController` the host attaches (see `listener`); a host
//! that never attaches gets an explicit rebind error.

use crate::config::{Config, VERSION};
use crate::gateway::{
    authenticate_key, client_ip_for, json_response, now_ms, read_json, AppState, FailureGate,
    GResult, GatewayError,
};
use crate::settings::{new_uuid, redact_error};
use crate::vault::Vault;
use acme_rs::certs::CertStore;
use acme_rs::config::{HttpsMode, HttpsSettings, ListenerPlan};
use acme_rs::issuer::InstantAcmeIssuer;
use acme_rs::service::HttpsService;
use agent_rs::service::SharedAgentService;
use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Method};
use axum::response::Response;
use axum::Router;
use futures::StreamExt;
use mcp_rs::channel::{HttpRequest, HttpResponse, HttpTransport, RpcError};
use mcp_rs::hub::{AccessControl, Hub, HubDeps, Principal};
use mcp_rs::types::{
    clean_server, known_keys, parse_import, slug, Directory, ManageError, McpServer, McpSettings,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

/// Host lifecycle hook for `POST /admin/shutdown`. The gateway owns
/// the HTTP surface; the host binary owns the process. Contract:
/// - No hook wired: `/admin/shutdown` is an explicit 501 (never a
///   fake success).
/// - Hook wired: the gateway answers `{ok:true}`, then calls the
///   hook ~100 ms later (original `main.ts`). Before the hook runs,
///   [`Integration::set_shutdown_hook`] flushes settings to the vault
///   (when one is attached and writable) and terminates the OpenCode
///   engine tree (bounded, awaited — the original `close()` awaited
///   `stopEngine()` before `process.exit`; without this the bundled
///   opencode.exe survived desktop exit).
/// - The hook must stop the listener and exit/return promptly:
///   server binary = signal the serve loop, which stops the
///   `ListenerController`, the challenge listener and the MCP hub
///   (see [`Integration::graceful_shutdown`], used by `main.rs`'s
///   equivalent sequence); desktop = `AppHandle::exit(0)`.
/// - Hooks must be idempotent: a second call is a no-op.
pub trait HostShutdownHook: Send + Sync {
    fn request_shutdown(&self);
}
impl<F: Fn() + Send + Sync> HostShutdownHook for F {
    fn request_shutdown(&self) {
        self()
    }
}

/// Erased hook as stored by the gateway. Build one from a
/// [`HostShutdownHook`] with [`shutdown_hook_from`], or pass a
/// closure directly (closures implement the trait).
pub type ShutdownHook = Arc<dyn Fn() + Send + Sync>;

pub fn shutdown_hook_from(hook: Arc<dyn HostShutdownHook>) -> ShutdownHook {
    Arc::new(move || hook.request_shutdown())
}

/// A shutdown signal a host can await: `request_shutdown` trips it
/// (idempotent), `wait` resolves once tripped. The server binary
/// selects on it beside Ctrl-C, then runs
/// [`Integration::graceful_shutdown`].
#[derive(Clone, Default)]
pub struct ShutdownSignal {
    inner: Arc<ShutdownSignalInner>,
}
#[derive(Default)]
struct ShutdownSignalInner {
    tripped: AtomicBool,
    notify: tokio::sync::Notify,
}
impl ShutdownSignal {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_tripped(&self) -> bool {
        self.inner.tripped.load(Ordering::SeqCst)
    }
    pub async fn wait(&self) {
        loop {
            if self.is_tripped() {
                return;
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            if self.is_tripped() {
                return;
            }
            notified.await;
        }
    }
}
impl HostShutdownHook for ShutdownSignal {
    fn request_shutdown(&self) {
        if !self.inner.tripped.swap(true, Ordering::SeqCst) {
            self.inner.notify.notify_waiters();
        }
    }
}

// --- settings <-> typed config ----------------------------------------------

/// `mcpConfig()`: absent settings create the enabled default; a present
/// object is read as-is (missing booleans are falsy, as in JS).
pub fn parse_mcp_settings(settings: &Value) -> McpSettings {
    let Some(mcp) = settings.get("mcp").filter(|m| m.is_object()) else {
        return McpSettings::default();
    };
    let servers = mcp
        .get("servers")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|raw| {
                    let mut raw = raw.clone();
                    if let Some(obj) = raw.as_object_mut() {
                        obj.entry("id").or_insert_with(|| json!(""));
                        obj.entry("name").or_insert_with(|| json!(""));
                        obj.entry("enabled").or_insert_with(|| json!(false));
                        obj.entry("transport").or_insert_with(|| json!("http"));
                    }
                    serde_json::from_value::<McpServer>(raw).ok()
                })
                .collect()
        })
        .unwrap_or_default();
    McpSettings {
        enabled: mcp.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        builtin: mcp.get("builtin").and_then(Value::as_bool).unwrap_or(false),
        builtin_keys: mcp
            .get("builtinKeys")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        servers,
        agent_tools: mcp
            .get("agentTools")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
    }
}

/// `httpsConfig()`: `{mode:'off', httpPort:80, redirect:true, ...settings.https}`.
pub fn parse_https_settings(settings: &Value) -> HttpsSettings {
    let mut merged = serde_json::to_value(HttpsSettings::default()).unwrap_or_else(|_| json!({}));
    if let (Some(dst), Some(src)) = (
        merged.as_object_mut(),
        settings.get("https").and_then(Value::as_object),
    ) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    serde_json::from_value(merged).unwrap_or_default()
}

fn js_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(_) => true,
    }
}

/// Write the typed MCP config back into settings, preserving unknown
/// fields of the existing `mcp` object (the original mutates it).
fn write_mcp_settings(state: &AppState, cfg: &McpSettings) -> Result<(), GatewayError> {
    let cfg = cfg.clone();
    state.update_settings(|settings| {
        let mut mcp = settings
            .get("mcp")
            .filter(|m| m.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        mcp["enabled"] = json!(cfg.enabled);
        mcp["builtin"] = json!(cfg.builtin);
        match &cfg.builtin_keys {
            Some(keys) if !keys.is_empty() => mcp["builtinKeys"] = json!(keys),
            _ => {
                if let Some(obj) = mcp.as_object_mut() {
                    obj.remove("builtinKeys");
                }
            }
        }
        mcp["servers"] = serde_json::to_value(&cfg.servers).unwrap_or_else(|_| json!([]));
        match &cfg.agent_tools {
            Some(tools) => {
                mcp["agentTools"] = serde_json::to_value(tools).unwrap_or_else(|_| json!([]))
            }
            None => {
                if let Some(obj) = mcp.as_object_mut() {
                    obj.remove("agentTools");
                }
            }
        }
        settings["mcp"] = mcp;
        Ok(())
    })
}

// --- mcp-rs deps over gateway state ------------------------------------------

pub struct GatewayDirectory {
    settings: Arc<Mutex<Value>>,
}
impl GatewayDirectory {
    fn snapshot(&self) -> Value {
        self.settings.lock().unwrap().clone()
    }
}
impl Directory for GatewayDirectory {
    fn key_exists(&self, id: &str) -> bool {
        self.snapshot()
            .get("keys")
            .and_then(Value::as_array)
            .map(|keys| {
                keys.iter()
                    .any(|k| k.get("id").and_then(Value::as_str) == Some(id))
            })
            .unwrap_or(false)
    }
    fn route_kind(&self, id: &str) -> Option<String> {
        self.snapshot()
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(id))
                    .map(|r| {
                        r.get("kind")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string()
                    })
            })
    }
    /// Original `mcpDefaultRoute`.
    fn default_route(&self) -> String {
        let settings = self.snapshot();
        let routes = settings
            .get("routes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let direct_enabled = routes
            .iter()
            .find(|r| r.get("id").and_then(Value::as_str) == Some("direct"))
            .map(|r| r.get("enabled").and_then(Value::as_bool) != Some(false))
            .unwrap_or(true);
        if direct_enabled {
            return "direct".into();
        }
        let usable = |r: &Value| {
            r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                && r.get("kind").and_then(Value::as_str) != Some("relay")
        };
        let selected = settings.get("routeId").and_then(Value::as_str);
        routes
            .iter()
            .find(|r| r.get("id").and_then(Value::as_str) == selected && usable(r))
            .or_else(|| routes.iter().find(|r| usable(r)))
            .and_then(|r| r.get("id").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| "direct".into())
    }
}

struct GatewayAccess {
    settings: Arc<Mutex<Value>>,
    key_gate: Arc<FailureGate>,
    config: Arc<Config>,
}
impl AccessControl for GatewayAccess {
    fn authenticate(&self, headers: &[(String, String)]) -> Result<Principal, (u16, String)> {
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(name), Ok(value)) = (
                axum::http::HeaderName::from_bytes(k.as_bytes()),
                axum::http::HeaderValue::from_str(v),
            ) {
                map.insert(name, value);
            }
        }
        let ip = client_ip_for(&self.config, &map);
        let token = crate::gateway::token_of(&map);
        let settings = self.settings.lock().unwrap().clone();
        let key = authenticate_key(&settings, &self.key_gate, &ip, &token)
            .map_err(|e| (e.status, e.message))?;
        Ok(Principal::new(
            key.get("id").and_then(Value::as_str).unwrap_or(""),
            key.get("name").and_then(Value::as_str).unwrap_or(""),
            key.get("agent").and_then(Value::as_bool).unwrap_or(false),
            key.get("value").and_then(Value::as_str).unwrap_or(""),
        ))
    }
    /// Original `checkAccess` revalidation (hub-enabled is the hub's own
    /// check on top of this).
    fn check_access(&self, principal: &Principal) -> Result<(), RpcError> {
        let settings = self.settings.lock().unwrap().clone();
        let current = settings
            .get("keys")
            .and_then(Value::as_array)
            .and_then(|keys| {
                keys.iter()
                    .find(|k| k.get("id").and_then(Value::as_str) == Some(&principal.key_id))
                    .cloned()
            });
        let Some(current) = current else {
            return Err(RpcError::new(
                -32602,
                "The client API key changed or was removed",
            ));
        };
        let fingerprint = format!(
            "{:x}",
            Sha256::digest(
                current
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .as_bytes()
            )
        );
        if fingerprint != principal.fingerprint {
            return Err(RpcError::new(
                -32602,
                "The client API key changed or was removed",
            ));
        }
        let now = now_ms();
        let expired = current
            .get("expiresAt")
            .and_then(Value::as_i64)
            .map(|t| t != 0 && t < now)
            .unwrap_or(false);
        let budget = current.get("budget").and_then(Value::as_i64).unwrap_or(0);
        let used = current.get("used").and_then(Value::as_i64).unwrap_or(0);
        if !current
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || expired
            || (budget != 0 && used >= budget)
        {
            return Err(RpcError::new(
                -32602,
                "The client API key is disabled, expired or has exhausted its budget",
            ));
        }
        Ok(())
    }
}

/// MCP downstream HTTP over the backend transport exit plans
/// (original `networkFetch(url, init, routeOf(server))` in mcp.ts).
///
/// Fail-closed rules, mirroring the original invariant:
/// - `direct` (or a route whose kind is `direct`) dials direct.
/// - Proxy / proxy-pool / Surfshark routes resolve through
///   `engines::resolve_plan_global` and ride exactly that exit.
/// - WARP/Psiphon exits are `501` Unsupported (data planes not
///   ported), relay routes are refused (original: "Relays only
///   forward OpenCode and Kilo traffic", 400), and an unknown route
///   id is refused — none of these ever fall back to a direct dial.
/// - Loopback targets stay direct, as in `transport::plan_for_route`
///   (the original `networkFetch` loopback rule).
pub struct RoutedMcpTransport {
    settings: Arc<Mutex<Value>>,
}

impl RoutedMcpTransport {
    pub fn new(settings: Arc<Mutex<Value>>) -> Self {
        RoutedMcpTransport { settings }
    }

    fn route_for(&self, route_id: &str) -> Result<Value, String> {
        if route_id == "direct" {
            return Ok(json!({ "id": "direct", "kind": "direct", "enabled": true }));
        }
        let settings = self.settings.lock().unwrap().clone();
        if let Some(route) = settings
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(route_id))
                    .cloned()
            })
        {
            return Ok(route);
        }
        // Virtual exits the engines resolve from the id alone.
        if route_id.starts_with("pool:") || route_id.starts_with("surfshark:") {
            return Ok(json!({ "id": route_id, "enabled": true }));
        }
        Err(format!(
            "501 MCP route \"{route_id}\" is not a known route; refusing to send direct instead"
        ))
    }
}

#[async_trait]
impl HttpTransport for RoutedMcpTransport {
    async fn execute(
        &self,
        route_id: &str,
        req: HttpRequest,
        timeout: Duration,
    ) -> Result<HttpResponse, String> {
        let route = self.route_for(route_id)?;
        if route.get("kind").and_then(Value::as_str) == Some("relay") {
            return Err(
                "400 Relays only forward OpenCode and Kilo traffic. Choose Direct, a proxy, the proxy pool or WARP."
                    .to_string(),
            );
        }
        let plan = crate::engines::resolve_plan_global(
            &route,
            &req.url,
            crate::transport::ExitScope::Other,
        )
        .map_err(|e| {
            use crate::transport::TransportError;
            match e {
                TransportError::Unsupported(m) => format!("501 {m}"),
                TransportError::Unavailable(m) => format!("503 {m}"),
                TransportError::Invalid(m) => format!("400 {m}"),
                TransportError::Io(m) => format!("502 {m}"),
            }
        })?;
        let client = crate::transport::client_for_plan(&plan)
            .map_err(|e| format!("502 MCP routed client: {e}"))?;
        let (url, extra_headers) =
            crate::transport::rewrite_for_plan(&plan, &req.url, &req.headers)
                .map_err(|e| format!("502 MCP routed request: {e}"))?;
        let method =
            reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|e| e.to_string())?;
        let mut builder = client.request(method, &url).timeout(timeout);
        for (k, v) in &extra_headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = req.body {
            builder = builder.body(body);
        }
        let resp = builder.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let body = resp
            .bytes_stream()
            .map(|r| r.map_err(|e| e.to_string()))
            .boxed();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

// --- acme-rs deps over gateway state ------------------------------------------

struct GatewayHttpsDeps {
    settings: Arc<Mutex<Value>>,
    vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    notifications: Arc<Mutex<Vec<Value>>>,
    config: Arc<Config>,
    listener: Arc<acme_rs::listener::ListenerController>,
}
#[async_trait]
impl acme_rs::service::HttpsDeps for GatewayHttpsDeps {
    fn settings(&self) -> HttpsSettings {
        parse_https_settings(&self.settings.lock().unwrap())
    }
    fn save_settings(&self, next: HttpsSettings) {
        let snapshot = {
            let mut settings = self.settings.lock().unwrap();
            let mut https = settings
                .get("https")
                .filter(|h| h.is_object())
                .cloned()
                .unwrap_or_else(|| json!({}));
            let serialized = serde_json::to_value(&next).unwrap_or_else(|_| json!({}));
            if let (Some(dst), Some(src)) = (https.as_object_mut(), serialized.as_object()) {
                for field in [
                    "mode",
                    "domain",
                    "ip",
                    "email",
                    "port",
                    "httpPort",
                    "redirect",
                    "staging",
                    "issuedAt",
                    "expiresAt",
                    "lastError",
                ] {
                    match src.get(field) {
                        Some(v) => {
                            dst.insert(field.to_string(), v.clone());
                        }
                        None => {
                            dst.remove(field);
                        }
                    }
                }
            }
            settings["https"] = https;
            settings.clone()
        };
        if let Some(vault) = self.vault_slot.lock().unwrap().clone() {
            if !vault.read_only {
                if let Err(e) = vault.write_settings(&snapshot) {
                    eprintln!("[https] could not persist settings: {e}");
                }
            }
        }
    }
    async fn rebind(
        &self,
        plan: &ListenerPlan,
        tls: Option<(String, String)>,
    ) -> Result<(), String> {
        // Plain<->TLS listener swap with candidate-bind/rollback
        // (acme-rs listener.rs). If the host never attached a router
        // factory this errors explicitly and acme-rs rolls the cert
        // pair and settings back.
        self.listener.rebind(plan, tls).await
    }
    async fn resolve4(&self, domain: &str) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        if let Ok(addrs) = tokio::net::lookup_host((domain, 80)).await {
            for addr in addrs {
                if let IpAddr::V4(ip) = addr.ip() {
                    let text = ip.to_string();
                    if seen.insert(text.clone()) {
                        out.push(text);
                    }
                }
            }
        }
        out
    }
    async fn detect_public_ip(&self, _force: bool) -> String {
        // Only the POLYGATE_PUBLIC_IP override is ported; the original's
        // trace/ipify/ifconfig chain is a deps seam not yet ported
        // (acme-rs README), so unknown stays "" instead of guessing.
        match &self.config.public_ip {
            Some(ip) if ip.parse::<std::net::Ipv4Addr>().is_ok() => ip.clone(),
            _ => String::new(),
        }
    }
    fn notify(&self, title: &str, body: &str, level: &str, _tag: &str) {
        let ty = if level == "warn" { "warning" } else { level };
        let mut items = self.notifications.lock().unwrap();
        items.insert(
            0,
            json!({
                "id": new_uuid(), "title": title, "message": body,
                "type": ty, "time": now_ms(), "read": false,
            }),
        );
        items.truncate(100);
    }
    fn dashboard_path(&self) -> String {
        self.config.dashboard_path.clone()
    }
    fn plain_listener(&self) -> (u16, String) {
        (self.config.port, self.config.host.clone())
    }
}

// --- the integrated pieces -----------------------------------------------------

pub struct Integration {
    pub hub: Arc<Hub>,
    pub https: Arc<HttpsService>,
    pub agent: SharedAgentService,
    /// Concrete sidecar service (engine lifecycle for stop/shutdown/MCP gate).
    pub agent_service: Arc<crate::agent_service::SidecarAgentService>,
    pub directory: Arc<GatewayDirectory>,
    /// MCP built-in tool execution over gateway state.
    pub builtins: Arc<crate::builtins::GatewayBuiltins>,
    /// Gateway listener swap (plain/TLS/recovery); host attaches.
    pub listener: Arc<acme_rs::listener::ListenerController>,
    /// Release checker for /admin/updates (canInstall stays false).
    pub updates: Arc<crate::sidecars::UpdateChecker>,
    challenge: Mutex<Option<(u16, tokio::task::JoinHandle<()>)>>,
    pub challenge_running: Arc<AtomicBool>,
    shutdown: Mutex<Option<ShutdownHook>>,
    /// Live settings + vault, for the shutdown state flush.
    flush_settings: Arc<Mutex<Value>>,
    flush_vault: Arc<Mutex<Option<Arc<Vault>>>>,
}

impl Integration {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<Config>,
        settings: Arc<Mutex<Value>>,
        events: Arc<Mutex<Vec<Value>>>,
        notifications: Arc<Mutex<Vec<Value>>>,
        key_gate: Arc<FailureGate>,
        vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
        models: Arc<Mutex<Vec<Value>>>,
        queue: Arc<crate::gateway::AdmissionQueue>,
        started: std::time::Instant,
    ) -> Arc<Self> {
        let directory = Arc::new(GatewayDirectory {
            settings: settings.clone(),
        });
        let log_settings = settings.clone();
        let log_events = events.clone();
        let log: mcp_rs::hub::LogFn = Arc::new(move |level: &str, message: String| {
            let snapshot = log_settings.lock().unwrap().clone();
            let mut events = log_events.lock().unwrap();
            events.push(json!({
                "id": new_uuid(), "time": now_ms(), "level": level,
                "source": "mcp", "message": redact_error(&snapshot, &message, 2000),
            }));
            if events.len() > 2000 {
                let excess = events.len() - 2000;
                events.drain(..excess);
            }
        });
        let http: Arc<dyn HttpTransport> = Arc::new(RoutedMcpTransport::new(settings.clone()));
        let agent_service = crate::agent_service::SidecarAgentService::new(
            config.clone(),
            settings.clone(),
            models.clone(),
            vault_slot.clone(),
        );
        agent_service.register_self();
        let builtins = crate::builtins::GatewayBuiltins::new(
            settings.clone(),
            models,
            events.clone(),
            queue,
            started,
        );
        let initial_mcp = parse_mcp_settings(&settings.lock().unwrap());
        let hub = Hub::new(
            HubDeps {
                directory: directory.clone(),
                access: Arc::new(GatewayAccess {
                    settings: settings.clone(),
                    key_gate,
                    config: config.clone(),
                }),
                builtins: builtins.clone(),
                http,
                version: VERSION.to_string(),
                log,
                channel_factory: None,
            },
            initial_mcp,
        );
        let flush_settings = settings.clone();
        let flush_vault = vault_slot.clone();
        let listener = acme_rs::listener::ListenerController::new();
        let https = HttpsService::new(
            Arc::new(GatewayHttpsDeps {
                settings,
                vault_slot,
                notifications,
                config: config.clone(),
                listener: listener.clone(),
            }),
            Arc::new(InstantAcmeIssuer::new(
                config.state_dir.join("tls"),
                config.acme_directory.clone(),
            )),
            CertStore::new(&config.state_dir),
        );
        builtins.set_hub(&hub);
        // Default provider transport for test_route; AppState::
        // with_upstream replaces it (tests inject MockUpstream).
        builtins.set_upstream(Arc::new(crate::providers::HttpUpstream::new()));
        Arc::new(Integration {
            hub,
            https,
            agent: agent_service.clone(),
            agent_service,
            directory,
            builtins,
            listener,
            updates: crate::sidecars::UpdateChecker::new(Arc::new(
                crate::sidecars::GithubReleaseFetcher,
            )),
            challenge: Mutex::new(None),
            challenge_running: Arc::new(AtomicBool::new(false)),
            shutdown: Mutex::new(None),
            flush_settings,
            flush_vault,
        })
    }

    /// Settings changed (admin save, restore, …): bring the hub's live
    /// connections and the HTTPS live config in line, like the
    /// original's `syncMcp()` after persist. Hub sync spawns connect
    /// tasks, so it needs a tokio runtime; outside one (unit tests
    /// building state) the initial config already came from settings.
    pub fn sync_from_settings(&self, settings: &Value) {
        *self.https.live_config.write().unwrap() = parse_https_settings(settings);
        if tokio::runtime::Handle::try_current().is_ok() {
            self.hub.sync(parse_mcp_settings(settings));
        }
    }

    /// Startup work the host binary owns: connect enabled MCP servers
    /// (`syncMcp()` at boot) and, on a server install with a Let's
    /// Encrypt mode configured, the renewal scheduler (+30 s, then
    /// every 6 h, as in https.ts). The challenge listener itself is
    /// started by the backend binary / lazily on apply.
    pub fn start_background(self: &Arc<Self>, desktop: bool, settings: &Value) {
        self.sync_from_settings(settings);
        if desktop {
            return;
        }
        let cfg = parse_https_settings(settings);
        if cfg.mode == HttpsMode::Domain || cfg.mode == HttpsMode::Ip {
            let https = self.https.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                loop {
                    https.renewal_check().await;
                    tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                }
            });
        }
    }

    pub fn challenge_router(&self) -> Router {
        acme_rs::challenge::router(acme_rs::challenge::ChallengeState {
            store: self.https.challenges.clone(),
            config: self.https.live_config.clone(),
        })
    }

    /// Start the port-80 challenge/redirect listener if it is not
    /// already running on `port`. A port change while running is an
    /// explicit error (candidate-listener swap is not wired).
    pub async fn ensure_challenge_listener(&self, port: u16) -> Result<(), String> {
        {
            let challenge = self.challenge.lock().unwrap();
            if let Some((running_port, _)) = &*challenge {
                if *running_port == port {
                    return Ok(());
                }
                return Err(format!(
                    "The ACME challenge listener is already running on port {running_port}; \
                     changing it to {port} needs a restart of the Rust gateway"
                ));
            }
        }
        let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .map_err(|e| {
                format!(
                    "Could not listen on port {port} ({e}). Free it, or run the service with permission to bind low ports."
                )
            })?;
        let router = self.challenge_router();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        *self.challenge.lock().unwrap() = Some((port, handle));
        self.challenge_running.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub fn stop_challenge_listener(&self) {
        if let Some((_, handle)) = self.challenge.lock().unwrap().take() {
            handle.abort();
        }
        self.challenge_running.store(false, Ordering::SeqCst);
    }

    /// Persist live settings to the vault (no-op without a writable
    /// vault). Called before the host shutdown hook runs, so a
    /// `/admin/shutdown` never loses the last settings write even if
    /// the host exits immediately after.
    pub fn flush_state(&self) -> Result<(), String> {
        let vault = self.flush_vault.lock().unwrap().clone();
        match vault {
            Some(vault) if !vault.read_only => {
                let snapshot = self.flush_settings.lock().unwrap().clone();
                vault
                    .write_settings(&snapshot)
                    .map_err(|e| format!("could not persist settings on shutdown: {e}"))
            }
            _ => Ok(()),
        }
    }

    /// Terminate the OpenCode engine tree before process exit,
    /// bounded and synchronous (quit paths cannot await). Returns
    /// whether no engine child remains. Idempotent; immediate when
    /// the engine is not running.
    pub fn terminate_engine_blocking(&self, timeout: Duration) -> bool {
        self.agent_service.terminate_engine_blocking(timeout)
    }

    /// Terminate EVERY sidecar before process exit, bounded:
    /// OpenCode engine, Aether/Psiphon/Surfshark exits, MCP stdio
    /// servers (hub stop tree-kills them), native-browser
    /// Chromium. Every quit path calls this (desktop tray/window/
    /// ExitRequested, `/admin/shutdown` hook wrapper, backend
    /// signals). Idempotent; immediate when nothing runs.
    pub fn terminate_sidecars_blocking(&self, timeout: Duration) -> bool {
        let mut ok = self.terminate_engine_blocking(timeout);
        let settings = self.flush_settings.lock().unwrap().clone();
        ok = crate::engines::shutdown_sidecars_blocking(&settings, timeout) && ok;
        self.hub.stop();
        crate::mcp_native::shutdown_browser_blocking(timeout);
        ok
    }

    /// Graceful teardown a host runs after its shutdown signal
    /// trips: flush state, terminate the OpenCode engine (awaited,
    /// bounded — never fire-and-forget, or the process can exit
    /// first and orphan opencode.exe), stop the gateway listener,
    /// stop the challenge listener, stop the MCP hub. Idempotent.
    /// The desktop host exits the process instead (same flush +
    /// engine termination happen first, via the hook wrapper below
    /// and the shell's quit paths).
    pub fn graceful_shutdown(&self) {
        if let Err(e) = self.flush_state() {
            eprintln!("[shutdown] {e}");
        }
        if !self.terminate_sidecars_blocking(Duration::from_secs(5)) {
            eprintln!("[shutdown] a sidecar did not stop within 5 s");
        }
        self.listener.shutdown();
        self.stop_challenge_listener();
    }

    pub fn set_shutdown_hook(&self, hook: ShutdownHook) {
        // Flush first, terminate the engine, then hand over to the
        // host (see HostShutdownHook contract). Engine termination
        // is bounded (5 s, immediate when not running) and happens
        // before the host can exit the process — desktop ExitHook
        // and the backend binary both rely on this ordering.
        let settings = self.flush_settings.clone();
        let vault_slot = self.flush_vault.clone();
        let agent_service = self.agent_service.clone();
        let wrapped: ShutdownHook = Arc::new(move || {
            let vault = vault_slot.lock().unwrap().clone();
            if let Some(vault) = vault.filter(|v| !v.read_only) {
                let snapshot = settings.lock().unwrap().clone();
                if let Err(e) = vault.write_settings(&snapshot) {
                    eprintln!("[shutdown] could not persist settings: {e}");
                }
            }
            if !agent_service.terminate_engine_blocking(Duration::from_secs(5)) {
                eprintln!("[shutdown] agent engine did not stop within 5 s");
            }
            // Exit sidecars too (aether/psiphon/surfshark): the
            // hook wrapper is the /admin/shutdown quit path.
            let snapshot = settings.lock().unwrap().clone();
            if !crate::engines::shutdown_sidecars_blocking(&snapshot, Duration::from_secs(5)) {
                eprintln!("[shutdown] an exit sidecar did not stop within 5 s");
            }
            hook();
        });
        *self.shutdown.lock().unwrap() = Some(wrapped);
    }
    pub fn shutdown_hook(&self) -> Option<ShutdownHook> {
        self.shutdown.lock().unwrap().clone()
    }
}

// --- response polishing for delegated routers ---------------------------------

/// Delegated routers (mcp-rs/agent-rs) do not set the gateway's base
/// headers or JSON shape; the original main handler sets them on every
/// response. Add them here so delegated answers match the recorded
/// surface (nosniff/referrer, `application/json; charset=utf-8`,
/// `no-store` on JSON, MCP CORS).
fn polish(mut resp: Response, mcp_cors: bool) -> Response {
    crate::gateway::base_headers(&mut resp);
    if mcp_cors {
        crate::gateway::add_cors(&mut resp, &crate::gateway::MCP_CORS);
    }
    let is_json = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.starts_with("application/json"))
        .unwrap_or(false);
    if is_json {
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json; charset=utf-8"),
        );
        resp.headers_mut()
            .entry(header::CACHE_CONTROL)
            .or_insert(axum::http::HeaderValue::from_static("no-store"));
    }
    resp
}

async fn delegate(
    router: Router,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let mut req = axum::http::Request::builder()
        .method(method.clone())
        .uri(path_and_query);
    for (k, v) in headers.iter() {
        req = req.header(k, v);
    }
    let req = req
        .body(Body::from(body.clone()))
        .expect("delegated request");
    // Router's error type is Infallible.
    match router.oneshot(req).await {
        Ok(resp) => resp,
        Err(e) => match e {},
    }
}

// --- /mcp ----------------------------------------------------------------------

/// The `/mcp` endpoint: delegate to mcp-rs's router, preserving the
/// original order — OPTIONS, hub-disabled 404, client-key gate (with
/// the gateway's error types, as recorded), scope check, methods.
pub async fn handle_mcp(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> GResult {
    let hub = &state.integration.hub;
    if *method == Method::OPTIONS {
        let resp = delegate(
            mcp_rs::http::router(hub.clone()),
            method,
            "/mcp",
            headers,
            body,
        )
        .await;
        return Ok(polish(resp, true));
    }
    if !hub.config().enabled {
        // mcp-rs answers the 404 mcp_disabled shape; auth is not checked
        // first, exactly as in handleMcp.
        let resp = delegate(
            mcp_rs::http::router(hub.clone()),
            method,
            "/mcp",
            headers,
            body,
        )
        .await;
        return Ok(polish(resp, true));
    }
    // Client-key gate in the gateway so error types match the recorded
    // surface (mcp-rs's own auth would report "unauthorized").
    state.authenticate(headers, false)?;
    let scope = path
        .strip_prefix("/mcp/")
        .map(|rest| rest.trim_end_matches('/'))
        .unwrap_or("");
    if scope.contains('/') {
        // Multi-segment scope: no server can have that name (original
        // scope check after auth).
        return Err(GatewayError::typed(
            404,
            "not_found",
            format!("No MCP server named \"{scope}\" on this hub"),
        ));
    }
    let delegate_path = if scope.is_empty() {
        "/mcp".to_string()
    } else {
        format!("/mcp/{scope}")
    };
    let resp = delegate(
        mcp_rs::http::router(hub.clone()),
        method,
        &format!("{delegate_path}{query}"),
        headers,
        body,
    )
    .await;
    Ok(polish(resp, true))
}

// --- /admin/mcp/* ----------------------------------------------------------------

fn manage_err(e: ManageError) -> GatewayError {
    GatewayError::typed(e.status, e.code.unwrap_or("gateway_error"), e.message)
}

fn find_server(cfg: &McpSettings, id: &Value) -> Result<Option<McpServer>, GatewayError> {
    if !js_truthy(Some(id)) {
        return Ok(None);
    }
    cfg.servers
        .iter()
        .find(|s| Some(s.id.as_str()) == id.as_str())
        .cloned()
        .map(Some)
        .ok_or_else(|| GatewayError::new(404, "No such MCP server"))
}

fn save_servers(state: &AppState, cfg: &McpSettings) -> Result<(), GatewayError> {
    // update_settings persists + syncs the hub (syncMcp after persist).
    write_mcp_settings(state, cfg)
}

/// Original `settle(id)`: wait up to 20 s for the connection attempt
/// the save triggered, then report whatever state it reached.
async fn settle(state: &AppState, server: &McpServer) {
    for _ in 0..200 {
        let status = state.integration.hub.server_status(server);
        let live = status
            .pointer("/status/state")
            .and_then(Value::as_str)
            .unwrap_or("off");
        if live != "connecting" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn admin_mcp(
    state: &AppState,
    method: &Method,
    path: &str,
    body: &Bytes,
    manager: bool,
) -> GResult {
    let hub = &state.integration.hub;
    let local = state.can_manage_local(manager);
    if path == "/admin/mcp" && *method == Method::GET {
        return Ok(json_response(
            200,
            hub.mcp_state(local, state.config.desktop),
        ));
    }
    if *method != Method::POST {
        return Err(GatewayError::new(404, "Endpoint not found"));
    }
    let b = read_json(body, 8 * 1024 * 1024)?;
    let mut cfg = hub.config();
    match path {
        "/admin/mcp/settings" => {
            // Stale keys are refused before anything changes.
            let keys = match b.get("builtinKeys").and_then(Value::as_array) {
                Some(list) => Some(
                    known_keys(list, state.integration.directory.as_ref()).map_err(manage_err)?,
                ),
                None => None,
            };
            if b.get("enabled").is_some() {
                cfg.enabled = js_truthy(b.get("enabled"));
            }
            if b.get("builtin").is_some() {
                cfg.builtin = js_truthy(b.get("builtin"));
            }
            if let Some(keys) = keys {
                cfg.builtin_keys = if keys.is_empty() { None } else { Some(keys) };
            }
            save_servers(state, &cfg)?;
            Ok(json_response(
                200,
                hub.mcp_state(local, state.config.desktop),
            ))
        }
        "/admin/mcp/servers" => {
            let saved = find_server(&cfg, b.get("id").unwrap_or(&Value::Null))?;
            let next = clean_server(
                &b,
                saved.as_ref(),
                local,
                &cfg,
                state.integration.directory.as_ref(),
                new_uuid(),
                now_ms(),
            )
            .map_err(manage_err)?;
            match &saved {
                Some(saved) => {
                    for s in cfg.servers.iter_mut() {
                        if s.id == saved.id {
                            *s = next.clone();
                        }
                    }
                }
                None => cfg.servers.push(next.clone()),
            }
            save_servers(state, &cfg)?;
            settle(state, &next).await;
            Ok(json_response(200, hub.server_status(&next)))
        }
        "/admin/mcp/servers/delete" => {
            let saved = find_server(&cfg, b.get("id").unwrap_or(&Value::Null))?
                .ok_or_else(|| GatewayError::new(404, "No such MCP server"))?;
            cfg.servers.retain(|s| s.id != saved.id);
            save_servers(state, &cfg)?;
            Ok(json_response(200, json!({ "ok": true })))
        }
        "/admin/mcp/servers/toggle" => {
            let saved = find_server(&cfg, b.get("id").unwrap_or(&Value::Null))?
                .ok_or_else(|| GatewayError::new(404, "No such MCP server"))?;
            let mut next = saved.clone();
            next.enabled = js_truthy(b.get("enabled"));
            for s in cfg.servers.iter_mut() {
                if s.id == saved.id {
                    *s = next.clone();
                }
            }
            save_servers(state, &cfg)?;
            settle(state, &next).await;
            Ok(json_response(200, hub.server_status(&next)))
        }
        "/admin/mcp/servers/tools" => {
            let saved = find_server(&cfg, b.get("id").unwrap_or(&Value::Null))?
                .ok_or_else(|| GatewayError::new(404, "No such MCP server"))?;
            let input = json!({
                "disabledTools": b.get("disabledTools").and_then(Value::as_array).cloned().unwrap_or_default(),
            });
            let next = clean_server(
                &input,
                Some(&saved),
                local,
                &cfg,
                state.integration.directory.as_ref(),
                new_uuid(),
                now_ms(),
            )
            .map_err(manage_err)?;
            for s in cfg.servers.iter_mut() {
                if s.id == saved.id {
                    *s = next.clone();
                }
            }
            save_servers(state, &cfg)?;
            Ok(json_response(200, hub.server_status(&next)))
        }
        "/admin/mcp/servers/reconnect" => {
            let id = b.get("id").and_then(Value::as_str).unwrap_or("");
            let status = hub.reconnect(id).await.map_err(manage_err)?;
            Ok(json_response(200, status))
        }
        "/admin/mcp/test" => {
            let saved = find_server(&cfg, b.get("id").unwrap_or(&Value::Null))?;
            let mut draft_input = b.clone();
            if draft_input
                .get("name")
                .and_then(Value::as_str)
                .map(|n| n.is_empty())
                .unwrap_or(true)
            {
                draft_input["name"] = json!(saved
                    .as_ref()
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| "test".into()));
            }
            let draft = clean_server(
                &draft_input,
                saved.as_ref(),
                local,
                &cfg,
                state.integration.directory.as_ref(),
                new_uuid(),
                now_ms(),
            )
            .map_err(manage_err)?;
            Ok(json_response(200, hub.test_server(&draft).await))
        }
        "/admin/mcp/call" => {
            let scope = if b.get("server").and_then(Value::as_str) == Some("polygate") {
                "polygate".to_string()
            } else {
                find_server(&cfg, b.get("server").unwrap_or(&Value::Null))?
                    .ok_or_else(|| GatewayError::new(404, "No such MCP server"))?
                    .name
            };
            let tool = b.get("tool").and_then(Value::as_str).unwrap_or("");
            let args = b.get("arguments").cloned().unwrap_or_else(|| json!({}));
            // Dashboard call: no client key, as in the original. An
            // RpcError here has no HTTP status in the original either,
            // so it surfaces as a 500 gateway_error.
            let result = hub
                .call_tool(tool, &args, None, &scope, "dashboard")
                .await
                .map_err(|e| GatewayError::new(500, e.message))?;
            Ok(json_response(200, result))
        }
        "/admin/mcp/import" => {
            let items =
                parse_import(b.get("config").unwrap_or(&Value::Null)).map_err(manage_err)?;
            let mut added: Vec<String> = Vec::new();
            let mut skipped: Vec<Value> = Vec::new();
            let mut servers = cfg.servers.clone();
            for item in items {
                let raw_name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let taken: Vec<String> = servers.iter().map(|s| s.name.clone()).collect();
                let name = slug(&raw_name, &taken);
                if let Some(invalid) = item.get("invalid").and_then(Value::as_str) {
                    skipped.push(json!({ "name": raw_name, "reason": invalid }));
                    continue;
                }
                let mut input = item.clone();
                input["name"] = json!(name);
                let mut trial = cfg.clone();
                trial.servers = servers.clone();
                match clean_server(
                    &input,
                    None,
                    local,
                    &trial,
                    state.integration.directory.as_ref(),
                    new_uuid(),
                    now_ms(),
                ) {
                    Ok(next) => {
                        added.push(next.name.clone());
                        servers.push(next);
                    }
                    Err(e) => skipped.push(json!({ "name": raw_name, "reason": e.message })),
                }
            }
            if !added.is_empty() {
                cfg.servers = servers;
                save_servers(state, &cfg)?;
            }
            Ok(json_response(
                200,
                json!({ "added": added, "skipped": skipped }),
            ))
        }
        _ => Err(GatewayError::new(404, "Endpoint not found")),
    }
}

// --- /admin/agent/* ---------------------------------------------------------------

fn agent_key(state: &AppState) -> Option<(String, bool)> {
    state
        .settings_snapshot()
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("agent").and_then(Value::as_bool).unwrap_or(false))
                .map(|k| {
                    (
                        k.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        k.get("enabled").and_then(Value::as_bool).unwrap_or(false),
                    )
                })
        })
}

pub async fn admin_agent(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> GResult {
    let desktop = state.config.desktop;
    // The MCP catalog/selection is real (mcp-rs), unlike agent
    // execution. Desktop gate first, as in admin.ts.
    if path == "/admin/agent/mcp" && (*method == Method::GET || *method == Method::POST) {
        if !desktop {
            return Err(GatewayError::typed(
                404,
                "not_found",
                "The agent runs in the desktop app only",
            ));
        }
        let hub = &state.integration.hub;
        let key = agent_key(state);
        let key_ref = key.as_ref().map(|(id, enabled)| (id.as_str(), *enabled));
        if *method == Method::GET {
            return Ok(json_response(200, hub.agent_catalog(key_ref)));
        }
        let b = read_json(body, 8 * 1024 * 1024)?;
        if state.integration.agent_service.engine().is_running() {
            return Err(GatewayError::typed(
                409,
                "agent_mcp_busy",
                "Stop the agent engine before changing shared MCP tools. Other clients are not affected.",
            ));
        }
        let selections = hub
            .validate_agent_selection(b.get("tools").unwrap_or(&Value::Null), key_ref)
            .map_err(manage_err)?;
        let mut cfg = hub.config();
        cfg.agent_tools = Some(selections);
        write_mcp_settings(state, &cfg)?;
        let key = agent_key(state);
        let key_ref = key.as_ref().map(|(id, enabled)| (id.as_str(), *enabled));
        return Ok(json_response(200, hub.agent_catalog(key_ref)));
    }
    // agent-rs's route table omits engine/stop (44 routes); the
    // original has it — stop terminals + engine, return status.
    if path == "/admin/agent/engine/stop" && *method == Method::POST {
        if !desktop {
            return Err(GatewayError::typed(
                404,
                "not_found",
                "The agent runs in the desktop app only",
            ));
        }
        let status = state.integration.agent_service.stop_engine().await;
        return Ok(json_response(200, status));
    }
    let router = agent_rs::http::router(state.integration.agent.clone(), Arc::new(move || desktop));
    let resp = delegate(router, method, &format!("{path}{query}"), headers, body).await;
    Ok(polish(resp, false))
}

// --- /admin/https/* ---------------------------------------------------------------

pub async fn admin_https(state: &AppState, method: &Method, path: &str, body: &Bytes) -> GResult {
    if state.config.desktop {
        return Err(GatewayError::new(
            404,
            "HTTPS is configured on a server install, not in the desktop app",
        ));
    }
    let https = &state.integration.https;
    let challenge_running = state.integration.challenge_running.load(Ordering::SeqCst);
    let config_err = |e: acme_rs::config::ConfigError| GatewayError::new(e.status, e.message);
    match (method.as_str(), path) {
        ("GET", "/admin/https") => Ok(json_response(200, https.status(challenge_running).await)),
        ("POST", "/admin/https/apply") => {
            let b = read_json(body, 8 * 1024 * 1024)?;
            // The challenge listener must be answering before issuance;
            // start it lazily for domain/ip modes (boot-time start is
            // the backend binary's, for already-configured installs).
            let mode = b.get("mode").and_then(Value::as_str).unwrap_or("");
            if mode == "domain" || mode == "ip" {
                let current = parse_https_settings(&state.settings_snapshot());
                let http_port = b
                    .get("httpPort")
                    .and_then(Value::as_u64)
                    .map(|p| p as u16)
                    .unwrap_or(current.http_port);
                state
                    .integration
                    .ensure_challenge_listener(http_port)
                    .await
                    .map_err(|e| GatewayError::new(500, e))?;
            }
            let running = state.integration.challenge_running.load(Ordering::SeqCst);
            let status = https.apply(b, running).await.map_err(config_err)?;
            Ok(json_response(200, status))
        }
        ("POST", "/admin/https/renew") => {
            let status = https.renew(challenge_running).await.map_err(config_err)?;
            Ok(json_response(200, status))
        }
        ("POST", "/admin/https/disable") => {
            let current = parse_https_settings(&state.settings_snapshot());
            if current.mode == HttpsMode::Off {
                // Already off and the listener never switched: a truthful
                // no-op, not a faked rebind.
                return Ok(json_response(200, https.status(challenge_running).await));
            }
            let status = https.disable(challenge_running).await.map_err(config_err)?;
            state.integration.stop_challenge_listener();
            Ok(json_response(200, status))
        }
        _ => Err(GatewayError::new(404, "Admin endpoint not found")),
    }
}
