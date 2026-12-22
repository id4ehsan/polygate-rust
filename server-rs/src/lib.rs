//! Native Rust rework of `original/vendor/bridge/server.js` (3,442 lines,
//! opencode-free-bridge 2.2.1), the blocked unit of ADR-008, ported under
//! ADR-015 (port everything). Design: `rust/research/blocked-units.md` §1.4.
//!
//! The three `new Function` sites in the original are syntax-check-only
//! (compiled function discarded); there is no `eval` and no computed
//! `import()`. This crate therefore needs no JS engine:
//! - routing is an exhaustive `match` on `(method, path)` ([`Route`]),
//! - the module set is a closed 2-variant registry ([`ModuleSet`]) with
//!   trait-object fallbacks ([`DirectEgress`], [`NotInstalledPanel`]),
//! - the update-file list is a compile-time constant ([`UPDATE_FILES`]);
//!   `localRequires`' self-scan disappears,
//! - downloaded bytes stay data: the syntax gate is replaced by a
//!   SHA-256 check against a release manifest ([`update`]). Signature
//!   verification is a trait seam only — key custody/signing is Bob's
//!   pending decision and is NOT assumed here.
//!
//! Integration points are traits ([`IdentityProvider`], [`TokenBudget`],
//! [`EgressProxy`], [`AdminPanel`]); [`adapters`] wires them to the
//! already-ported `identity-rs` / `proxy-rs` / `panel-rs` /
//! `token-budget-rs` crates where those crates actually expose the
//! behaviour, and stubs honestly where they do not (identity
//! refresh/catalog/session-id minting stayed JS in identity-rs).
//!
//! Not wired into the front door: fallback stays 100%. The handler core
//! is synchronous over a mockable transport trait; an async axum/reqwest
//! streaming adapter (incremental SSE, abort/timeout timers, client
//! disconnect) is cutover work, listed in README.md fidelity gaps.

pub mod adapters;
pub mod handler;
pub mod pure;
pub mod stream;
pub mod tools;
pub mod update;

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const VERSION_FALLBACK: &str = "1.5.0";
pub const UPDATE_HINT: &str = "Update opencode-free-bridge: curl -fsSL https://raw.githubusercontent.com/azrinaldi/opencode-free-bridge/main/install.sh | bash";
pub const DISCOVERY_TTL_MS: i64 = 60 * 60 * 1000;
pub const CLI_VERSION_TTL_MS: i64 = 6 * 60 * 60 * 1000;
pub const UPDATE_CHECK_TTL_MS: i64 = 6 * 60 * 60 * 1000;
pub const MAX_SESSIONS: usize = 500;
pub const SESSION_TTL_MS: i64 = 3 * 3600 * 1000;
pub const GATE_ANCHOR_TOOL_NAMES: &[&str] = &["read"];
pub const GATE_ANCHOR_HEADER_NAMES: &[&str] =
    &["user-agent", "x-opencode-session", "x-session-affinity"];
pub const CORE_TOOL_NAMES: &[&str] = &["read", "shell", "bash"];

// ---------------------------------------------------------------------------
// Config (server.js:147-198; env read once at boot in the original, here an
// explicit value so tests inject it instead of mutating process env)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Config {
    pub version: String,
    pub port: i64,
    pub host: String,
    pub upstream_timeout_ms: i64,
    pub max_body_bytes: i64,
    pub gate_retry_cooldown_ms: i64,
    /// `None` = CORS_ORIGIN unset; `Some("")` = set-but-empty (original
    /// distinguishes these only via the per-request re-read).
    pub cors_origin: Option<String>,
    pub upstream_relay_url: String,
    pub responses_url: String,
    pub chat_url: String,
    pub models_url: String,
    pub releases_atom_url: String,
    pub update_base_url: String,
    pub auto_update: bool,
    pub auto_update_raw: Option<String>,
    pub update_base_env_set: bool,
    pub user_agent_override: Option<String>,
    pub panel_allowed_hosts: Vec<String>,
    pub responses_models_seed: Vec<String>,
    pub ip_limit_status_429: bool,
    pub tool_profile_scope: Option<String>,
    /// This machine's interface addresses, for the wildcard-bind admin
    /// allowlist (original reads `os.networkInterfaces()` per request).
    pub interface_addrs: Vec<String>,
    pub on_bun: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self::from_env_map(&BTreeMap::new(), "2.2.1")
    }
}

/// JS `parseInt(s, 10)`: leading whitespace/sign/digits, NaN if none.
pub fn parse_int_js(s: &str) -> Option<i64> {
    let t = s.trim_start();
    let (sign, rest) = match t.strip_prefix('-') {
        Some(r) => (-1i64, r),
        None => (1, t.strip_prefix('+').unwrap_or(t)),
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<i64>().ok().map(|n| sign * n)
    }
}

impl Config {
    pub fn from_env_map(env: &BTreeMap<String, String>, package_version: &str) -> Self {
        let get = |k: &str| env.get(k).cloned();
        let int_or = |k: &str, dflt: i64| {
            get(k)
                .filter(|v| !v.is_empty())
                .and_then(|v| parse_int_js(&v))
                .unwrap_or(dflt)
        };
        let str_or = |k: &str, dflt: &str| get(k).filter(|v| !v.is_empty()).unwrap_or(dflt.into());
        Config {
            version: if package_version.is_empty() {
                VERSION_FALLBACK.into()
            } else {
                package_version.into()
            },
            port: int_or("PORT", 20129),
            host: str_or("HOST", "127.0.0.1"),
            upstream_timeout_ms: int_or("UPSTREAM_TIMEOUT_MS", 120000),
            max_body_bytes: int_or("MAX_BODY_BYTES", 10 * 1024 * 1024),
            gate_retry_cooldown_ms: int_or("GATE_RETRY_COOLDOWN_MS", 30000),
            cors_origin: get("CORS_ORIGIN"),
            upstream_relay_url: get("UPSTREAM_RELAY_URL").unwrap_or_default().trim().into(),
            responses_url: str_or(
                "OPENCODE_RESPONSES_URL",
                "https://opencode.ai/inference/openai/v1/responses",
            ),
            chat_url: str_or(
                "OPENCODE_CHAT_URL",
                "https://opencode.ai/inference/openai/v1/chat/completions",
            ),
            models_url: str_or(
                "OPENCODE_MODELS_URL",
                "https://opencode.ai/inference/openai/v1/models",
            ),
            releases_atom_url: str_or(
                "OPENCODE_RELEASES_ATOM_URL",
                "https://github.com/anomalyco/opencode/releases.atom",
            ),
            update_base_url: str_or(
                "OPENCODE_BRIDGE_UPDATE_BASE",
                "https://raw.githubusercontent.com/azrinaldi/opencode-free-bridge/main",
            ),
            auto_update: !matches!(get("AUTO_UPDATE").as_deref(), Some("0") | Some("false")),
            auto_update_raw: get("AUTO_UPDATE"),
            update_base_env_set: get("OPENCODE_BRIDGE_UPDATE_BASE").is_some_and(|v| !v.is_empty()),
            user_agent_override: get("OPENCODE_USER_AGENT").filter(|v| !v.is_empty()),
            panel_allowed_hosts: get("PANEL_ALLOWED_HOSTS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            responses_models_seed: get("RESPONSES_MODELS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            ip_limit_status_429: get("IP_LIMIT_STATUS").as_deref() == Some("429"),
            tool_profile_scope: get("TOOL_PROFILE_SCOPE").filter(|v| !v.is_empty()),
            interface_addrs: Vec::new(),
            on_bun: false,
        }
    }

    pub fn from_process_env(package_version: &str) -> Self {
        let env: BTreeMap<String, String> = std::env::vars().collect();
        Self::from_env_map(&env, package_version)
    }
}

// ---------------------------------------------------------------------------
// Route registry (handleRequest if-chain, server.js:1954+)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Options,
    Panel,
    ProxyApi,
    ProxyTest,
    Health,
    ListModels,
    ChatCompletions,
    NotFound,
}

/// Trailing-slash normalisation exactly as the original: strip a trailing
/// run of `/` when the path is longer than one char.
pub fn normalize_path(raw_url: &str) -> String {
    let raw_path = match raw_url.find('?') {
        Some(i) => &raw_url[..i],
        None => raw_url,
    };
    if raw_path.len() > 1 && raw_path.ends_with('/') {
        raw_path.trim_end_matches('/').to_string()
    } else {
        raw_path.to_string()
    }
}

pub fn route(method: &str, pathname: &str) -> Route {
    match (method, pathname) {
        ("OPTIONS", _) => Route::Options,
        ("GET" | "HEAD", "" | "/") => Route::Panel,
        (_, "/api/proxy") => Route::ProxyApi,
        (_, "/api/proxy/test") => Route::ProxyTest,
        (_, "/health") => Route::Health,
        ("GET", "/v1/models" | "/models") => Route::ListModels,
        ("POST", "/v1/chat/completions" | "/chat/completions") => Route::ChatCompletions,
        _ => Route::NotFound,
    }
}

// ---------------------------------------------------------------------------
// Module registry (loadLocalModule, server.js:25-69). The name set is
// closed (proxy, panel); a missing own module degrades, a present-but-
// broken one is a startup error. In Rust both modules are compiled in;
// `Degraded` preserves the fallback behaviour for parity/testing and for
// a future feature-gated build without them.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}
impl UpstreamResponse {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct TransportError {
    pub message: String,
    pub timed_out: bool,
}
impl TransportError {
    pub fn new(message: impl Into<String>) -> Self {
        TransportError {
            message: message.into(),
            timed_out: false,
        }
    }
    pub fn timeout(message: impl Into<String>) -> Self {
        TransportError {
            message: message.into(),
            timed_out: true,
        }
    }
}

/// proxy.js surface server.js uses.
pub trait EgressProxy: Send + Sync {
    fn get_proxy_url(&self) -> String;
    fn describe(&self) -> Value;
    fn set_proxy_url(&self, url: &str) -> Value;
    fn test_proxy(&self, url: &str, probe_url: &str) -> Value;
    /// `netFetch(url, init)`. Buffered body: incremental streaming is the
    /// async adapter's job (see README gaps). `init.body` is a string,
    /// or `{"$buffer": [bytes]}` for a binary body (bridge 2.6.3 gzip
    /// POSTs); use [`upstream_body_bytes`] to read either shape.
    fn net_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, TransportError>;
}

/// panel.js surface server.js uses.
pub trait AdminPanel: Send + Sync {
    fn render_panel(&self, describe: &Value, version: &str, port: i64) -> String;
}

pub enum ModuleSet {
    Full {
        proxy: Box<dyn EgressProxy>,
        panel: Box<dyn AdminPanel>,
    },
    Degraded {
        proxy: DirectEgress,
        panel: NotInstalledPanel,
    },
}
impl ModuleSet {
    pub fn proxy(&self) -> &dyn EgressProxy {
        match self {
            ModuleSet::Full { proxy, .. } => proxy.as_ref(),
            ModuleSet::Degraded { proxy, .. } => proxy,
        }
    }
    pub fn panel(&self) -> &dyn AdminPanel {
        match self {
            ModuleSet::Full { panel, .. } => panel.as_ref(),
            ModuleSet::Degraded { panel, .. } => panel,
        }
    }
    pub fn degraded(transport: Box<dyn EgressProxy>) -> Self {
        // PROXY_FALLBACK.netFetch is plain fetch: keep a real transport.
        ModuleSet::Degraded {
            proxy: DirectEgress { transport },
            panel: NotInstalledPanel,
        }
    }
}

/// PROXY_FALLBACK (server.js:36-54), verbatim strings.
pub struct DirectEgress {
    pub transport: Box<dyn EgressProxy>,
}
impl EgressProxy for DirectEgress {
    fn get_proxy_url(&self) -> String {
        String::new()
    }
    fn describe(&self) -> Value {
        json!({
            "mode": "direct", "proxy": null, "hasCredentials": false,
            "source": "none", "locked": false, "configPath": null,
            "error": "proxy.js belum terpasang; egress langsung. Jalankan ulang install.sh."
        })
    }
    fn set_proxy_url(&self, _url: &str) -> Value {
        json!({"ok": false, "error": "proxy.js belum terpasang. Jalankan ulang install.sh atau tunggu perbaikan otomatis."})
    }
    fn test_proxy(&self, _url: &str, _probe_url: &str) -> Value {
        json!({"ok": false, "error": "proxy.js belum terpasang."})
    }
    fn net_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, TransportError> {
        self.transport.net_fetch(url, init)
    }
}

/// PANEL_FALLBACK (server.js:56-66), verbatim.
pub struct NotInstalledPanel;
impl AdminPanel for NotInstalledPanel {
    fn render_panel(&self, _describe: &Value, _version: &str, _port: i64) -> String {
        "<!doctype html><meta charset=\"utf-8\"><title>opencode-free-bridge</title>\
         <body style=\"font:16px/1.5 system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem\">\
         <h1>Instalasi belum lengkap</h1>\
         <p><code>proxy.js</code> dan <code>panel.js</code> tidak ditemukan di direktori ini. \
         Bridge tetap berjalan dengan egress langsung. Jalankan ulang \
         <code>install.sh</code> untuk memasang panel.</p></body>"
            .to_string()
    }
}

// ---------------------------------------------------------------------------
// Identity / token-budget integration points
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Endpoints {
    pub responses_url: String,
    pub chat_url: String,
    pub models_url: String,
}

#[derive(Debug, Clone)]
pub struct GateVerdict {
    pub retry: bool,
    pub reason: String,
}

/// identity.js surface server.js uses. Methods identity-rs did not port
/// (refresh/ensureFresh/onGateRejection/extractCatalog/createSessionId/
/// createId — env/clock/network/CSPRNG) are explicit stubs in the adapter.
pub trait IdentityProvider: Send + Sync {
    fn user_agent(&self) -> String;
    fn endpoints(&self, model_id: Option<&str>) -> Endpoints;
    /// `getTools()`: name -> {description, parameters}.
    fn tools(&self) -> Value;
    /// `getToolList(flat, scope, modelId)` (stayed JS in identity-rs;
    /// adapter composes it from getTools/getToolNames/applyToolOverrides).
    fn tool_list(&self, flat: bool, scope: Option<&str>, model_id: Option<&str>) -> Vec<Value>;
    fn catalog_verdict(&self, model_id: &str) -> Option<String>;
    /// `getModelFacts(modelId)` (bridge 2.6.3: name/context/images/
    /// recommendedApi). Default: no facts known.
    fn model_facts(&self, _model_id: &str) -> Option<Value> {
        None
    }
    fn resolve_model_alias(&self, lower: &str) -> Option<String>;
    fn free_models(&self) -> Vec<String>;
    /// Returns the `headers` map of `buildGateHeaders(ctx)`.
    fn build_gate_headers(&self, ctx: &Value) -> Map<String, Value>;
    fn state(&self) -> Value;
    fn is_ip_abuse_rejection(&self, status: u16, msg: &str) -> bool;
    fn create_session_id(&self) -> String;
    fn ensure_fresh(&self) {}
    fn on_gate_rejection(&self, _status: u16, _err_type: &str, _msg: &str) -> GateVerdict {
        GateVerdict {
            retry: false,
            reason: "identity-refresh-not-ported".into(),
        }
    }
    fn refresh_force(&self) {}
    fn extract_catalog_strict(&self) -> Result<Vec<String>, String> {
        Err("identity extractCatalog is not ported yet (network/catalog)".into())
    }
    fn apply_catalog_recipe(&self, _free_models: &[String]) {}
}

pub trait TokenBudget: Send + Sync {
    fn effective_max_tokens(&self, requested: &Value, model_id: &str, body: &Value) -> Value;
}

// ---------------------------------------------------------------------------
// HTTP request/response values for the handler core
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}
impl Response {
    pub fn new(status: u16, content_type: &str, body: String) -> Self {
        Response {
            status,
            headers: vec![("Content-Type".into(), content_type.into())],
            body,
        }
    }
    pub fn json(status: u16, value: &Value) -> Self {
        Self::new(status, "application/json", value.to_string())
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn set_header(&mut self, name: &str, value: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.headers.push((name.into(), value.into()));
    }
}

// Value helpers shared by modules.
pub fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(key))
}
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}
pub fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f.abs() < 1e21 {
                    format!("{}", f as i64)
                } else {
                    format!("{f}")
                }
            } else {
                n.to_string()
            }
        }
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                if x.is_null() {
                    String::new()
                } else {
                    js_string(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

// ---------------------------------------------------------------------------
// Upstream request preparation (server.js prepareUpstreamRequest, 2.6.3)
// ---------------------------------------------------------------------------

/// gzip-compress `data` the way `zlib.gzipSync` does (any valid gzip
/// stream; the gate gunzips, byte-identity with zlib is not required).
pub fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    // Writing to a Vec cannot fail; on the impossible error, fall back
    // to the raw bytes rather than panicking in the request path.
    if encoder.write_all(data).is_err() {
        return data.to_vec();
    }
    encoder.finish().unwrap_or_else(|_| data.to_vec())
}

/// Gunzip `data`; `None` when it is not a valid gzip stream.
pub fn gunzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

/// `prepareUpstreamRequest(init)`: a POST with a string body and no
/// `Content-Encoding` yet is gzipped and labelled, exactly as the
/// 2.6.3 CLI sends it. The binary body rides in the init value as
/// `{"$buffer": [bytes]}` (the rust-anything Buffer encoding), since
/// `init` is a JSON value here where JS holds a real `Buffer`.
pub fn prepare_upstream_request(init: &Value) -> Value {
    let mut next = init.clone();
    let Some(obj) = next.as_object_mut() else {
        return next;
    };
    let headers = obj.entry("headers").or_insert_with(|| json!({}));
    let has_encoding = headers
        .as_object()
        .is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("content-encoding")));
    let is_post = obj
        .get("method")
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("POST"));
    if is_post
        && !has_encoding
        && let Some(body) = obj.get("body").and_then(Value::as_str).map(str::to_string)
    {
        let gzipped = gzip_bytes(body.as_bytes());
        obj.insert(
            "body".into(),
            json!({ "$buffer": gzipped.iter().map(|b| json!(b)).collect::<Vec<_>>() }),
        );
        if let Some(headers) = obj.get_mut("headers").and_then(Value::as_object_mut) {
            headers.insert("Content-Encoding".into(), json!("gzip"));
        }
    }
    next
}

/// The wire bytes of an `init.body`: a string body as UTF-8, a
/// `{"$buffer": [...]}` / `{"$bytes": [...]}` body as its bytes.
pub fn upstream_body_bytes(init: &Value) -> Option<Vec<u8>> {
    match init.get("body")? {
        Value::String(body) => Some(body.clone().into_bytes()),
        Value::Object(map) => {
            let bytes = map
                .get("$buffer")
                .or_else(|| map.get("$bytes"))?
                .as_array()?;
            bytes
                .iter()
                .map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect()
        }
        Value::Array(bytes) => bytes
            .iter()
            .map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect(),
        _ => None,
    }
}
