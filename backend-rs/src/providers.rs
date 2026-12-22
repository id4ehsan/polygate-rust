//! Provider routing/shaping (providers.ts + kilo.ts slices) over an
//! injectable upstream trait.
//!
//! Real here: OpenAI-compatible and Kilo chat/catalog shaping (model
//! substitution, `stream:true`, bearer only when a key is saved, Kilo
//! 401 PAID_MODEL_AUTH_REQUIRED -> 404, Kilo free-catalog filter, output
//! -limit clamp/retry helpers, coding score, session id) and an HTTP
//! implementation via reqwest for **direct** routes.
//!
//! Non-direct routes go through `crate::transport`/`crate::engines`:
//! proxy and relay routes carry traffic, the proxy pool picks a
//! verified proxy, Surfshark uses its netstack bridge when connected,
//! and WARP/Psiphon fail closed Unsupported (data planes not ported)
//! — never a silent direct dial. Explicitly Unsupported provider
//! kinds (501 after gates, never faked): unknown kinds only. Free is
//! the integrated server-rs bridge (providers_free.rs). Tests inject
//! [`MockUpstream`]; no test touches a live provider endpoint.

use bytes::Bytes;
use futures::Stream;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

/// Live shared settings (zai/deepai account pools live under
/// `settings.zai` / `settings.deepai`, mutated in place by inference).
pub type SharedSettings = Arc<Mutex<Value>>;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, String>> + Send>>;

#[derive(Debug, Clone)]
pub enum UpstreamError {
    /// A subpath that is not ported yet. Surfaces as 501 after gates.
    Unsupported(String),
    /// Network/transport failure. Surfaces as 502 upstream_error.
    Transport(String),
    /// Shaped gateway error (status, type, message).
    Gateway(u16, &'static str, String),
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpstreamError::Unsupported(m)
            | UpstreamError::Transport(m)
            | UpstreamError::Gateway(_, _, m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for UpstreamError {}

pub struct ChatRequest {
    pub provider: Value,
    pub model: Value,
    /// Chat-completions-shaped body (already protocol-converted).
    pub chat: Value,
    pub route: Value,
    pub session: String,
    pub request_id: String,
    /// Client protocol ("chat" | "anthropic" | "responses" |
    /// "completions"); "" when the caller does not know. Freebuff's
    /// request context (gateway.ts) needs it plus the raw body.
    pub protocol: String,
    /// The client's raw (pre-conversion) JSON body, when available.
    pub raw_body: Value,
    /// `x-freebuff-workspace-id` / body `workspace_id`, else "".
    pub workspace_id: String,
    /// Whether the client asked for a streamed response.
    pub client_stream: bool,
}

/// Relay diagnostics carried on a chat answer (`x-relay-runtime` /
/// `x-relay-egress` / `x-relay-instance`), sanitized at capture so
/// they are safe to put in a route-test summary or log line. The
/// runtime decides canary classification (transport.ts
/// `trustedRuntime`): a relay is judged like a direct connection
/// only when it reports a Bun / node-bun-ciphers runtime. All None
/// when the answer did not come through a relay (or the relay did
/// not report them).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayDiagnostics {
    pub runtime: Option<String>,
    pub egress: Option<String>,
    pub instance: Option<String>,
}

impl RelayDiagnostics {
    pub fn from_header_values(
        runtime: Option<&str>,
        egress: Option<&str>,
        instance: Option<&str>,
    ) -> Self {
        RelayDiagnostics {
            runtime: sanitize_relay_value(runtime),
            egress: sanitize_relay_value(egress),
            instance: sanitize_relay_value(instance),
        }
    }
}

/// Header values are relay-controlled text headed for summaries:
/// keep only a short printable token (runtime names, versions, IPs,
/// instance ids), drop anything else.
fn sanitize_relay_value(value: Option<&str>) -> Option<String> {
    let cleaned: String = value?
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | ':' | '/'))
        .take(80)
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

pub struct ChatResponse {
    pub status: u16,
    pub content_type: String,
    pub retry_after: Option<String>,
    pub body: ByteStream,
    /// Pool account that served (or last tried) the request, for
    /// per-account usage (`accountId`); None for unpooled kinds.
    pub account_id: Option<String>,
    /// Relay runtime/egress/instance when the answer came through a
    /// relay that reported them; default (all None) otherwise.
    pub relay: RelayDiagnostics,
}

pub struct CatalogRequest {
    pub provider: Value,
    pub route: Value,
}

/// The injectable upstream. Implementations must not fake success for
/// provider kinds / routes they cannot serve: return Unsupported.
pub trait Upstream: Send + Sync {
    fn chat<'a>(&'a self, req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>>;
    /// Raw catalog entries (`data`/`models` list items) for discover/detect.
    fn catalog<'a>(
        &'a self,
        req: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>>;
    /// `syncIdentity()` (free bridge identity refresh). `route` is
    /// the free provider's resolved route, or None for a direct
    /// refresh when no free provider is enabled (original behavior).
    fn refresh_identity<'a>(
        &'a self,
        _route: Option<Value>,
    ) -> BoxFuture<'a, Result<Value, UpstreamError>> {
        Box::pin(async {
            Err(UpstreamError::Unsupported(
                "Identity refresh is not available on this upstream".into(),
            ))
        })
    }
}

fn kind_of(provider: &Value) -> &str {
    provider.get("kind").and_then(Value::as_str).unwrap_or("")
}
fn str_field<'a>(v: &'a Value, field: &str) -> &'a str {
    v.get(field).and_then(Value::as_str).unwrap_or("")
}

/// Provider kinds this crate cannot serve yet, with the reason named.
pub fn unsupported_kind(kind: &str) -> Option<String> {
    match kind {
        "free" | "openai" | "kilo" | "zai" | "deepai" | "opencode" | "workbuddy" | "qwenwork"
        | "freebuff" => None,
        other => Some(format!("Provider kind {other} is not supported")),
    }
}

/// `codingScore()` from providers.ts.
pub fn coding_score(id: &str) -> i64 {
    let lower = id.to_ascii_lowercase();
    let mut score = 50;
    if ["coder", "code", "deepseek", "qwen", "glm"]
        .iter()
        .any(|p| lower.contains(p))
    {
        score += 15;
    }
    if lower.contains("reason") || lower.contains("thinking") {
        score += 8;
    }
    if ["flash", "mini", "light"].iter().any(|p| lower.contains(p)) {
        score -= 4;
    }
    // /(\d+)b(?:\b|-)/i
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len()
                && bytes[i] == b'b'
                && (i + 1 >= bytes.len()
                    || bytes[i + 1] == b'-'
                    || !(bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_'))
            {
                if let Ok(n) = lower[start..i].parse::<i64>() {
                    if n >= 70 {
                        score += 10;
                    }
                }
                break;
            }
        } else {
            i += 1;
        }
    }
    score
}

/// `sessionFor()` — stable per key + supplied session header / first
/// user turn.
pub fn session_for(key: &str, messages: &[Value], supplied: Option<&str>) -> String {
    let anchor = messages
        .iter()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .or_else(|| messages.first());
    let material = match supplied.filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => anchor.map(|a| a.to_string()).unwrap_or_default(),
    };
    let digest = Sha256::digest(format!("{key}|{material}").as_bytes());
    format!("polygate-{}", &crate::vault::to_hex(&digest)[..32])
}

/// `namedOutputLimit()` — the limit a 400 refusal names, or 0.
pub fn named_output_limit(text: &str) -> i64 {
    let lower = text.to_ascii_lowercase();
    for phrase in [
        "at most",
        "maximum of",
        "maximum is",
        "maximum value is",
        "maximum allowed is",
        "maximum",
        "up to",
        "no more than",
        "less than or equal to",
        "<=",
    ] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(phrase) {
            let after = &lower[from + pos + phrase.len()..];
            let after = after.trim_start();
            let after = after.strip_prefix(':').unwrap_or(after).trim_start();
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if (3..=7).contains(&digits.len()) {
                if let Ok(n) = digits.parse::<i64>() {
                    return n;
                }
            }
            from += pos + phrase.len();
        }
    }
    0
}

/// `refusesOutput()`.
pub fn refuses_output(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("max_tokens")
        || lower.contains("max_completion_tokens")
        || lower.contains("max_output_tokens")
        || lower.contains("output tokens")
        || lower.contains("completion tokens")
        || (lower.contains("max") && lower.contains("tokens"))
}

/// Kilo `freeCatalog()`: free chat models only, discover() shape.
pub fn kilo_free_catalog(list: &[Value]) -> Vec<Value> {
    list.iter()
        .filter(|x| {
            x.get("isFree").and_then(Value::as_bool) == Some(true)
                && x.get("id").and_then(Value::as_str).is_some()
                && !["content-safety", "guard", "moderation"]
                    .iter()
                    .any(|p| {
                        x.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(p)
                    })
        })
        .map(|x| {
            let params: Vec<&str> = x
                .get("supported_parameters")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            json!({
                "id": x["id"],
                "name": x.get("name").cloned().unwrap_or_else(|| x["id"].clone()),
                "context_length": x.get("context_length").and_then(Value::as_i64).unwrap_or(0),
                "maxOutput": x.pointer("/top_provider/max_completion_tokens").and_then(Value::as_i64).unwrap_or(0),
                "reasoning": params.contains(&"reasoning"),
                "tool_call": if params.is_empty() { true } else { params.contains(&"tools") },
            })
        })
        .collect()
}

/// Catalog-entry -> model record shaping from discover() (the parts that
/// do not need identity facts; free facts arrive enriched on entries).
pub fn model_from_catalog(provider: &Value, entry: &Value, prior: Option<&Value>) -> Value {
    let upstream_id = entry
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let provider_id = str_field(provider, "id").to_string();
    let id = format!("{provider_id}/{upstream_id}");
    let inputs = entry
        .pointer("/modalities/input")
        .or_else(|| entry.pointer("/architecture/input_modalities"))
        .or_else(|| entry.get("input_modalities"));
    // /^image(\/|$)/i over the input kinds; when the catalog lists
    // none, identity facts (enriched as `factsImages`) decide.
    let images = match inputs.and_then(Value::as_array) {
        Some(a) => Some(a.iter().any(|v| {
            let v = v.as_str().unwrap_or("").to_ascii_lowercase();
            v == "image" || v.starts_with("image/")
        })),
        None => entry.get("factsImages").and_then(Value::as_bool),
    };
    let info_name = entry
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| entry.get("factsName").and_then(Value::as_str))
        .unwrap_or(&upstream_id)
        .to_string();
    let context = entry
        .get("context_length")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let output = entry.get("maxOutput").and_then(Value::as_i64).unwrap_or(0);
    let reasoning = entry
        .get("reasoning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tools = entry.get("tool_call").and_then(Value::as_bool) != Some(false);
    match prior {
        None => {
            let mut m = json!({
                "id": id, "upstreamId": upstream_id, "providerId": provider_id,
                "name": info_name, "context": context, "output": output,
                "reasoning": reasoning, "tools": tools,
                "state": "unchecked", "latency": 0,
                "score": coding_score(&id),
                "priority": if kind_of(provider) == "kilo" { 150 } else { 100 },
                "failCount": 0, "cooldownUntil": 0, "checkedAt": 0, "error": "",
            });
            if let Some(images) = images {
                m["images"] = json!(images);
            }
            m
        }
        Some(prior) => {
            let mut m = prior.clone();
            let returned = prior.get("state").and_then(Value::as_str) == Some("unavailable")
                && prior.get("error").and_then(Value::as_str)
                    == Some("Absent from latest provider catalog");
            m["name"] = json!(info_name);
            if context != 0 {
                m["context"] = json!(context);
            }
            if output != 0 {
                m["output"] = json!(output);
            }
            // WorkBuddy/QwenWork catalogs are authoritative for
            // reasoning: a model that stops reporting it loses the
            // flag instead of keeping a stale one.
            if matches!(kind_of(provider), "workbuddy" | "qwenwork") {
                m["reasoning"] = json!(reasoning);
            } else if reasoning {
                m["reasoning"] = json!(true);
            }
            m["tools"] = json!(tools);
            if let Some(images) = images {
                m["images"] = json!(images);
            }
            if returned {
                m["state"] = json!("unchecked");
                m["error"] = json!("");
            }
            m
        }
    }
}

/// `detectProviderModels()` result shaping: unique, trimmed, sorted ids.
pub fn detect_ids(list: &[Value]) -> Vec<String> {
    let mut ids: Vec<String> = list
        .iter()
        .filter_map(|x| {
            x.get("id")
                .and_then(Value::as_str)
                .or_else(|| x.as_str())
                .map(str::to_string)
        })
        .filter(|id| !id.trim().is_empty() && id.chars().count() < 200)
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

// --- HTTP upstream (reqwest, direct routes only) -----------------------------

pub struct HttpUpstream {
    settings: Option<SharedSettings>,
    free: Arc<crate::providers_free::FreeBridge>,
}

/// A reqwest client bound to one resolved exit plan. Provider modules
/// build URLs/headers themselves; relay plans rewrite the URL and add
/// x-relay-* headers here, proxy/bridge plans ride the client config,
/// WARP/Psiphon plans fail closed in `planned` — never a silent
/// direct dial for a non-direct route.
#[derive(Clone)]
pub struct RouteClient {
    client: reqwest::Client,
    plan: crate::transport::ExitPlan,
}

impl RouteClient {
    pub fn direct() -> Self {
        RouteClient {
            client: crate::transport::apply_env_proxies(crate::transport::bun_fetch_defaults(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy(),
            ))
            .build()
            .expect("reqwest client"),
            plan: crate::transport::ExitPlan::Direct,
        }
    }

    pub fn planned(
        route: &Value,
        provider_kind: &str,
        target_url: &str,
    ) -> Result<Self, UpstreamError> {
        let scope = crate::transport::scope_of_kind(Some(provider_kind));
        let plan = crate::engines::resolve_plan_global(route, target_url, scope)
            .map_err(map_transport_error)?;
        let client = crate::transport::client_for_plan(&plan).map_err(map_transport_error)?;
        Ok(RouteClient { client, plan })
    }

    fn rewrite(&self, url: &str) -> String {
        match crate::transport::rewrite_for_plan(&self.plan, url, &[]) {
            Ok((url, _)) => url,
            Err(_) => url.to_string(),
        }
    }

    fn relay_headers(&self, url: &str) -> Vec<(String, String)> {
        match crate::transport::rewrite_for_plan(&self.plan, url, &[]) {
            Ok((_, headers)) => headers,
            Err(_) => Vec::new(),
        }
    }

    /// Body/headers adjusted for this exit (Netlify relays cannot
    /// carry a gzipped JSON body — see transport::relay_safe_body).
    pub fn relay_safe_body(
        &self,
        headers: &[(String, String)],
        body: Option<Vec<u8>>,
    ) -> (Vec<(String, String)>, Option<Vec<u8>>) {
        crate::transport::relay_safe_body(&self.plan, headers, body)
    }

    /// The relay route behind this plan, if any.
    pub fn relay_route(&self) -> Option<Value> {
        match &self.plan {
            crate::transport::ExitPlan::Relay { route } => Some(route.clone()),
            _ => None,
        }
    }

    /// Relay control call (original relayControl): GET the relay
    /// URL itself with x-relay-control ping/recycle.
    pub async fn relay_control(&self, control: &str) -> Option<Value> {
        let route = self.relay_route()?;
        let url = route.get("url").and_then(Value::as_str)?.to_string();
        let token = route
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let resp = self
            .client
            .get(url)
            .header("x-relay-key", token)
            .header("x-relay-control", control)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<Value>().await.ok()
    }

    /// Recycle the relay instance and wait for a different,
    /// non-spent one (original rotateRelay, one at a time per
    /// relay via the caller's serial bridge gate).
    pub async fn rotate_relay(&self) -> bool {
        let Some(route) = self.relay_route() else {
            return false;
        };
        let route_id = route
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let Some(before) = self.relay_control("ping").await else {
            return false;
        };
        if self.relay_control("recycle").await.is_none() {
            // recycle may answer non-JSON; original only requires
            // the call not to throw. Treat a failed recycle as
            // still worth polling for a new instance.
        }
        let before_instance = before
            .get("instance")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        for i in 0..10 {
            tokio::time::sleep(std::time::Duration::from_millis(if i == 0 {
                1200
            } else {
                800
            }))
            .await;
            if let Some(ping) = self.relay_control("ping").await {
                let instance = ping
                    .get("instance")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let egress = ping
                    .get("egress")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let spent =
                    crate::transport::relay_avoid_header(&route_id, crate::gateway::now_ms())
                        .map(|h| h.split(',').any(|ip| ip == egress))
                        .unwrap_or(false);
                if instance != before_instance && !spent {
                    crate::transport::relay_note_response(&route_id, Some(egress), Some("bun"));
                    return true;
                }
            }
        }
        false
    }

    pub fn request(&self, method: &str, url: &str) -> reqwest::RequestBuilder {
        let method = method
            .parse::<reqwest::Method>()
            .unwrap_or(reqwest::Method::GET);
        let mut builder = self.client.request(method, self.rewrite(url));
        for (k, v) in self.relay_headers(url) {
            builder = builder.header(k, v);
        }
        builder
    }

    pub fn get(&self, url: impl Into<String>) -> reqwest::RequestBuilder {
        let url = url.into();
        let mut builder = self.client.get(self.rewrite(&url));
        for (k, v) in self.relay_headers(&url) {
            builder = builder.header(k, v);
        }
        builder
    }

    pub fn post(&self, url: impl Into<String>) -> reqwest::RequestBuilder {
        let url = url.into();
        let mut builder = self.client.post(self.rewrite(&url));
        for (k, v) in self.relay_headers(&url) {
            builder = builder.header(k, v);
        }
        builder
    }

    pub fn delete(&self, url: impl Into<String>) -> reqwest::RequestBuilder {
        let url = url.into();
        let mut builder = self.client.delete(self.rewrite(&url));
        for (k, v) in self.relay_headers(&url) {
            builder = builder.header(k, v);
        }
        builder
    }
}

impl Default for HttpUpstream {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpUpstream {
    pub fn new() -> Self {
        HttpUpstream {
            settings: None,
            free: Arc::new(crate::providers_free::FreeBridge::from_env()),
        }
    }

    pub fn with_settings(settings: SharedSettings) -> Self {
        HttpUpstream {
            settings: Some(settings),
            free: Arc::new(crate::providers_free::FreeBridge::from_env()),
        }
    }

    pub fn with_settings_and_free(
        settings: SharedSettings,
        free: crate::providers_free::FreeBridge,
    ) -> Self {
        HttpUpstream {
            settings: Some(settings),
            free: Arc::new(free),
        }
    }

    pub fn free_bridge(&self) -> Arc<crate::providers_free::FreeBridge> {
        self.free.clone()
    }

    fn shared_settings(&self) -> SharedSettings {
        self.settings
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(json!({}))))
    }

    /// Resolve the exit plan for this route/target and build the
    /// client for exactly that exit (transport.rs/engines.rs).
    fn planned(
        route: &Value,
        provider_kind: &str,
        target_url: &str,
        headers: &[(String, String)],
    ) -> Result<PlannedRequest, UpstreamError> {
        let scope = crate::transport::scope_of_kind(Some(provider_kind));
        let plan = crate::engines::resolve_plan_global(route, target_url, scope)
            .map_err(map_transport_error)?;
        let client = crate::transport::client_for_plan(&plan).map_err(map_transport_error)?;
        let (url, headers) = crate::transport::rewrite_for_plan(&plan, target_url, headers)
            .map_err(map_transport_error)?;
        Ok((client, url, headers))
    }

    fn base_url(provider: &Value) -> String {
        let base = str_field(provider, "baseUrl");
        let base = if base.is_empty() && kind_of(provider) == "kilo" {
            crate::settings::KILO_BASE
        } else {
            base
        };
        base.trim_end_matches('/').to_string()
    }
}

type PlannedRequest = (reqwest::Client, String, Vec<(String, String)>);

fn map_transport_error(e: crate::transport::TransportError) -> UpstreamError {
    use crate::transport::TransportError;
    match e {
        TransportError::Unsupported(m) => UpstreamError::Unsupported(m),
        TransportError::Unavailable(m) => UpstreamError::Gateway(503, "route_unavailable", m),
        TransportError::Invalid(m) => UpstreamError::Gateway(400, "invalid_request_error", m),
        TransportError::Io(m) => UpstreamError::Transport(m),
    }
}

impl Upstream for HttpUpstream {
    fn refresh_identity<'a>(
        &'a self,
        route: Option<Value>,
    ) -> BoxFuture<'a, Result<Value, UpstreamError>> {
        let free = self.free.clone();
        Box::pin(async move {
            let client = match &route {
                Some(route) => RouteClient::planned(route, "free", free.chat_url())?,
                None => RouteClient::direct(),
            };
            free.refresh_identity(client).await
        })
    }
    fn chat<'a>(&'a self, req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>> {
        let settings = self.shared_settings();
        let free = self.free.clone();
        Box::pin(async move {
            if let Some(reason) = unsupported_kind(kind_of(&req.provider)) {
                return Err(UpstreamError::Unsupported(reason));
            }
            // Pooled/session provider kinds (providers_zai.rs etc.).
            match kind_of(&req.provider) {
                "free" => {
                    // Exit plan first: WARP/Psiphon fail closed before
                    // any identity/upstream fetch (providers_free.rs).
                    let client = RouteClient::planned(&req.route, "free", free.chat_url())?;
                    return free.chat(client, req).await;
                }
                "zai" => {
                    let client = RouteClient::planned(
                        &req.route,
                        "zai",
                        &crate::providers_zai::base_url(&req.provider),
                    )?;
                    return crate::providers_zai::chat(&client, &settings, req).await;
                }
                "deepai" => {
                    let snapshot = settings.lock().unwrap().clone();
                    let client = RouteClient::planned(
                        &req.route,
                        "deepai",
                        &crate::providers_deepai::origin(&snapshot, Some(&req.provider)),
                    )?;
                    return crate::providers_deepai::chat(&client, &settings, req).await;
                }
                "opencode" => {
                    let client = RouteClient::planned(
                        &req.route,
                        "opencode",
                        str_field(&req.provider, "baseUrl"),
                    )?;
                    return crate::providers_opencode::chat(&client, req).await;
                }
                "workbuddy" => {
                    return crate::providers_workbuddy::chat(&settings, req).await;
                }
                "qwenwork" => {
                    // Exit plan first: non-direct routes fail closed
                    // in RouteClient::planned, never a silent direct
                    // dial (providers_qwenwork QwenHttp seam).
                    let client = RouteClient::planned(
                        &req.route,
                        "qwenwork",
                        &crate::providers_qwenwork::qwen_base(),
                    )?;
                    return crate::providers_qwenwork::chat(&client, &settings, req).await;
                }
                "freebuff" => {
                    // providers_freebuff::chat plans its own exit
                    // client from req.route (transport-dependent
                    // target host), failing closed there.
                    return crate::providers_freebuff::chat(&settings, req).await;
                }
                _ => {}
            }
            let base = Self::base_url(&req.provider);
            if base.is_empty() {
                return Err(UpstreamError::Gateway(
                    400,
                    "invalid_request_error",
                    "Provider has no base URL".into(),
                ));
            }
            let mut body = req.chat.clone();
            if let Some(obj) = body.as_object_mut() {
                obj.insert(
                    "model".into(),
                    Value::String(str_field(&req.model, "upstreamId").to_string()),
                );
                obj.insert("stream".into(), Value::Bool(true));
            }
            let api_key = str_field(&req.provider, "apiKey").to_string();
            let mut headers = vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("accept".to_string(), "text/event-stream".to_string()),
            ];
            if !api_key.is_empty() {
                headers.push(("authorization".into(), format!("Bearer {api_key}")));
            }
            let (client, url, headers) = Self::planned(
                &req.route,
                kind_of(&req.provider),
                &format!("{base}/chat/completions"),
                &headers,
            )?;
            let mut builder = client.post(url).body(body.to_string());
            for (key, value) in headers {
                builder = builder.header(key, value);
            }
            let resp = builder
                .send()
                .await
                .map_err(|e| UpstreamError::Transport(e.to_string()))?;
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let relay = RelayDiagnostics::from_header_values(
                resp.headers()
                    .get("x-relay-runtime")
                    .and_then(|v| v.to_str().ok()),
                resp.headers()
                    .get("x-relay-egress")
                    .and_then(|v| v.to_str().ok()),
                resp.headers()
                    .get("x-relay-instance")
                    .and_then(|v| v.to_str().ok()),
            );
            // Kilo: 401 PAID_MODEL_AUTH_REQUIRED means "not available to
            // you" -> 404 so the model retires (kilo.ts asUnavailable).
            if kind_of(&req.provider) == "kilo" && status == 401 {
                let text = resp.text().await.unwrap_or_default();
                let status = if text
                    .to_ascii_lowercase()
                    .contains("paid_model_auth_required")
                {
                    404
                } else {
                    401
                };
                return Ok(ChatResponse {
                    account_id: None,
                    relay: relay.clone(),
                    status,
                    content_type,
                    retry_after,
                    body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(text)) })),
                });
            }
            use futures::StreamExt;
            let stream = resp
                .bytes_stream()
                .map(|chunk| chunk.map_err(|e| e.to_string()));
            Ok(ChatResponse {
                account_id: None,
                relay,
                status,
                content_type,
                retry_after,
                body: Box::pin(stream),
            })
        })
    }

    fn catalog<'a>(
        &'a self,
        req: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>> {
        let settings = self.shared_settings();
        let free = self.free.clone();
        Box::pin(async move {
            if let Some(reason) = unsupported_kind(kind_of(&req.provider)) {
                return Err(UpstreamError::Unsupported(reason));
            }
            match kind_of(&req.provider) {
                "free" => {
                    let client = RouteClient::planned(&req.route, "free", free.models_url())?;
                    return free.catalog(client).await;
                }
                "zai" => {
                    // Static catalog; empty when no enabled account.
                    let snapshot = settings.lock().unwrap().clone();
                    return Ok(crate::providers_zai::catalog(&snapshot));
                }
                "deepai" => {
                    let snapshot = settings.lock().unwrap().clone();
                    let client = RouteClient::planned(
                        &req.route,
                        "deepai",
                        &crate::providers_deepai::origin(&snapshot, Some(&req.provider)),
                    )?;
                    return crate::providers_deepai::catalog(&client, &snapshot, &req.provider)
                        .await;
                }
                "opencode" => {
                    return Ok(crate::providers_opencode::catalog(&req.provider));
                }
                "workbuddy" => {
                    return crate::providers_workbuddy::catalog(
                        &settings,
                        &req.provider,
                        &req.route,
                    )
                    .await;
                }
                "qwenwork" => {
                    let client = RouteClient::planned(
                        &req.route,
                        "qwenwork",
                        &crate::providers_qwenwork::qwen_base(),
                    )?;
                    return crate::providers_qwenwork::catalog(&client, &settings).await;
                }
                "freebuff" => {
                    return crate::providers_freebuff::catalog(
                        &settings,
                        &req.provider,
                        &req.route,
                    )
                    .await;
                }
                _ => {}
            }
            let base = Self::base_url(&req.provider);
            if base.is_empty() {
                return Err(UpstreamError::Gateway(
                    400,
                    "invalid_request_error",
                    "Provider has no base URL".into(),
                ));
            }
            let api_key = str_field(&req.provider, "apiKey").to_string();
            let mut headers = Vec::new();
            if !api_key.is_empty() {
                headers.push(("authorization".into(), format!("Bearer {api_key}")));
            }
            let (client, url, headers) = Self::planned(
                &req.route,
                kind_of(&req.provider),
                &format!("{base}/models"),
                &headers,
            )?;
            let mut builder = client.get(url.clone());
            for (key, value) in headers {
                builder = builder.header(key, value);
            }
            let resp = builder.send().await.map_err(|e| {
                UpstreamError::Transport(crate::transport::fetch_error_detail(&e, &url))
            })?;
            if !resp.status().is_success() {
                return Err(UpstreamError::Transport(format!(
                    "Catalog HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let data: Value = resp
                .json()
                .await
                .map_err(|e| UpstreamError::Transport(e.to_string()))?;
            let list = data
                .get("data")
                .or_else(|| data.get("models"))
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| {
                    UpstreamError::Transport("Catalog response has no model list".into())
                })?;
            if kind_of(&req.provider) == "kilo" {
                if list.iter().any(|x| {
                    !x.is_object()
                        || x.get("id")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().is_empty())
                            .unwrap_or(true)
                        || !x.get("isFree").map(Value::is_boolean).unwrap_or(false)
                }) {
                    return Err(UpstreamError::Transport(
                        "Catalog response contains invalid model entries".into(),
                    ));
                }
                return Ok(kilo_free_catalog(&list));
            }
            Ok(list)
        })
    }
}

// --- Mock upstream (tests; deterministic, offline) ---------------------------

pub struct MockResponse {
    pub status: u16,
    pub content_type: String,
    pub chunks: Vec<String>,
    pub retry_after: Option<String>,
    pub relay: RelayDiagnostics,
}

impl MockResponse {
    pub fn sse(body: &str) -> Self {
        MockResponse {
            status: 200,
            content_type: "text/event-stream".into(),
            chunks: vec![body.to_string()],
            retry_after: None,
            relay: RelayDiagnostics::default(),
        }
    }
    pub fn json(status: u16, body: Value) -> Self {
        MockResponse {
            status,
            content_type: "application/json".into(),
            chunks: vec![body.to_string()],
            retry_after: None,
            relay: RelayDiagnostics::default(),
        }
    }
    pub fn error(status: u16, message: &str) -> Self {
        Self::json(status, json!({ "error": { "message": message } }))
    }
    /// Answer as if through a relay reporting this `x-relay-runtime`.
    pub fn with_relay_runtime(mut self, runtime: &str) -> Self {
        self.relay = RelayDiagnostics::from_header_values(Some(runtime), None, None);
        self
    }
}

/// Deterministic mock: queued chat responses (last one repeats when the
/// queue drains only if `repeat_last` was set), fixed catalog, and a log
/// of every shaped request it received. Unsupported provider kinds still
/// return Unsupported, exactly like the HTTP implementation, unless the
/// mock was built with `the gateway's unsupported-kind refusal` (for routing tests that stand in
/// for a future pool implementation — the gateway still refuses those
/// kinds before calling the upstream; see gateway inference).
pub struct MockUpstream {
    responses: Mutex<VecDeque<MockResponse>>,
    catalog: Mutex<Vec<Value>>,
    pub calls: Arc<Mutex<Vec<Value>>>,
    pub catalog_calls: Arc<Mutex<Vec<Value>>>,
}

impl MockUpstream {
    pub fn new(responses: Vec<MockResponse>) -> Self {
        MockUpstream {
            responses: Mutex::new(responses.into()),
            catalog: Mutex::new(Vec::new()),
            calls: Arc::new(Mutex::new(Vec::new())),
            catalog_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }
    pub fn with_catalog(mut self, catalog: Vec<Value>) -> Self {
        self.catalog = Mutex::new(catalog);
        self
    }
    /// A complete chat SSE answer with usage + [DONE].
    pub fn ok_chat(text: &str) -> Self {
        Self::new(vec![MockResponse::sse(&format!(
            "data: {{\"id\":\"chatcmpl-mock\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"mock\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"content\":{}}} ,\"finish_reason\":null}}]}}\n\n\
             data: {{\"id\":\"chatcmpl-mock\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":2}}}}\n\n\
             data: [DONE]\n\n",
            Value::String(text.to_string())
        ))])
    }
}

impl Upstream for MockUpstream {
    fn chat<'a>(&'a self, req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(json!({
                "providerId": req.provider.get("id"),
                "kind": req.provider.get("kind"),
                "modelId": req.model.get("id"),
                "upstreamId": req.model.get("upstreamId"),
                "routeId": req.route.get("id"),
                "session": req.session,
                "chat": req.chat,
            }));
            let response = self.responses.lock().unwrap().pop_front().ok_or_else(|| {
                UpstreamError::Transport("mock upstream: no queued response".into())
            })?;
            let chunks: Vec<Result<Bytes, String>> = response
                .chunks
                .into_iter()
                .map(|c| Ok(Bytes::from(c)))
                .collect();
            Ok(ChatResponse {
                account_id: None,
                relay: response.relay,
                status: response.status,
                content_type: response.content_type,
                retry_after: response.retry_after,
                body: Box::pin(futures::stream::iter(chunks)),
            })
        })
    }

    fn catalog<'a>(
        &'a self,
        req: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>> {
        Box::pin(async move {
            self.catalog_calls.lock().unwrap().push(json!({
                "providerId": req.provider.get("id"),
                "kind": req.provider.get("kind"),
                "routeId": req.route.get("id"),
            }));
            Ok(self.catalog.lock().unwrap().clone())
        })
    }
}
