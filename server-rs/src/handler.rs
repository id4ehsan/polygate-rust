//! handleRequest + chat flow (server.js:1784-1952, 1954-3299) as a
//! synchronous core over the transport trait. Timers/abort/client-
//! disconnect become TransportError::timeout at the adapter seam.

use crate::pure::*;
use crate::stream::*;
use crate::tools::*;
use crate::{
    Config, Endpoints, IdentityProvider, ModuleSet, Request, Response, Route, TokenBudget,
    TransportError, UpstreamResponse, get, js_string, normalize_path, route, truthy,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;

pub struct Server {
    pub config: Config,
    pub modules: ModuleSet,
    pub identity: Box<dyn IdentityProvider>,
    pub token_budget: Box<dyn TokenBudget>,
    pub harness: HarnessEnv,
    pub project_id: String,
    state: Mutex<State>,
    now_override: std::sync::atomic::AtomicI64,
}

#[derive(Default)]
struct State {
    active_models: Vec<Value>,
    cached_models_payload: String,
    last_discovery_time: i64,
    responses_models: Vec<String>,
    chat_models: Vec<String>,
    sessions: Vec<(String, String, i64)>, // key, session id, last seen (LRU order)
    last_failed_gate_retry_time: i64,
    last_failed_gate_retry_epoch: i64,
    last_ip_abuse_at: i64,
    last_gate_diagnostic: Value,
    last_upstream_error: Value,
    current_user_agent: String,
    counter: u64,
}

/// server.js `getProjectId()`: the project id the CLI would send
/// from this checkout — `opencode` marker file, else
/// `sha1("git-remote:<host>/<path>")`, else
/// `sha1("directory:<cwd>")`; "global" only when the cwd itself is
/// unreadable. Derived once and cached for the process, as the
/// original. (The port previously sent the literal "global" on
/// every request, a shape the original notes the CLI never emits.)
fn derive_project_id() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let Ok(cwd) = std::env::current_dir() else {
                return "global".to_string();
            };
            let marker = std::fs::read_to_string(cwd.join("opencode")).ok();
            if marker.as_deref().is_some_and(|v| !v.trim().is_empty()) {
                return project_id(marker.as_deref(), None, &cwd.to_string_lossy());
            }
            // `git remote get-url origin`, 2 s bound as the original.
            let remote = {
                let mut cmd = std::process::Command::new("git");
                cmd.args(["remote", "get-url", "origin"])
                    .current_dir(&cwd)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt as _;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                cmd.spawn()
            }
            .and_then(|mut child| {
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break child.wait_with_output().map(|o| o.stdout),
                        Ok(None) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        _ => {
                            let _ = child.kill();
                            break child.wait_with_output().map(|_| Vec::new());
                        }
                    }
                }
            })
            .map(|out| String::from_utf8_lossy(&out).trim().to_string())
            .unwrap_or_default();
            project_id(
                None,
                if remote.is_empty() {
                    None
                } else {
                    Some(remote.as_str())
                },
                &cwd.to_string_lossy(),
            )
        })
        .clone()
}

impl Server {
    pub fn new(
        config: Config,
        modules: ModuleSet,
        identity: Box<dyn IdentityProvider>,
        token_budget: Box<dyn TokenBudget>,
    ) -> Self {
        let ua = config
            .user_agent_override
            .clone()
            .unwrap_or_else(|| identity.user_agent());
        let seed = config.responses_models_seed.clone();
        Server {
            config,
            modules,
            identity,
            token_budget,
            harness: HarnessEnv::default(),
            project_id: derive_project_id(),
            now_override: std::sync::atomic::AtomicI64::new(0),
            state: Mutex::new(State {
                cached_models_payload: "{\"object\":\"list\",\"data\":[]}".into(),
                responses_models: seed,
                last_failed_gate_retry_epoch: -1,
                last_gate_diagnostic: Value::Null,
                last_upstream_error: Value::Null,
                current_user_agent: ua,
                ..Default::default()
            }),
        }
    }
    pub fn set_now_ms(&self, now: i64) {
        self.now_override
            .store(now, std::sync::atomic::Ordering::Relaxed);
    }
    fn now(&self) -> i64 {
        let override_ms = self.now_override.load(std::sync::atomic::Ordering::Relaxed);
        if override_ms != 0 {
            override_ms
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0)
        }
    }
    fn next_counter(&self) -> u64 {
        let mut s = self.state.lock().unwrap();
        s.counter += 1;
        s.counter
    }
    fn random_hex(&self, bytes: usize) -> String {
        // Deterministic counter hex. Production cutover must inject a
        // CSPRNG (original: crypto.randomBytes); ids only need shape +
        // uniqueness for the gate, but predictability is a fidelity gap.
        let c = self.next_counter();
        let mut out = String::new();
        let mut x = c.wrapping_mul(0x9e3779b97f4a7c15);
        while out.len() < bytes * 2 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push_str(&format!("{x:016x}"));
        }
        out.truncate(bytes * 2);
        out
    }

    pub fn is_responses_model(&self, model_id: &str) -> bool {
        let lower = model_id.trim().to_lowercase();
        if lower.is_empty() {
            return false;
        }
        {
            let s = self.state.lock().unwrap();
            if s.chat_models.contains(&lower) {
                return false;
            }
            if s.responses_models.contains(&lower) {
                return true;
            }
        }
        // Bridge 2.6.3: the catalog's recommended lane is the fallback
        // before any protocol learning has happened.
        self.identity
            .model_facts(&lower)
            .and_then(|facts| {
                facts
                    .get("recommendedApi")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .as_deref()
            == Some("responses")
    }
    pub fn mark_protocol_support(&self, model_id: &str, use_responses: bool) {
        let lower = model_id.trim().to_lowercase();
        if lower.is_empty() {
            return;
        }
        let mut s = self.state.lock().unwrap();
        if use_responses {
            if !s.responses_models.contains(&lower) {
                s.responses_models.push(lower.clone());
            }
            s.chat_models.retain(|m| m != &lower);
        } else {
            if !s.chat_models.contains(&lower) {
                s.chat_models.push(lower.clone());
            }
            s.responses_models.retain(|m| m != &lower);
        }
    }
    pub fn reset_protocol_lanes(&self) {
        let mut s = self.state.lock().unwrap();
        s.chat_models.clear();
        s.responses_models = self.config.responses_models_seed.clone();
    }
    pub fn set_active_models(&self, models: Vec<Value>) {
        let mut s = self.state.lock().unwrap();
        s.active_models = models;
        s.cached_models_payload = json!({"object": "list", "data": s.active_models}).to_string();
    }

    fn sync_user_agent(&self) -> String {
        if self.config.user_agent_override.is_none() {
            let ua = self.identity.user_agent();
            self.state.lock().unwrap().current_user_agent = ua;
        }
        self.state.lock().unwrap().current_user_agent.clone()
    }
    fn gate_safe_ua(&self) -> String {
        let derived = self.sync_user_agent();
        gate_safe_user_agent(self.config.user_agent_override.as_deref(), &derived).0
    }
    pub fn resolve_endpoints(&self, model_id: Option<&str>) -> Endpoints {
        let derived = self.identity.endpoints(model_id);
        // Env pins win over derived, derived over shipped defaults. Config
        // already folded env-or-default; distinguish by re-checking: if
        // config value differs from default it was env-pinned. Simpler:
        // config carries env-or-default, so derived only fills when the
        // config still holds the shipped default AND derived is non-empty
        // AND env was not set. We track env-set via update_base-style
        // flags only for update; endpoint env presence is approximated:
        // a non-default config value is treated as pinned.
        let pick = |cfg: &str, derived: &str, dflt: &str| -> String {
            if cfg != dflt {
                cfg.to_string()
            } else if !derived.is_empty() {
                derived.to_string()
            } else {
                cfg.to_string()
            }
        };
        Endpoints {
            responses_url: pick(
                &self.config.responses_url,
                &derived.responses_url,
                "https://opencode.ai/inference/openai/v1/responses",
            ),
            chat_url: pick(
                &self.config.chat_url,
                &derived.chat_url,
                "https://opencode.ai/inference/openai/v1/chat/completions",
            ),
            models_url: pick(
                &self.config.models_url,
                &derived.models_url,
                "https://opencode.ai/inference/openai/v1/models",
            ),
        }
    }

    fn upstream_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, TransportError> {
        // Bridge 2.6.3: gzip POST bodies before either egress path, so
        // a relay deployment forwards the same compressed body.
        let prepared = crate::prepare_upstream_request(init);
        if self.config.upstream_relay_url.is_empty() {
            return self.modules.proxy().net_fetch(url, &prepared);
        }
        let origin = url_origin(url).unwrap_or_default();
        let mut init = prepared;
        if let Some(o) = init.as_object_mut() {
            let headers = o.entry("headers").or_insert_with(|| json!({}));
            if let Some(h) = headers.as_object_mut() {
                h.insert("x-relay-target".into(), json!(origin));
                h.insert("x-relay-path".into(), json!(url_path_and_query(url)));
            }
        }
        self.modules
            .proxy()
            .net_fetch(&self.config.upstream_relay_url.clone(), &init)
    }

    pub fn build_upstream_headers(&self, req: &Request, session_id: &str) -> Map<String, Value> {
        let downstream_ua = req.header("user-agent").unwrap_or("");
        let ua = if is_valid_v2_user_agent(Some(downstream_ua)) {
            downstream_ua.to_string()
        } else {
            self.gate_safe_ua()
        };
        let client = match req.header("x-opencode-client") {
            Some("desktop") => "desktop",
            _ => "cli",
        };
        let project = req
            .header("x-opencode-project")
            .filter(|v| !v.is_empty())
            .unwrap_or(&self.project_id)
            .to_string();
        let gate = self.identity.build_gate_headers(&json!({
            "userAgent": ua, "client": client, "project": project, "sessionId": session_id,
        }));
        let trace_id = self.random_hex(16);
        let span_id = self.random_hex(8);
        let parent = self.random_hex(8);
        let mut headers = Map::new();
        headers.insert("Authorization".into(), json!("Bearer public"));
        headers.insert("Content-Type".into(), json!("application/json"));
        headers.insert("Accept".into(), json!("*/*"));
        headers.insert(
            "b3".into(),
            json!(format!("{trace_id}-{span_id}-1-{parent}")),
        );
        headers.insert(
            "traceparent".into(),
            json!(format!("00-{trace_id}-{span_id}-01")),
        );
        for (k, v) in gate {
            headers.insert(k, v);
        }
        headers
    }

    fn session_lookup_key(&self, req: &Request, body: &Value) -> Option<String> {
        let raw = [
            "x-opencode-session",
            "x-opencode-session-id",
            "x-session-id",
            "session-id",
            "x-conversation-id",
            "x-9r-session-id",
        ]
        .iter()
        .find_map(|h| req.header(h).filter(|v| !v.is_empty()));
        if let Some(h) = raw {
            return Some(format!("hdr:{}", h.chars().take(256).collect::<String>()));
        }
        let msgs = get(body, "messages").and_then(Value::as_array);
        if let Some(msgs) = msgs.filter(|m| !m.is_empty()) {
            let c0 = msgs
                .first()
                .and_then(|m| get(m, "content"))
                .cloned()
                .unwrap_or(Value::Null);
            let c1 = msgs
                .get(1)
                .and_then(|m| get(m, "content"))
                .cloned()
                .unwrap_or(Value::Null);
            let sig = format!(
                "{}::{}",
                message_signature_sample(&c0, 1000),
                message_signature_sample(&c1, 1000)
            );
            if sig != "::" {
                return Some(format!("conv:{}", sha256_hex_prefix(&sig, 20)));
            }
        }
        None
    }
    pub fn persistent_session_id(&self, req: &Request, body: &Value) -> String {
        let lookup = self.session_lookup_key(req, body);
        let now = self.now();
        if let Some(key) = &lookup {
            let mut s = self.state.lock().unwrap();
            if let Some(pos) = s.sessions.iter().position(|(k, _, _)| k == key) {
                let (_, id, last) = s.sessions[pos].clone();
                if now - last < crate::SESSION_TTL_MS {
                    s.sessions.remove(pos);
                    s.sessions.push((key.clone(), id.clone(), now));
                    return id;
                }
                s.sessions.remove(pos);
            }
        }
        // identity.createSessionId(true), as the original: the gate
        // refuses session ids the bridge did not mint this way, so
        // never substitute a counter shape. The counter is only a
        // fallback for an identity provider that returns nothing.
        let minted = self.identity.create_session_id();
        let new_id = if minted.is_empty() {
            format!("ses_{:026}", self.next_counter())
        } else {
            minted
        };
        if let Some(key) = lookup {
            let mut s = self.state.lock().unwrap();
            if s.sessions.len() >= crate::MAX_SESSIONS {
                s.sessions
                    .retain(|(_, _, last)| now - last < crate::SESSION_TTL_MS);
                if s.sessions.len() >= crate::MAX_SESSIONS && !s.sessions.is_empty() {
                    s.sessions.remove(0);
                }
            }
            s.sessions.push((key, new_id.clone(), now));
        }
        new_id
    }
    fn regenerate_session_id(&self, req: &Request, body: &Value, stale: &str) -> String {
        {
            let mut s = self.state.lock().unwrap();
            s.sessions.retain(|(_, id, _)| id != stale);
        }
        self.persistent_session_id(req, body)
    }

    // --- discovery (server.js:621-722) ---
    pub fn discover_models(&self, strict: bool) -> Result<Value, String> {
        if strict {
            let free = self.identity.extract_catalog_strict()?;
            self.identity.apply_catalog_recipe(&free);
            let models: Vec<Value> = free
                .iter()
                .map(|id| json!({"id": id, "object": "model", "owned_by": "opencode"}))
                .collect();
            self.set_active_models(models.clone());
            self.state.lock().unwrap().last_discovery_time = self.now();
            return Ok(json!({"ok": true, "authoritative": true, "models": models}));
        }
        // refreshCliVersion + checkAndApplyUpdate fire-and-forget in the
        // original; here they are the caller's timers (see README).
        let models_url = self.resolve_endpoints(None).models_url;
        let ua = self.state.lock().unwrap().current_user_agent.clone();
        let res = self
            .modules
            .proxy()
            .net_fetch(
                &models_url,
                &json!({"headers": {"Authorization": "Bearer public", "User-Agent": ua}}),
            )
            .map_err(|e| e.message)?;
        if !res.ok() {
            return Err(format!("HTTP {}", res.status));
        }
        let parsed: Value = serde_json::from_str(&res.body).unwrap_or(json!({}));
        let items = get(&parsed, "data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let owned_by: BTreeMap<String, Value> = items
            .iter()
            .map(|i| {
                (
                    get(i, "id")
                        .map(js_string)
                        .unwrap_or_default()
                        .to_lowercase(),
                    i.clone(),
                )
            })
            .collect();
        let mut kept: Vec<String> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let keep = |id: &str, kept: &mut Vec<String>, seen: &mut Vec<String>| {
            let lower = id.to_lowercase();
            if seen.contains(&lower) {
                return;
            }
            seen.push(lower);
            kept.push(id.to_string());
        };
        for id in self.identity.free_models() {
            keep(&id, &mut kept, &mut seen);
        }
        for item in &items {
            let id = get(item, "id").map(js_string).unwrap_or_default();
            let lower = id.to_lowercase();
            if lower.starts_with("jev-") {
                continue;
            }
            if self.identity.catalog_verdict(&lower).is_some() {
                continue;
            }
            if !lower.ends_with("-free") && !lower.contains("-contributor") && lower != "big-pickle"
            {
                continue;
            }
            keep(&id, &mut kept, &mut seen);
        }
        let free_items: Vec<Value> = kept
            .iter()
            .map(|id| {
                json!({
                    "id": id, "object": "model",
                    "owned_by": owned_by.get(&id.to_lowercase())
                        .and_then(|i| get(i, "owned_by"))
                        .filter(|v| truthy(Some(v)))
                        .cloned().unwrap_or(json!("opencode")),
                })
            })
            .collect();
        if !free_items.is_empty() {
            self.set_active_models(free_items);
            self.state.lock().unwrap().last_discovery_time = self.now();
        }
        Ok(Value::Null)
    }

    fn cors_headers(&self, req: &Request) -> Vec<(String, String)> {
        let mut h = Vec::new();
        let req_origin = req.header("origin").unwrap_or("");
        match self.config.cors_origin.as_deref() {
            Some("*") => h.push(("Access-Control-Allow-Origin".into(), "*".into())),
            Some(configured) if !configured.is_empty() => {
                let allowed: Vec<&str> = configured
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if allowed.contains(&req_origin) {
                    h.push(("Access-Control-Allow-Origin".into(), req_origin.into()));
                    h.push(("Vary".into(), "Origin".into()));
                }
            }
            _ => {
                if is_local_origin(Some(req_origin)) {
                    h.push(("Access-Control-Allow-Origin".into(), req_origin.into()));
                    h.push(("Vary".into(), "Origin".into()));
                }
            }
        }
        h.push((
            "Access-Control-Allow-Methods".into(),
            "GET, POST, OPTIONS".into(),
        ));
        h.push((
            "Access-Control-Allow-Headers".into(),
            "Content-Type, Authorization, X-Requested-With, X-Session-Id, Session-Id, X-Conversation-Id, X-9r-Session-Id, X-OpenCode-Session, X-OpenCode-Session-Id, X-Session-Affinity, X-OpenCode-Client, X-OpenCode-Project".into(),
        ));
        h
    }

    pub fn handle(&self, req: &Request) -> Response {
        let cors = self.cors_headers(req);
        let pathname = normalize_path(if req.url.is_empty() { "/" } else { &req.url });
        let mut res = match route(&req.method, &pathname) {
            Route::Options => Response {
                status: 204,
                headers: vec![],
                body: String::new(),
            },
            Route::Panel => self.handle_panel(req),
            Route::ProxyApi | Route::ProxyTest => self.handle_proxy_route(req, &pathname),
            Route::Health => self.handle_health(),
            Route::ListModels => self.handle_models(),
            Route::ChatCompletions => self.handle_chat(req),
            Route::NotFound => Response::json(
                404,
                &json!({"error": {"message": "Not found", "type": "invalid_request_error"}}),
            ),
        };
        // CORS headers are set before routing in the original.
        let mut headers = cors;
        headers.extend(res.headers);
        res.headers = headers;
        res
    }

    fn admin_denied(&self, req: &Request) -> Option<String> {
        admin_request_error(&self.config, |name| req.header(name).map(String::from))
    }

    fn handle_panel(&self, req: &Request) -> Response {
        if let Some(denied) = self.admin_denied(req) {
            let mut r = Response::new(
                403,
                "text/plain; charset=utf-8",
                if req.method == "HEAD" {
                    String::new()
                } else {
                    denied
                },
            );
            r.headers.push(("Cache-Control".into(), "no-store".into()));
            return r;
        }
        let html = self.modules.panel().render_panel(
            &self.modules.proxy().describe(),
            &self.config.version,
            self.config.port,
        );
        let mut r = Response::new(
            200,
            "text/html; charset=utf-8",
            if req.method == "HEAD" {
                String::new()
            } else {
                html.clone()
            },
        );
        r.headers.push(("Cache-Control".into(), "no-store".into()));
        r.headers
            .push(("Content-Length".into(), html.len().to_string()));
        r.headers.push(("X-Frame-Options".into(), "DENY".into()));
        r
    }

    fn handle_proxy_route(&self, req: &Request, pathname: &str) -> Response {
        if let Some(denied) = self.admin_denied(req) {
            let mut r = Response::json(403, &json!({"error": denied}));
            r.headers.push(("Cache-Control".into(), "no-store".into()));
            return r;
        }
        if req.method == "POST" {
            let ty = req
                .header("content-type")
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_lowercase();
            if ty != "application/json" {
                let mut r = Response::json(
                    415,
                    &json!({"error": "Content-Type harus application/json."}),
                );
                r.headers.push(("Cache-Control".into(), "no-store".into()));
                return r;
            }
        }
        self.handle_proxy_api(req, pathname)
    }

    fn handle_proxy_api(&self, req: &Request, pathname: &str) -> Response {
        let send = |status: u16, body: Value| {
            let mut r = Response::json(status, &body);
            r.headers.push(("Cache-Control".into(), "no-store".into()));
            r
        };
        if pathname == "/api/proxy" && (req.method == "GET" || req.method == "HEAD") {
            return send(200, self.modules.proxy().describe());
        }
        if req.method != "POST" {
            let mut r = send(
                405,
                json!({"error": "Gunakan GET untuk status atau POST untuk mengubah."}),
            );
            r.headers.push(("Allow".into(), "GET, POST".into()));
            return r;
        }
        let text = match read_body(req, 16 * 1024) {
            Ok(t) => t,
            Err(e) => {
                return send(
                    if e.0 == 413 { 413 } else { 400 },
                    json!({"error": format!("Body tidak valid: {}", e.1)}),
                );
            }
        };
        let payload: Value = if text.is_empty() {
            json!({})
        } else {
            match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => {
                    return send(400, json!({"error": format!("Body tidak valid: {e}")}));
                }
            }
        };
        let Some(url) = get(&payload, "url").and_then(Value::as_str) else {
            return send(
                400,
                json!({"error": "Body harus berupa objek dengan field string 'url'."}),
            );
        };
        if pathname == "/api/proxy/test" {
            let probe = self.resolve_endpoints(None).models_url;
            let result = self.modules.proxy().test_proxy(url, &probe);
            let ok = get(&result, "ok").and_then(Value::as_bool).unwrap_or(false);
            return send(if ok { 200 } else { 502 }, result);
        }
        let result = self.modules.proxy().set_proxy_url(url);
        if !get(&result, "ok").and_then(Value::as_bool).unwrap_or(false) {
            return send(
                400,
                json!({"error": get(&result, "error").cloned().unwrap_or(Value::Null)}),
            );
        }
        send(200, result)
    }

    fn handle_health(&self) -> Response {
        let id_state = self.identity.state();
        let proxy_state = self.modules.proxy().describe();
        let now = self.now();
        let (gate_throttled, last_ip, last_diag, last_up_err, discovered, last_failed) = {
            let s = self.state.lock().unwrap();
            let throttled = s.last_failed_gate_retry_time > 0
                && now - s.last_failed_gate_retry_time < self.config.gate_retry_cooldown_ms
                && s.last_failed_gate_retry_epoch
                    == get(&id_state, "epoch").and_then(Value::as_i64).unwrap_or(0);
            (
                throttled,
                s.last_ip_abuse_at,
                s.last_gate_diagnostic.clone(),
                s.last_upstream_error.clone(),
                s.active_models.len(),
                s.last_failed_gate_retry_time,
            )
        };
        let last_check = get(&id_state, "lastCheckTime").and_then(Value::as_i64);
        let mut egress = Map::new();
        egress.insert(
            "mode".into(),
            json!(
                if get(&proxy_state, "mode").and_then(Value::as_str) == Some("proxy") {
                    "proxy"
                } else if !self.config.upstream_relay_url.is_empty() {
                    "relay"
                } else {
                    "direct"
                }
            ),
        );
        if !self.config.upstream_relay_url.is_empty() {
            egress.insert(
                "relay".into(),
                json!(relay_label(&self.config.upstream_relay_url)),
            );
        }
        egress.insert("proxy".into(), proxy_state);
        let pick = |k: &str| get(&id_state, k).cloned().unwrap_or(Value::Null);
        Response::json(
            200,
            &json!({
                "status": "ok",
                "provider": "opencode-free-bridge",
                "version": self.config.version,
                "runtime": if self.config.on_bun { "bun".to_string() } else { "rust".to_string() },
                "discoveredModels": discovered,
                "egress": egress,
                "identity": {
                    "userAgent": pick("userAgent"),
                    "updateMode": pick("updateMode"),
                    "sourceTag": pick("lastSourceTag"),
                    "versionFloor": pick("versionFloor"),
                    "lastCheckAgeMs": last_check.filter(|t| *t != 0).map(|t| now - t),
                    "ttlMs": pick("ttlMs"),
                    "lastError": pick("lastRefreshError"),
                    "release": pick("release"),
                    "available": pick("available"),
                    "headers": pick("headers"),
                    "unsentHeaders": pick("unsentHeaders"),
                    "endpoints": pick("endpoints"),
                    "toolNames": pick("toolNames"),
                    "tools": pick("tools"),
                    "gate": {
                        "status": if last_ip > 0 { "ip-blocked" } else if gate_throttled { "throttled" } else { "open" },
                        "ipBlockedSince": if last_ip == 0 { Value::Null } else { json!(last_ip) },
                        "throttledUntil": if gate_throttled {
                            json!(last_failed + self.config.gate_retry_cooldown_ms)
                        } else { Value::Null },
                        "cooldownMs": self.config.gate_retry_cooldown_ms,
                        "anchors": {
                            "tools": crate::GATE_ANCHOR_TOOL_NAMES,
                            "headers": crate::GATE_ANCHOR_HEADER_NAMES,
                        },
                        "lastRejection": last_diag,
                        "lastUpstreamError": last_up_err,
                    },
                },
            }),
        )
    }

    fn handle_models(&self) -> Response {
        let (empty, stale) = {
            let s = self.state.lock().unwrap();
            (
                s.active_models.is_empty(),
                self.now() - s.last_discovery_time > crate::DISCOVERY_TTL_MS,
            )
        };
        if empty || stale {
            // Original: empty waits for discovery, stale refreshes in
            // background. Synchronous core refreshes in both cases.
            let _ = self.discover_models(false);
        }
        let payload = self.state.lock().unwrap().cached_models_payload.clone();
        Response::new(200, "application/json", payload)
    }

    fn handle_chat(&self, req: &Request) -> Response {
        let body_text = match read_body(req, self.config.max_body_bytes) {
            Ok(t) => t,
            Err((413, msg)) => {
                let mut r = Response::json(
                    413,
                    &json!({"error": {"message": msg, "type": "invalid_request_error", "code": "payload_too_large"}}),
                );
                r.headers.push(("Connection".into(), "close".into()));
                return r;
            }
            Err(_) => {
                return Response::json(
                    400,
                    &json!({"error": {"message": "Failed to read request body", "type": "invalid_request_error"}}),
                );
            }
        };
        let body: Value = match serde_json::from_str::<Value>(&body_text) {
            Ok(v) if v.is_object() => v,
            Ok(_) => {
                return Response::json(
                    400,
                    &json!({"error": {
                    "message": "Invalid JSON body: Request body must be a JSON object",
                    "type": "invalid_request_error", "code": "invalid_json"}}),
                );
            }
            Err(e) => {
                return Response::json(
                    400,
                    &json!({"error": {
                    "message": format!("Invalid JSON body: {e}"),
                    "type": "invalid_request_error", "code": "invalid_json"}}),
                );
            }
        };
        let target_model = normalize_model(
            get(&body, "model").unwrap_or(&Value::Null),
            self.identity.as_ref(),
        );
        if target_model.is_empty() {
            return Response::json(
                400,
                &json!({"error": {
                "message": "Missing or empty required parameter: 'model'",
                "type": "invalid_request_error", "param": "model", "code": "model_required"}}),
            );
        }
        if let Some(verdict) = self.identity.catalog_verdict(&target_model)
            && verdict != "free"
        {
            let retired = verdict == "deprecated";
            return Response::json(
                404,
                &json!({"error": {
                "message": if retired {
                    format!("Model '{target_model}' has been retired upstream. Free models are listed at /v1/models.")
                } else {
                    format!("Model '{target_model}' is not on the free tier, and this bridge has no account to run it with. Free models are listed at /v1/models.")
                },
                "type": "invalid_request_error", "param": "model",
                "code": if retired { "model_deprecated" } else { "model_not_free" }}}),
            );
        }
        if !get(&body, "messages").is_some_and(Value::is_array) {
            return Response::json(
                400,
                &json!({"error": {
                "message": "Missing or invalid required parameter: 'messages' must be an array",
                "type": "invalid_request_error", "param": "messages", "code": "messages_required"}}),
            );
        }
        let client_stream = truthy(get(&body, "stream"));
        self.identity.ensure_fresh();
        self.sync_user_agent();
        let mut use_responses = self.is_responses_model(&target_model);
        let session_id = self.persistent_session_id(req, &body);
        let upstream_headers = self.build_upstream_headers(req, &session_id);
        match self.chat_upstream(
            req,
            &body,
            &target_model,
            &mut use_responses,
            &session_id,
            &upstream_headers,
            client_stream,
        ) {
            Ok(r) => r,
            Err(ChatFailure::Transport(e)) => {
                if e.timed_out {
                    Response::json(
                        504,
                        &json!({"error": {
                        "message": e.message, "type": "timeout_error", "code": 504}}),
                    )
                } else {
                    Response::json(
                        500,
                        &json!({"error": {
                        "message": e.message, "type": "server_error"}}),
                    )
                }
            }
            Err(ChatFailure::Contract(e)) => Response::json(
                502,
                &json!({"error": {"type": e.kind, "message": e.message, "code": 502}}),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn chat_upstream(
        &self,
        req: &Request,
        body: &Value,
        target_model: &str,
        use_responses: &mut bool,
        session_id: &str,
        upstream_headers: &Map<String, Value>,
        client_stream: bool,
    ) -> Result<Response, ChatFailure> {
        let mut counter = || self.random_hex(8);
        let mut payload = build_upstream_payload(
            body,
            target_model,
            *use_responses,
            None,
            self.identity.as_ref(),
            self.token_budget.as_ref(),
            &self.harness,
            &mut counter,
        );
        let mut endpoints = self.resolve_endpoints(Some(target_model));
        let mut upstream_url = if *use_responses {
            endpoints.responses_url.clone()
        } else {
            endpoints.chat_url.clone()
        };
        let fetch = |url: &str,
                     headers: &Map<String, Value>,
                     payload: &UpstreamPayload|
         -> Result<UpstreamResponse, ChatFailure> {
            self.upstream_fetch(
                url,
                &json!({"method": "POST", "headers": headers,
                        "body": payload.upstream_body.to_string()}),
            )
            .map_err(ChatFailure::Transport)
        };
        let mut upstream_res = fetch(&upstream_url, upstream_headers, &payload)?;

        // Protocol-lane learning (400 ModelProtocolUnsupported).
        if !upstream_res.ok() && upstream_res.status == 400 {
            let (err_type, err_msg) = parse_upstream_error(&upstream_res.body);
            if err_type == "ModelProtocolUnsupported"
                || err_msg.contains("ModelProtocolUnsupported")
                || err_msg.contains("does not support this protocol")
            {
                *use_responses = !*use_responses;
                self.mark_protocol_support(target_model, *use_responses);
                payload = build_upstream_payload(
                    body,
                    target_model,
                    *use_responses,
                    None,
                    self.identity.as_ref(),
                    self.token_budget.as_ref(),
                    &self.harness,
                    &mut counter,
                );
                upstream_url = if *use_responses {
                    endpoints.responses_url.clone()
                } else {
                    endpoints.chat_url.clone()
                };
                upstream_res = fetch(&upstream_url, upstream_headers, &payload)?;
            } else {
                return Ok(Response::json(
                    400,
                    &json!({"error": {
                    "message": if err_msg.is_empty() { "Upstream error 400".into() } else { err_msg },
                    "type": if err_type.is_empty() { "upstream_error".into() } else { err_type },
                    "code": 400}}),
                ));
            }
        }

        let mut consumed_error_text: Option<String> = None;
        // Endpoint migration heal (404/410, not model-level).
        if !upstream_res.ok() && matches!(upstream_res.status, 404 | 410) {
            let stale_url = upstream_url.clone();
            let move_text = upstream_res.body.clone();
            consumed_error_text = Some(move_text.clone());
            let (move_type, _) = parse_upstream_error(&move_text);
            let model_level = [
                "modeldeprecated",
                "modelunavailable",
                "modelprotocolunsupported",
            ]
            .iter()
            .any(|p| move_type.to_lowercase().contains(p));
            if !model_level {
                self.identity.refresh_force();
                endpoints = self.resolve_endpoints(Some(target_model));
                let derived_url = if *use_responses {
                    endpoints.responses_url.clone()
                } else {
                    endpoints.chat_url.clone()
                };
                if !derived_url.is_empty() && derived_url != stale_url {
                    upstream_url = derived_url;
                    upstream_res = fetch(&upstream_url, upstream_headers, &payload)?;
                    consumed_error_text = None;
                }
            }
        }
        // Transient 5xx / 429: one retry with a fresh session.
        for kind in ["5xx", "429"] {
            let hit = !upstream_res.ok()
                && if kind == "5xx" {
                    (500..600).contains(&upstream_res.status)
                } else {
                    upstream_res.status == 429
                };
            if hit {
                let sid = self.regenerate_session_id(req, body, session_id);
                let headers = self.build_upstream_headers(req, &sid);
                upstream_res = fetch(&upstream_url, &headers, &payload)?;
                consumed_error_text = None;
            }
        }

        if !upstream_res.ok() {
            let err_text = consumed_error_text.unwrap_or_else(|| upstream_res.body.clone());
            let (err_type, raw_msg) = parse_upstream_error(&err_text);
            let raw_msg = if raw_msg.is_empty() {
                if err_text.is_empty() {
                    format!("Upstream error {}", upstream_res.status)
                } else {
                    err_text.clone()
                }
            } else {
                raw_msg
            };
            if self
                .identity
                .is_ip_abuse_rejection(upstream_res.status, &raw_msg)
            {
                return Ok(self.respond_ip_abuse(
                    upstream_res.status,
                    &err_type,
                    &raw_msg,
                    upstream_res.header("x-opencode-log-id"),
                    target_model,
                    &upstream_res,
                ));
            }
            if !is_free_tier_cli_gate_error(upstream_res.status, &err_type, &raw_msg) {
                let log_id = upstream_res.header("x-opencode-log-id").map(String::from);
                if upstream_res.status >= 500 {
                    self.state.lock().unwrap().last_upstream_error = json!({
                        "at": self.now(), "status": upstream_res.status, "logId": log_id,
                        "cfRay": upstream_res.header("cf-ray"),
                        "cfPlacement": upstream_res.header("cf-placement"),
                        "message": raw_msg, "model": target_model,
                    });
                }
                let mut headers =
                    upstream_diagnostic_headers(|n| upstream_res.header(n).map(String::from));
                headers.push(("Content-Type".into(), "application/json".into()));
                if let Some(id) = &log_id {
                    headers.push(("X-OpenCode-Log-Id".into(), id.clone()));
                }
                if upstream_res.status >= 500 {
                    headers.push(("X-OpenCode-Gate".into(), "upstream-error".into()));
                }
                let mut error = Map::new();
                error.insert("message".into(), json!(raw_msg));
                error.insert(
                    "type".into(),
                    json!(if err_type.is_empty() {
                        "upstream_error"
                    } else {
                        &err_type
                    }),
                );
                error.insert("code".into(), json!(upstream_res.status));
                if let Some(id) = &log_id {
                    error.insert("log_id".into(), json!(id));
                }
                return Ok(Response {
                    status: upstream_res.status,
                    headers,
                    body: json!({"error": error}).to_string(),
                });
            }
            // Gate rejection: refresh verdict, always retry once unless
            // a full-shape retry already failed inside the cooldown.
            let gate_status = upstream_res.status;
            let verdict = self
                .identity
                .on_gate_rejection(gate_status, &err_type, &raw_msg);
            self.sync_user_agent();
            let retry_session = self.regenerate_session_id(req, body, session_id);
            let epoch = get(&self.identity.state(), "epoch")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let skip_cooldown = {
                let s = self.state.lock().unwrap();
                !verdict.retry
                    && s.last_failed_gate_retry_time > 0
                    && self.now() - s.last_failed_gate_retry_time
                        < self.config.gate_retry_cooldown_ms
                    && s.last_failed_gate_retry_epoch == epoch
            };
            let mut retry_headers: Option<Map<String, Value>> = None;
            if !skip_cooldown {
                payload = build_upstream_payload(
                    body,
                    target_model,
                    *use_responses,
                    Some("full"),
                    self.identity.as_ref(),
                    self.token_budget.as_ref(),
                    &self.harness,
                    &mut counter,
                );
                endpoints = self.resolve_endpoints(Some(target_model));
                upstream_url = if *use_responses {
                    endpoints.responses_url.clone()
                } else {
                    endpoints.chat_url.clone()
                };
                let headers = self.build_upstream_headers(req, &retry_session);
                upstream_res = fetch(&upstream_url, &headers, &payload)?;
                retry_headers = Some(headers);
            }
            if !upstream_res.ok() {
                let (retry_type0, retry_msg0) = if skip_cooldown {
                    (err_type.clone(), raw_msg.clone())
                } else {
                    parse_upstream_error(&upstream_res.body)
                };
                let retry_type = if retry_type0.is_empty() {
                    if err_type.is_empty() {
                        "upstream_error".into()
                    } else {
                        err_type.clone()
                    }
                } else {
                    retry_type0
                };
                let retry_msg = if retry_msg0.is_empty() {
                    raw_msg.clone()
                } else {
                    retry_msg0
                };
                let retry_status = upstream_res.status;
                if self
                    .identity
                    .is_ip_abuse_rejection(retry_status, &retry_msg)
                {
                    if !skip_cooldown {
                        let mut s = self.state.lock().unwrap();
                        s.last_failed_gate_retry_time = self.now();
                        s.last_failed_gate_retry_epoch = epoch;
                    }
                    return Ok(self.respond_ip_abuse(
                        retry_status,
                        &retry_type,
                        &retry_msg,
                        upstream_res.header("x-opencode-log-id"),
                        target_model,
                        &upstream_res,
                    ));
                }
                let retry_free_tier = [
                    "freetiererror",
                    "free tier",
                    "free models",
                    "only available in opencode",
                ]
                .iter()
                .any(|p| retry_msg.to_lowercase().contains(p));
                let capacity = retry_status == 429;
                {
                    let mut s = self.state.lock().unwrap();
                    if capacity {
                        s.last_failed_gate_retry_time = 0;
                    } else if !skip_cooldown
                        && is_free_tier_cli_gate_error(retry_status, &retry_type, &retry_msg)
                    {
                        s.last_failed_gate_retry_time = self.now();
                        s.last_failed_gate_retry_epoch = epoch;
                    }
                }
                let shape = audit_gate_shape(
                    &payload.upstream_body,
                    retry_headers.as_ref().unwrap_or(upstream_headers),
                );
                let shape_ok = get(&shape, "hasReadTool").and_then(Value::as_bool) == Some(true)
                    && get(&shape, "userAgentOk").and_then(Value::as_bool) == Some(true)
                    && get(&shape, "sessionHeaders")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty());
                let mut missing = Vec::new();
                if get(&shape, "hasReadTool").and_then(Value::as_bool) != Some(true) {
                    missing.push("tool `read`");
                }
                if get(&shape, "userAgentOk").and_then(Value::as_bool) != Some(true) {
                    missing.push("an `opencode/*` User-Agent");
                }
                if get(&shape, "sessionHeaders")
                    .and_then(Value::as_array)
                    .is_none_or(|a| a.is_empty())
                {
                    missing.push("a session header");
                }
                let log_id = upstream_res.header("x-opencode-log-id").map(String::from);
                self.state.lock().unwrap().last_gate_diagnostic = json!({
                    "at": self.now(), "kind": "free-tier-gate", "status": retry_status,
                    "logId": log_id, "shape": shape, "shapeOk": shape_ok,
                    "missing": missing, "model": target_model,
                });
                let out_status = if retry_free_tier && !capacity && self.config.ip_limit_status_429
                {
                    429
                } else {
                    retry_status
                };
                let mut headers = build_ip_throttle_headers(
                    retry_free_tier && !capacity,
                    self.config.gate_retry_cooldown_ms,
                    Some(shape_ok),
                    log_id.as_deref(),
                );
                headers.extend(upstream_diagnostic_headers(|n| {
                    upstream_res.header(n).map(String::from)
                }));
                return Ok(Response {
                    status: out_status,
                    headers,
                    body: json!({"error": {
                        "message": if retry_free_tier { retry_msg } else {
                            format!("{retry_msg} ({})", crate::UPDATE_HINT)
                        },
                        "type": retry_type, "code": out_status,
                    }})
                    .to_string(),
                });
            }
        }

        {
            let mut s = self.state.lock().unwrap();
            s.last_failed_gate_retry_time = 0;
            s.last_ip_abuse_at = 0;
        }
        let completion_id = format!("chatcmpl-{}", self.random_hex(12));
        let created = self.now() / 1000;
        if client_stream {
            let outcome = if *use_responses {
                consume_responses_stream(
                    &upstream_res.body,
                    payload.allowed_tools.clone(),
                    &completion_id,
                    created,
                    target_model,
                    get(body, "stream_options")
                        .and_then(|o| get(o, "include_usage"))
                        .is_some_and(|v| truthy(Some(v))),
                )
            } else {
                consume_chat_stream(
                    &upstream_res.body,
                    payload.allowed_tools.clone(),
                    self.config.max_body_bytes,
                )
            }
            .map_err(ChatFailure::Contract)?;
            if let Some((message, ty)) = outcome.stream_error {
                if !outcome.headers_sent {
                    return Ok(Response::json(
                        502,
                        &json!({"error": {
                        "message": message, "type": ty, "code": 502}}),
                    ));
                }
                let mut body_out = outcome.chunks.concat();
                body_out.push_str(&format!(
                    "data: {}\n\ndata: [DONE]\n\n",
                    json!({"error": {"message": message, "type": ty, "code": 502}})
                ));
                return Ok(sse_response(body_out));
            }
            return Ok(sse_response(outcome.chunks.concat()));
        }
        let outcome = consume_non_stream(
            &upstream_res.body,
            *use_responses,
            payload.allowed_tools.clone(),
            self.config.max_body_bytes,
        )
        .map_err(ChatFailure::Contract)?;
        if let Some(message) = outcome.stream_error {
            return Ok(Response::json(
                502,
                &json!({"error": {
                "message": message, "type": "upstream_error", "code": 502}}),
            ));
        }
        let mut message = Map::new();
        message.insert("role".into(), json!("assistant"));
        message.insert(
            "content".into(),
            if outcome.assistant_text.is_empty() {
                Value::Null
            } else {
                json!(outcome.assistant_text)
            },
        );
        if !outcome.reasoning_text.is_empty() {
            message.insert("reasoning_content".into(), json!(outcome.reasoning_text));
        }
        if !outcome.tool_calls.is_empty() {
            message.insert(
                "tool_calls".into(),
                Value::Array(outcome.tool_calls.clone()),
            );
        }
        let mut finish = outcome
            .finish_reason
            .clone()
            .unwrap_or_else(|| "stop".into());
        if !outcome.tool_calls.is_empty() && finish != "length" && finish != "content_filter" {
            finish = "tool_calls".into();
        }
        Ok(Response::json(
            200,
            &json!({
                "id": completion_id, "object": "chat.completion", "created": created,
                "model": target_model,
                "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                "usage": outcome.usage,
            }),
        ))
    }

    fn respond_ip_abuse(
        &self,
        status: u16,
        err_type: &str,
        err_msg: &str,
        log_id: Option<&str>,
        model: &str,
        upstream: &UpstreamResponse,
    ) -> Response {
        let now = self.now();
        {
            let mut s = self.state.lock().unwrap();
            s.last_ip_abuse_at = now;
            s.last_gate_diagnostic = json!({
                "at": now, "kind": "ip-abuse", "status": status,
                "logId": log_id, "message": err_msg, "model": model,
            });
        }
        let mut headers = upstream_diagnostic_headers(|n| upstream.header(n).map(String::from));
        headers.push(("Content-Type".into(), "application/json".into()));
        headers.push(("X-OpenCode-Gate".into(), "ip-abuse".into()));
        if let Some(id) = log_id {
            headers.push(("X-OpenCode-Log-Id".into(), id.into()));
        }
        Response {
            status,
            headers,
            body: json!({"error": {
                "message": err_msg,
                "type": if err_type.is_empty() { "FreeTierError" } else { err_type },
                "code": status,
            }})
            .to_string(),
        }
    }
}

enum ChatFailure {
    Transport(TransportError),
    Contract(ContractError),
}

fn sse_response(body: String) -> Response {
    Response {
        status: 200,
        headers: vec![
            (
                "Content-Type".into(),
                "text/event-stream; charset=utf-8".into(),
            ),
            ("Cache-Control".into(), "no-cache".into()),
            ("Connection".into(), "keep-alive".into()),
        ],
        body,
    }
}

pub fn parse_upstream_error(text: &str) -> (String, String) {
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        let ty = get(&v, "error")
            .and_then(|e| get(e, "type"))
            .or_else(|| get(&v, "type"))
            .filter(|v| truthy(Some(v)))
            .map(js_string)
            .unwrap_or_default();
        let msg = get(&v, "error")
            .and_then(|e| get(e, "message"))
            .or_else(|| get(&v, "message"))
            .filter(|v| truthy(Some(v)))
            .map(js_string)
            .unwrap_or_default();
        (ty, msg)
    } else {
        (String::new(), String::new())
    }
}

/// readRequestBody: declared-length early reject + buffered limit.
pub fn read_body(req: &Request, max_bytes: i64) -> Result<String, (u16, String)> {
    if let Some(declared) = req.header("content-length").and_then(crate::parse_int_js)
        && declared > max_bytes
    {
        return Err((
            413,
            format!("Request body exceeds limit of {max_bytes} bytes"),
        ));
    }
    if req.body.len() as i64 > max_bytes {
        return Err((
            413,
            format!("Request body exceeds limit of {max_bytes} bytes"),
        ));
    }
    Ok(String::from_utf8_lossy(&req.body).into_owned())
}
