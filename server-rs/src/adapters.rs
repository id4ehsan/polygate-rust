//! Adapters to the already-ported crates. Honest seams:
//! - identity-rs: 30/45 exports; refresh/ensureFresh/onGateRejection/
//!   extractCatalog/getToolList stayed JS in this adapter (the
//!   backend's CutoverIdentity wires the cutover versions;
//!   createSessionId uses the cutover recipe here too). getToolList is
//!   composed here from getTools/getToolNames/applyToolOverrides
//!   (identity.js:2454); the rest are stubs that say so.
//! - proxy-rs: describe/setProxyUrl ported; netFetch's recorded port
//!   discards the Response (not serialisable), and testProxy returns the
//!   Bun-only error under Node. Transport here is a new blocking reqwest
//!   client honouring proxy-rs' configured proxy URL; test_proxy is
//!   implemented as a real probe through it (behaviour beyond the
//!   recorded slice — flagged in README).
//! - panel-rs: renderPanel ported.
//! - token-budget-rs: effectiveMaxTokens ported (catalog-cache slice
//!   inside it still separate from identity-rs state, per HANDOFF).

use crate::{
    AdminPanel, EgressProxy, Endpoints, GateVerdict, IdentityProvider, TokenBudget, TransportError,
    UpstreamResponse, get,
};
use serde_json::{Map, Value, json};

fn val_string(v: Result<Value, String>) -> String {
    v.ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

pub struct IdentityRsAdapter {
    pub tool_profile_scope: Option<String>,
    session_counter: std::sync::Mutex<u64>,
}
impl IdentityRsAdapter {
    pub fn new(tool_profile_scope: Option<String>) -> Self {
        IdentityRsAdapter {
            tool_profile_scope,
            session_counter: std::sync::Mutex::new(0),
        }
    }
}
impl IdentityProvider for IdentityRsAdapter {
    fn user_agent(&self) -> String {
        val_string(identity_rs::port::get_user_agent())
    }
    fn endpoints(&self, model_id: Option<&str>) -> Endpoints {
        let v = identity_rs::port::get_endpoints(match model_id {
            Some(m) => json!(m),
            None => Value::Null,
        })
        .unwrap_or(Value::Null);
        Endpoints {
            responses_url: get(&v, "responsesUrl")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
            chat_url: get(&v, "chatUrl")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
            models_url: get(&v, "modelsUrl")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
        }
    }
    fn tools(&self) -> Value {
        identity_rs::port::get_tools().unwrap_or(json!({}))
    }
    fn tool_list(&self, flat: bool, scope: Option<&str>, model_id: Option<&str>) -> Vec<Value> {
        // identity.js getToolList (2454-2503), composed from ported parts.
        // withDynamicDescription appends are NOT reproduced: dynamic
        // descriptions live in identity state identity-rs did not expose.
        let profile = self.tools();
        let available: Vec<String> = profile
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let mode = scope
            .map(String::from)
            .or_else(|| self.tool_profile_scope.clone())
            .unwrap_or_else(|| "core".into());
        let mut ordered: Vec<String> = if mode == "full" {
            let names = identity_rs::port::get_tool_names().unwrap_or(json!([]));
            let overridden = identity_rs::port::apply_tool_overrides(
                names,
                model_id.map(|m| json!(m)).unwrap_or(Value::Null),
            )
            .unwrap_or(json!([]));
            let list: Vec<String> = overridden
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .filter(|n| available.contains(n))
                        .collect()
                })
                .unwrap_or_default();
            if list.is_empty() {
                available.clone()
            } else {
                list
            }
        } else {
            let core: Vec<String> = crate::CORE_TOOL_NAMES
                .iter()
                .filter(|n| available.iter().any(|a| a == *n))
                .map(|s| s.to_string())
                .collect();
            if core.is_empty() {
                available.clone()
            } else {
                core
            }
        };
        for anchor in crate::GATE_ANCHOR_TOOL_NAMES {
            if !ordered.iter().any(|n| n == anchor) {
                ordered.push(anchor.to_string());
            }
        }
        ordered
            .iter()
            .filter_map(|name| {
                let def = get(&profile, name)?;
                let description = get(def, "description").cloned().unwrap_or(Value::Null);
                let parameters = get(def, "parameters").cloned().unwrap_or(Value::Null);
                Some(if flat {
                    json!({"type":"function","name":name,"description":description,
                           "parameters":parameters,"strict":false})
                } else {
                    json!({"type":"function","function":{"name":name,
                           "description":description,"parameters":parameters,"strict":false}})
                })
            })
            .collect()
    }
    fn catalog_verdict(&self, model_id: &str) -> Option<String> {
        identity_rs::port::get_catalog_verdict(json!(model_id))
            .ok()
            .and_then(|v| v.as_str().map(String::from))
    }
    fn model_facts(&self, model_id: &str) -> Option<Value> {
        identity_rs::port::get_model_facts(json!(model_id))
            .ok()
            .filter(|v| v.is_object())
    }
    fn resolve_model_alias(&self, lower: &str) -> Option<String> {
        identity_rs::port::resolve_model_alias(json!(lower))
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .filter(|s| !s.is_empty())
    }
    fn free_models(&self) -> Vec<String> {
        identity_rs::port::get_free_models()
            .ok()
            .and_then(|v| {
                v.as_array().map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
            })
            .unwrap_or_default()
    }
    fn build_gate_headers(&self, ctx: &Value) -> Map<String, Value> {
        let v = identity_rs::port::build_gate_headers(ctx.clone()).unwrap_or(Value::Null);
        get(&v, "headers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }
    fn state(&self) -> Value {
        identity_rs::port::get_state().unwrap_or(json!({}))
    }
    fn is_ip_abuse_rejection(&self, status: u16, msg: &str) -> bool {
        identity_rs::port::is_ip_abuse_rejection(json!(status), json!(msg))
            .map(|v| v.as_bool().unwrap_or(false))
            .unwrap_or(false)
    }
    fn create_session_id(&self) -> String {
        // identity.createSessionId(true): recipe prefix +
        // timestamp-derived id + CSPRNG suffix (identity-rs cutover).
        // The counter shape is only a last-resort fallback if the
        // recipe is unavailable; sending it normally would present a
        // session id the CLI never mints.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let minted = identity_rs::port::create_session_id(json!(true), json!(now_ms))
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .filter(|s| !s.is_empty());
        if let Some(id) = minted {
            return id;
        }
        let mut c = self.session_counter.lock().unwrap();
        *c += 1;
        format!("ses_{:026}", *c)
    }
    fn on_gate_rejection(&self, _status: u16, _err_type: &str, _msg: &str) -> GateVerdict {
        // identity onGateRejection (network refresh) not ported. Server
        // still retries once with fresh session/full tools, as original.
        GateVerdict {
            retry: false,
            reason: "identity-refresh-not-ported".into(),
        }
    }
}

pub struct TokenBudgetRsAdapter;
impl TokenBudget for TokenBudgetRsAdapter {
    fn effective_max_tokens(&self, requested: &Value, model_id: &str, body: &Value) -> Value {
        token_budget_rs::port::effective_max_tokens(
            requested.clone(),
            json!(model_id),
            body.clone(),
        )
        .unwrap_or(Value::Null)
    }
}

pub struct PanelRsAdapter;
impl AdminPanel for PanelRsAdapter {
    fn render_panel(&self, describe: &Value, version: &str, port: i64) -> String {
        panel_rs::port::render_panel(describe.clone(), json!({"version": version, "port": port}))
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default()
    }
}

/// Blocking transport honouring proxy-rs' configured proxy.
pub struct ProxyRsAdapter;
impl ProxyRsAdapter {
    fn client(&self) -> Result<reqwest::blocking::Client, TransportError> {
        let mut builder = reqwest::blocking::Client::builder()
            .no_proxy()
            .user_agent("Bun/1.4.4");
        let proxy_url = val_string(proxy_rs::port::get_proxy_url());
        if !proxy_url.is_empty() {
            // Explicit proxy overrides environment (Bun semantics).
            let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| {
                TransportError::new(format!("TypeError: fetch failed (bad proxy URL: {e})"))
            })?;
            builder = builder.proxy(proxy);
        } else {
            builder = identity_rs::port::cutover::apply_env_proxies(builder);
        }
        builder.build().map_err(|e| {
            TransportError::new(identity_rs::port::cutover::fetch_error_detail(&e, ""))
        })
    }
}
impl EgressProxy for ProxyRsAdapter {
    fn get_proxy_url(&self) -> String {
        val_string(proxy_rs::port::get_proxy_url())
    }
    fn describe(&self) -> Value {
        proxy_rs::port::describe().unwrap_or(json!({}))
    }
    fn set_proxy_url(&self, url: &str) -> Value {
        proxy_rs::port::set_proxy_url(json!(url))
            .unwrap_or_else(|e| json!({"ok": false, "error": e}))
    }
    fn test_proxy(&self, url: &str, probe_url: &str) -> Value {
        // proxy.js testProxy probes through the candidate; proxy-rs'
        // recorded slice returns the Bun-only error. This is a real
        // probe, not the recorded behaviour (README gap).
        let parsed = proxy_rs::port::parse_proxy_url(json!(url)).unwrap_or(json!({}));
        if get(&parsed, "ok").and_then(Value::as_bool) != Some(true) {
            return json!({"ok": false,
                "error": get(&parsed, "error").cloned().unwrap_or(Value::Null)});
        }
        let candidate = get(&parsed, "url").and_then(Value::as_str).unwrap_or("");
        let mut builder =
            reqwest::blocking::Client::builder().timeout(std::time::Duration::from_secs(10));
        if !candidate.is_empty() {
            match reqwest::Proxy::all(candidate) {
                Ok(p) => builder = builder.proxy(p),
                Err(e) => return json!({"ok": false, "error": e.to_string()}),
            }
        }
        match builder.build().and_then(|c| c.get(probe_url).send()) {
            Ok(res) => json!({"ok": res.status().is_success(), "status": res.status().as_u16()}),
            Err(e) => json!({"ok": false, "error": e.to_string()}),
        }
    }
    fn net_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, TransportError> {
        let client = self.client()?;
        let method = get(init, "method").and_then(Value::as_str).unwrap_or("GET");
        let mut request = client.request(
            method
                .parse::<reqwest::Method>()
                .map_err(|_| TransportError::new("TypeError: fetch failed"))?,
            url,
        );
        if let Some(headers) = get(init, "headers").and_then(Value::as_object) {
            for (name, value) in headers {
                if let Some(v) = value.as_str() {
                    request = request.header(name, v);
                }
            }
        }
        if let Some(body) = crate::upstream_body_bytes(init) {
            request = request.body(body);
        }
        let res = request.send().map_err(|e| {
            let detail = identity_rs::port::cutover::fetch_error_detail(&e, url);
            if e.is_timeout() {
                TransportError::timeout(detail)
            } else {
                TransportError::new(detail)
            }
        })?;
        let status = res.status().as_u16();
        let headers = res
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let body = res.text().unwrap_or_default();
        Ok(UpstreamResponse {
            status,
            headers,
            body,
        })
    }
}

/// Full module set from the ported crates.
pub fn full_modules() -> crate::ModuleSet {
    crate::ModuleSet::Full {
        proxy: Box::new(ProxyRsAdapter),
        panel: Box::new(PanelRsAdapter),
    }
}
