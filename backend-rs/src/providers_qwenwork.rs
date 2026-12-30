//! QwenWork provider surface (original `backend/qwenwork.ts`,
//! `qwenwork-auth.ts`, `qwenwork-options.ts`): PKCE device login,
//! token refresh, model-session mint/exchange, account pool
//! (quota/balance/history/problems), catalog with cached/fallback
//! degradation, and pooled chat over both wire formats
//! (`openai/chat-completions` passthrough and `anthropic/messages`
//! converted to chat SSE via the zai converter).
//!
//! State lives in `settings.qwenwork` (see [`ensure_qwenwork`]);
//! mutations land in the shared in-memory settings and persist on
//! the next settings save from the inference path, while admin
//! routes persist immediately — the same split as providers_zai.
//! Secrets (device token, refresh token, session access) never
//! leave this module except through the explicit export action in
//! admin_qwenwork; public shapes carry none of them.
//!
//! Transport seam: [`QwenHttp`] — production is the
//! [`RouteClient`] for the provider's resolved exit plan (exit
//! plans fail closed in transport/engines; env proxies apply to
//! direct clients), tests inject a mock upstream. The gateway base
//! is the upstream constant; `POLYGATE_QWEN_BASE` is a test seam
//! mirroring `POLYGATE_ZAI_CHAT_BASE`.
//!
//! Honest gaps: chat bodies are buffered before conversion (like
//! providers_zai; no incremental streaming), and there is no
//! generation-accounting hook in the Rust gateway yet, so usage
//! rows are not attributed to `qwenwork:<uid>` accounts here.

use crate::gateway::now_ms;
use crate::providers::{
    BoxFuture, ChatRequest, ChatResponse, RouteClient, SharedSettings, UpstreamError,
};
use crate::settings::new_uuid;
use base64::Engine;
use bytes::Bytes;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const QWEN_ID: &str = "qwenwork";
pub const QWEN_KIND: &str = "qwenwork";
pub const QWEN_BASE: &str = "https://gateway.qwenwork.ai";
pub const QWEN_SITE: &str = "https://qwenwork.ai/";

const CLIENT_ID: &str = "cc65e5fc-05bd-4f5d-a4e8-0df19aa3d75a";
const CLIENT_HEADERS: [(&str, &str); 8] = [
    ("x-qwenwork-version", "2.1.0"),
    ("x-qwenwork-release-version", "2.1.0-26120204"),
    ("x-qwenwork-build", "26120204"),
    ("x-qwenwork-platform", "win32"),
    ("x-qwenwork-arch", "x64"),
    ("x-qwenwork-channel", "stable"),
    ("x-qwenwork-app-mode", "standard"),
    ("user-agent", "node"),
];

pub fn qwen_base() -> String {
    std::env::var("POLYGATE_QWEN_BASE")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| QWEN_BASE.into())
}

pub fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(x)) => !x.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(_) => true,
    }
}
fn gw(status: u16, message: impl Into<String>) -> UpstreamError {
    UpstreamError::Gateway(status, "gateway_error", message.into())
}
fn gw_typed(status: u16, ty: &'static str, message: impl Into<String>) -> UpstreamError {
    UpstreamError::Gateway(status, ty, message.into())
}
pub fn status_of(e: &UpstreamError) -> u16 {
    match e {
        UpstreamError::Gateway(status, _, _) => *status,
        UpstreamError::Unsupported(_) => 501,
        UpstreamError::Transport(_) => 502,
    }
}
fn is_route_unavailable(e: &UpstreamError) -> bool {
    matches!(e, UpstreamError::Gateway(_, "route_unavailable", _))
}

// --- settings.qwenwork state ------------------------------------------------

/// `qPool()`: ensure `settings.qwenwork` exists with pool defaults
/// and return its object for mutation.
pub fn ensure_qwenwork(settings: &mut Value) -> &mut Map<String, Value> {
    if !settings.is_object() {
        *settings = json!({});
    }
    let root = settings.as_object_mut().unwrap();
    let entry = root
        .entry("qwenwork".to_string())
        .or_insert_with(|| json!({ "accounts": [], "strategy": "failover" }));
    if !entry.is_object() {
        *entry = json!({ "accounts": [], "strategy": "failover" });
    }
    let obj = entry.as_object_mut().unwrap();
    if obj.get("accounts").and_then(Value::as_array).is_none() {
        obj.insert("accounts".into(), json!([]));
    }
    if !truthy(obj.get("strategy")) {
        obj.insert("strategy".into(), json!("failover"));
    }
    obj
}

/// Read view of `settings.qwenwork` with defaults filled.
pub fn qwen_state(settings: &Value) -> Value {
    let mut clone = settings.clone();
    ensure_qwenwork(&mut clone);
    clone["qwenwork"].clone()
}

pub fn accounts(settings: &Value) -> Vec<Value> {
    qwen_state(settings)["accounts"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

pub fn account_by_uid(settings: &Value, uid: &str) -> Option<Value> {
    accounts(settings).into_iter().find(|a| s(a, "uid") == uid)
}

/// Mutate the pool object in shared settings (no persist; admin
/// callers persist through `AppState::update_settings` instead by
/// calling the `*_in` variants on a settings value).
pub fn mutate_pool<T>(
    settings: &SharedSettings,
    f: impl FnOnce(&mut Map<String, Value>) -> T,
) -> T {
    let mut guard = settings.lock().unwrap();
    f(ensure_qwenwork(&mut guard))
}

pub fn mutate_account<T>(
    settings: &SharedSettings,
    uid: &str,
    f: impl FnOnce(&mut Map<String, Value>) -> T,
) -> Option<T> {
    mutate_pool(settings, |pool| {
        let list = pool.get_mut("accounts")?.as_array_mut()?;
        let account = list.iter_mut().find(|a| s(a, "uid") == uid)?;
        let obj = account.as_object_mut()?;
        Some(f(obj))
    })
}

/// `usable()`: not paused/disabled/exceeded, credits not zero,
/// cooldown elapsed.
pub fn usable(a: &Value, now: i64) -> bool {
    a.get("paused").and_then(Value::as_bool) != Some(true)
        && a.get("disabled").and_then(Value::as_bool) != Some(true)
        && a.get("exceeded").and_then(Value::as_bool) != Some(true)
        && a.get("credits").and_then(Value::as_f64) != Some(0.0)
        && a.get("cooldown").and_then(Value::as_i64).unwrap_or(0) <= now
}

pub fn account_key(a: &Value) -> String {
    format!("qwenwork:{}", s(a, "uid"))
}

/// `problem()`: prepend {time, operation, code}, cap 20.
pub fn record_problem(account: &mut Map<String, Value>, operation: &str, code: u16, now: i64) {
    let mut list = account
        .get("problems")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    list.insert(
        0,
        json!({ "time": now, "operation": operation, "code": code }),
    );
    list.truncate(20);
    account.insert("problems".into(), Value::Array(list));
}

fn problem(settings: &SharedSettings, uid: &str, operation: &str, code: u16) {
    mutate_account(settings, uid, |a| {
        record_problem(a, operation, code, now_ms())
    });
}

// --- options (qwenwork-options.ts) ------------------------------------------

pub fn default_options() -> Value {
    json!({
        "paceMs": 500, "rateSeconds": 30, "balanceMinutes": 10,
        "refreshMinutes": 15, "loginMinutes": 5,
        "effort": "auto", "fallback": true,
    })
}

/// `options()`: defaults merged with saved `qwenwork.options`.
pub fn options(settings: &Value) -> Value {
    let mut out = default_options();
    if let Some(saved) = settings
        .pointer("/qwenwork/options")
        .and_then(Value::as_object)
    {
        for (k, v) in saved {
            out[k] = v.clone();
        }
    }
    out
}

fn opt_i64(opts: &Value, key: &str) -> i64 {
    opts.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// `saveOptions()`: strict integer bounds + effort/fallback enums.
/// Returns the normalized options to store.
pub fn validate_options(input: &Value) -> Result<Value, UpstreamError> {
    let mut next = default_options();
    for (key, lo, hi) in [
        ("paceMs", 100, 10000),
        ("rateSeconds", 5, 3600),
        ("balanceMinutes", 1, 60),
        ("refreshMinutes", 0, 1440),
        ("loginMinutes", 1, 30),
    ] {
        let value = input.get(key);
        let ok = value
            .and_then(Value::as_i64)
            .map(|n| n >= lo && n <= hi && value.map(|v| v.is_i64() || v.is_u64()).unwrap_or(false))
            .unwrap_or(false);
        if !ok {
            return Err(gw(400, format!("Invalid QwenWork setting {key}")));
        }
        next[key] = value.cloned().unwrap();
    }
    let effort = s(input, "effort");
    if !["auto", "low", "medium", "high", "none"].contains(&effort.as_str())
        || !input
            .get("fallback")
            .map(Value::is_boolean)
            .unwrap_or(false)
    {
        return Err(gw(400, "Invalid QwenWork settings."));
    }
    next["effort"] = json!(effort);
    next["fallback"] = input["fallback"].clone();
    Ok(next)
}

// --- fallback catalog + aliases ---------------------------------------------

const FALLBACK_DEFS: [(&str, &str, bool, f64, &str); 10] = [
    ("qwen3.8-flash", "Qwen3.8-Flash", true, 0.1, "low"),
    ("glm-5.3", "GLM-5.3", false, 1.3, "low"),
    ("gpt-6.1-sol", "Flagship (GPT-6.1-Sol)", true, 1.0, "low"),
    ("qwen4-max", "Qwen4-Max", true, 1.4, "high"),
    ("qwen3.8-max", "Qwen3.8-Max", true, 1.9, ""),
    ("deepseek-flash", "DeepSeek-V4.1-Flash", false, 0.2, "high"),
    ("glm-5.3-flash", "GLM-5.3-Flash", true, 0.2, "high"),
    ("kimi-k3.1-pro", "Kimi-K3.1-Pro", true, 2.6, "high"),
    ("minimax-m3.1-flash", "MiniMax-M3.1-Flash", true, 0.2, ""),
    ("minimax-m4", "MiniMax-M4", false, 0.72, "low"),
];

pub fn fallback_models() -> Vec<Value> {
    FALLBACK_DEFS
        .iter()
        .map(|(key, name, is_vl, price, effort)| {
            json!({
                "key": key,
                "i18n": { "display_name": { "en": name } },
                "is_vl": is_vl,
                "price_factor": price,
                "thinking_config": { "effort": effort },
                "is_reasoning": true,
                "max_input_tokens": if *key == "minimax-m4" { 500000 } else { 1000000 },
                "format": if key.starts_with("minimax-") || *key == "qwen4-max" {
                    "anthropic/messages"
                } else {
                    "openai/chat-completions"
                },
            })
        })
        .collect()
}

pub const ALIASES: [(&str, &str); 10] = [
    ("flash", "qwen3.8-flash"),
    ("standard", "qwen3.8-flash"),
    ("pro", "glm-5.3"),
    ("flagship", "gpt-6.1-sol"),
    ("deepseek-v4.1-flash", "deepseek-flash"),
    ("qwen-3.8-flash", "qwen3.8-flash"),
    ("qwen-3.8-max", "qwen3.8-max"),
    ("qwen-4-max", "qwen4-max"),
    ("minimax-m3.1", "minimax-m3.1-flash"),
    ("kimi-k3.1", "kimi-k3.1-pro"),
];

/// `qwenAlias()`: `qwenwork/flash`-style names resolve against the
/// enabled qwenwork provider's catalog (upstream id or display
/// name first, then the alias table). Returns the model row.
pub fn qwen_alias(requested: &str, settings: &Value, models: &[Value]) -> Option<Value> {
    let provider = settings
        .get("providers")
        .and_then(Value::as_array)?
        .iter()
        .find(|p| {
            s(p, "kind") == QWEN_KIND && p.get("enabled").and_then(Value::as_bool) == Some(true)
        })?;
    let pid = s(provider, "id");
    let sep = requested.as_bytes().get(pid.len()).copied()?;
    if sep != b'/' && sep != b':' {
        return None;
    }
    if !requested[..pid.len()].eq_ignore_ascii_case(&pid) {
        return None;
    }
    let name = requested[pid.len() + 1..].to_ascii_lowercase();
    let catalog: Vec<&Value> = models
        .iter()
        .filter(|m| s(m, "providerId") == pid)
        .collect();
    catalog
        .iter()
        .find(|m| {
            s(m, "upstreamId").to_ascii_lowercase() == name
                || s(m, "name").to_ascii_lowercase() == name
        })
        .or_else(|| {
            let target = ALIASES.iter().find(|(k, _)| *k == name).map(|(_, v)| *v)?;
            catalog.iter().find(|m| s(m, "upstreamId") == target)
        })
        .map(|m| (*m).clone())
}

/// `details()` minus the usage query (the Rust activity store has
/// no per-account usage read yet; the caller supplies `usage`).
pub fn account_details(account: &Value, usage: Value) -> Value {
    json!({
        "usage": usage,
        "problems": account.get("problems").cloned().unwrap_or(json!([])),
        "history": account.get("history").cloned().unwrap_or(json!([])),
        "plan": account.get("subscription").cloned().unwrap_or(json!({})),
        "balance": account.get("balance").cloned().unwrap_or(json!({})),
        "expires": account.get("expires").cloned().unwrap_or(Value::Null),
        "sessionExpires": account.pointer("/session/expires").cloned().unwrap_or(Value::Null),
        "checked": account.get("checked").cloned().unwrap_or(Value::Null),
        "balanceChecked": account.get("balanceChecked").cloned().unwrap_or(Value::Null),
        "accountModels": account.get("formats").and_then(Value::as_object).map(|f| f.len()).unwrap_or(0),
    })
}

// --- HTTP seam ---------------------------------------------------------------

pub struct QwenRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub timeout_ms: u64,
}
pub struct QwenResponse {
    pub status: u16,
    pub content_type: String,
    pub retry_after: Option<String>,
    pub body: Vec<u8>,
}
impl QwenResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Injectable QwenWork transport. Implementations must ride the
/// resolved exit plan and fail closed — never a silent direct dial
/// for a non-direct route (RouteClient::planned guarantees this).
pub trait QwenHttp: Send + Sync {
    fn send<'a>(&'a self, req: QwenRequest) -> BoxFuture<'a, Result<QwenResponse, UpstreamError>>;
}

impl QwenHttp for RouteClient {
    fn send<'a>(&'a self, req: QwenRequest) -> BoxFuture<'a, Result<QwenResponse, UpstreamError>> {
        Box::pin(async move {
            let mut builder = self
                .request(req.method, &req.url)
                .timeout(Duration::from_millis(req.timeout_ms));
            for (k, v) in &req.headers {
                builder = builder.header(k, v);
            }
            if let Some(body) = &req.body {
                builder = builder.body(body.clone());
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
                .unwrap_or("")
                .to_string();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
            Ok(QwenResponse {
                status,
                content_type,
                retry_after,
                body,
            })
        })
    }
}

/// Per-account async lock (single-flight refresh/mint, the
/// original's WeakMap promise sharing).
fn account_lock(uid: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    locks
        .lock()
        .unwrap()
        .entry(uid.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

// --- auth (qwenwork-auth.ts) -------------------------------------------------

fn expires_ms(value: Option<&Value>, ttl_ms: i64) -> i64 {
    let n = match value {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => crate::tempmail::parse_date_ms(text) as f64,
        _ => 0.0,
    };
    if n > 0.0 {
        if n < 1e12 {
            (n * 1000.0) as i64
        } else {
            n as i64
        }
    } else {
        now_ms() + ttl_ms
    }
}

struct Identity {
    token: String,
    refresh: String,
    expires: i64,
    uid: String,
    name: String,
}

fn identity(d: &Value) -> Result<Identity, UpstreamError> {
    let token = {
        let t = s(d, "device_token");
        let t = if t.trim().is_empty() {
            s(d, "token")
        } else {
            t
        };
        t.trim().to_string()
    };
    if token.is_empty() {
        return Err(gw(502, "QwenWork did not issue an account token."));
    }
    let claims: Value = token
        .split('.')
        .nth(1)
        .and_then(|part| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .ok()
        })
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(json!({}));
    let pick = |fields: &[&str], from_claims: bool| -> String {
        for f in fields {
            let v = if from_claims { s(&claims, f) } else { s(d, f) };
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
        String::new()
    };
    let uid = {
        let v = pick(&["user_id"], false);
        if !v.is_empty() {
            v
        } else {
            pick(&["user_id", "sub"], true)
        }
    };
    let name = {
        let v = pick(&["user_name"], false);
        if !v.is_empty() {
            v
        } else {
            pick(&["username", "email"], true)
        }
    };
    let expires_value = d
        .get("expires_at")
        .filter(|v| truthy(Some(v)))
        .cloned()
        .or_else(|| claims.get("exp").cloned());
    let ttl = (d
        .get("expires_in")
        .and_then(Value::as_f64)
        .unwrap_or(604800.0)
        * 1000.0) as i64;
    Ok(Identity {
        token,
        refresh: s(d, "refresh_token").trim().to_string(),
        expires: expires_ms(expires_value.as_ref(), ttl),
        uid,
        name,
    })
}

/// `request()`: JSON call to the gateway base with client headers.
/// Poll 404/502/503/504 reads as "not done yet" (`{}`).
async fn request(
    http: &dyn QwenHttp,
    path: &str,
    token: &str,
    body: Option<Value>,
    extra: &[(&str, &str)],
) -> Result<Value, UpstreamError> {
    let polling = path.starts_with("/api/v1/deviceToken/poll?");
    let mut headers: Vec<(String, String)> = vec![
        ("accept".into(), "application/json".into()),
        ("content-type".into(), "application/json".into()),
        ("x-request-id".into(), new_uuid()),
    ];
    for (k, v) in CLIENT_HEADERS {
        headers.push((k.into(), v.into()));
    }
    if !token.is_empty() {
        headers.push(("authorization".into(), format!("Bearer {token}")));
    }
    for (k, v) in extra {
        // Extra headers replace defaults (user-agent override).
        headers.retain(|(name, _)| name != k);
        headers.push((k.to_string(), v.to_string()));
    }
    let resp = http
        .send(QwenRequest {
            method: if body.is_some() { "POST" } else { "GET" },
            url: format!("{}{}", qwen_base(), path),
            headers,
            body: body.as_ref().map(|b| b.to_string()),
            timeout_ms: 20_000,
        })
        .await
        .map_err(|e| match e {
            UpstreamError::Gateway(..) => e,
            _ => gw(502, "Cannot reach QwenWork. Check the provider route."),
        })?;
    if !resp.ok() {
        if polling && [404, 502, 503, 504].contains(&resp.status) {
            return Ok(json!({}));
        }
        return Err(gw(
            resp.status,
            format!("QwenWork returned HTTP {}.", resp.status),
        ));
    }
    serde_json::from_slice(&resp.body).map_err(|_| gw(502, "Invalid QwenWork response."))
}

/// `authorize()`: refresh the device token when within a minute of
/// expiry; 400/401/403 refresh failures disable the account.
async fn authorize(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    uid: &str,
) -> Result<(), UpstreamError> {
    let account = account_by_uid(&settings.lock().unwrap(), uid)
        .ok_or_else(|| gw(400, "Invalid QwenWork account operation."))?;
    if account.get("expires").and_then(Value::as_i64).unwrap_or(0) > now_ms() + 60_000 {
        return Ok(());
    }
    let lock = account_lock(uid);
    let _guard = lock.lock().await;
    // Re-read under the lock: a concurrent refresh may have landed.
    let account = account_by_uid(&settings.lock().unwrap(), uid)
        .ok_or_else(|| gw(400, "Invalid QwenWork account operation."))?;
    if account.get("expires").and_then(Value::as_i64).unwrap_or(0) > now_ms() + 60_000 {
        return Ok(());
    }
    let refresh = s(&account, "refresh");
    if refresh.is_empty() {
        return Err(gw(401, "Sign in to QwenWork again."));
    }
    let result = async {
        let d = request(
            http,
            "/api/v1/deviceToken/refresh",
            "",
            Some(json!({
                "client_id": CLIENT_ID,
                "redirect_uri": "qwenwork://",
                "refresh_token": refresh,
            })),
            &[],
        )
        .await?;
        let next = identity(&d)?;
        if !next.uid.is_empty() && next.uid != uid {
            return Err(gw(401, "QwenWork account changed. Sign in again."));
        }
        mutate_account(settings, uid, |a| {
            a.insert("token".into(), json!(next.token));
            if !next.refresh.is_empty() {
                a.insert("refresh".into(), json!(next.refresh));
            }
            a.insert("expires".into(), json!(next.expires));
        });
        Ok::<(), UpstreamError>(())
    }
    .await;
    if let Err(e) = &result {
        if [400, 401, 403].contains(&status_of(e)) {
            mutate_account(settings, uid, |a| {
                a.insert("disabled".into(), json!(true));
            });
        }
    }
    result
}

/// `accountRead()`: authorized GET, one re-auth retry on 401.
pub async fn account_read(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    uid: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> Result<Value, UpstreamError> {
    authorize(http, settings, uid).await?;
    let token = account_by_uid(&settings.lock().unwrap(), uid)
        .map(|a| s(&a, "token"))
        .unwrap_or_default();
    match request(http, path, &token, None, extra).await {
        Ok(v) => Ok(v),
        Err(e) if status_of(&e) == 401 => {
            mutate_account(settings, uid, |a| {
                a.insert("expires".into(), json!(0));
            });
            authorize(http, settings, uid).await?;
            let token = account_by_uid(&settings.lock().unwrap(), uid)
                .map(|a| s(&a, "token"))
                .unwrap_or_default();
            request(http, path, &token, None, extra).await
        }
        Err(e) => Err(e),
    }
}

fn valid_base(raw: &str) -> Result<String, UpstreamError> {
    let parsed =
        reqwest::Url::parse(raw).map_err(|_| gw(502, "Unexpected QwenWork model endpoint."))?;
    let host = parsed.host_str().unwrap_or("");
    // api.qwenwork.ai (no digit) is dead live (404 empty,
    // 2026-12-28 audit); only api<digits> bases are accepted.
    let host_ok = host.starts_with("api")
            && host.ends_with(".qwenwork.ai")
            && !host[3..host.len() - ".qwenwork.ai".len()].is_empty()
            && host[3..host.len() - ".qwenwork.ai".len()]
                .bytes()
                .all(|b| b.is_ascii_digit());
    // Test seam: an explicitly configured POLYGATE_QWEN_BASE origin
    // is also a valid session base (mock upstreams in tests).
    let seam_ok = std::env::var("POLYGATE_QWEN_BASE")
        .map(|base| {
            reqwest::Url::parse(base.trim_end_matches('/'))
                .map(|u| u.origin() == parsed.origin())
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if parsed.scheme() != "https" && !seam_ok
        || (!host_ok && !seam_ok)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some() && !seam_ok
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(gw(502, "Unexpected QwenWork model endpoint."));
    }
    Ok(parsed.origin().ascii_serialization())
}

/// `qSession()`: reuse/exchange/mint the model session. Returns
/// the session object `{id, access, base, expires}`.
pub async fn q_session(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    uid: &str,
) -> Result<Value, UpstreamError> {
    let lock = account_lock(&format!("session:{uid}"));
    let _guard = lock.lock().await;
    let account = account_by_uid(&settings.lock().unwrap(), uid)
        .ok_or_else(|| gw(400, "Invalid QwenWork account operation."))?;
    let old = account.get("session").cloned().filter(|v| v.is_object());
    if let Some(old) = &old {
        valid_base(&s(old, "base"))?;
        if old.get("expires").and_then(Value::as_i64).unwrap_or(0) > now_ms() + 60_000 {
            return Ok(old.clone());
        }
        // Exchange the expiring access token first.
        let mut headers: Vec<(String, String)> = vec![
            (
                "authorization".into(),
                format!("Bearer {}", s(old, "access")),
            ),
            ("x-session-id".into(), s(old, "id")),
            ("content-type".into(), "application/json".into()),
        ];
        for (k, v) in CLIENT_HEADERS {
            headers.push((k.into(), v.into()));
        }
        if let Ok(resp) = http
            .send(QwenRequest {
                method: "POST",
                url: format!("{}/v1/access-tokens/exchange", s(old, "base")),
                headers,
                body: Some(json!({ "ttl_ms": 7200000 }).to_string()),
                timeout_ms: 15_000,
            })
            .await
        {
            if resp.ok() {
                if let Ok(d) = serde_json::from_slice::<Value>(&resp.body) {
                    let access = s(&d, "access_token").trim().to_string();
                    if !access.is_empty() {
                        let mut session = old.clone();
                        session["access"] = json!(access);
                        session["expires"] = json!(expires_ms(
                            d.get("expires_at_ms")
                                .filter(|v| truthy(Some(v)))
                                .or_else(|| d.get("expires_at")),
                            7_200_000,
                        ));
                        let stored = session.clone();
                        mutate_account(settings, uid, |a| {
                            a.insert("session".into(), stored);
                        });
                        return Ok(session);
                    }
                }
            }
        }
    }
    let id = old
        .as_ref()
        .map(|o| s(o, "id"))
        .filter(|id| !id.is_empty())
        .unwrap_or_else(new_uuid);
    authorize(http, settings, uid).await?;
    let mint = |settings: &SharedSettings| {
        let token = account_by_uid(&settings.lock().unwrap(), uid)
            .map(|a| s(&a, "token"))
            .unwrap_or_default();
        let id = id.clone();
        let uid = uid.to_string();
        async move {
            request(
                http,
                "/api/desktop-sessions",
                &token,
                Some(json!({ "session_id": id })),
                &[("x-qwenwork-user-id", &uid)],
            )
            .await
        }
    };
    let d = match mint(settings).await {
        Ok(d) => d,
        Err(e) if status_of(&e) == 401 => {
            mutate_account(settings, uid, |a| {
                a.insert("expires".into(), json!(0));
            });
            authorize(http, settings, uid).await?;
            mint(settings).await?
        }
        Err(e) => return Err(e),
    };
    let access = s(&d, "access_token").trim().to_string();
    if access.is_empty() {
        return Err(gw(502, "QwenWork did not issue a model session."));
    }
    let base_raw = {
        let b = s(&d, "base_url");
        if b.is_empty() {
            "https://api1.qwenwork.ai".to_string()
        } else {
            b
        }
    };
    let session = json!({
        "id": ({
            let sid = s(&d, "session_id").trim().to_string();
            if sid.is_empty() { id } else { sid }
        }),
        "access": access,
        "base": valid_base(&base_raw)?,
        "expires": expires_ms(
            d.get("expires_at_ms"),
            d.get("ttl_ms").and_then(Value::as_i64).filter(|n| *n != 0).unwrap_or(7_200_000),
        ),
    });
    let stored = session.clone();
    mutate_account(settings, uid, |a| {
        a.insert("session".into(), stored);
    });
    Ok(session)
}

/// `quota()`: plan + remaining credits + history (cap 100).
pub async fn quota(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    uid: &str,
) -> Result<(), UpstreamError> {
    let result = account_read(
        http,
        settings,
        uid,
        "/api/v1/adapter/user/account-context?include=user,plan,quota",
        &[("user-agent", "qoderwork/2.1.0")],
    )
    .await?;
    let data = result.get("data").cloned().unwrap_or(result);
    let plan = data.get("plan").cloned().unwrap_or(json!({}));
    let quota_obj = data.get("quota").cloned().unwrap_or(json!({}));
    let remaining = quota_obj
        .get("remaining")
        .filter(|v| !v.is_null())
        .or_else(|| quota_obj.get("available").filter(|v| !v.is_null()))
        .and_then(Value::as_f64)
        .or_else(|| {
            if quota_obj.get("exceeded").and_then(Value::as_bool) == Some(true) {
                Some(0.0)
            } else {
                None
            }
        })
        .ok_or_else(|| gw(502, "QwenWork did not report remaining quota."))?;
    let now = now_ms();
    mutate_account(settings, uid, |a| {
        a.insert(
            "plan".into(),
            json!(plan
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()),
        );
        let mut subscription = Map::new();
        if let Some(obj) = plan.as_object() {
            for key in [
                "name",
                "pid",
                "type",
                "status",
                "expires_at",
                "start_at",
                "end_at",
                "renew_at",
                "billing_cycle",
                "auto_renew",
                "tier",
            ] {
                if let Some(v) = obj.get(key) {
                    if v.is_number() || v.is_boolean() || v.is_string() {
                        subscription.insert(key.into(), v.clone());
                    }
                }
            }
        }
        a.insert("subscription".into(), Value::Object(subscription));
        let before = a.get("credits").and_then(Value::as_f64);
        if let Some(before) = before {
            if before != remaining {
                let mut history = a
                    .get("history")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                history.insert(
                    0,
                    json!({
                        "time": iso_utc(now),
                        "before": before,
                        "after": remaining,
                        "delta": remaining - before,
                    }),
                );
                history.truncate(100);
                a.insert("history".into(), Value::Array(history));
            }
        }
        a.insert(
            "exceeded".into(),
            json!(
                quota_obj.get("exceeded").and_then(Value::as_bool) == Some(true)
                    || remaining <= 0.0
            ),
        );
        a.insert("credits".into(), json!(remaining));
        a.insert(
            "total".into(),
            quota_obj
                .get("total")
                .filter(|v| v.is_number())
                .cloned()
                .unwrap_or(Value::Null),
        );
        a.insert("checked".into(), json!(now));
    });
    Ok(())
}

/// `readBalance()`: numeric balance fields only.
pub async fn read_balance(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    uid: &str,
) -> Result<Value, UpstreamError> {
    let payload = account_read(
        http,
        settings,
        uid,
        "/api/v1/adapter/user/balance",
        &[("user-agent", "qoderwork/2.1.0")],
    )
    .await?;
    let data = payload.get("data").cloned().unwrap_or(payload);
    let mut balance = Map::new();
    if let Some(obj) = data.as_object() {
        for key in [
            "balance",
            "available",
            "remaining",
            "credits",
            "total",
            "used",
        ] {
            if let Some(v) = obj.get(key).filter(|v| v.is_number()) {
                balance.insert(key.into(), v.clone());
            }
        }
    }
    if balance.is_empty() {
        return Err(gw(502, "QwenWork did not report a numeric balance."));
    }
    let balance = Value::Object(balance);
    let stored = balance.clone();
    mutate_account(settings, uid, |a| {
        a.insert("balance".into(), stored);
        a.insert("balanceChecked".into(), json!(now_ms()));
    });
    Ok(json!({ "balance": balance }))
}

pub fn iso_utc(now: i64) -> String {
    crate::gateway::iso_now(now)
}

// --- pending PKCE login ------------------------------------------------------

pub struct PendingLogin {
    pub nonce: String,
    pub verifier: String,
    pub expires: i64,
    pub busy: bool,
    pub expected: Option<String>,
    /// Resolved exit route for poll/quota (ephemeral signup route
    /// or the provider's route at start time).
    pub route: Value,
    pub require_credits: bool,
}

fn pending() -> &'static Mutex<HashMap<String, PendingLogin>> {
    static PENDING: OnceLock<Mutex<HashMap<String, PendingLogin>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn pending_route(state: &str) -> Option<Value> {
    pending()
        .lock()
        .unwrap()
        .get(state)
        .map(|p| p.route.clone())
}
pub fn cancel_login(state: &str) {
    pending().lock().unwrap().remove(state);
}
pub fn pending_count() -> usize {
    pending().lock().unwrap().len()
}

fn percent_encode(text: &str) -> String {
    crate::tempmail::percent_encode(text)
}

/// `startLogin()`: PKCE S256 device flow. Returns
/// `{state, timeout, url}` for the dashboard/browser.
pub fn start_login(
    settings: &SharedSettings,
    expected: Option<&str>,
    route: Value,
    timeout_ms: Option<i64>,
    require_credits: bool,
) -> Result<Value, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    if pending_count() >= 20 {
        return Err(gw(429, "Too many pending QwenWork logins."));
    }
    if let Some(expected) = expected {
        if !accounts(&snapshot).iter().any(|a| s(a, "uid") == expected) {
            return Err(gw(400, "Invalid QwenWork account operation."));
        }
    }
    let verifier = {
        let mut buf = [0u8; 48];
        getrandom::fill(&mut buf).expect("CSPRNG failure");
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
    };
    let nonce = new_uuid();
    let state = new_uuid();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(verifier.as_bytes()));
    let callback = format!(
        "{}/device/selectAccounts?client_id={}&redirect_uri={}&challenge={}&challenge_method=S256&nonce={}&machine_id={}",
        qwen_base(),
        percent_encode(CLIENT_ID),
        percent_encode("qwenwork://"),
        percent_encode(&challenge),
        percent_encode(&nonce),
        new_uuid(),
    );
    let timeout =
        timeout_ms.unwrap_or_else(|| opt_i64(&options(&snapshot), "loginMinutes") * 60_000);
    pending().lock().unwrap().insert(
        state.clone(),
        PendingLogin {
            nonce,
            verifier,
            expires: now_ms() + timeout,
            busy: false,
            expected: expected.map(str::to_string),
            route,
            require_credits,
        },
    );
    Ok(json!({
        "state": state,
        "timeout": timeout,
        "url": format!(
            "{}/users/sign-in?biz_variant=qoderwork&oauth_callback={}",
            qwen_base(),
            percent_encode(&callback)
        ),
    }))
}

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid.len() <= 200
        && uid.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'+' | b'-')
        })
}

/// `pollLogin()`: one deviceToken poll; on success the account is
/// merged into the pool (metadata preserved) and quota read.
/// `requireCredits` (signup) rejects 0-credit/unverified accounts
/// without importing them: `{done, rejected, reason, …}`.
pub async fn poll_login(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    state: &str,
) -> Result<Value, UpstreamError> {
    let (nonce, verifier, expected, require_credits) = {
        let mut guard = pending().lock().unwrap();
        let Some(entry) = guard.get_mut(state) else {
            return Err(gw(400, "Login expired. Start again."));
        };
        if entry.expires <= now_ms() {
            guard.remove(state);
            return Err(gw(400, "Login expired. Start again."));
        }
        if entry.busy {
            return Ok(json!({ "done": false }));
        }
        entry.busy = true;
        (
            entry.nonce.clone(),
            entry.verifier.clone(),
            entry.expected.clone(),
            entry.require_credits,
        )
    };
    let finish = |settings: &SharedSettings| {
        let _ = settings;
        if let Some(entry) = pending().lock().unwrap().get_mut(state) {
            entry.busy = false;
        }
    };
    let result = poll_login_inner(
        http,
        settings,
        state,
        &nonce,
        &verifier,
        expected,
        require_credits,
    )
    .await;
    finish(settings);
    result
}

#[allow(clippy::too_many_arguments)]
async fn poll_login_inner(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    state: &str,
    nonce: &str,
    verifier: &str,
    expected: Option<String>,
    require_credits: bool,
) -> Result<Value, UpstreamError> {
    let d = request(
        http,
        &format!(
            "/api/v1/deviceToken/poll?nonce={}&verifier={}&challenge_method=S256",
            percent_encode(nonce),
            percent_encode(verifier)
        ),
        "",
        None,
        &[],
    )
    .await?;
    if !truthy(d.get("token")) && !truthy(d.get("device_token")) {
        return Ok(json!({ "done": false }));
    }
    if !pending().lock().unwrap().contains_key(state) {
        return Err(gw(400, "Invalid QwenWork account operation."));
    }
    let login = identity(&d)?;
    if !valid_uid(&login.uid) {
        return Err(gw(502, "Missing QwenWork account identity."));
    }
    if let Some(expected) = &expected {
        if &login.uid != expected {
            cancel_login(state);
            return Err(gw(
                409,
                "The signed-in account does not match this profile. Choose the matching account in your browser.",
            ));
        }
    }
    // Merge over the existing account row (group/remark/credits/
    // history/session metadata preserved, disabled cleared).
    let merged = {
        let snapshot = settings.lock().unwrap().clone();
        let old = account_by_uid(&snapshot, &login.uid).unwrap_or(json!({}));
        let mut a = old.clone();
        a["uid"] = json!(login.uid);
        a["name"] = json!(if login.name.is_empty() {
            let old_name = s(&old, "name");
            if old_name.is_empty() {
                login.uid.clone()
            } else {
                old_name
            }
        } else {
            login.name.clone()
        });
        a["token"] = json!(login.token);
        a["refresh"] = json!(login.refresh);
        a["expires"] = json!(login.expires);
        a["paused"] = old.get("paused").cloned().unwrap_or(json!(false));
        a["disabled"] = json!(false);
        a["group"] = old.get("group").cloned().unwrap_or(json!(""));
        a["remark"] = old.get("remark").cloned().unwrap_or(json!(""));
        a["credits"] = old.get("credits").cloned().unwrap_or(Value::Null);
        a["total"] = old.get("total").cloned().unwrap_or(Value::Null);
        a["history"] = old.get("history").cloned().unwrap_or(json!([]));
        a
    };
    let uid = login.uid.clone();
    let name = s(&merged, "name");
    if require_credits {
        // Stage the account only long enough to read quota; a
        // rejected account must not land in the pool. Quota reads
        // through the shared pool, so stage, check, then keep or
        // remove (restoring any previous row on rejection).
        let previous = account_by_uid(&settings.lock().unwrap(), &uid);
        upsert_account(settings, merged);
        let retry_delay = if std::env::var("POLYGATE_QWEN_SIGNUP_POLL_MS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .map(|n| n > 0)
            .unwrap_or(false)
        {
            20
        } else {
            2000
        };
        let mut quota_ok = quota(http, settings, &uid).await.is_ok();
        let credits_of = |settings: &SharedSettings| {
            account_by_uid(&settings.lock().unwrap(), &uid)
                .and_then(|a| a.get("credits").and_then(Value::as_f64))
        };
        let exceeded_of = |settings: &SharedSettings| {
            account_by_uid(&settings.lock().unwrap(), &uid)
                .map(|a| a.get("exceeded").and_then(Value::as_bool) == Some(true))
                .unwrap_or(false)
        };
        if !quota_ok
            || credits_of(settings).map(|c| c <= 0.0).unwrap_or(true)
            || exceeded_of(settings)
        {
            tokio::time::sleep(Duration::from_millis(retry_delay)).await;
            quota_ok = quota(http, settings, &uid).await.is_ok();
        }
        cancel_login(state);
        let credits = credits_of(settings);
        if !quota_ok || credits.map(|c| c <= 0.0).unwrap_or(true) || exceeded_of(settings) {
            // Restore the previous row (or drop the staged one).
            mutate_pool(settings, |pool| {
                if let Some(list) = pool.get_mut("accounts").and_then(Value::as_array_mut) {
                    list.retain(|a| s(a, "uid") != uid);
                    if let Some(prev) = previous {
                        list.push(prev);
                    }
                }
            });
            return Ok(json!({
                "done": true,
                "rejected": true,
                "uid": uid,
                "name": name,
                "credits": credits.unwrap_or(0.0),
                "reason": if credits == Some(0.0) || exceeded_of(settings) {
                    "Skipped · 0 credits"
                } else {
                    "Skipped · credits unverified"
                },
            }));
        }
        return Ok(json!({
            "done": true, "uid": uid, "name": name, "credits": credits,
        }));
    }
    upsert_account(settings, merged);
    cancel_login(state);
    let _ = quota(http, settings, &uid).await;
    let credits = account_by_uid(&settings.lock().unwrap(), &uid)
        .and_then(|a| a.get("credits").cloned())
        .unwrap_or(Value::Null);
    Ok(json!({ "done": true, "uid": uid, "name": name, "credits": credits }))
}

pub fn upsert_account(settings: &SharedSettings, account: Value) {
    let uid = s(&account, "uid");
    mutate_pool(settings, |pool| {
        if let Some(list) = pool.get_mut("accounts").and_then(Value::as_array_mut) {
            if let Some(slot) = list.iter_mut().find(|a| s(a, "uid") == uid) {
                *slot = account;
            } else {
                list.push(account);
            }
        }
    });
}

// --- catalog (qwenwork.ts) ---------------------------------------------------

/// `qwenModels()`: normalize one account's chat-modes catalog.
/// Frontier duplicates replace earlier entries; disabled/blank/
/// whitespace ids and unknown formats are dropped.
pub fn qwen_models(data: &Value) -> Result<Vec<Value>, UpstreamError> {
    let Some(catalog) = data.get("catalog").and_then(Value::as_array) else {
        return Err(gw(502, "QwenWork catalog unavailable."));
    };
    let fallbacks = fallback_models();
    let mut models: Vec<Value> = Vec::new();
    for entry in catalog {
        if !entry.is_object() || entry.get("enable").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        let id = s(entry, "key");
        if id.is_empty() || id.len() >= 200 || id.chars().any(char::is_whitespace) {
            continue;
        }
        let existing = models.iter().position(|m| s(m, "id") == id);
        if existing.is_some() && entry.get("frontier").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let format = {
            let given = s(entry, "format");
            if !given.is_empty() {
                given
            } else if ["qwen4-max", "minimax-m4", "minimax-m3.1-flash"].contains(&id.as_str()) {
                "anthropic/messages".into()
            } else {
                "openai/chat-completions".into()
            }
        };
        if !["openai/chat-completions", "anthropic/messages"].contains(&format.as_str()) {
            continue;
        }
        let defaults = fallbacks.iter().find(|m| s(m, "key") == id);
        let name = entry
            .pointer("/i18n/display_name/en")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                defaults.and_then(|d| {
                    d.pointer("/i18n/display_name/en")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
            })
            .unwrap_or_else(|| id.clone());
        let effort = entry
            .pointer("/model_params/reasoning_effort")
            .and_then(Value::as_str)
            .or_else(|| {
                entry
                    .pointer("/thinking_config/effort")
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                defaults.and_then(|d| d.pointer("/thinking_config/effort").and_then(Value::as_str))
            })
            .unwrap_or("");
        let vision = entry
            .get("is_vl")
            .and_then(Value::as_bool)
            .or_else(|| defaults.and_then(|d| d.get("is_vl").and_then(Value::as_bool)))
            .unwrap_or(false);
        let context_length = entry
            .get("max_input_tokens")
            .and_then(Value::as_f64)
            .filter(|n| *n != 0.0)
            .or_else(|| defaults.and_then(|d| d.get("max_input_tokens").and_then(Value::as_f64)))
            .unwrap_or(0.0);
        let mut model = json!({
            "id": id,
            "name": name,
            "format": format,
            "region": if format == "anthropic/messages" { "Messages" } else { "Chat" },
            "aliases": ALIASES.iter().filter(|(_, target)| *target == id).map(|(k, _)| *k).collect::<Vec<_>>(),
            "effort": effort,
            "toggle": entry.get("supports_thinking_toggle").and_then(Value::as_bool)
                .unwrap_or(["glm-5.3", "glm-5.3-flash"].contains(&id.as_str())),
            "context_length": context_length,
            "maxOutput": entry.get("max_output_tokens").and_then(Value::as_f64).unwrap_or(0.0),
            "credits": entry.get("price_factor").and_then(Value::as_f64)
                .map(|n| format!("×{}", trim_number(n))).unwrap_or_default(),
            "vendor": "QwenWork",
            "reasoning": entry.get("is_reasoning").and_then(Value::as_bool) != Some(false),
            "tool_call": entry.get("supports_tools").and_then(Value::as_bool) != Some(false),
        });
        if vision {
            model["modalities"] = json!({ "input": ["text", "image"] });
        }
        match existing {
            Some(at) => models[at] = model,
            None => models.push(model),
        }
    }
    if models.is_empty() {
        return Err(gw(
            502,
            "QwenWork returned no supported models. Check plan access.",
        ));
    }
    Ok(models)
}

fn trim_number(n: f64) -> String {
    if n == n.trunc() {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// `qwenCatalog()`: union over enabled accounts; a 5xx account
/// failure degrades to its cached catalog (or the fallback list)
/// when `options.fallback` is on, unless the route is unavailable.
/// Successful reads refresh each account's `catalog`/`formats`.
pub async fn catalog(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
) -> Result<Vec<Value>, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    let pool_accounts: Vec<Value> = accounts(&snapshot)
        .into_iter()
        .filter(|a| {
            a.get("disabled").and_then(Value::as_bool) != Some(true)
                && a.get("paused").and_then(Value::as_bool) != Some(true)
        })
        .collect();
    if pool_accounts.is_empty() {
        return Err(gw(400, "Add or resume a QwenWork account first."));
    }
    let fallback_enabled = options(&snapshot)["fallback"].as_bool() == Some(true);
    let mut results: Vec<Result<Vec<Value>, UpstreamError>> = Vec::new();
    for account in &pool_accounts {
        let uid = s(account, "uid");
        let result = async {
            let data = account_read(http, settings, &uid, "/api/desktop/chat-modes", &[]).await?;
            qwen_models(&data)
        }
        .await;
        match result {
            Ok(models) => results.push(Ok(models)),
            Err(e) => {
                let code = status_of(&e);
                problem(settings, &uid, "Catalog", code);
                let disabled_now = account_by_uid(&settings.lock().unwrap(), &uid)
                    .map(|a| a.get("disabled").and_then(Value::as_bool) == Some(true))
                    .unwrap_or(false);
                if !fallback_enabled || code < 500 || disabled_now || is_route_unavailable(&e) {
                    results.push(Err(e));
                } else {
                    let cached = account
                        .get("catalog")
                        .and_then(Value::as_array)
                        .filter(|c| !c.is_empty())
                        .cloned();
                    let (list, source) = match cached {
                        Some(cached) => (cached, "Cached"),
                        None => (
                            qwen_models(&json!({ "catalog": fallback_models() }))?,
                            "Fallback",
                        ),
                    };
                    results.push(Ok(list
                        .into_iter()
                        .map(|mut m| {
                            m["source"] = json!(source);
                            m
                        })
                        .collect()));
                }
            }
        }
    }
    // Merge: live entries win over sourced (cached/fallback) ones;
    // accounts removed/paused/disabled mid-read are skipped.
    let current = settings.lock().unwrap().clone();
    let mut merged: Vec<Value> = Vec::new();
    for (i, result) in results.iter().enumerate() {
        let uid = s(&pool_accounts[i], "uid");
        let Some(now_account) = account_by_uid(&current, &uid) else {
            continue;
        };
        if now_account.get("paused").and_then(Value::as_bool) == Some(true)
            || now_account.get("disabled").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        if let Ok(list) = result {
            for model in list {
                let id = s(model, "id");
                match merged.iter().position(|m| s(m, "id") == id) {
                    Some(at) => {
                        if model.get("source").is_none() {
                            merged[at] = model.clone();
                        }
                    }
                    None => merged.push(model.clone()),
                }
            }
        }
    }
    let first_failure = results.iter().find_map(|r| r.as_ref().err());
    if let Some(failure) = first_failure {
        let missing_known = pool_accounts.iter().enumerate().any(|(i, a)| {
            results[i].is_err()
                && a.get("formats")
                    .and_then(Value::as_object)
                    .map(|formats| {
                        formats
                            .keys()
                            .any(|id| !merged.iter().any(|m| s(m, "id") == *id))
                    })
                    .unwrap_or(false)
        });
        if merged.is_empty() || missing_known {
            return Err(UpstreamError::Gateway(
                status_of(failure),
                match failure {
                    UpstreamError::Gateway(_, ty, _) => ty,
                    _ => "gateway_error",
                },
                failure.to_string(),
            ));
        }
    }
    if merged.is_empty() {
        return Err(gw(503, "No QwenWork accounts available."));
    }
    for (i, result) in results.iter().enumerate() {
        if let Ok(list) = result {
            let uid = s(&pool_accounts[i], "uid");
            let live = list
                .first()
                .map(|m| m.get("source").is_none())
                .unwrap_or(false);
            let list = list.clone();
            mutate_account(settings, &uid, |a| {
                if live {
                    a.insert("catalog".into(), Value::Array(list.clone()));
                }
                let formats: Map<String, Value> = list
                    .iter()
                    .map(|m| (s(m, "id"), m["format"].clone()))
                    .collect();
                a.insert("formats".into(), Value::Object(formats));
            });
        }
    }
    Ok(merged)
}

/// `qwenInspect()`: catalog + pool health counts.
pub async fn inspect(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
) -> Result<Value, UpstreamError> {
    let catalog = catalog(http, settings).await?;
    let all = accounts(&settings.lock().unwrap());
    let now = now_ms();
    Ok(json!({
        "catalog": catalog,
        "health": {
            "healthy": all.iter().filter(|a| usable(a, now)).count(),
            "total": all.len(),
            "lowCredit": all.iter().filter(|a| {
                a.get("credits").and_then(Value::as_f64).map(|c| c > 0.0 && c < 10.0).unwrap_or(false)
            }).count(),
            "zeroCredit": all.iter().filter(|a| a.get("credits").and_then(Value::as_f64) == Some(0.0)).count(),
            "reauth": all.iter().filter(|a| a.get("disabled").and_then(Value::as_bool) == Some(true)).count(),
        },
    }))
}

fn candidates(settings: &Value, id: &str, now: i64) -> Vec<Value> {
    accounts(settings)
        .into_iter()
        .filter(|a| {
            usable(a, now)
                && a.get("formats")
                    .and_then(Value::as_object)
                    .map(|f| f.contains_key(id))
                    .unwrap_or(false)
        })
        .collect()
}

/// `qwenCapacity()` (route resolution stays with the caller,
/// which must resolve the provider route first and fail closed).
pub fn capacity(settings: &Value, id: &str) -> Value {
    json!({
        "available": candidates(settings, id, now_ms()).len(),
        "total": accounts(settings).len(),
    })
}

/// Pool counts for the dashboard state payload.
pub fn pool_counts(settings: &Value) -> Value {
    let all = accounts(settings);
    json!({
        "ready": all.iter().filter(|a| usable(a, now_ms())).count(),
        "total": all.len(),
    })
}

// --- chat (qwenwork.ts) ------------------------------------------------------

const OPENAI_USER_AGENT: &str =
    "opencode/0.47.0-26112401 ai-sdk/provider-utils/4.0.23 runtime/node.js/22";
const ANTHROPIC_USER_AGENT: &str =
    "opencode/0.47.0-26112401 ai-sdk/provider-utils/4.0.27 runtime/node.js/22";
const ANTHROPIC_VERSION: &str = "2023-06-01";
const ANTHROPIC_BETA: &str =
    "interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14";

pub fn api_headers(access: &str, session_id: &str, messages: bool) -> Vec<(String, String)> {
    let affinity = format!(
        "ses_{}",
        crate::vault::to_hex(&Sha256::digest(session_id.as_bytes()))
            .chars()
            .take(24)
            .collect::<String>()
    );
    let mut headers = vec![
        ("authorization".into(), format!("Bearer {access}")),
        ("content-type".into(), "application/json".into()),
        ("accept".into(), "*/*".into()),
        ("accept-language".into(), "*".into()),
        ("sec-fetch-mode".into(), "cors".into()),
        (
            "user-agent".into(),
            if messages {
                ANTHROPIC_USER_AGENT
            } else {
                OPENAI_USER_AGENT
            }
            .into(),
        ),
        (
            "x-mm-client-request-source".into(),
            "qwenwork_desktop".into(),
        ),
        ("x-mm-device-type".into(), "windows".into()),
        ("x-qwenwork-app-mode".into(), "standard".into()),
        ("x-session-id".into(), session_id.into()),
        ("x-session-affinity".into(), affinity),
        ("x-mm-client-request-id".into(), new_uuid()),
        ("x-mm-client-trace-id".into(), new_uuid().replace('-', "")),
    ];
    if messages {
        headers.push(("x-api-key".into(), access.into()));
        headers.push(("anthropic-version".into(), ANTHROPIC_VERSION.into()));
        headers.push(("anthropic-beta".into(), ANTHROPIC_BETA.into()));
    }
    headers
}

fn content_blocks(content: &Value) -> Result<Vec<Value>, UpstreamError> {
    if let Some(text) = content.as_str() {
        return Ok(if text.is_empty() {
            Vec::new()
        } else {
            vec![json!({ "type": "text", "text": text })]
        });
    }
    let Some(list) = content.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for block in list {
        if let Some(text) = block.as_str() {
            out.push(json!({ "type": "text", "text": text }));
            continue;
        }
        match s(block, "type").as_str() {
            "text" | "input_text" => {
                out.push(json!({
                    "type": "text",
                    "text": block.get("text").and_then(Value::as_str).unwrap_or(""),
                }));
            }
            "image_url" => {
                let url = block
                    .pointer("/image_url/url")
                    .and_then(Value::as_str)
                    .or_else(|| block.get("image_url").and_then(Value::as_str))
                    .unwrap_or("");
                if let Some(rest) = url.strip_prefix("data:") {
                    if let Some((media, data)) = rest.split_once(";base64,") {
                        if media.starts_with("image/") {
                            out.push(json!({
                                "type": "image",
                                "source": { "type": "base64", "media_type": media, "data": data },
                            }));
                            continue;
                        }
                    }
                }
                if url.starts_with("http://") || url.starts_with("https://") {
                    out.push(json!({
                        "type": "image",
                        "source": { "type": "url", "url": url },
                    }));
                    continue;
                }
                return Err(gw(400, "Unsupported QwenWork content block."));
            }
            _ => return Err(gw(400, "Unsupported QwenWork content block.")),
        }
    }
    Ok(out)
}

/// `qwenMessages()`: chat-completions body -> Anthropic messages.
pub fn qwen_messages(model: &str, chat: &Value) -> Result<Value, UpstreamError> {
    let mut messages: Vec<Value> = Vec::new();
    let mut system: Vec<Value> = Vec::new();
    for m in chat
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let role_in = s(&m, "role");
        let mut content = content_blocks(m.get("content").unwrap_or(&Value::Null))?;
        if role_in == "system" || role_in == "developer" {
            system.extend(content);
            continue;
        }
        let role = if role_in == "assistant" {
            "assistant"
        } else {
            "user"
        };
        if role_in == "tool" {
            content = vec![json!({
                "type": "tool_result",
                "tool_use_id": m.get("tool_call_id").cloned().unwrap_or(Value::Null),
                "content": if content.is_empty() {
                    vec![json!({ "type": "text", "text": "" })]
                } else {
                    content
                },
            })];
        }
        if let Some(calls) = m.get("tool_calls").and_then(Value::as_array) {
            for call in calls {
                let raw = call.pointer("/function/arguments");
                let mut input = match raw {
                    Some(Value::String(text)) => {
                        let text = if text.is_empty() { "{}" } else { text.as_str() };
                        serde_json::from_str::<Value>(text)
                            .map_err(|_| gw(400, "Invalid tool arguments."))?
                    }
                    Some(v) => v.clone(),
                    None => json!({}),
                };
                if !input.is_object() {
                    input = json!({ "value": input });
                }
                content.push(json!({
                    "type": "tool_use",
                    "id": call.get("id").cloned().unwrap_or(Value::Null),
                    "name": call.pointer("/function/name").cloned().unwrap_or(Value::Null),
                    "input": input,
                }));
            }
        }
        if content.is_empty() {
            content = vec![json!({ "type": "text", "text": "" })];
        }
        if let Some(last) = messages.last_mut() {
            if s(last, "role") == role {
                if let Some(existing) = last.get_mut("content").and_then(Value::as_array_mut) {
                    existing.extend(content);
                    continue;
                }
            }
        }
        messages.push(json!({ "role": role, "content": content }));
    }
    let mut out = json!({
        "model": model,
        "messages": messages,
        "stream": true,
        "max_tokens": chat.get("max_tokens")
            .filter(|v| !v.is_null())
            .or_else(|| chat.get("max_completion_tokens").filter(|v| !v.is_null()))
            .cloned()
            .unwrap_or(json!(16384)),
    });
    if !system.is_empty() {
        out["system"] = Value::Array(system);
    }
    if let Some(stop) = chat.get("stop").filter(|v| truthy(Some(v))) {
        out["stop_sequences"] = if stop.is_array() {
            stop.clone()
        } else {
            json!([stop])
        };
    }
    if let Some(format) = chat.get("response_format") {
        if s(format, "type") != "text" && !s(format, "type").is_empty() {
            return Err(gw(
                400,
                "This Messages model does not support response_format.",
            ));
        }
    }
    for key in ["temperature", "top_p", "thinking"] {
        if let Some(v) = chat.get(key).filter(|v| !v.is_null()) {
            out[key] = v.clone();
        }
    }
    let effort = s(chat, "reasoning_effort");
    if model == "qwen4-max" && ["low", "medium", "high"].contains(&effort.as_str()) {
        out["output_config"] = json!({ "effort": effort });
    }
    if let Some(tools) = chat
        .get("tools")
        .and_then(Value::as_array)
        .filter(|t| !t.is_empty())
    {
        out["tools"] = Value::Array(
            tools
                .iter()
                .map(|tool| {
                    let f = tool.get("function").cloned().unwrap_or(json!({}));
                    json!({
                        "name": f.get("name").cloned().unwrap_or(Value::Null),
                        "description": f.get("description").cloned().unwrap_or(Value::Null),
                        "input_schema": f.get("parameters").cloned()
                            .unwrap_or(json!({ "type": "object", "properties": {} })),
                    })
                })
                .collect(),
        );
        if let Some(choice) = chat.get("tool_choice").filter(|v| truthy(Some(v))) {
            out["tool_choice"] = if let Some(name) = choice.pointer("/function/name") {
                json!({ "type": "tool", "name": name })
            } else if choice.as_str() == Some("required") {
                json!({ "type": "any" })
            } else {
                json!({ "type": choice })
            };
        }
    }
    Ok(out)
}

fn pace_slot(uid: &str, pace_ms: i64) -> i64 {
    static NEXT_SEND: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let map = NEXT_SEND.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    let now = now_ms();
    let at = (*guard.get(uid).unwrap_or(&0)).max(now);
    guard.insert(uid.to_string(), at + pace_ms);
    at
}

fn text_response(
    status: u16,
    content_type: &str,
    body: Vec<u8>,
    retry_after: Option<String>,
) -> ChatResponse {
    ChatResponse {
        account_id: None,
        relay: Default::default(),
        status,
        content_type: content_type.to_string(),
        retry_after,
        body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
    }
}

/// `qwenChat()`: pooled inference with failover/round-robin
/// ordering, pacing, session mint/exchange, one 401 re-mint retry
/// per account, quota/rate cooldowns, WAF HTML detection, and
/// Anthropic->chat SSE conversion for Messages models.
pub async fn chat(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    let id = s(&req.model, "upstreamId");
    let max_output = req.model.get("output").and_then(Value::as_i64).unwrap_or(0);
    chat_model(http, settings, &id, &req.chat, max_output).await
}

pub async fn chat_model(
    http: &dyn QwenHttp,
    settings: &SharedSettings,
    id: &str,
    chat_body: &Value,
    max_output: i64,
) -> Result<ChatResponse, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    let pool = qwen_state(&snapshot);
    let list = candidates(&snapshot, id, now_ms());
    if list.is_empty() {
        return Err(gw_typed(
            503,
            "provider_unavailable",
            "No available QwenWork account for this model. Check quota and cooldowns.",
        ));
    }
    let all = accounts(&snapshot);
    let strategy = s(&pool, "strategy");
    let manual_uid = s(&pool, "next");
    let manual = all
        .iter()
        .position(|a| s(a, "uid") == manual_uid && list.iter().any(|c| s(c, "uid") == manual_uid));
    if manual.is_some() {
        mutate_pool(settings, |pool| {
            pool.remove("next");
        });
    }
    let selected = s(&pool, "selected");
    let index = all.iter().position(|a| s(a, "uid") == selected);
    let start = match manual {
        Some(m) => m,
        None => match index {
            None => 0,
            Some(i) => i + if strategy == "round_robin" { 1 } else { 0 },
        },
    };
    let order: Vec<Value> = all
        .iter()
        .cycle()
        .skip(start % all.len().max(1))
        .take(all.len())
        .filter(|a| list.iter().any(|c| s(c, "uid") == s(a, "uid")))
        .cloned()
        .collect();
    if strategy == "round_robin" {
        if let Some(first) = order.first() {
            let uid = s(first, "uid");
            mutate_pool(settings, |pool| {
                pool.insert("selected".into(), json!(uid));
            });
        }
    }
    let opts = options(&snapshot);
    let mut retried: HashSet<String> = HashSet::new();
    let mut position = 0usize;
    while position < order.len() {
        let account = &order[position];
        let uid = s(account, "uid");
        let last = position + 1 == order.len();
        let messages = account
            .pointer(&format!("/formats/{}", escape_pointer(id)))
            .and_then(Value::as_str)
            == Some("anthropic/messages");
        let meta = account
            .get("catalog")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().find(|m| s(m, "id") == id).cloned())
            .or_else(|| {
                qwen_models(&json!({ "catalog": fallback_models() }))
                    .ok()
                    .and_then(|list| list.into_iter().find(|m| s(m, "id") == id))
            });
        let mut input = chat_body.clone();
        let effort = s(&opts, "effort");
        if input
            .get("reasoning_effort")
            .map(|v| v.is_null())
            .unwrap_or(true)
            && input.get("thinking").map(|v| v.is_null()).unwrap_or(true)
            && meta
                .as_ref()
                .map(|m| m.get("reasoning").and_then(Value::as_bool) == Some(true))
                .unwrap_or(false)
            && effort != "auto"
        {
            input["reasoning_effort"] = json!(effort);
        }
        if meta
            .as_ref()
            .map(|m| m.get("toggle").and_then(Value::as_bool) == Some(true))
            .unwrap_or(false)
            && input.get("thinking").map(|v| v.is_null()).unwrap_or(true)
            && truthy(input.get("reasoning_effort"))
        {
            input["thinking"] = if s(&input, "reasoning_effort") == "none" {
                json!({ "type": "disabled" })
            } else {
                json!({ "type": "enabled", "clear_thinking": false })
            };
        }
        let mut payload = if messages {
            qwen_messages(id, &input)?
        } else {
            let mut payload = input.clone();
            payload["model"] = json!(id);
            payload["stream"] = json!(true);
            let mut stream_options = chat_body
                .get("stream_options")
                .cloned()
                .unwrap_or(json!({}));
            stream_options["include_usage"] = json!(true);
            payload["stream_options"] = stream_options;
            payload
        };
        if let Some(max_completion) = payload.get("max_completion_tokens").cloned() {
            if payload
                .get("max_tokens")
                .map(|v| v.is_null())
                .unwrap_or(true)
            {
                payload["max_tokens"] = max_completion;
            }
            if let Some(obj) = payload.as_object_mut() {
                obj.remove("max_completion_tokens");
            }
        }
        if max_output > 0 {
            if let Some(max_tokens) = payload.get("max_tokens").and_then(Value::as_i64) {
                if max_tokens > max_output {
                    payload["max_tokens"] = json!(max_output);
                }
            }
        }
        let session = match q_session(http, settings, &uid).await {
            Ok(session) => session,
            Err(e) => {
                problem(settings, &uid, "Session", status_of(&e));
                let disabled = account_by_uid(&settings.lock().unwrap(), &uid)
                    .map(|a| a.get("disabled").and_then(Value::as_bool) == Some(true))
                    .unwrap_or(false);
                if disabled && !last {
                    position += 1;
                    continue;
                }
                return Err(e);
            }
        };
        // Pace sends per account.
        let at = pace_slot(&uid, opt_i64(&opts, "paceMs"));
        let wait = at - now_ms();
        if wait > 0 {
            tokio::time::sleep(Duration::from_millis(wait as u64)).await;
        }
        // Availability may have changed while pacing/minting.
        let current = settings.lock().unwrap().clone();
        let still = candidates(&current, id, now_ms())
            .iter()
            .any(|a| s(a, "uid") == uid);
        let session_current = account_by_uid(&current, &uid)
            .and_then(|a| a.get("session").cloned())
            .map(|s| s == session)
            .unwrap_or(false);
        if !still || !session_current {
            position += 1;
            continue;
        }
        let url = format!(
            "{}{}",
            s(&session, "base"),
            if messages {
                "/v1/messages"
            } else {
                "/v1/chat/completions"
            }
        );
        let resp = match http
            .send(QwenRequest {
                method: "POST",
                url,
                headers: api_headers(&s(&session, "access"), &s(&session, "id"), messages),
                body: Some(payload.to_string()),
                timeout_ms: 600_000,
            })
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                problem(settings, &uid, "Connection", 502);
                if !last {
                    position += 1;
                    continue;
                }
                return Err(e);
            }
        };
        let html_waf = resp.ok() && resp.content_type.to_ascii_lowercase().contains("text/html");
        if !resp.ok() || html_waf {
            problem(
                settings,
                &uid,
                if html_waf { "WAF" } else { "Chat" },
                if html_waf { 502 } else { resp.status },
            );
        }
        if html_waf {
            if !last {
                position += 1;
                continue;
            }
            return Ok(text_response(
                502,
                "application/json",
                json!({ "error": {
                    "message": "QwenWork returned an HTML WAF challenge page.",
                    "type": "server_error",
                    "code": "waf_challenge",
                }})
                .to_string()
                .into_bytes(),
                None,
            ));
        }
        if resp.ok() {
            if strategy == "failover" && selected != uid {
                let uid2 = uid.clone();
                mutate_pool(settings, |pool| {
                    pool.insert("selected".into(), json!(uid2));
                });
            }
            mutate_account(settings, &uid, |a| {
                if truthy(a.get("failures")) || truthy(a.get("cooldown")) {
                    a.insert("failures".into(), json!(0));
                    a.insert("cooldown".into(), json!(0));
                }
            });
            if messages {
                let converted = crate::providers_zai::anthropic_sse_to_chat(&resp.text(), id, true)
                    .map_err(|message| gw(502, message.replacen("Z.ai", "QwenWork", 1)))?;
                return Ok(text_response(
                    200,
                    "text/event-stream",
                    converted.into_bytes(),
                    None,
                ));
            }
            return Ok(text_response(
                resp.status,
                if resp.content_type.is_empty() {
                    "text/event-stream"
                } else {
                    &resp.content_type
                },
                resp.body,
                resp.retry_after,
            ));
        }
        let raw_err = if [400, 403, 429].contains(&resp.status) {
            resp.text()
        } else {
            String::new()
        };
        let details: Value = serde_json::from_str(&raw_err).unwrap_or(json!({}));
        let err_code = details
            .pointer("/error/code")
            .and_then(Value::as_str)
            .or_else(|| details.get("code").and_then(Value::as_str))
            .unwrap_or("");
        let haystack = format!("{err_code} {raw_err}").to_ascii_lowercase();
        let empty = resp.status == 402
            || [
                "balance_insufficient",
                "insufficient balance",
                "insufficient_balance",
                "insufficient quota",
                "insufficient_quota",
                "quota exceeded",
                "quota_exceeded",
                "balance is not enough",
                "out of credits",
            ]
            .iter()
            .any(|needle| haystack.contains(needle));
        if !empty && ![401, 429].contains(&resp.status) {
            return Ok(text_response(
                resp.status,
                if resp.content_type.is_empty() {
                    "application/json"
                } else {
                    &resp.content_type
                },
                resp.body,
                resp.retry_after,
            ));
        }
        if resp.status == 401 {
            mutate_account(settings, &uid, |a| {
                if a.get("session") == Some(&session) {
                    a.remove("session");
                }
            });
            if !retried.contains(&uid) {
                retried.insert(uid.clone());
                continue; // same position: re-mint and retry once
            }
        } else {
            let retry_after = resp
                .retry_after
                .as_deref()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let failures = if empty {
                mutate_account(settings, &uid, |a| {
                    let next = a.get("failures").and_then(Value::as_i64).unwrap_or(0) + 1;
                    a.insert("failures".into(), json!(next));
                    next
                })
                .unwrap_or(1)
            } else {
                0
            };
            let seconds = if !empty {
                opt_i64(&opts, "rateSeconds")
            } else {
                (opt_i64(&opts, "balanceMinutes") * 60 * 2i64.pow((failures - 1).max(0) as u32))
                    .min(3600)
            };
            let cooldown = now_ms() + 1000 * seconds.max(retry_after);
            mutate_account(settings, &uid, |a| {
                a.insert("cooldown".into(), json!(cooldown));
            });
        }
        if last {
            return Ok(text_response(
                resp.status,
                if resp.content_type.is_empty() {
                    "application/json"
                } else {
                    &resp.content_type
                },
                resp.body,
                resp.retry_after,
            ));
        }
        position += 1;
    }
    Err(gw(
        503,
        "QwenWork account availability changed. Retry the request.",
    ))
}

fn escape_pointer(id: &str) -> String {
    id.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// Mock QwenWork upstream mirroring tests/qwenwork-fixture.ts.
    struct Fixture {
        state: StdMutex<FixtureState>,
    }
    #[derive(Default)]
    struct FixtureState {
        remaining: f64,
        offline: bool,
        reject_once: bool,
        limited: String,
        last: String,
        refreshes: u32,
        mints: u32,
        exchanges: u32,
        verifier: String,
        login_id: String,
    }
    impl Fixture {
        fn new() -> Self {
            Fixture {
                state: StdMutex::new(FixtureState {
                    remaining: 120.0,
                    login_id: "first".into(),
                    ..Default::default()
                }),
            }
        }
    }
    fn json_resp(status: u16, value: Value) -> QwenResponse {
        QwenResponse {
            status,
            content_type: "application/json".into(),
            retry_after: None,
            body: value.to_string().into_bytes(),
        }
    }
    impl QwenHttp for Fixture {
        fn send<'a>(
            &'a self,
            req: QwenRequest,
        ) -> BoxFuture<'a, Result<QwenResponse, UpstreamError>> {
            Box::pin(async move {
                let url = reqwest::Url::parse(&req.url).unwrap();
                let path = url.path().to_string();
                let auth = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let mut st = self.state.lock().unwrap();
                if url.host_str() == Some("gateway.qwenwork.ai") || path.starts_with("/api/") {
                    if path == "/api/v1/deviceToken/poll" {
                        st.verifier = url
                            .query_pairs()
                            .find(|(k, _)| k == "verifier")
                            .map(|(_, v)| v.into_owned())
                            .unwrap_or_default();
                        let id = st.login_id.clone();
                        return Ok(json_resp(
                            200,
                            json!({
                                "user_id": id,
                                "user_name": format!("Fixture {id}"),
                                "token": format!("device-{id}"),
                                "refresh_token": format!("refresh-{id}"),
                                "expires_in": 3600,
                            }),
                        ));
                    }
                    if path == "/api/v1/deviceToken/refresh" {
                        st.refreshes += 1;
                        let body: Value =
                            serde_json::from_str(req.body.as_deref().unwrap_or("{}")).unwrap();
                        let uid = s(&body, "refresh_token")
                            .trim_start_matches("refresh-")
                            .to_string();
                        return Ok(json_resp(
                            200,
                            json!({
                                "device_token": format!("device-{uid}"),
                                "refresh_token": format!("refresh-{uid}"),
                                "expires_in": 3600,
                                "user_id": uid,
                            }),
                        ));
                    }
                    if !auth.starts_with("Bearer device-") {
                        return Ok(json_resp(401, json!({})));
                    }
                    let uid = auth.trim_start_matches("Bearer device-").to_string();
                    if path == "/api/v1/adapter/user/balance" {
                        return Ok(json_resp(
                            200,
                            json!({ "data": { "balance": 75, "token": "private" } }),
                        ));
                    }
                    if path == "/api/v1/adapter/user/account-context" {
                        let remaining = st.remaining;
                        return Ok(json_resp(
                            200,
                            json!({ "data": {
                                "plan": { "name": "Example plan" },
                                "quota": { "remaining": remaining, "total": 200 },
                            }}),
                        ));
                    }
                    if path == "/api/desktop/chat-modes" {
                        if st.offline {
                            return Ok(json_resp(503, json!({})));
                        }
                        return Ok(json_resp(
                            200,
                            json!({ "catalog": [
                                { "key": "chat", "enable": true, "max_input_tokens": 1000 },
                                { "key": "chat", "frontier": true, "max_input_tokens": 64000, "is_vl": true, "price_factor": 0.2 },
                                { "key": "hidden", "enable": false },
                                { "key": "messages", "format": "anthropic/messages", "max_input_tokens": 32000 },
                            ]}),
                        ));
                    }
                    if path == "/api/desktop-sessions" {
                        st.mints += 1;
                        let mint = st.mints;
                        return Ok(json_resp(
                            200,
                            json!({
                                "access_token": format!("maas-{uid}-{mint}"),
                                "session_id": format!("sess-{uid}"),
                                "base_url": "https://api1.qwenwork.ai",
                                "ttl_ms": 7200000,
                            }),
                        ));
                    }
                    return Ok(json_resp(401, json!({})));
                }
                // Model endpoint.
                if !auth.starts_with("Bearer maas-")
                    || !req.headers.iter().any(|(k, _)| k == "x-session-id")
                {
                    return Ok(json_resp(401, json!({})));
                }
                let uid = auth
                    .trim_start_matches("Bearer maas-")
                    .rsplit('-')
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                st.last = uid.clone();
                if path == "/v1/access-tokens/exchange" {
                    st.exchanges += 1;
                    return Ok(json_resp(
                        200,
                        json!({
                            "access_token": format!("maas-{uid}-x"),
                            "expires_at_ms": now_ms() + 7_200_000,
                        }),
                    ));
                }
                if st.reject_once {
                    st.reject_once = false;
                    return Ok(json_resp(401, json!({})));
                }
                if st.limited == uid {
                    return Ok(QwenResponse {
                        status: 402,
                        content_type: "text/plain".into(),
                        retry_after: None,
                        body: b"quota exhausted".to_vec(),
                    });
                }
                let body: Value =
                    serde_json::from_str(req.body.as_deref().unwrap_or("{}")).unwrap();
                if path == "/v1/chat/completions" && s(&body, "model") == "chat" {
                    return Ok(QwenResponse {
                        status: 200,
                        content_type: "text/event-stream".into(),
                        retry_after: None,
                        body: b"data: {\"id\":\"chat\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Chat answer\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n".to_vec(),
                    });
                }
                if path == "/v1/messages" && s(&body, "model") == "messages" {
                    let events = [
                        json!({ "type": "message_start", "message": { "id": "fixture", "usage": { "input_tokens": 2 } } }),
                        json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" } }),
                        json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "Messages answer" } }),
                        json!({ "type": "content_block_stop", "index": 0 }),
                        json!({ "type": "message_delta", "delta": { "stop_reason": "end_turn" }, "usage": { "output_tokens": 3 } }),
                        json!({ "type": "message_stop" }),
                    ];
                    let text = events
                        .iter()
                        .map(|e| format!("data: {e}\n\n"))
                        .collect::<String>();
                    return Ok(QwenResponse {
                        status: 200,
                        content_type: "text/event-stream".into(),
                        retry_after: None,
                        body: text.into_bytes(),
                    });
                }
                Ok(json_resp(401, json!({})))
            })
        }
    }

    fn shared() -> SharedSettings {
        Arc::new(Mutex::new(json!({
            "enabled": true,
            "providers": [{ "id": "qwenwork", "kind": "qwenwork", "enabled": true }],
            "routes": [{ "id": "direct", "kind": "direct", "enabled": true, "url": "" }],
        })))
    }
    fn route() -> Value {
        json!({ "id": "direct", "kind": "direct", "enabled": true, "url": "" })
    }
    async fn login(fx: &Fixture, settings: &SharedSettings, id: &str) {
        fx.state.lock().unwrap().login_id = id.into();
        let started = start_login(settings, None, route(), None, false).unwrap();
        let done = poll_login(fx, settings, started["state"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(done["done"], true, "{done}");
    }
    async fn body_text(resp: ChatResponse) -> String {
        use futures::StreamExt;
        let mut stream = resp.body;
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            out.extend(chunk.unwrap());
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn login_catalog_chat_failover() {
        let fx = Fixture::new();
        let settings = shared();
        login(&fx, &settings, "first").await;
        login(&fx, &settings, "second").await;
        // PKCE verifier hashes to the challenge in the login URL.
        let started = start_login(&settings, Some("first"), route(), None, false).unwrap();
        fx.state.lock().unwrap().login_id = "second".into();
        let mismatch = poll_login(&fx, &settings, started["state"].as_str().unwrap()).await;
        assert_eq!(status_of(&mismatch.unwrap_err()), 409);

        let models = catalog(&fx, &settings).await.unwrap();
        let chat_entry = models.iter().find(|m| s(m, "id") == "chat").unwrap();
        assert_eq!(chat_entry["context_length"], 64000.0);
        assert!(models.iter().all(|m| s(m, "id") != "hidden"));
        assert_eq!(capacity(&settings.lock().unwrap(), "chat")["available"], 2);

        // 401 once -> session dropped, re-mint, answer.
        fx.state.lock().unwrap().reject_once = true;
        let resp = chat_model(
            &fx,
            &settings,
            "chat",
            &json!({ "messages": [{ "role": "user", "content": "Hi" }] }),
            0,
        )
        .await
        .unwrap();
        assert!(body_text(resp).await.contains("Chat answer"));

        // Messages format converts to chat SSE.
        let resp = chat_model(
            &fx,
            &settings,
            "messages",
            &json!({ "messages": [{ "role": "user", "content": "Hi" }] }),
            0,
        )
        .await
        .unwrap();
        let text = body_text(resp).await;
        assert!(text.contains("Messages answer"), "{text}");
        assert!(text.contains("[DONE]"));

        // Quota exhaustion on first fails over to second + cooldown.
        fx.state.lock().unwrap().limited = "first".into();
        mutate_pool(&settings, |pool| {
            pool.insert("selected".into(), json!("first"));
            pool.insert("strategy".into(), json!("failover"));
        });
        let resp = chat_model(
            &fx,
            &settings,
            "chat",
            &json!({ "messages": [{ "role": "user", "content": "Hi" }] }),
            0,
        )
        .await
        .unwrap();
        assert!(body_text(resp).await.contains("Chat answer"));
        assert_eq!(fx.state.lock().unwrap().last, "second");
        let first = account_by_uid(&settings.lock().unwrap(), "first").unwrap();
        assert!(first["cooldown"].as_i64().unwrap() > now_ms());

        // Offline catalog degrades to cached.
        fx.state.lock().unwrap().offline = true;
        let cached = catalog(&fx, &settings).await.unwrap();
        assert_eq!(cached[0]["source"], "Cached");
    }

    #[tokio::test]
    async fn refresh_and_session_exchange() {
        let fx = Fixture::new();
        let settings = shared();
        login(&fx, &settings, "first").await;
        mutate_account(&settings, "first", |a| {
            a.insert("expires".into(), json!(0));
        });
        catalog(&fx, &settings).await.unwrap();
        assert_eq!(fx.state.lock().unwrap().refreshes, 1);
        let session = q_session(&fx, &settings, "first").await.unwrap();
        mutate_account(&settings, "first", |a| {
            if let Some(s) = a.get_mut("session") {
                s["expires"] = json!(0);
            }
        });
        let exchanged = q_session(&fx, &settings, "first").await.unwrap();
        assert_eq!(fx.state.lock().unwrap().exchanges, 1);
        assert_ne!(session["access"], exchanged["access"]);
        // Bad session base fails closed.
        mutate_account(&settings, "first", |a| {
            if let Some(s) = a.get_mut("session") {
                s["base"] = json!("https://api1.qwenwork.ai.invalid");
            }
        });
        assert!(q_session(&fx, &settings, "first").await.is_err());
    }

    #[test]
    fn valid_base_rejects_dead_api_host() {
        assert!(valid_base("https://api.qwenwork.ai").is_err());
        assert!(valid_base("https://api1.qwenwork.ai").is_ok());
        assert!(valid_base("https://gateway.qwenwork.ai").is_err());
    }

    #[test]
    fn messages_mapping_and_headers() {
        let body = qwen_messages(
            "messages",
            &json!({ "messages": [
                { "role": "system", "content": "Be brief" },
                { "role": "user", "content": [{ "type": "image_url", "image_url": { "url": "https://example.com/image" } }] },
                { "role": "assistant", "tool_calls": [
                    { "id": "abc", "function": { "name": "weather", "arguments": "{}" } },
                    { "id": "arr", "function": { "name": "list", "arguments": "[1,2]" } },
                ]},
                { "role": "tool", "tool_call_id": "abc", "content": "" },
                { "role": "user", "content": "" },
            ]}),
        )
        .unwrap();
        assert_eq!(body["system"][0]["text"], "Be brief");
        assert_eq!(body["messages"][0]["content"][0]["type"], "image");
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(
            body["messages"][1]["content"][1]["input"],
            json!({ "value": [1, 2] })
        );
        assert_eq!(body["messages"][2]["content"][0]["tool_use_id"], "abc");
        assert_eq!(
            body["messages"][2]["content"][1],
            json!({ "type": "text", "text": "" })
        );

        let headers = api_headers("tok", "sess-1", false);
        let get = |k: &str| {
            headers
                .iter()
                .find(|(name, _)| name == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert!(get("user-agent").contains("4.0.23"));
        assert_eq!(get("x-mm-client-request-source"), "qwenwork_desktop");
        assert!(get("x-session-affinity").starts_with("ses_"));
        assert_eq!(get("x-mm-client-trace-id").len(), 32);
        let anth = api_headers("tok", "sess-1", true);
        assert!(anth
            .iter()
            .any(|(k, v)| k == "anthropic-beta" && v.contains("interleaved-thinking")));
    }

    #[test]
    fn fallback_catalog_and_alias() {
        let models = qwen_models(&json!({ "catalog": fallback_models() })).unwrap();
        assert_eq!(models.len(), 10);
        let glm = models.iter().find(|m| s(m, "id") == "glm-5.3").unwrap();
        assert_eq!(glm["toggle"], true);
        assert_eq!(glm["effort"], "low");
        assert_eq!(glm["aliases"], json!(["pro"]));
        let settings = json!({
            "providers": [{ "id": "qwenwork", "kind": "qwenwork", "enabled": true }],
        });
        let rows = vec![json!({
            "id": "qwenwork/qwen3.8-flash", "upstreamId": "qwen3.8-flash",
            "name": "Qwen3.8-Flash", "providerId": "qwenwork",
        })];
        assert!(qwen_alias("qwenwork/flash", &settings, &rows).is_some());
        assert!(qwen_alias("flash", &settings, &rows).is_none());
    }
}
