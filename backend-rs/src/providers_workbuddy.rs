//! WorkBuddy provider (upstream 0.8.0-beta.3 workbuddy.ts plus
//! workbuddy-accounts.ts): account pool in settings.workbuddy
//! (accounts and strategy), browser sign-in via
//! the plugin auth state/token endpoints, token refresh (deduped per
//! account), credit balance/history, per-region catalog
//! (`cn:`/`global:` model ids) and pooled chat with failover.
//!
//! Transport seam: [`WorkbuddyTransport`] — production rides the
//! provider's resolved exit plan ([`RouteClient::planned`], fail
//! closed, never a silent direct dial); tests inject a fixture
//! mirroring upstream `tests/buddy-fixture.ts`. Secrets (access /
//! refresh tokens) stay in the settings vault; public account shapes
//! carry none of them.
//!
//! Honest gaps vs the TS original: there is no generation-accounting
//! hook in the Rust gateway yet, so `accounting.before/failed` have
//! no counterpart — the serving account is reported on
//! [`ChatResponse::account_id`] instead. Mutations from chat/catalog
//! land in the shared in-memory settings and persist on the next
//! settings save (the providers_zai split); admin actions persist
//! immediately. Client disconnect does not abort the upstream read
//! beyond dropping the body stream (release still runs).

use crate::gateway::now_ms;
use crate::providers::{
    BoxFuture, ByteStream, ChatRequest, ChatResponse, RouteClient, SharedSettings, UpstreamError,
};
use bytes::Bytes;
use futures::StreamExt;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const WORKBUDDY_BASE: &str = crate::settings::WORKBUDDY_BASE;

fn gw(status: u16, message: impl Into<String>) -> UpstreamError {
    UpstreamError::Gateway(status, "gateway_error", message.into())
}
fn gw_typed(status: u16, ty: &'static str, message: impl Into<String>) -> UpstreamError {
    UpstreamError::Gateway(status, ty, message.into())
}
pub fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn b(v: &Value, field: &str) -> bool {
    v.get(field).and_then(Value::as_bool).unwrap_or(false)
}
fn i(v: &Value, field: &str) -> i64 {
    v.get(field).and_then(Value::as_i64).unwrap_or(0)
}

/// Site origins (workbuddy-accounts.ts `origins`/`authOrigin`).
pub fn origin(site: &str) -> Option<&'static str> {
    match site {
        "intl" => Some("https://www.workbuddy.ai"), // CodeBuddy renamed WorkBuddy Code 2026-12-15; codebuddy.ai dead, workbuddy.ai auth/state verified live
        "cn" => Some("https://www.workbuddy.cn"),
        "workbuddy" => Some("https://www.workbuddy.ai"),
        _ => None,
    }
}
pub fn auth_origin(site: &str) -> Option<&'static str> {
    if site == "cn" {
        Some("https://copilot.tencent.com")
    } else {
        origin(site)
    }
}
pub fn region(account: &Value) -> &'static str {
    if s(account, "site") == "cn" {
        "cn"
    } else {
        "global"
    }
}
pub fn eligible(account: &Value) -> bool {
    !b(account, "paused") && !b(account, "disabled")
}

/// `pool()`: settings.workbuddy, created on first use.
pub fn ensure_pool(settings: &mut Value) -> &mut Map<String, Value> {
    if !settings
        .get("workbuddy")
        .map(Value::is_object)
        .unwrap_or(false)
    {
        settings["workbuddy"] = json!({ "accounts": [], "strategy": "weighted" });
    }
    let pool = settings["workbuddy"].as_object_mut().unwrap();
    pool.entry("accounts".to_string())
        .or_insert_with(|| json!([]));
    pool.entry("strategy".to_string())
        .or_insert_with(|| json!("weighted"));
    pool
}
pub fn pool_snapshot(settings: &Value) -> Value {
    settings
        .get("workbuddy")
        .cloned()
        .unwrap_or_else(|| json!({ "accounts": [], "strategy": "weighted" }))
}
pub fn accounts(settings: &Value) -> Vec<Value> {
    settings
        .pointer("/workbuddy/accounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
pub fn account_by_uid(settings: &Value, uid: &str) -> Option<Value> {
    accounts(settings).into_iter().find(|a| s(a, "uid") == uid)
}
/// Mutate one pooled account in the shared settings; false when it is
/// no longer in the pool (removed/replaced while a request ran).
pub fn mutate_account(
    settings: &SharedSettings,
    uid: &str,
    f: impl FnOnce(&mut Map<String, Value>),
) -> bool {
    let mut guard = settings.lock().unwrap();
    let pool = ensure_pool(&mut guard);
    let Some(list) = pool.get_mut("accounts").and_then(Value::as_array_mut) else {
        return false;
    };
    match list
        .iter_mut()
        .find(|a| a.get("uid").and_then(Value::as_str) == Some(uid))
        .and_then(Value::as_object_mut)
    {
        Some(account) => {
            f(account);
            true
        }
        None => false,
    }
}

// --- runtime state (WeakMap/Map in the original, keyed by uid) -------------

fn active_map() -> &'static Mutex<HashMap<String, usize>> {
    static MAP: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}
pub fn active_count(uid: &str) -> usize {
    active_map().lock().unwrap().get(uid).copied().unwrap_or(0)
}
fn active_add(uid: &str, delta: i64) {
    let mut map = active_map().lock().unwrap();
    let entry = map.entry(uid.to_string()).or_insert(0);
    *entry = (*entry as i64 + delta).max(0) as usize;
}
fn cursors() -> &'static Mutex<HashMap<String, usize>> {
    static MAP: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}
fn refresh_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static MAP: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

// --- transport seam ----------------------------------------------------------

pub struct WbResponse {
    pub status: u16,
    pub content_type: String,
    pub retry_after: Option<String>,
    pub body: ByteStream,
}

/// One upstream HTTP call over the provider's resolved route. The
/// production implementation plans the exit per target URL (relay
/// rewrite, proxy, WARP/Psiphon fail-closed); `timeout_ms` 0 means no
/// transport timeout (chat, bounded by the gateway deadline).
pub trait WorkbuddyTransport: Send + Sync {
    fn request<'a>(
        &'a self,
        route: &'a Value,
        method: &'a str,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
        timeout_ms: u64,
    ) -> BoxFuture<'a, Result<WbResponse, UpstreamError>>;
}

pub struct RouteTransport;
impl WorkbuddyTransport for RouteTransport {
    fn request<'a>(
        &'a self,
        route: &'a Value,
        method: &'a str,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
        timeout_ms: u64,
    ) -> BoxFuture<'a, Result<WbResponse, UpstreamError>> {
        let route = route.clone();
        let method = method.to_string();
        Box::pin(async move {
            let client = RouteClient::planned(&route, "workbuddy", &url)?;
            let mut builder = client.request(&method, &url);
            for (key, value) in headers {
                builder = builder.header(key, value);
            }
            if timeout_ms > 0 {
                builder = builder.timeout(Duration::from_millis(timeout_ms));
            }
            if let Some(body) = body {
                builder = builder.body(body);
            }
            let resp = builder.send().await.map_err(|e| {
                if e.is_timeout() {
                    gw(502, "Cannot reach WorkBuddy. Check your route.")
                } else {
                    UpstreamError::Transport(crate::transport::fetch_error_detail(&e, &url))
                }
            })?;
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
            let stream = resp
                .bytes_stream()
                .map(|chunk| chunk.map_err(|e| e.to_string()));
            Ok(WbResponse {
                status,
                content_type,
                retry_after,
                body: Box::pin(stream),
            })
        })
    }
}

async fn collect(body: ByteStream) -> Result<Vec<u8>, UpstreamError> {
    let mut stream = body;
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.map_err(UpstreamError::Transport)?);
    }
    Ok(out)
}

fn host_of(url: &str) -> String {
    url.split("://")
        .nth(1)
        .unwrap_or("")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Official-client User-Agent per site (issue #13 deviation from
/// upstream, Bob 2026-12-19: upstream rpc() sends no UA and
/// GET /v3/config rejects it HTTP 400 code 12403 "check ua").
/// Three-segment desktop RPC form `<app>/<ver> <app>/<ver> CLI/<cli>`
/// from official-client evidence (magpie-community/plugins#2732,
/// verified from vendor update feed + installer app.asar
/// WorkbuddyUserAgentHttpInterceptor, 2026-12-18):
/// GL workbuddy.ai 5.12.5/CLI 2.181.0, CN 5.13.1/CLI 2.185.0.
/// codebuddy.ai (intl) has no directly observed string; derived by
/// the same interceptor pattern from CodeBuddy IDE 4.12.2 + CLI
/// 2.96.0. Live catalog acceptance is UNPROVEN in the sandbox.
pub fn user_agent_for(url: &str) -> &'static str {
    let host = host_of(url);
    if host.ends_with("workbuddy.ai") {
        "workbuddy-ai/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0"
    } else if host.ends_with("workbuddy.cn")
        || host.ends_with("copilot.tencent.com")
        || host.ends_with("codebuddy.cn")
    {
        "WorkBuddy/5.13.1 WorkBuddy/5.13.1 CLI/2.185.0"
    } else {
        // www.codebuddy.ai (intl) and any other site origin.
        "CodeBuddy/4.12.2 CodeBuddy/4.12.2 CLI/2.96.0"
    }
}

/// `rpc()`: JSON call with x-domain + bearer/refresh headers, no
/// redirects; `pending` tolerates the not-yet-authorized codes.
/// Returns the envelope's `data` (or the body itself), None only for
/// a pending sign-in.
pub async fn rpc(
    transport: &dyn WorkbuddyTransport,
    route: &Value,
    url: &str,
    body: Option<Value>,
    token: &str,
    refresh: &str,
    pending: bool,
) -> Result<Option<Value>, UpstreamError> {
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("x-domain".to_string(), host_of(url)),
        ("user-agent".to_string(), user_agent_for(url).to_string()),
    ];
    if !token.is_empty() {
        headers.push(("authorization".into(), format!("Bearer {token}")));
    }
    if !refresh.is_empty() {
        headers.push(("x-refresh-token".into(), refresh.to_string()));
    }
    let resp = transport
        .request(
            route,
            if body.is_some() { "POST" } else { "GET" },
            url.to_string(),
            headers,
            body.map(|b| b.to_string()),
            20_000,
        )
        .await
        .map_err(|e| match e {
            UpstreamError::Gateway(..) | UpstreamError::Unsupported(_) => e,
            UpstreamError::Transport(_) => gw(502, "Cannot reach WorkBuddy. Check your route."),
        })?;
    let status = resp.status;
    let bytes = collect(resp.body).await.unwrap_or_default();
    let data: Option<Value> = serde_json::from_slice(&bytes).ok();
    let code = data
        .as_ref()
        .and_then(|d| d.get("code"))
        .and_then(Value::as_i64);
    if pending && matches!(code, Some(11217) | Some(12151)) {
        return Ok(None);
    }
    if !(200..300).contains(&status) || data.is_none() || code.map(|c| c != 0).unwrap_or(false) {
        let suffix = code.map(|c| format!(", code {c}")).unwrap_or_default();
        return Err(gw(
            if status == 401 { 401 } else { 502 },
            format!("WorkBuddy request failed (HTTP {status}{suffix})."),
        ));
    }
    let data = data.unwrap();
    Ok(Some(data.get("data").cloned().unwrap_or(data)))
}

fn tokens(d: &Value, old_refresh: &str) -> Result<(String, String, i64), UpstreamError> {
    let token = s(d, "accessToken");
    if token.is_empty() {
        return Err(gw(502, "WorkBuddy did not return an access token."));
    }
    let refresh = {
        let r = s(d, "refreshToken");
        if r.is_empty() {
            old_refresh.to_string()
        } else {
            r
        }
    };
    let expires_in = d
        .get("expiresIn")
        .and_then(Value::as_f64)
        .filter(|v| *v > 0.0)
        .unwrap_or(3600.0);
    Ok((token, refresh, now_ms() + (expires_in * 1000.0) as i64))
}

/// `authorize()`: refresh when the access token is within a minute of
/// expiry; concurrent callers share one refresh (per-account lock +
/// recheck). A confirmed 401 disables the account.
pub async fn authorize(
    transport: &dyn WorkbuddyTransport,
    settings: &SharedSettings,
    uid: &str,
    route: &Value,
) -> Result<Value, UpstreamError> {
    let account = account_by_uid(&settings.lock().unwrap(), uid)
        .ok_or_else(|| gw(503, "WorkBuddy account changed."))?;
    if i(&account, "expires") > now_ms() + 60_000 {
        return Ok(account);
    }
    if s(&account, "refresh").is_empty() {
        mutate_account(settings, uid, |a| {
            a.insert("disabled".into(), json!(true));
        });
        return Err(gw(401, "Sign in to WorkBuddy again."));
    }
    let lock = {
        let mut map = refresh_locks().lock().unwrap();
        map.entry(uid.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = lock.lock().await;
    // Another caller may have refreshed while we waited.
    let account = account_by_uid(&settings.lock().unwrap(), uid)
        .ok_or_else(|| gw(503, "WorkBuddy account changed."))?;
    if i(&account, "expires") > now_ms() + 60_000 {
        return Ok(account);
    }
    let original = s(&account, "token");
    let site = s(&account, "site");
    let base = origin(&site).ok_or_else(|| gw(502, "WorkBuddy account has an unknown site."))?;
    let result = rpc(
        transport,
        route,
        &format!("{base}/v2/plugin/auth/token/refresh"),
        Some(json!({})),
        &original,
        &s(&account, "refresh"),
        false,
    )
    .await;
    match result {
        Ok(Some(d)) => {
            let (token, refresh, expires) = tokens(&d, &s(&account, "refresh"))?;
            mutate_account(settings, uid, |a| {
                if a.get("token").and_then(Value::as_str) == Some(original.as_str()) {
                    a.insert("token".into(), json!(token));
                    a.insert("refresh".into(), json!(refresh));
                    a.insert("expires".into(), json!(expires));
                }
            });
            account_by_uid(&settings.lock().unwrap(), uid)
                .ok_or_else(|| gw(503, "WorkBuddy account changed."))
        }
        Ok(None) => Err(gw(502, "WorkBuddy request failed.")),
        Err(e) => {
            if matches!(&e, UpstreamError::Gateway(401, _, _)) {
                mutate_account(settings, uid, |a| {
                    if a.get("token").and_then(Value::as_str) == Some(original.as_str()) {
                        a.insert("disabled".into(), json!(true));
                    }
                });
            }
            Err(e)
        }
    }
}

/// `config()`: the account's model catalog document.
pub async fn config(
    transport: &dyn WorkbuddyTransport,
    settings: &SharedSettings,
    uid: &str,
    route: &Value,
) -> Result<Value, UpstreamError> {
    let account = authorize(transport, settings, uid, route).await?;
    let base = origin(&s(&account, "site"))
        .ok_or_else(|| gw(502, "WorkBuddy account has an unknown site."))?;
    rpc(
        transport,
        route,
        &format!("{base}/v3/config"),
        None,
        &s(&account, "token"),
        "",
        false,
    )
    .await?
    .ok_or_else(|| gw(502, "WorkBuddy returned no catalog."))
}

/// `balance()`: credits/total + history (last 100 changes).
pub async fn balance(
    transport: &dyn WorkbuddyTransport,
    settings: &SharedSettings,
    uid: &str,
    route: &Value,
) -> Result<(), UpstreamError> {
    let account = authorize(transport, settings, uid, route).await?;
    let site = s(&account, "site");
    let token = s(&account, "token");
    let d = if site == "cn" {
        let wall = |ms: i64| {
            crate::gateway::iso_now(ms + 28_800_000)
                .chars()
                .take(19)
                .collect::<String>()
                .replace('T', " ")
        };
        rpc(
            transport,
            route,
            "https://www.workbuddy.cn/v2/billing/meter/get-user-resource",
            Some(json!({
                "PageNumber": 1, "PageSize": 100, "ProductCode": "p_tcaca",
                "Status": [0, 3],
                "PackageEndTimeRangeBegin": wall(now_ms()),
                "PackageEndTimeRangeEnd": wall(now_ms() + 101 * 365 * 86_400_000),
            })),
            &token,
            "",
            false,
        )
        .await?
    } else {
        let base = origin(&site).unwrap_or(WORKBUDDY_BASE);
        rpc(
            transport,
            route,
            &format!("{base}/billing/meter/get-user-resource-summary"),
            Some(json!({})),
            &token,
            "",
            false,
        )
        .await?
    }
    .ok_or_else(|| gw(502, "No WorkBuddy balance reported."))?;
    let list = if site == "cn" {
        d.pointer("/Response/Data/Accounts")
            .and_then(Value::as_array)
            .cloned()
    } else {
        d.get("Packages")
            .and_then(Value::as_array)
            .cloned()
            .or_else(|| {
                d.pointer("/Response/Data/Packages")
                    .and_then(Value::as_array)
                    .cloned()
            })
    }
    .filter(|list| !list.is_empty())
    .ok_or_else(|| gw(502, "No WorkBuddy balance reported."))?;
    let num = |v: Option<&Value>| v.and_then(Value::as_f64).unwrap_or(f64::NAN);
    let (mut remain, mut total) = (0.0f64, 0.0f64);
    for item in &list {
        if site == "cn" {
            let cycle = num(item.get("CycleCapacitySize")) > 0.0;
            remain += num(item.get(if cycle {
                "CycleCapacityRemain"
            } else {
                "CapacityRemain"
            }));
            total += num(item.get(if cycle {
                "CycleCapacitySize"
            } else {
                "CapacitySize"
            }));
        } else {
            if item
                .get("CycleRemainCapacity")
                .map(Value::is_null)
                .unwrap_or(true)
                || item
                    .get("CycleTotalCapacity")
                    .map(Value::is_null)
                    .unwrap_or(true)
            {
                return Err(gw(502, "Incomplete balance."));
            }
            remain += num(item.get("CycleRemainCapacity"));
            total += num(item.get("CycleTotalCapacity"));
        }
    }
    if !remain.is_finite() || !total.is_finite() {
        return Err(gw(502, "Invalid balance."));
    }
    mutate_account(settings, uid, |a| {
        if let Some(before) = a.get("credits").and_then(Value::as_f64) {
            if before != remain {
                let mut history = a
                    .get("history")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                history.insert(
                    0,
                    json!({
                        "time": crate::gateway::iso_now(now_ms()),
                        "before": before, "after": remain, "delta": remain - before,
                    }),
                );
                history.truncate(100);
                a.insert("history".into(), Value::Array(history));
            }
        }
        a.insert("credits".into(), json!(remain));
        a.insert("total".into(), json!(total));
        a.insert("checked".into(), json!(now_ms()));
    });
    Ok(())
}

// --- catalog (workbuddy.ts) --------------------------------------------------

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .map(|t| t.trim().chars().take(200).collect())
        .unwrap_or_default()
}
fn count(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).filter(|n| *n > 0).unwrap_or(0)
}

/// `parseWorkbuddyCatalog()`: validate + shape catalog rows. Paid
/// variants ride along as `paidVariantOf`; discover() hides them
/// unless explicitly selected.
pub fn parse_catalog(doc: &Value) -> Result<Vec<Value>, UpstreamError> {
    let data = doc.get("data").and_then(Value::as_array);
    let Some(data) = data.filter(|d| !d.is_empty()) else {
        return Err(gw(
            502,
            "WorkBuddy returned no models. Check your account status and model access.",
        ));
    };
    let chat: Vec<&Value> = data
        .iter()
        .filter(|row| {
            !b(row, "image_generation")
                && !b(row, "video_generation")
                && row
                    .pointer("/modalities/output")
                    .and_then(Value::as_array)
                    .map(|out| out.iter().any(|v| v.as_str() == Some("text")))
                    .unwrap_or(true)
        })
        .collect();
    if chat.is_empty() {
        return Err(gw(502, "WorkBuddy did not list any chat models."));
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for row in chat {
        let id = text(row.get("id"));
        if id.is_empty()
            || row.get("id").and_then(Value::as_str) != Some(id.as_str())
            || id.chars().count() >= 200
            || id.chars().any(|c| c.is_whitespace() || (c as u32) < 0x20)
            || !seen.insert(id.clone())
        {
            return Err(gw(
                502,
                "WorkBuddy returned an invalid or duplicate model ID.",
            ));
        }
        let images = row.get("supports_images").and_then(Value::as_bool) == Some(true)
            || row
                .pointer("/modalities/input")
                .and_then(Value::as_array)
                .map(|input| input.iter().any(|v| v.as_str() == Some("image")))
                .unwrap_or(false);
        let name = {
            let n = text(row.get("name"));
            if n.is_empty() {
                id.clone()
            } else {
                n
            }
        };
        let mut entry = json!({
            "id": id,
            "name": name,
            "region": if id.starts_with("global:") { "Global" } else if id.starts_with("cn:") { "CN" } else { "Default" },
            "context_length": count(row.get("context_length")),
            "maxOutput": count(row.get("max_output_tokens")),
            "reasoning": row.get("supports_reasoning").and_then(Value::as_bool) == Some(true)
                || row.get("reasoning").and_then(Value::as_bool) == Some(true),
            "tool_call": row.get("supports_tool_call").and_then(Value::as_bool) == Some(true)
                || row.get("tool_call").and_then(Value::as_bool) == Some(true),
            "paidVariantOf": text(row.get("paid_variant_of")),
            "credits": text(row.get("credits")),
            "promo": text(row.get("promo_label")),
            "promoCredits": text(row.get("promo_credits")),
            "tier": text(row.get("tier")),
            "vendor": text(row.get("vendor")),
        });
        if images {
            entry["modalities"] = json!({ "input": ["text", "image"] });
        }
        out.push(entry);
    }
    Ok(out)
}

async fn catalog_for(
    transport: &dyn WorkbuddyTransport,
    settings: &SharedSettings,
    uid: &str,
    route: &Value,
) -> Result<Vec<Value>, UpstreamError> {
    let data = config(transport, settings, uid, route).await?;
    let Some(models) = data.get("models").and_then(Value::as_array) else {
        return Err(gw(502, "WorkBuddy returned no catalog."));
    };
    let account = account_by_uid(&settings.lock().unwrap(), uid)
        .ok_or_else(|| gw(503, "WorkBuddy account changed."))?;
    let prefix = region(&account);
    let rows: Vec<Value> = models
        .iter()
        .filter(|m| {
            m.is_object()
                && !b(m, "disabled")
                && m.get("id")
                    .and_then(Value::as_str)
                    .map(|id| !id.trim().is_empty())
                    .unwrap_or(false)
                && !b(m, "imageGeneration")
                && !b(m, "videoGeneration")
                && !m
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|tags| {
                        tags.iter().any(|t| {
                            matches!(
                                t.as_str().unwrap_or("").to_ascii_lowercase().as_str(),
                                "image_generation" | "video_generation" | "embedding"
                            )
                        })
                    })
                    .unwrap_or(false)
        })
        .map(|m| {
            let mut row = m.clone();
            row["id"] = json!(format!("{prefix}:{}", s(m, "id").trim()));
            row["context_length"] = m
                .get("maxInputTokens")
                .cloned()
                .filter(|v| !v.is_null())
                .or_else(|| m.pointer("/contextWindow/defaultLength").cloned())
                .unwrap_or(Value::Null);
            row["max_output_tokens"] = m.get("maxOutputTokens").cloned().unwrap_or(Value::Null);
            row["supports_reasoning"] = json!(b(m, "supportsReasoning") || b(m, "onlyReasoning"));
            row["supports_tool_call"] = json!(b(m, "supportsToolCall"));
            row["supports_images"] = json!(b(m, "supportsImages"));
            row["paid_variant_of"] = m
                .get("paidVariantOf")
                .cloned()
                .filter(|v| !v.is_null())
                .or_else(|| m.get("paid_variant_of").cloned())
                .unwrap_or(Value::Null);
            row
        })
        .collect();
    let catalog = parse_catalog(&json!({ "data": rows }))?;
    // Account removed/paused mid-flight: contribute nothing.
    let still = account_by_uid(&settings.lock().unwrap(), uid)
        .map(|a| eligible(&a))
        .unwrap_or(false);
    if !still {
        return Ok(Vec::new());
    }
    let ids: Vec<Value> = catalog.iter().map(|m| m["id"].clone()).collect();
    mutate_account(settings, uid, |a| {
        a.insert("models".into(), Value::Array(ids));
    });
    Ok(catalog)
}

/// `workbuddyCatalog()`: every eligible account's catalog merged; a
/// partial failure that would retire another region's models fails
/// the whole read instead.
pub async fn catalog_with(
    transport: &dyn WorkbuddyTransport,
    settings: &SharedSettings,
    route: &Value,
) -> Result<Vec<Value>, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    let eligible_accounts: Vec<Value> = accounts(&snapshot).into_iter().filter(eligible).collect();
    if eligible_accounts.is_empty() {
        return Err(gw(400, "Add or resume a WorkBuddy account to load models."));
    }
    let mut results: Vec<Result<Vec<Value>, UpstreamError>> = Vec::new();
    for account in &eligible_accounts {
        results.push(catalog_for(transport, settings, &s(account, "uid"), route).await);
    }
    let rows: Vec<Value> = results
        .iter()
        .filter_map(|r| r.as_ref().ok())
        .flatten()
        .cloned()
        .collect();
    let failed = results.iter().position(|r| r.is_err());
    if let Some(at) = failed {
        let would_retire = eligible_accounts.iter().enumerate().any(|(idx, a)| {
            results[idx].is_err()
                && a.get("models")
                    .and_then(Value::as_array)
                    .map(|models| {
                        models
                            .iter()
                            .any(|id| !rows.iter().any(|m| m.get("id") == Some(id)))
                    })
                    .unwrap_or(false)
        });
        if would_retire {
            return Err(results.into_iter().nth(at).unwrap().unwrap_err());
        }
    }
    if rows.is_empty() {
        return Err(match failed {
            Some(at) => results.into_iter().nth(at).unwrap().unwrap_err(),
            None => gw(502, "No available WorkBuddy models."),
        });
    }
    let mut seen: HashSet<String> = HashSet::new();
    Ok(rows
        .into_iter()
        .filter(|m| seen.insert(s(m, "id")))
        .collect())
}

/// Discover entry (providers.rs dispatch).
pub async fn catalog(
    settings: &SharedSettings,
    _provider: &Value,
    route: &Value,
) -> Result<Vec<Value>, UpstreamError> {
    catalog_with(&RouteTransport, settings, route).await
}

/// `inspectWorkbuddy()` health + catalog for the admin panel.
pub async fn inspect_with(
    transport: &dyn WorkbuddyTransport,
    settings: &SharedSettings,
    route: &Value,
) -> Result<Value, UpstreamError> {
    let catalog = catalog_with(transport, settings, route).await?;
    let all = accounts(&settings.lock().unwrap());
    let ready: Vec<&Value> = all.iter().filter(|a| eligible(a)).collect();
    Ok(json!({
        "catalog": catalog,
        "health": {
            "healthy": ready.len(),
            "total": all.len(),
            "lowCredit": ready.iter().filter(|a| a.get("credits").and_then(Value::as_f64).map(|c| c > 0.0 && c < 10.0).unwrap_or(false)).count(),
            "zeroCredit": ready.iter().filter(|a| a.get("credits").and_then(Value::as_f64) == Some(0.0)).count(),
            "reauth": all.iter().filter(|a| b(a, "disabled")).count(),
            "cn": catalog.iter().any(|m| s(m, "region") == "CN"),
            "global": catalog.iter().any(|m| s(m, "region") == "Global"),
        },
    }))
}

fn candidates(settings: &Value, id: &str) -> Vec<Value> {
    accounts(settings)
        .into_iter()
        .filter(|a| {
            eligible(a)
                && a.get("credits").and_then(Value::as_f64) != Some(0.0)
                && id.starts_with(&format!("{}:", region(a)))
                && a.get("models")
                    .and_then(Value::as_array)
                    .map(|models| models.iter().any(|m| m.as_str() == Some(id)))
                    .unwrap_or(false)
        })
        .collect()
}

/// `workbuddyCapacity()` (route resolution stays with the caller).
pub fn capacity(settings: &Value, id: &str) -> Value {
    json!({
        "available": candidates(settings, id).len(),
        "total": accounts(settings).len(),
    })
}

fn choose(settings: &Value, id: &str, excluded: &HashSet<String>) -> Option<Value> {
    let list: Vec<Value> = candidates(settings, id)
        .into_iter()
        .filter(|a| !excluded.contains(&s(a, "uid")))
        .collect();
    if list.is_empty() {
        return None;
    }
    let strategy = s(&pool_snapshot(settings), "strategy");
    match strategy.as_str() {
        "sequential" => list.into_iter().next(),
        "round_robin" => {
            let mut map = cursors().lock().unwrap();
            let at = map.get(id).copied().unwrap_or(0);
            map.insert(id.to_string(), at + 1);
            let len = list.len().max(1);
            list.into_iter().nth(at % len).or_else(|| {
                // list length changed between reads; fall back to first
                candidates(settings, id).into_iter().next()
            })
        }
        _ => {
            // weighted: sqrt(credits) / (1 + active)
            let weights: Vec<f64> = list
                .iter()
                .map(|a| {
                    let credits = a
                        .get("credits")
                        .and_then(Value::as_f64)
                        .unwrap_or(1.0)
                        .max(1.0);
                    credits.sqrt() / (1 + active_count(&s(a, "uid"))) as f64
                })
                .collect();
            let total: f64 = weights.iter().sum();
            let mut draw = random_unit() * total;
            for (account, weight) in list.iter().zip(&weights) {
                draw -= weight;
                if draw <= 0.0 {
                    return Some(account.clone());
                }
            }
            list.into_iter().next()
        }
    }
}

fn random_unit() -> f64 {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).expect("CSPRNG failure");
    (u64::from_le_bytes(buf) >> 11) as f64 / (1u64 << 53) as f64
}

/// Chat payload shaping: strip the region prefix, fold
/// max_completion_tokens into max_tokens, clamp to the model ceiling.
pub fn chat_payload(id: &str, body: &Value, max_output: i64) -> Value {
    let mut payload = body.clone();
    if let Some(obj) = payload.as_object_mut() {
        let upstream = id.split_once(':').map(|(_, rest)| rest).unwrap_or(id);
        obj.insert("model".into(), json!(upstream));
        obj.insert("stream".into(), json!(true));
        if let Some(limit) = obj.remove("max_completion_tokens") {
            if !limit.is_null() {
                obj.insert("max_tokens".into(), limit);
            }
        }
        if max_output > 0 {
            if let Some(limit) = obj.get("max_tokens").and_then(Value::as_i64) {
                if limit > max_output {
                    obj.insert("max_tokens".into(), json!(max_output));
                }
            }
        }
    }
    payload
}

struct Release {
    settings: SharedSettings,
    transport: Arc<dyn WorkbuddyTransport>,
    route: Value,
    uid: String,
    skip_balance: bool,
    done: bool,
}
impl Release {
    fn run(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        active_add(&self.uid, -1);
        if self.skip_balance {
            return;
        }
        let snapshot = self.settings.lock().unwrap().clone();
        if let Some(account) = account_by_uid(&snapshot, &self.uid) {
            if eligible(&account) && now_ms() - i(&account, "checked") > 300_000 {
                mutate_account(&self.settings, &self.uid, |a| {
                    a.insert("checked".into(), json!(now_ms()));
                });
                let (transport, settings, route, uid) = (
                    self.transport.clone(),
                    self.settings.clone(),
                    self.route.clone(),
                    self.uid.clone(),
                );
                tokio::spawn(async move {
                    let _ = balance(transport.as_ref(), &settings, &uid, &route).await;
                });
            }
        }
    }
}
impl Drop for Release {
    fn drop(&mut self) {
        self.run();
    }
}

/// `workbuddyChat()`: pooled chat with per-account failover on
/// 401/402/429/5xx (one auth refresh retry per account first).
pub async fn chat_with(
    transport: Arc<dyn WorkbuddyTransport>,
    settings: &SharedSettings,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    let id = s(&req.model, "upstreamId");
    let max_output = req.model.get("output").and_then(Value::as_i64).unwrap_or(0);
    let route = req.route.clone();
    let mut tried: HashSet<String> = HashSet::new();
    loop {
        let snapshot = settings.lock().unwrap().clone();
        let Some(picked) = choose(&snapshot, &id, &tried) else {
            return Err(gw_typed(
                503,
                "provider_unavailable",
                "No active WorkBuddy account offers this model. Refresh the catalog.",
            ));
        };
        let uid = s(&picked, "uid");
        tried.insert(uid.clone());
        let mut retried_auth = false;
        'account: loop {
            active_add(&uid, 1);
            let mut release = Release {
                settings: settings.clone(),
                transport: transport.clone(),
                route: route.clone(),
                uid: uid.clone(),
                skip_balance: true,
                done: false,
            };
            let attempt = async {
                let account = authorize(transport.as_ref(), settings, &uid, &route).await?;
                let snapshot = settings.lock().unwrap().clone();
                if !candidates(&snapshot, &id)
                    .iter()
                    .any(|a| s(a, "uid") == uid)
                {
                    return Err(gw(503, "WorkBuddy account changed."));
                }
                let payload = chat_payload(&id, &req.chat, max_output);
                let base = origin(&s(&account, "site"))
                    .ok_or_else(|| gw(502, "WorkBuddy account has an unknown site."))?;
                transport
                    .request(
                        &route,
                        "POST",
                        format!("{base}/v2/chat/completions"),
                        vec![
                            (
                                "authorization".into(),
                                format!("Bearer {}", s(&account, "token")),
                            ),
                            ("content-type".into(), "application/json".into()),
                            ("accept".into(), "text/event-stream".into()),
                            ("x-domain".into(), host_of(base)),
                            ("user-agent".into(), user_agent_for(base).to_string()),
                        ],
                        Some(payload.to_string()),
                        0,
                    )
                    .await
            }
            .await;
            match attempt {
                Err(e) => {
                    release.run();
                    let snapshot = settings.lock().unwrap().clone();
                    if candidates(&snapshot, &id)
                        .iter()
                        .any(|a| !tried.contains(&s(a, "uid")))
                    {
                        break 'account;
                    }
                    return Err(e);
                }
                Ok(resp) if (200..300).contains(&resp.status) => {
                    release.skip_balance = false;
                    // Release (active count + stale-balance refresh)
                    // runs when the body stream ends or is dropped.
                    let body: ByteStream = Box::pin(futures::stream::unfold(
                        (resp.body, release),
                        |(mut stream, mut release)| async move {
                            match stream.next().await {
                                Some(chunk) => Some((chunk, (stream, release))),
                                None => {
                                    release.run();
                                    None
                                }
                            }
                        },
                    ));
                    return Ok(ChatResponse {
                        account_id: Some(uid.clone()),
                        relay: Default::default(),
                        status: resp.status,
                        content_type: resp.content_type,
                        retry_after: resp.retry_after,
                        body,
                    });
                }
                Ok(resp) => {
                    let status = resp.status;
                    if status == 401 {
                        mutate_account(settings, &uid, |a| {
                            a.insert("expires".into(), json!(0));
                        });
                        let has_refresh = account_by_uid(&settings.lock().unwrap(), &uid)
                            .map(|a| !s(&a, "refresh").is_empty())
                            .unwrap_or(false);
                        if !retried_auth && has_refresh {
                            retried_auth = true;
                            release.run();
                            let _ = collect(resp.body).await;
                            // authorize() disables only confirmed
                            // invalid credentials; either way retry
                            // the account once, as the original does.
                            let _ = authorize(transport.as_ref(), settings, &uid, &route).await;
                            continue 'account;
                        }
                        mutate_account(settings, &uid, |a| {
                            a.insert("disabled".into(), json!(true));
                        });
                    }
                    release.run();
                    let snapshot = settings.lock().unwrap().clone();
                    let has_next = candidates(&snapshot, &id)
                        .iter()
                        .any(|a| !tried.contains(&s(a, "uid")));
                    if has_next && (matches!(status, 401 | 402 | 429) || status >= 500) {
                        let _ = collect(resp.body).await;
                        break 'account;
                    }
                    return Ok(ChatResponse {
                        account_id: Some(uid.clone()),
                        relay: Default::default(),
                        status,
                        content_type: resp.content_type,
                        retry_after: resp.retry_after,
                        body: resp.body,
                    });
                }
            }
        }
    }
}

/// Chat entry (providers.rs dispatch).
pub async fn chat(
    settings: &SharedSettings,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    chat_with(Arc::new(RouteTransport), settings, req).await
}

/// Public account shape (workbuddy-accounts.ts `account()`): no tokens.
pub fn public_account(account: &Value) -> Value {
    json!({
        "uid": s(account, "uid"),
        "name": s(account, "name"),
        "group": s(account, "group"),
        "remark": s(account, "remark"),
        "region": if region(account) == "cn" { "CN" } else { "Global" },
        "paused": b(account, "paused"),
        "disabled": b(account, "disabled"),
        "active": active_count(&s(account, "uid")),
        "credits": account.get("credits").cloned().unwrap_or(Value::Null),
        "total": account.get("total").cloned().unwrap_or(Value::Null),
    })
}

pub fn bytes_stream(text: String) -> ByteStream {
    Box::pin(futures::stream::once(async move {
        Ok::<Bytes, String>(Bytes::from(text))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Fixture mirroring upstream tests/buddy-fixture.ts.
    struct Fixture {
        refreshes: AtomicUsize,
        sent: Mutex<String>,
        invalid: Mutex<bool>,
        credits: Mutex<f64>,
    }
    impl Fixture {
        fn new() -> Self {
            Fixture {
                refreshes: AtomicUsize::new(0),
                sent: Mutex::new(String::new()),
                invalid: Mutex::new(false),
                credits: Mutex::new(45.0),
            }
        }
        fn json(data: Value) -> WbResponse {
            WbResponse {
                status: 200,
                content_type: "application/json".into(),
                retry_after: None,
                body: bytes_stream(json!({ "code": 0, "data": data }).to_string()),
            }
        }
    }
    impl WorkbuddyTransport for Fixture {
        fn request<'a>(
            &'a self,
            _route: &'a Value,
            _method: &'a str,
            url: String,
            headers: Vec<(String, String)>,
            body: Option<String>,
            _timeout_ms: u64,
        ) -> BoxFuture<'a, Result<WbResponse, UpstreamError>> {
            Box::pin(async move {
                let cn = url.contains(".cn") || url.contains("copilot.tencent.com");
                let path = url
                    .split("://")
                    .nth(1)
                    .unwrap_or("")
                    .split_once('/')
                    .map(|(_, rest)| format!("/{rest}"))
                    .unwrap_or_default();
                let path = path.split('?').next().unwrap_or("").to_string();
                let header = |name: &str| {
                    headers
                        .iter()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                if path == "/v2/plugin/auth/state" {
                    return Ok(Self::json(json!({
                        "authUrl": "https://www.codebuddy.ai/login", "state": "test"
                    })));
                }
                if path == "/v2/plugin/auth/token" {
                    return Ok(Self::json(json!({
                        "accessToken": "test-access", "refreshToken": "test-refresh",
                        "expiresIn": 3600
                    })));
                }
                if header("authorization") != "Bearer test-access" {
                    return Ok(WbResponse {
                        status: 401,
                        content_type: "application/json".into(),
                        retry_after: None,
                        body: bytes_stream("{}".into()),
                    });
                }
                if path == "/v2/plugin/login/account" {
                    return Ok(Self::json(json!({
                        "uid": "user-1", "nickname": "Test account"
                    })));
                }
                if path == "/v2/plugin/auth/token/refresh"
                    && header("x-refresh-token") == "test-refresh"
                {
                    self.refreshes.fetch_add(1, Ordering::SeqCst);
                    return Ok(Self::json(json!({
                        "accessToken": "test-access", "expiresIn": 3600
                    })));
                }
                assert!(header("x-refresh-token").is_empty(), "refresh token leaked");
                if path == "/v3/config" {
                    // Issue #13 regression: CLI-form UA must be sent.
                    let ua = header("user-agent");
                    assert_eq!(
                        ua.split_whitespace().count(),
                        3,
                        "UA not three-segment: {ua}"
                    );
                    assert!(ua.contains("CLI/"), "UA missing CLI segment: {ua}");
                    if *self.invalid.lock().unwrap() {
                        return Ok(Self::json(json!({ "models": [{}] })));
                    }
                    return Ok(Self::json(json!({ "models": [
                        {"id":"example","credits":if cn {"x0.10"} else {"x0.00"},
                         "maxInputTokens":64000,"maxOutputTokens":4096,
                         "supportsReasoning":true,"supportsImages":true},
                        {"id":"video","videoGeneration":true},
                        {"id":"image","imageGeneration":true},
                        {"id":"premium","paidVariantOf":"example"}
                    ]})));
                }
                if path == "/billing/meter/get-user-resource-summary" {
                    return Ok(Self::json(json!({ "Packages": [{
                        "CycleRemainCapacity": *self.credits.lock().unwrap(),
                        "CycleTotalCapacity": 100
                    }]})));
                }
                if path == "/v2/billing/meter/get-user-resource" {
                    return Ok(Self::json(json!({
                        "Response": {"Data": {"Accounts": [
                            {"CapacityRemain": 20, "CapacitySize": 80}
                        ]}}
                    })));
                }
                assert_eq!(path, "/v2/chat/completions");
                assert!(header("user-agent").contains("CLI/"), "chat UA missing");
                let sent: Value = serde_json::from_str(body.as_deref().unwrap_or("{}")).unwrap();
                *self.sent.lock().unwrap() = s(&sent, "model");
                let event = json!({
                    "id": "chat",
                    "choices": [{"index":0,"delta":{"content":"Direct answer"},
                                 "finish_reason":"stop"}],
                    "usage": {"prompt_tokens":2,"completion_tokens":3}
                });
                Ok(WbResponse {
                    status: 200,
                    content_type: "text/event-stream".into(),
                    retry_after: None,
                    body: bytes_stream(format!("data: {event}\n\ndata: [DONE]\n\n")),
                })
            })
        }
    }

    fn account(uid: &str, site: &str) -> Value {
        json!({
            "uid": uid, "name": "Test account", "site": site,
            "token": "test-access", "refresh": "test-refresh",
            "expires": now_ms() + 3_600_000, "group": "", "remark": "",
            "paused": false, "disabled": false, "credits": 45, "total": 100,
            "history": []
        })
    }
    fn settings_with(accounts: Vec<Value>) -> SharedSettings {
        Arc::new(Mutex::new(json!({
            "workbuddy": { "accounts": accounts, "strategy": "weighted" }
        })))
    }
    fn direct_route() -> Value {
        json!({ "id": "direct", "kind": "direct", "url": "", "enabled": true, "models": [] })
    }

    #[test]
    fn user_agent_per_site_is_three_segment_cli_form() {
        // Issue #13: /v3/config rejects requests without this shape.
        assert_eq!(
            user_agent_for("https://www.workbuddy.ai/v3/config"),
            "workbuddy-ai/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0"
        );
        assert_eq!(
            user_agent_for("https://www.workbuddy.cn/v3/config"),
            "WorkBuddy/5.13.1 WorkBuddy/5.13.1 CLI/2.185.0"
        );
        assert_eq!(
            user_agent_for("https://copilot.tencent.com/v3/config"),
            "WorkBuddy/5.13.1 WorkBuddy/5.13.1 CLI/2.185.0"
        );
        assert_eq!(
            user_agent_for("https://www.codebuddy.ai/v3/config"),
            "CodeBuddy/4.12.2 CodeBuddy/4.12.2 CLI/2.96.0"
        );
    }

    #[test]
    fn parse_catalog_rejects_duplicates_and_shapes_rows() {
        let dup = json!({ "data": [{"id": "cn:example"}, {"id": "cn:example"}] });
        assert!(parse_catalog(&dup).is_err());
        let rows = parse_catalog(&json!({ "data": [
            {"id":"global:example","name":"Example","context_length":64000,
             "max_output_tokens":4096,"reasoning":true,"tool_call":true,
             "supports_images":true,"credits":"x0.00"},
            {"id":"global:img","image_generation":true}
        ]}))
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["region"], "Global");
        assert_eq!(rows[0]["context_length"], 64000);
        assert_eq!(rows[0]["modalities"]["input"], json!(["text", "image"]));
    }

    #[test]
    fn chat_payload_strips_region_and_clamps() {
        let payload = chat_payload(
            "global:example",
            &json!({"model":"workbuddy/global:example","max_completion_tokens":99999,
                    "messages":[]}),
            4096,
        );
        assert_eq!(payload["model"], "example");
        assert_eq!(payload["stream"], true);
        assert_eq!(payload["max_tokens"], 4096);
        assert!(payload.get("max_completion_tokens").is_none());
    }

    #[tokio::test]
    async fn catalog_and_chat_mock_round_trip() {
        let fixture = Arc::new(Fixture::new());
        let settings = settings_with(vec![
            account("cn:user-1", "cn"),
            account("global:user-1", "intl"),
        ]);
        let catalog = catalog_with(fixture.as_ref(), &settings, &direct_route())
            .await
            .unwrap();
        let ids: Vec<&str> = catalog.iter().filter_map(|m| m["id"].as_str()).collect();
        assert!(ids.contains(&"cn:example") && ids.contains(&"global:example"));
        assert!(!ids
            .iter()
            .any(|id| id.contains("image") || id.contains("video")));
        let premium = catalog
            .iter()
            .find(|m| m["id"] == "cn:premium")
            .unwrap()
            .clone();
        assert_eq!(premium["paidVariantOf"], "example");
        // Account model lists recorded for candidate selection.
        let snapshot = settings.lock().unwrap().clone();
        assert_eq!(capacity(&snapshot, "global:example")["available"], 1);
        assert_eq!(capacity(&snapshot, "global:example")["total"], 2);

        let req = ChatRequest {
            protocol: String::new(),
            raw_body: Value::Null,
            workspace_id: String::new(),
            client_stream: false,
            provider: json!({ "id": "workbuddy", "kind": "workbuddy" }),
            model: json!({ "id": "workbuddy/global:example",
                           "upstreamId": "global:example", "output": 4096 }),
            chat: json!({ "model": "workbuddy/global:example",
                          "messages": [{"role":"user","content":"Hello"}] }),
            route: direct_route(),
            session: String::new(),
            request_id: String::new(),
        };
        let resp = chat_with(fixture.clone(), &settings, req).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.account_id.as_deref(), Some("global:user-1"));
        let text = String::from_utf8(collect(resp.body).await.unwrap()).unwrap();
        assert!(text.contains("Direct answer"));
        assert_eq!(*fixture.sent.lock().unwrap(), "example");
    }

    #[tokio::test]
    async fn refresh_is_deduped_and_balance_history_recorded() {
        let fixture = Fixture::new();
        let mut acct = account("global:user-1", "intl");
        acct["expires"] = json!(0);
        let settings = settings_with(vec![acct]);
        let route = direct_route();
        let (a, b) = tokio::join!(
            authorize(&fixture, &settings, "global:user-1", &route),
            authorize(&fixture, &settings, "global:user-1", &route),
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(fixture.refreshes.load(Ordering::SeqCst), 1);
        let snapshot = settings.lock().unwrap().clone();
        assert_eq!(accounts(&snapshot)[0]["refresh"], "test-refresh");

        *fixture.credits.lock().unwrap() = 42.0;
        balance(&fixture, &settings, "global:user-1", &direct_route())
            .await
            .unwrap();
        let snapshot = settings.lock().unwrap().clone();
        let acct = &accounts(&snapshot)[0];
        assert_eq!(acct["credits"], 42.0);
        assert_eq!(acct["history"][0]["delta"], -3.0);
    }

    #[tokio::test]
    async fn invalid_catalog_keeps_saved_models() {
        let fixture = Fixture::new();
        *fixture.invalid.lock().unwrap() = true;
        let mut acct = account("global:user-1", "intl");
        acct["models"] = json!(["global:example"]);
        let settings = settings_with(vec![acct]);
        let err = catalog_with(&fixture, &settings, &direct_route())
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::Gateway(502, _, _)));
        let snapshot = settings.lock().unwrap().clone();
        assert_eq!(accounts(&snapshot)[0]["models"], json!(["global:example"]));
    }
}
