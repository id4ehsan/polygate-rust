//! WorkBuddy admin surface (admin.ts workbuddy block +
//! workbuddy-accounts.ts `workbuddyAccounts`): POST
//! /admin/workbuddy/accounts|inspect|capacity. Sign-in is the plugin
//! auth-state flow: the dashboard opens the returned URL, then polls
//! until the account lands in the pool. Tokens never appear in any
//! response shape.

use crate::gateway::{
    json_response, now_ms, read_json, route_for_provider, AppState, GResult, GatewayError,
};
use crate::providers::UpstreamError;
use crate::providers_workbuddy as wb;
use crate::settings::new_uuid;
use axum::body::Bytes;
use axum::http::Method;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}
fn invalid() -> GatewayError {
    err(400, "Invalid WorkBuddy account operation.")
}
fn map_err(e: UpstreamError) -> GatewayError {
    match e {
        UpstreamError::Gateway(status, ty, message) => GatewayError::typed(status, ty, message),
        UpstreamError::Unsupported(message) => GatewayError::new(501, message),
        UpstreamError::Transport(message) => GatewayError::typed(502, "upstream_error", message),
    }
}
fn s(v: &Value, field: &str) -> String {
    wb::s(v, field)
}

struct LoginSession {
    state: String,
    site: String,
    route: String,
    expires: i64,
    busy: bool,
    token: Option<Value>,
}
fn sessions() -> &'static Mutex<HashMap<String, LoginSession>> {
    static MAP: OnceLock<Mutex<HashMap<String, LoginSession>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}
fn expire_logins() {
    let now = now_ms();
    sessions().lock().unwrap().retain(|_, s| s.expires > now);
}

fn provider(state: &AppState) -> Result<Value, GatewayError> {
    state
        .settings_snapshot()
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers
                .iter()
                .find(|p| s(p, "kind") == "workbuddy")
                .cloned()
        })
        .ok_or_else(|| err(404, "WorkBuddy provider unavailable."))
}

fn persist(state: &AppState) -> Result<(), GatewayError> {
    let snapshot = state.settings_snapshot();
    state.persist(&snapshot)
}

fn valid_auth_url(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.is_empty() {
        return false;
    }
    let host = authority
        .rsplit(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    // /(^|\.)(codebuddy\.cn|codebuddy\.ai|workbuddy\.ai|workbuddy\.cn|tencent\.com)$/
    [
        "codebuddy.cn",
        "codebuddy.ai",
        "workbuddy.ai",
        "workbuddy.cn",
        "tencent.com",
    ]
    .iter()
    .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

pub async fn handle(
    state: &AppState,
    method: &Method,
    path: &str,
    body: &Bytes,
) -> Option<GResult> {
    if !matches!(
        path,
        "/admin/workbuddy/accounts" | "/admin/workbuddy/inspect" | "/admin/workbuddy/capacity"
    ) {
        return None;
    }
    if method.as_str() != "POST" {
        return Some(Err(err(404, "Admin endpoint not found")));
    }
    Some(handle_post(state, path, body).await)
}

async fn handle_post(state: &AppState, path: &str, body: &Bytes) -> GResult {
    let provider = provider(state)?;
    let b = read_json(body, 8 * 1024 * 1024)?;
    let settings = state.settings_snapshot();
    if path.ends_with("/capacity") {
        // workbuddyCapacity resolves the provider route first (strict).
        route_for_provider(state, &settings, &provider)?;
        return Ok(json_response(200, wb::capacity(&settings, &s(&b, "id"))));
    }
    if path.ends_with("/inspect") {
        let route = route_for_provider(state, &settings, &provider)?;
        let out = wb::inspect_with(&wb::RouteTransport, &state.settings, &route)
            .await
            .map_err(map_err)?;
        persist(state)?;
        return Ok(json_response(200, out));
    }
    let out = accounts(state, &provider, &b).await?;
    Ok(json_response(200, out))
}

async fn accounts(state: &AppState, provider: &Value, b: &Value) -> Result<Value, GatewayError> {
    let transport = wb::RouteTransport;
    match s(b, "action").as_str() {
        "list" => {
            let settings = state.settings_snapshot();
            return Ok(json!({
                "accounts": wb::accounts(&settings)
                    .iter()
                    .map(wb::public_account)
                    .collect::<Vec<_>>()
            }));
        }
        "login" => {
            let site = s(b, "site");
            let Some(auth) = wb::auth_origin(&site) else {
                return Err(invalid());
            };
            let settings = state.settings_snapshot();
            let route = route_for_provider(state, &settings, provider)?;
            expire_logins();
            if sessions().lock().unwrap().len() >= 20 {
                return Err(err(429, "Too many pending sign-ins. Wait five minutes."));
            }
            let platform = if site == "cn" {
                "workbuddy"
            } else {
                "workbuddy-ai"
            };
            let d = wb::rpc(
                &transport,
                &route,
                &format!("{auth}/v2/plugin/auth/state?platform={platform}"),
                Some(json!({})),
                "",
                "",
                false,
            )
            .await
            .map_err(map_err)?
            .ok_or_else(|| err(502, "Unexpected WorkBuddy sign-in link."))?;
            let url = s(&d, "authUrl");
            let auth_state = s(&d, "state");
            if !valid_auth_url(&url) || auth_state.is_empty() {
                return Err(err(502, "Unexpected WorkBuddy sign-in link."));
            }
            let id = new_uuid();
            sessions().lock().unwrap().insert(
                id.clone(),
                LoginSession {
                    state: auth_state,
                    site,
                    route: s(&route, "id"),
                    expires: now_ms() + 300_000,
                    busy: false,
                    token: None,
                },
            );
            return Ok(json!({ "url": url, "state": id }));
        }
        "cancel" => {
            sessions().lock().unwrap().remove(&s(b, "state"));
            return Ok(json!({ "ok": true }));
        }
        "poll" => return poll(state, provider, b).await,
        "schedule" => {
            let settings = state.settings_snapshot();
            return Ok(json!({ "strategy": s(&wb::pool_snapshot(&settings), "strategy") }));
        }
        "saveSchedule" => {
            let strategy = s(b, "strategy");
            if !["weighted", "round_robin", "sequential"].contains(&strategy.as_str()) {
                return Err(invalid());
            }
            let settings = state.settings_snapshot();
            if s(b, "previous") != s(&wb::pool_snapshot(&settings), "strategy") {
                return Err(err(409, "Scheduling changed. Reopen scheduling."));
            }
            state.update_settings(|settings| {
                wb::ensure_pool(settings).insert("strategy".into(), json!(strategy));
                Ok(())
            })?;
            return Ok(json!({ "strategy": strategy }));
        }
        _ => {}
    }
    // Per-account actions.
    let uid = s(b, "uid");
    let settings = state.settings_snapshot();
    let Some(account) = wb::account_by_uid(&settings, &uid) else {
        return Err(invalid());
    };
    match s(b, "action").as_str() {
        "history" => {
            return Ok(json!({
                "entries": account.get("history").cloned().unwrap_or_else(|| json!([]))
            }))
        }
        "balance" => {
            let route = route_for_provider(state, &settings, provider)?;
            wb::balance(&transport, &state.settings, &uid, &route)
                .await
                .map_err(map_err)?;
        }
        "group" | "remark" => {
            let Some(value) = b.get("value").and_then(Value::as_str) else {
                return Err(invalid());
            };
            if value.chars().count() > 256 {
                return Err(invalid());
            }
            let field = s(b, "action");
            let value = value.trim().to_string();
            wb::mutate_account(&state.settings, &uid, |a| {
                a.insert(field.clone(), json!(value));
            });
            persist(state)?;
            return Ok(json!({ "ok": true }));
        }
        "pause" | "resume" => {
            let paused = s(b, "action") == "pause";
            wb::mutate_account(&state.settings, &uid, |a| {
                a.insert("paused".into(), json!(paused));
            });
        }
        "remove" => {
            state.update_settings(|settings| {
                if let Some(list) = wb::ensure_pool(settings)
                    .get_mut("accounts")
                    .and_then(Value::as_array_mut)
                {
                    list.retain(|a| s(a, "uid") != uid);
                }
                Ok(())
            })?;
            return Ok(json!({ "ok": true }));
        }
        _ => return Err(invalid()),
    }
    persist(state)?;
    Ok(json!({ "ok": true }))
}

async fn poll(state: &AppState, provider: &Value, b: &Value) -> Result<Value, GatewayError> {
    let transport = wb::RouteTransport;
    let id = s(b, "state");
    let (auth_state, site, route_id, expires, busy, cached_token) = {
        let map = sessions().lock().unwrap();
        let Some(session) = map.get(&id) else {
            return Err(err(400, "Sign-in expired. Start again."));
        };
        if session.expires < now_ms() {
            return Err(err(400, "Sign-in expired. Start again."));
        }
        (
            session.state.clone(),
            session.site.clone(),
            session.route.clone(),
            session.expires,
            session.busy,
            session.token.clone(),
        )
    };
    if busy {
        return Ok(json!({ "done": false }));
    }
    let settings = state.settings_snapshot();
    let current_route = route_for_provider(state, &settings, provider)?;
    if s(&current_route, "id") != route_id {
        let ids: Vec<String> = provider
            .pointer("/routes/ids")
            .and_then(Value::as_array)
            .map(|ids| {
                ids.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let paused: Vec<String> = provider
            .pointer("/routes/paused")
            .and_then(Value::as_array)
            .map(|ids| {
                ids.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if !ids.contains(&route_id) || paused.contains(&route_id) {
            return Err(err(503, "Sign-in route paused."));
        }
    }
    let route = settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| routes.iter().find(|r| s(r, "id") == route_id).cloned())
        .unwrap_or(current_route);
    if let Some(session) = sessions().lock().unwrap().get_mut(&id) {
        session.busy = true;
    }
    let result = poll_inner(
        state,
        &transport,
        &id,
        &auth_state,
        &site,
        &route,
        expires,
        cached_token,
    )
    .await;
    if let Some(session) = sessions().lock().unwrap().get_mut(&id) {
        session.busy = false;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn poll_inner(
    state: &AppState,
    transport: &wb::RouteTransport,
    id: &str,
    auth_state: &str,
    site: &str,
    route: &Value,
    expires: i64,
    cached_token: Option<Value>,
) -> Result<Value, GatewayError> {
    let auth = wb::auth_origin(site).ok_or_else(invalid)?;
    let base = format!("{auth}/v2/plugin/");
    let query = format!("?state={}", percent_encode(auth_state));
    let token_doc = match cached_token {
        Some(doc) => Some(doc),
        None => {
            let doc = wb::rpc(
                transport,
                route,
                &format!("{base}auth/token{query}"),
                None,
                "",
                "",
                true,
            )
            .await
            .map_err(map_err)?;
            if let (Some(doc), Some(session)) = (&doc, sessions().lock().unwrap().get_mut(id)) {
                session.token = Some(doc.clone());
            }
            doc
        }
    };
    let Some(token_doc) = token_doc.filter(|d| !s(d, "accessToken").is_empty()) else {
        return Ok(json!({ "done": false }));
    };
    let account_doc = wb::rpc(
        transport,
        route,
        &format!("{base}login/account{query}"),
        None,
        &s(&token_doc, "accessToken"),
        "",
        true,
    )
    .await
    .map_err(map_err)?;
    let Some(account_doc) = account_doc else {
        return Ok(json!({ "done": false }));
    };
    if !sessions().lock().unwrap().contains_key(id) || expires <= now_ms() {
        return Err(err(409, "Sign-in cancelled."));
    }
    let raw_uid = s(&account_doc, "uid");
    if raw_uid.is_empty() || raw_uid.chars().count() > 200 {
        return Err(err(502, "Invalid WorkBuddy identity."));
    }
    let uid = format!("{}:{raw_uid}", if site == "cn" { "cn" } else { "global" });
    let settings = state.settings_snapshot();
    let old = wb::account_by_uid(&settings, &uid);
    let mut account = json!({
        "group": "", "remark": "", "paused": false, "credits": null,
        "total": null, "history": []
    });
    if let Some(old) = &old {
        if let (Some(dst), Some(src)) = (account.as_object_mut(), old.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
    let nickname = s(&account_doc, "nickname");
    account["uid"] = json!(uid);
    account["name"] = json!(if nickname.is_empty() {
        uid.clone()
    } else {
        nickname
    });
    account["site"] = json!(site);
    account["disabled"] = json!(false);
    // tokens(): access token required, refresh falls back to the old one.
    let access = s(&token_doc, "accessToken");
    let refresh = {
        let r = s(&token_doc, "refreshToken");
        if r.is_empty() {
            old.as_ref().map(|o| s(o, "refresh")).unwrap_or_default()
        } else {
            r
        }
    };
    let expires_in = token_doc
        .get("expiresIn")
        .and_then(Value::as_f64)
        .filter(|v| *v > 0.0)
        .unwrap_or(3600.0);
    account["token"] = json!(access);
    account["refresh"] = json!(refresh);
    account["expires"] = json!(now_ms() + (expires_in * 1000.0) as i64);
    state.update_settings(|settings| {
        let pool = wb::ensure_pool(settings);
        if let Some(list) = pool.get_mut("accounts").and_then(Value::as_array_mut) {
            match list.iter_mut().find(|a| s(a, "uid") == uid) {
                Some(slot) => *slot = account.clone(),
                None => list.push(account.clone()),
            }
        }
        Ok(())
    })?;
    sessions().lock().unwrap().remove(id);
    let _ = wb::balance(transport, &state.settings, &uid, route).await;
    persist(state)?;
    Ok(json!({ "done": true }))
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_url_allowlist() {
        assert!(valid_auth_url("https://www.codebuddy.ai/login"));
        assert!(valid_auth_url("https://copilot.tencent.com/x"));
        assert!(!valid_auth_url("http://www.codebuddy.ai/login"));
        assert!(!valid_auth_url("https://user@www.codebuddy.ai/login"));
        assert!(!valid_auth_url("https://codebuddy.ai.evil.com/login"));
        assert!(!valid_auth_url("https://evilcodebuddy.ai/login"));
    }
}
