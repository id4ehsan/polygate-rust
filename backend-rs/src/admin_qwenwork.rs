//! QwenWork admin surfaces (original `backend/admin.ts` qwenwork
//! block + `qwenwork-generator.ts` + `qwenwork-autogen.ts` +
//! `browser.ts`): account pool actions, inspect/capacity, mail
//! setup (Cloudflare scope + temp.tf + TempMail.lol), supervised
//! Chromium signup (single/batch), and Auto Generate.
//!
//! Exit discipline mirrors the original: a signup reserves a
//! temporary hidden ephemeral route, verifies the exit against
//! `https://qwenwork.ai/` (real app HTML) before launching, and
//! removes the route/profile/inbox on finish, cancel, timeout, or
//! shutdown. All upstream/mail traffic rides that route's exit
//! plan (fail closed, never a silent direct dial for a non-direct
//! exit). Passwords and inbox tokens live only in worker memory —
//! never in job output, settings, or logs.
//!
//! Browser: the driver seam ([`SignupDriver`]) mirrors the
//! original's `setSignupDriver`; production launches the pinned
//! Chromium acquired by the chromiumoxide captcha backend
//! (ADR-021, runtime-downloaded, never bundled) or a full
//! Playwright Chromium when present, and drives it over CDP with
//! the same identity scripts and page-automation steps as the
//! original. The pinned build is headless-shell: automation runs,
//! but a manual captcha click needs a full Chromium window — with
//! only headless-shell the job waits in `captcha` state until
//! cancel/timeout (logged, never faked). Live signup is unproven
//! until run on a real machine/exit.
//!
//! Cloudflare mail delivery/preflight/deploy/route run through
//! admin_zai's scope-parameterized helpers (MailScope::Qwenwork:
//! qwen-mail worker, QWEN_MAIL KV namespace). Honest gap: account
//! `details` usage is zeros until the activity store grows a
//! per-account usage read.

use crate::browser_identity::{
    base_script, browser_args, identity_log_line, make_identity, noise_script, proxy_host,
    BrowserIdentity,
};
use crate::gateway::{
    json_response, now_ms, read_json, route_for_provider, AppState, GResult, GatewayError,
};
use crate::providers::{BoxFuture, RouteClient, SharedSettings, UpstreamError};
use crate::providers_qwenwork as qw;
use crate::settings::{new_uuid, redact_error, MASK};
use crate::tempmail;
use axum::body::Bytes;
use axum::http::HeaderMap;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}
fn err_typed(status: u16, ty: &str, message: impl Into<String>) -> GatewayError {
    GatewayError::typed(status, ty, message)
}
fn body_json(body: &Bytes) -> Result<Value, GatewayError> {
    read_json(body, 8 * 1024 * 1024)
}
fn s(v: &Value, field: &str) -> String {
    qw::s(v, field)
}
fn ok(value: Value) -> GResult {
    Ok(json_response(200, value))
}
fn gw_err(e: UpstreamError) -> GatewayError {
    match e {
        UpstreamError::Unsupported(m) => err(501, m),
        UpstreamError::Gateway(status, ty, m) => err_typed(status, ty, m),
        UpstreamError::Transport(m) => err_typed(502, "upstream_error", m),
    }
}
fn forwarded(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("forwarded")
        || headers.contains_key("x-real-ip")
}
fn local_direct(state: &AppState, headers: &HeaderMap, manager: bool) -> bool {
    !forwarded(headers) && state.can_manage_local(manager)
}

pub fn provider_of(settings: &Value) -> Option<Value> {
    settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|list| list.iter().find(|p| s(p, "kind") == qw::QWEN_KIND).cloned())
}

/// Exit-plan client for one resolved route (fail closed).
fn client_for_route(route: &Value) -> Result<RouteClient, GatewayError> {
    RouteClient::planned(route, qw::QWEN_KIND, &qw::qwen_base()).map_err(gw_err)
}

/// Exit-plan client for the provider's current route. Route
/// resolution failure (all routes paused etc.) is the original's
/// 503 `route_unavailable`, never a direct fallback.
fn provider_client(
    state: &AppState,
    settings: &Value,
    provider: &Value,
) -> Result<RouteClient, GatewayError> {
    let route = route_for_provider(state, settings, provider)?;
    client_for_route(&route)
}

fn shared(state: &AppState) -> SharedSettings {
    state.settings.clone()
}

/// Persist shared-settings mutations made by providers_qwenwork
/// (admin routes persist immediately, like the original).
fn persist(state: &AppState) -> Result<(), GatewayError> {
    state.persist(&state.settings_snapshot())
}

// --- account actions (qwenAccounts) ------------------------------------------

async fn accounts_action(
    state: &AppState,
    provider: &Value,
    b: &Value,
) -> Result<Value, GatewayError> {
    let settings = shared(state);
    let action = s(b, "action");
    let snapshot = state.settings_snapshot();
    match action.as_str() {
        "settings" => return Ok(qw::options(&snapshot)),
        "saveSettings" => {
            let next =
                qw::validate_options(b.get("options").unwrap_or(&Value::Null)).map_err(gw_err)?;
            let stored = next.clone();
            state.update_settings(|settings| {
                qw::ensure_qwenwork(settings).insert("options".into(), stored);
                Ok(())
            })?;
            return Ok(next);
        }
        "next" => {
            let pool = qw::qwen_state(&snapshot);
            let all = qw::accounts(&snapshot);
            let current_key = {
                let next = s(&pool, "next");
                if next.is_empty() {
                    s(&pool, "selected")
                } else {
                    next
                }
            };
            let current = all.iter().position(|a| s(a, "uid") == current_key);
            let now = now_ms();
            let next = (0..all.len())
                .map(|offset| {
                    let at = match current {
                        Some(c) => (c + 1 + offset) % all.len(),
                        None => offset,
                    };
                    &all[at]
                })
                .find(|a| {
                    qw::usable(a, now) && Some(s(a, "uid")) != current.map(|c| s(&all[c], "uid"))
                });
            let Some(next) = next else {
                return Err(err(409, "No other eligible account."));
            };
            let uid = s(next, "uid");
            state.update_settings(|settings| {
                let pool = qw::ensure_qwenwork(settings);
                pool.insert("next".into(), json!(uid));
                pool.insert("selected".into(), json!(uid));
                Ok(())
            })?;
            return Ok(json!({ "ok": true }));
        }
        "list" => {
            let pool = qw::qwen_state(&snapshot);
            let selected = s(&pool, "selected");
            return Ok(json!({
                "strategy": s(&pool, "strategy"),
                "selected": selected,
                "accounts": qw::accounts(&snapshot).iter().map(|a| json!({
                    "uid": s(a, "uid"),
                    "name": s(a, "name"),
                    "group": s(a, "group"),
                    "remark": s(a, "remark"),
                    "region": ({
                        let plan = s(a, "plan");
                        if plan.is_empty() { "—".to_string() } else { plan }
                    }),
                    "paused": a.get("paused").cloned().unwrap_or(json!(false)),
                    "disabled": a.get("disabled").cloned().unwrap_or(json!(false)),
                    "credits": a.get("credits").cloned().unwrap_or(Value::Null),
                    "total": a.get("total").cloned().unwrap_or(Value::Null),
                    "cooldown": a.get("cooldown").cloned().unwrap_or(Value::Null),
                    "expires": a.get("expires").cloned().unwrap_or(Value::Null),
                    "hasSession": a.pointer("/session/access").and_then(Value::as_str).map(|v| !v.is_empty()).unwrap_or(false)
                        && a.pointer("/session/id").and_then(Value::as_str).map(|v| !v.is_empty()).unwrap_or(false),
                    "problems": a.get("problems").and_then(Value::as_array)
                        .map(|list| list.iter().take(5).cloned().collect::<Vec<_>>())
                        .unwrap_or_default(),
                    "selected": s(a, "uid") == selected,
                    "active": 0,
                    "exceeded": a.get("exceeded").cloned().unwrap_or(Value::Null),
                    "checked": a.get("checked").cloned().unwrap_or(Value::Null),
                    "issues": a.get("problems").and_then(Value::as_array).map(|l| l.len()).unwrap_or(0),
                })).collect::<Vec<_>>(),
            }));
        }
        "refreshAll" => {
            let client = provider_client(state, &snapshot, provider)?;
            let list: Vec<String> = qw::accounts(&snapshot)
                .iter()
                .filter(|a| a.get("disabled").and_then(Value::as_bool) != Some(true))
                .map(|a| s(a, "uid"))
                .collect();
            let (mut refreshed, mut failed) = (0usize, 0usize);
            // Bounded concurrency 4, like the original.
            let mut cursor = 0usize;
            while cursor < list.len() {
                let batch: Vec<String> = list[cursor..(cursor + 4).min(list.len())].to_vec();
                cursor += batch.len();
                let mut joins = Vec::new();
                for uid in batch {
                    let client = client.clone();
                    let settings = settings.clone();
                    joins.push(tokio::spawn(async move {
                        let result = qw::quota(&client, &settings, &uid).await;
                        (uid, result)
                    }));
                }
                for join in joins {
                    match join.await {
                        Ok((_, Ok(()))) => refreshed += 1,
                        Ok((uid, Err(e))) => {
                            qw::mutate_account(&settings, &uid, |a| {
                                qw::record_problem(a, "Quota", qw::status_of(&e), now_ms())
                            });
                            failed += 1;
                        }
                        Err(_) => failed += 1,
                    }
                }
            }
            persist(state)?;
            return Ok(json!({
                "refreshed": refreshed, "failed": failed, "total": list.len(),
            }));
        }
        "purgeUnusable" => {
            let reviewed: Option<HashSet<String>> = match b.get("reviewed") {
                None => None,
                Some(Value::Array(list)) => Some(
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                ),
                Some(_) => Some(HashSet::new()),
            };
            let mut removed = 0usize;
            let mut unknown_kept = 0usize;
            let mut removed_uids: HashSet<String> = HashSet::new();
            state.update_settings(|settings| {
                let pool = qw::ensure_qwenwork(settings);
                let all = pool
                    .get("accounts")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut kept = Vec::new();
                for a in all {
                    let uid = s(&a, "uid");
                    let unusable = a.get("disabled").and_then(Value::as_bool) == Some(true)
                        || a.get("exceeded").and_then(Value::as_bool) == Some(true)
                        || a.get("credits").and_then(Value::as_f64) == Some(0.0);
                    if reviewed
                        .as_ref()
                        .map(|set| set.contains(&uid))
                        .unwrap_or(true)
                        && unusable
                    {
                        removed += 1;
                        removed_uids.insert(uid);
                    } else {
                        if a.get("credits").map(|v| v.is_null()).unwrap_or(true) {
                            unknown_kept += 1;
                        }
                        kept.push(a);
                    }
                }
                if removed > 0 {
                    pool.insert("accounts".into(), Value::Array(kept));
                    for key in ["selected", "next"] {
                        if pool
                            .get(key)
                            .and_then(Value::as_str)
                            .map(|uid| removed_uids.contains(uid))
                            .unwrap_or(false)
                        {
                            pool.remove(key);
                        }
                    }
                }
                Ok(())
            })?;
            return Ok(json!({ "removed": removed, "unknownStateKept": unknown_kept }));
        }
        "exportAll" => {
            // Explicit export: the one place account secrets leave.
            return Ok(json!({
                "format": "polygate-qwenwork-accounts",
                "version": 1,
                "accounts": qw::accounts(&snapshot).iter().map(|a| {
                    let mut out = json!({
                        "user_id": s(a, "uid"),
                        "user_name": s(a, "name"),
                        "email": s(a, "remark"),
                        "account_token": s(a, "token"),
                        "refresh_token": s(a, "refresh"),
                        "expires_at": a.get("expires").cloned().unwrap_or(Value::Null),
                        "group": s(a, "group"),
                        "disabled": a.get("disabled").cloned().unwrap_or(json!(false)),
                    });
                    if let Some(session) = a.get("session") {
                        out["session"] = session.clone();
                    }
                    out
                }).collect::<Vec<_>>(),
            }));
        }
        "import" => return import_accounts(state, b),
        "login" => {
            let route = route_for_provider(state, &snapshot, provider)?;
            let expected = b
                .get("uid")
                .and_then(Value::as_str)
                .filter(|u| !u.is_empty());
            return qw::start_login(&settings, expected, route, None, false).map_err(gw_err);
        }
        "cancel" => {
            qw::cancel_login(&s(b, "state"));
            return Ok(json!({ "ok": true }));
        }
        "poll" => {
            let login_state = s(b, "state");
            let route = qw::pending_route(&login_state)
                .ok_or_else(|| err(400, "Login expired. Start again."))?;
            let client = client_for_route(&route)?;
            let result = qw::poll_login(&client, &settings, &login_state)
                .await
                .map_err(gw_err)?;
            persist(state)?;
            return Ok(json!({ "done": result["done"] }));
        }
        "schedule" => {
            return Ok(json!({ "strategy": s(&qw::qwen_state(&snapshot), "strategy") }));
        }
        "saveSchedule" => {
            let strategy = s(b, "strategy");
            if !["failover", "round_robin"].contains(&strategy.as_str()) {
                return Err(err(400, "Invalid QwenWork account operation."));
            }
            if s(&qw::qwen_state(&snapshot), "strategy") != s(b, "previous") {
                return Err(err(409, "Scheduling changed. Reopen scheduling."));
            }
            let stored = strategy.clone();
            state.update_settings(|settings| {
                qw::ensure_qwenwork(settings).insert("strategy".into(), json!(stored));
                Ok(())
            })?;
            return Ok(json!({ "strategy": strategy }));
        }
        _ => {}
    }
    // Per-account actions.
    let uid = s(b, "uid");
    let account = qw::account_by_uid(&snapshot, &uid)
        .ok_or_else(|| err(400, "Invalid QwenWork account operation."))?;
    match action.as_str() {
        "details" => Ok(qw::account_details(
            &account,
            json!({ "requests": 0, "errors": 0, "input": 0, "output": 0, "ms": 0 }),
        )),
        "history" => Ok(json!({
            "entries": account.get("history").cloned().unwrap_or(json!([])),
        })),
        "balance" => {
            let client = provider_client(state, &snapshot, provider)?;
            qw::quota(&client, &settings, &uid).await.map_err(gw_err)?;
            persist(state)?;
            Ok(json!({ "ok": true }))
        }
        "checkBalance" => {
            let client = provider_client(state, &snapshot, provider)?;
            let out = qw::read_balance(&client, &settings, &uid)
                .await
                .map_err(gw_err)?;
            persist(state)?;
            Ok(out)
        }
        "pause" | "resume" => {
            let paused = action == "pause";
            state.update_settings(|settings| {
                mutate_account_in(settings, &uid, |a| {
                    a.insert("paused".into(), json!(paused));
                });
                Ok(())
            })?;
            Ok(json!({ "ok": true }))
        }
        "activate" => {
            if !qw::usable(&account, now_ms()) {
                return Err(err(400, "Invalid QwenWork account operation."));
            }
            state.update_settings(|settings| {
                let pool = qw::ensure_qwenwork(settings);
                pool.insert("selected".into(), json!(uid));
                pool.insert("next".into(), json!(uid));
                Ok(())
            })?;
            Ok(json!({ "ok": true }))
        }
        "invalidate" => {
            state.update_settings(|settings| {
                mutate_account_in(settings, &uid, |a| {
                    a.remove("session");
                });
                Ok(())
            })?;
            Ok(json!({ "ok": true }))
        }
        "remove" => {
            state.update_settings(|settings| {
                let pool = qw::ensure_qwenwork(settings);
                if let Some(list) = pool.get_mut("accounts").and_then(Value::as_array_mut) {
                    list.retain(|a| s(a, "uid") != uid);
                }
                for key in ["selected", "next"] {
                    if pool.get(key).and_then(Value::as_str) == Some(uid.as_str()) {
                        pool.remove(key);
                    }
                }
                Ok(())
            })?;
            Ok(json!({ "ok": true }))
        }
        "group" | "remark" => {
            let value = b
                .get("value")
                .and_then(Value::as_str)
                .filter(|v| v.len() <= 256)
                .ok_or_else(|| err(400, "Invalid QwenWork account operation."))?
                .trim()
                .to_string();
            let key = action.clone();
            state.update_settings(|settings| {
                mutate_account_in(settings, &uid, |a| {
                    a.insert(key, json!(value));
                });
                Ok(())
            })?;
            Ok(json!({ "ok": true }))
        }
        _ => Err(err(400, "Invalid QwenWork account operation.")),
    }
}

fn mutate_account_in(settings: &mut Value, uid: &str, f: impl FnOnce(&mut Map<String, Value>)) {
    let pool = qw::ensure_qwenwork(settings);
    if let Some(list) = pool.get_mut("accounts").and_then(Value::as_array_mut) {
        if let Some(account) = list.iter_mut().find(|a| s(a, "uid") == uid) {
            if let Some(obj) = account.as_object_mut() {
                f(obj);
            }
        }
    }
}

fn import_accounts(state: &AppState, b: &Value) -> Result<Value, GatewayError> {
    let text = b
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if text.is_empty() {
        return Err(err(400, "Paste JSON account data to import."));
    }
    let parsed: Value =
        serde_json::from_str(&text).map_err(|_| err(400, "Invalid JSON payload."))?;
    let raw_list: Vec<Value> = if let Some(list) = parsed.as_array() {
        list.clone()
    } else if let Some(list) = parsed.get("accounts").and_then(Value::as_array) {
        list.clone()
    } else {
        vec![parsed]
    };
    let (mut imported, mut updated, mut skipped) = (0usize, 0usize, 0usize);
    state.update_settings(|settings| {
        for item in &raw_list {
            if !item.is_object() {
                skipped += 1;
                continue;
            }
            let uid = {
                let v = s(item, "user_id");
                let v = if v.trim().is_empty() {
                    s(item, "uid")
                } else {
                    v
                };
                v.trim().to_string()
            };
            let token = {
                let v = s(item, "account_token");
                let v = if v.trim().is_empty() {
                    s(item, "token")
                } else {
                    v
                };
                v.trim().to_string()
            };
            let uid_ok = !uid.is_empty()
                && uid.len() <= 200
                && uid.bytes().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, b'.' | b'_' | b':' | b'@' | b'+' | b'-')
                });
            if !uid_ok || token.is_empty() {
                skipped += 1;
                continue;
            }
            let pool = qw::ensure_qwenwork(settings);
            let list = pool
                .get_mut("accounts")
                .and_then(Value::as_array_mut)
                .unwrap();
            let old_at = list.iter().position(|a| s(a, "uid") == uid);
            let old = old_at.map(|at| list[at].clone()).unwrap_or(json!({}));
            let refresh = {
                let v = s(item, "refresh_token");
                let v = if v.trim().is_empty() {
                    s(item, "refresh")
                } else {
                    v
                };
                let v = v.trim().to_string();
                if v.is_empty() {
                    s(&old, "refresh")
                } else {
                    v
                }
            };
            let exp_raw = item
                .get("expires_at")
                .and_then(Value::as_f64)
                .or_else(|| item.get("expires").and_then(Value::as_f64))
                .unwrap_or(0.0);
            let expires = if exp_raw > 0.0 {
                if exp_raw < 1e12 {
                    (exp_raw * 1000.0) as i64
                } else {
                    exp_raw as i64
                }
            } else {
                now_ms() + 7 * 86_400_000
            };
            let raw_session = item.get("session").filter(|v| v.is_object());
            let session = raw_session.and_then(|sess| {
                let id = {
                    let v = s(sess, "id");
                    if v.trim().is_empty() {
                        s(sess, "session_id")
                    } else {
                        v
                    }
                };
                let access = {
                    let v = s(sess, "access");
                    if v.trim().is_empty() {
                        s(sess, "access_token")
                    } else {
                        v
                    }
                };
                let base = {
                    let v = s(sess, "base");
                    if v.trim().is_empty() {
                        s(sess, "base_url")
                    } else {
                        v
                    }
                };
                if id.trim().is_empty() || access.trim().is_empty() || base.trim().is_empty() {
                    return None;
                }
                Some(json!({
                    "id": id.trim(),
                    "access": access.trim(),
                    "base": base.trim().trim_end_matches('/'),
                    "expires": sess.get("expires").and_then(Value::as_i64)
                        .or_else(|| sess.get("expires_at").and_then(Value::as_i64))
                        .map(|n| if n < 1_000_000_000_000 { n * 1000 } else { n })
                        .unwrap_or(now_ms() + 7_200_000),
                }))
            });
            let mut next = old.clone();
            if !next.is_object() {
                next = json!({});
            }
            let name = {
                let v = s(item, "user_name");
                let v = if v.trim().is_empty() {
                    s(item, "name")
                } else {
                    v
                };
                let v = v.trim().to_string();
                if !v.is_empty() {
                    v
                } else if !s(&old, "name").is_empty() {
                    s(&old, "name")
                } else {
                    let v = s(item, "email");
                    let v = if v.trim().is_empty() {
                        s(item, "remark")
                    } else {
                        v
                    };
                    if v.trim().is_empty() {
                        uid.clone()
                    } else {
                        v.trim().to_string()
                    }
                }
            };
            next["uid"] = json!(uid);
            next["name"] = json!(name);
            next["token"] = json!(token);
            next["refresh"] = json!(refresh);
            next["expires"] = json!(expires);
            next["group"] = json!(
                ({
                    let v = s(item, "group");
                    if v.trim().is_empty() {
                        s(&old, "group")
                    } else {
                        v.trim().to_string()
                    }
                })
            );
            next["remark"] = json!(
                ({
                    let v = s(&old, "remark");
                    if !v.is_empty() {
                        v
                    } else {
                        let v = s(item, "email");
                        if v.trim().is_empty() {
                            s(item, "remark").trim().to_string()
                        } else {
                            v.trim().to_string()
                        }
                    }
                })
            );
            next["paused"] = old.get("paused").cloned().unwrap_or(json!(false));
            next["disabled"] = json!(item.get("disabled").and_then(Value::as_bool) == Some(true));
            next["credits"] = old.get("credits").cloned().unwrap_or(Value::Null);
            next["total"] = old.get("total").cloned().unwrap_or(Value::Null);
            next["history"] = old.get("history").cloned().unwrap_or(json!([]));
            match session.or_else(|| old.get("session").cloned()) {
                Some(sess) => next["session"] = sess,
                None => {
                    if let Some(obj) = next.as_object_mut() {
                        obj.remove("session");
                    }
                }
            }
            if let Some(obj) = next.as_object_mut() {
                obj.remove("problems");
                obj.remove("cooldown");
                obj.remove("failures");
            }
            match old_at {
                Some(at) => {
                    list[at] = next;
                    updated += 1;
                }
                None => {
                    list.push(next);
                    imported += 1;
                }
            }
        }
        Ok(())
    })?;
    if imported == 0 && updated == 0 {
        return Err(err(400, "No valid QwenWork accounts found in payload."));
    }
    Ok(json!({ "imported": imported, "updated": updated, "skipped": skipped }))
}

// --- background quota/balance refresh (refreshQwen) ---------------------------

fn refresh_runtime() -> &'static Mutex<(bool, HashMap<String, i64>)> {
    static RT: OnceLock<Mutex<(bool, HashMap<String, i64>)>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new((false, HashMap::new())))
}

/// `refreshQwen()`: periodic quota+balance poll for the enabled
/// qwenwork provider, gated by `options.refreshMinutes` per
/// account. Coordinator: call every 60 s from background loops
/// (main.ts timer), or spawn [`start_refresh_loop`].
pub async fn refresh_qwen(state: &AppState) {
    let snapshot = state.settings_snapshot();
    let Some(provider) =
        provider_of(&snapshot).filter(|p| p.get("enabled").and_then(Value::as_bool) == Some(true))
    else {
        return;
    };
    let minutes = qw::options(&snapshot)["refreshMinutes"]
        .as_i64()
        .unwrap_or(0);
    if snapshot.get("enabled").and_then(Value::as_bool) != Some(true) || minutes == 0 {
        return;
    }
    {
        let mut rt = refresh_runtime().lock().unwrap();
        if rt.0 {
            return;
        }
        rt.0 = true;
    }
    let settings = shared(state);
    for account in qw::accounts(&snapshot) {
        let current = state.settings_snapshot();
        let still_enabled = provider_of(&current)
            .map(|p| p.get("enabled").and_then(Value::as_bool) == Some(true))
            .unwrap_or(false);
        if !still_enabled || current.get("enabled").and_then(Value::as_bool) != Some(true) {
            break;
        }
        let uid = s(&account, "uid");
        let now = now_ms();
        {
            let mut rt = refresh_runtime().lock().unwrap();
            let last = rt.1.get(&uid).copied().unwrap_or(0);
            if account.get("paused").and_then(Value::as_bool) == Some(true)
                || account.get("disabled").and_then(Value::as_bool) == Some(true)
                || account.get("cooldown").and_then(Value::as_i64).unwrap_or(0) > now
                || now - last < minutes * 60_000
            {
                continue;
            }
            rt.1.insert(uid.clone(), now);
        }
        let Ok(client) = provider_client(state, &current, &provider) else {
            continue;
        };
        for (label, is_quota) in [("Quota", true), ("Balance", false)] {
            let live = qw::account_by_uid(&state.settings_snapshot(), &uid);
            let Some(live) = live else { break };
            if live.get("disabled").and_then(Value::as_bool) == Some(true)
                || live.get("paused").and_then(Value::as_bool) == Some(true)
            {
                break;
            }
            let result = if is_quota {
                qw::quota(&client, &settings, &uid).await.map(|_| ())
            } else {
                qw::read_balance(&client, &settings, &uid).await.map(|_| ())
            };
            if let Err(e) = result {
                qw::mutate_account(&settings, &uid, |a| {
                    qw::record_problem(a, label, qw::status_of(&e), now_ms())
                });
            }
        }
    }
    let _ = persist(state);
    refresh_runtime().lock().unwrap().0 = false;
}

/// Spawn the 60 s refresh timer (main.ts). Idempotent per process.
pub fn start_refresh_loop(state: &AppState) {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            refresh_qwen(&state).await;
        }
    });
}

// --- Cloudflare mail scope (settings.qwenwork.mail) ---------------------------
//
// Same shapes/semantics as zai-mail.ts under the qwenwork scope
// (workerName default "qwen-mail", deliveryFingerprint field).
// Delivery/preflight/deploy/route CF operations are wired to
// admin_zai's scoped helpers in the dispatch below; settings,
// block list, inbox test, and verification polling are local.

pub fn mail_cfg(settings: &Value) -> Value {
    let mut cfg = settings
        .pointer("/qwenwork/mail")
        .cloned()
        .filter(Value::is_object)
        .unwrap_or(json!({}));
    let defaults = json!({
        "cfAuthMode": "token", "workerName": "qwen-mail",
        "domains": [], "rotateDomains": true, "blockedDomains": [],
    });
    if let (Some(map), Some(def)) = (cfg.as_object_mut(), defaults.as_object()) {
        for (k, v) in def {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if map
            .get("workerName")
            .and_then(Value::as_str)
            .map(|w| w.is_empty())
            .unwrap_or(true)
        {
            map.insert("workerName".into(), json!("qwen-mail"));
        }
    }
    cfg
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .trim_start_matches('@')
        .to_string()
}
fn valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) && domain
        .rsplit('.')
        .next()
        .map(|tld| tld.len() >= 2 && tld.chars().any(|c| c.is_ascii_alphabetic()))
        .unwrap_or(false)
}

fn delivery_fingerprint(cfg: &Value, domain: &Value) -> String {
    // Same scheme as admin_zai's scoped delivery writer, so proofs
    // it persists verify here (and survive mail_update's strip).
    let parts = json!([
        normalize_domain(&s(domain, "domain")),
        domain.get("enabled").and_then(Value::as_bool) != Some(false),
        s(domain, "zoneId"),
        s(domain, "catchAllTag"),
        s(domain, "routingStatus"),
        s(cfg, "workerName"),
        s(cfg, "cfAccountId"),
        s(cfg, "cfAuthMode"),
        s(cfg, "cfEmail"),
        s(cfg, "cfApiToken"),
        s(cfg, "cfGlobalKey"),
        s(cfg, "inboxUrl"),
        s(cfg, "inboxSecret"),
    ]);
    crate::vault::to_hex(&Sha256::digest(parts.to_string().as_bytes()))
}
fn delivery_verified(cfg: &Value, domain: &Value) -> bool {
    let fp = delivery_fingerprint(cfg, domain);
    let ok = domain.pointer("/delivery/ok").and_then(Value::as_bool) == Some(true)
        || domain
            .pointer("/delivery/verified")
            .and_then(Value::as_bool)
            == Some(true);
    ok && (s(domain, "deliveryFingerprint") == fp
        || domain
            .pointer("/delivery/fingerprint")
            .and_then(Value::as_str)
            == Some(fp.as_str()))
}
fn domain_routed(cfg: &Value, domain: &Value) -> bool {
    matches!(
        s(domain, "routingStatus").as_str(),
        "routed" | "active" | "ready"
    ) || delivery_verified(cfg, domain)
}

pub fn mail_usable_domains(cfg: &Value) -> Vec<String> {
    let blocked: HashSet<String> = cfg
        .get("blockedDomains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(normalize_domain)
                .collect()
        })
        .unwrap_or_default();
    let domains = cfg
        .get("domains")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let enabled: Vec<&Value> = domains
        .iter()
        .filter(|d| d.get("enabled").and_then(Value::as_bool) != Some(false))
        .collect();
    let active = normalize_domain(&s(cfg, "activeDomain"));
    let in_use: Vec<String> = if cfg.get("rotateDomains").and_then(Value::as_bool) != Some(false) {
        let mut routed: Vec<String> = enabled
            .iter()
            .filter(|d| domain_routed(cfg, d))
            .map(|d| normalize_domain(&s(d, "domain")))
            .filter(|d| !d.is_empty())
            .collect();
        routed.sort_by_key(|d| if *d == active { 0 } else { 1 });
        routed
    } else if !active.is_empty()
        && enabled
            .iter()
            .any(|d| normalize_domain(&s(d, "domain")) == active)
    {
        vec![active]
    } else {
        Vec::new()
    };
    in_use
        .into_iter()
        .filter(|d| {
            !blocked.contains(d)
                && domains.iter().any(|entry| {
                    normalize_domain(&s(entry, "domain")) == *d && delivery_verified(cfg, entry)
                })
        })
        .collect()
}

pub fn mail_ready(cfg: &Value) -> bool {
    !s(cfg, "inboxUrl").is_empty()
        && !s(cfg, "inboxSecret").is_empty()
        && cfg.get("inboxOk").and_then(Value::as_bool) == Some(true)
        && !mail_usable_domains(cfg).is_empty()
}

pub fn mail_public(cfg: &Value) -> Value {
    json!({
        "cfAuthMode": ({
            let mode = s(cfg, "cfAuthMode");
            if mode.is_empty() { "token".to_string() } else { mode }
        }),
        "cfApiToken": if s(cfg, "cfApiToken").is_empty() { "" } else { MASK },
        "cfApiTokenSet": !s(cfg, "cfApiToken").is_empty(),
        "cfEmail": s(cfg, "cfEmail"),
        "cfGlobalKey": if s(cfg, "cfGlobalKey").is_empty() { "" } else { MASK },
        "cfGlobalKeySet": !s(cfg, "cfGlobalKey").is_empty(),
        "cfAccountId": s(cfg, "cfAccountId"),
        "workerName": ({
            let name = s(cfg, "workerName");
            if name.is_empty() { "qwen-mail".to_string() } else { name }
        }),
        "workerUrl": s(cfg, "workerUrl"),
        "inboxUrl": s(cfg, "inboxUrl"),
        "inboxSecret": if s(cfg, "inboxSecret").is_empty() { "" } else { MASK },
        "inboxSecretSet": !s(cfg, "inboxSecret").is_empty(),
        "inboxOk": cfg.get("inboxOk").and_then(Value::as_bool) == Some(true),
        "domains": cfg.get("domains").and_then(Value::as_array).map(|list| {
            list.iter().map(|d| {
                let mut out = json!({
                    "domain": s(d, "domain"),
                    "enabled": d.get("enabled").cloned().unwrap_or(Value::Null),
                    "routingStatus": d.get("routingStatus").cloned().unwrap_or(Value::Null),
                    "zoneId": d.get("zoneId").cloned().unwrap_or(Value::Null),
                    "catchAllTag": d.get("catchAllTag").cloned().unwrap_or(Value::Null),
                    "lastCheckedAt": d.get("lastCheckedAt").cloned().unwrap_or(Value::Null),
                });
                let fp = delivery_fingerprint(cfg, d);
                if s(d, "deliveryFingerprint") == fp
                    || d.pointer("/delivery/fingerprint").and_then(Value::as_str)
                        == Some(fp.as_str())
                {
                    if let Some(delivery) = d.get("delivery") {
                        out["delivery"] = delivery.clone();
                    }
                }
                out
            }).collect::<Vec<_>>()
        }).unwrap_or_default(),
        "rotateDomains": cfg.get("rotateDomains").and_then(Value::as_bool) != Some(false),
        "activeDomain": s(cfg, "activeDomain"),
        "blockedDomains": cfg.get("blockedDomains").cloned().unwrap_or(json!([])),
        "usableDomains": mail_usable_domains(cfg),
        "ready": mail_ready(cfg),
    })
}

fn normalize_inbox_url(raw: &str) -> Result<String, GatewayError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| err(400, "Invalid Worker inbox URL"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/" | "/inbox" | "/inbox/")
    {
        return Err(err(
            400,
            "Use the exact production /inbox URL without query parameters",
        ));
    }
    Ok(format!("{}/inbox", parsed.origin().ascii_serialization()))
}

fn set_mail_cfg(state: &AppState, cfg: Value) -> Result<(), GatewayError> {
    state.update_settings(|settings| {
        qw::ensure_qwenwork(settings).insert("mail".into(), cfg);
        Ok(())
    })
}

/// `updateMailSettings()` under the qwenwork scope.
fn mail_update(state: &AppState, patch: &Value) -> Result<Value, GatewayError> {
    let mut cfg = mail_cfg(&state.settings_snapshot());
    if let Some(mode) = patch.get("cfAuthMode").and_then(Value::as_str) {
        if matches!(mode, "token" | "global") {
            cfg["cfAuthMode"] = json!(mode);
        }
    }
    for key in ["cfApiToken", "cfGlobalKey"] {
        if let Some(value) = patch.get(key).and_then(Value::as_str) {
            if value != MASK {
                cfg[key] = json!(value.trim());
            }
        }
    }
    if let Some(email) = patch.get("cfEmail").and_then(Value::as_str) {
        cfg["cfEmail"] = json!(email.trim());
    }
    if let Some(account) = patch.get("cfAccountId").and_then(Value::as_str) {
        let clean = account.trim().to_ascii_lowercase();
        if !clean.is_empty() && !(clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(err(
                400,
                "Cloudflare Account ID must be 32 hexadecimal characters",
            ));
        }
        cfg["cfAccountId"] = json!(clean);
    }
    if let Some(name) = patch.get("workerName").and_then(Value::as_str) {
        let clean: String = name
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(50)
            .collect();
        if !clean.is_empty() {
            cfg["workerName"] = json!(clean);
        }
    }
    if let Some(url) = patch.get("inboxUrl").and_then(Value::as_str) {
        let normalized = normalize_inbox_url(url)?;
        if normalized != s(&cfg, "inboxUrl") {
            cfg["inboxOk"] = json!(false);
        }
        if normalized.is_empty() {
            cfg["inboxUrl"] = json!("");
            cfg["workerUrl"] = json!("");
        } else {
            cfg["workerUrl"] = json!(reqwest::Url::parse(&normalized)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_default());
            cfg["inboxUrl"] = json!(normalized);
        }
    }
    if let Some(secret) = patch.get("inboxSecret").and_then(Value::as_str) {
        if secret != MASK {
            if secret.trim() != s(&cfg, "inboxSecret") {
                cfg["inboxOk"] = json!(false);
            }
            cfg["inboxSecret"] = json!(secret.trim());
        }
    }
    if let Some(rotate) = patch.get("rotateDomains").and_then(Value::as_bool) {
        cfg["rotateDomains"] = json!(rotate);
    }
    if let Some(active) = patch.get("activeDomain").and_then(Value::as_str) {
        cfg["activeDomain"] = json!(normalize_domain(active));
    }
    if let Some(domains) = patch.get("domains").and_then(Value::as_array) {
        let prior = cfg
            .get("domains")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut seen: HashSet<String> = HashSet::new();
        let mut next: Vec<Value> = Vec::new();
        for item in domains {
            let raw = item
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| s(item, "domain"));
            let dom = normalize_domain(&raw);
            if dom.is_empty() || seen.contains(&dom) {
                continue;
            }
            if !valid_domain(&dom) {
                return Err(err(400, format!("Invalid email domain \"{dom}\"")));
            }
            seen.insert(dom.clone());
            let prev = prior
                .iter()
                .find(|d| normalize_domain(&s(d, "domain")) == dom)
                .cloned()
                .unwrap_or(json!({}));
            let mut entry = json!({
                "domain": dom,
                "enabled": if item.is_object() {
                    item.get("enabled").and_then(Value::as_bool) != Some(false)
                } else {
                    true
                },
                "routingStatus": prev.get("routingStatus").cloned().unwrap_or(Value::Null),
                "zoneId": prev.get("zoneId").cloned().unwrap_or(Value::Null),
                "catchAllTag": prev.get("catchAllTag").cloned().unwrap_or(Value::Null),
                "lastCheckedAt": prev.get("lastCheckedAt").cloned().unwrap_or(Value::Null),
            });
            if let Some(delivery) = prev.get("delivery") {
                entry["delivery"] = delivery.clone();
            }
            if let Some(fp) = prev.get("deliveryFingerprint") {
                entry["deliveryFingerprint"] = fp.clone();
            }
            next.push(entry);
        }
        let active = s(&cfg, "activeDomain");
        if !active.is_empty() && !seen.contains(&active) {
            cfg["activeDomain"] = json!(next.first().map(|d| s(d, "domain")).unwrap_or_default());
        } else if active.is_empty() && !next.is_empty() {
            cfg["activeDomain"] = json!(s(&next[0], "domain"));
        }
        cfg["domains"] = Value::Array(next);
    }
    // Delivery proofs die when the fingerprint inputs change.
    let cfg_snapshot = cfg.clone();
    if let Some(domains) = cfg.get_mut("domains").and_then(Value::as_array_mut) {
        for domain in domains.iter_mut() {
            let fp = delivery_fingerprint(&cfg_snapshot, domain);
            if s(domain, "deliveryFingerprint") != fp
                && domain
                    .pointer("/delivery/fingerprint")
                    .and_then(Value::as_str)
                    != Some(fp.as_str())
            {
                if let Some(obj) = domain.as_object_mut() {
                    obj.remove("delivery");
                    obj.remove("deliveryFingerprint");
                }
            }
        }
    }
    let public = mail_public(&cfg);
    set_mail_cfg(state, cfg)?;
    Ok(public)
}

fn mail_block(state: &AppState, domain: &str, block: bool) -> Result<Value, GatewayError> {
    let mut cfg = mail_cfg(&state.settings_snapshot());
    let domain = normalize_domain(domain);
    let mut blocked: Vec<String> = cfg
        .get("blockedDomains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(normalize_domain)
                .collect()
        })
        .unwrap_or_default();
    if block {
        if !domain.is_empty() && !blocked.contains(&domain) {
            blocked.push(domain);
        }
    } else if domain.is_empty() {
        blocked.clear();
    } else {
        blocked.retain(|d| d != &domain);
    }
    cfg["blockedDomains"] = json!(blocked);
    let public = mail_public(&cfg);
    set_mail_cfg(state, cfg)?;
    Ok(public)
}

/// `testWorkerInbox()`: 4 attempts, inboxOk persisted when the
/// tested URL/secret are the saved ones. Direct fetch (the
/// original fetches the worker directly, not via an exit).
async fn mail_test_inbox(
    state: &AppState,
    raw_url: Option<&str>,
    raw_secret: Option<&str>,
) -> Value {
    let cfg = mail_cfg(&state.settings_snapshot());
    let inbox_url_input = raw_url
        .filter(|u| !u.trim().is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| s(&cfg, "inboxUrl"))
        .trim()
        .to_string();
    let secret = match raw_secret {
        Some(v) if !v.is_empty() && v != MASK => v.trim().to_string(),
        _ => s(&cfg, "inboxSecret").trim().to_string(),
    };
    let finish = |state: &AppState, inbox_url: &str, value: Value| -> Value {
        let mut cfg = mail_cfg(&state.settings_snapshot());
        if inbox_url == s(&cfg, "inboxUrl") && secret == s(&cfg, "inboxSecret") {
            cfg["inboxOk"] = value["ok"].clone();
            let _ = set_mail_cfg(state, cfg);
        }
        value
    };
    if inbox_url_input.is_empty() {
        return finish(
            state,
            "",
            json!({ "ok": false, "error": "Worker inbox URL is not configured" }),
        );
    }
    let inbox_url = match normalize_inbox_url(&inbox_url_input) {
        Ok(url) => url,
        Err(e) => {
            return finish(
                state,
                &inbox_url_input,
                json!({ "ok": false, "error": e.message }),
            )
        }
    };
    if secret.is_empty() {
        return finish(
            state,
            &inbox_url,
            json!({ "ok": false, "error": "INBOX_SECRET is not configured - deploy the worker first" }),
        );
    }
    let workers_dev = reqwest::Url::parse(&inbox_url)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.to_ascii_lowercase().ends_with(".workers.dev"))
        })
        .unwrap_or(false);
    let client = RouteClient::direct();
    let mut last_status = 0u16;
    let mut last_error = "Inbox check failed".to_string();
    let mut workers_dev_blocked = false;
    for attempt in 0..4 {
        let url = format!("{inbox_url}?k={}", tempmail::percent_encode(&secret));
        match client.get(url).timeout(Duration::from_secs(8)).send().await {
            Ok(resp) => {
                workers_dev_blocked = false;
                last_status = resp.status().as_u16();
                if last_status == 200 {
                    let body: Option<Value> = resp.json().await.ok();
                    return finish(
                        state,
                        &inbox_url,
                        match body {
                            Some(Value::Array(list)) => {
                                json!({ "ok": true, "status": 200, "count": list.len() })
                            }
                            _ => json!({
                                "ok": false, "status": 200,
                                "error": "HTTP 200 did not return an inbox message array",
                            }),
                        },
                    );
                }
                if last_status == 404 {
                    return finish(
                        state,
                        &inbox_url,
                        json!({ "ok": false, "status": 404, "error": "HTTP 404: wrong worker endpoint (/inbox missing)" }),
                    );
                }
                last_error = match last_status {
                    401 => "HTTP 401: INBOX_SECRET mismatch — redeploy worker".into(),
                    503 => "HTTP 503: worker unavailable or INBOX_SECRET unset".into(),
                    other => format!("HTTP {other}: inbox verification failed"),
                };
            }
            Err(e) => {
                let detail = e.to_string().replace(&secret, "[redacted]");
                if workers_dev {
                    workers_dev_blocked = true;
                    last_error = format!("Inbox request failed ({detail}); workers.dev is often blocked or TLS-interrupted on this network. Attach a Custom Domain (e.g. mail.yourdomain.com) to the qwen-mail worker in Cloudflare, then enter https://<subdomain>/inbox under Custom domain below and test again.");
                } else {
                    workers_dev_blocked = false;
                    last_error = format!("Inbox request failed ({detail}); check that the custom domain DNS and SSL certificate are active in Cloudflare and reachable from this machine.");
                }
            }
        }
        if attempt < 3 {
            tokio::time::sleep(Duration::from_millis(2500)).await;
        }
    }
    let mut out = json!({ "ok": false, "error": last_error });
    if last_status != 0 {
        out["status"] = json!(last_status);
    }
    if workers_dev_blocked {
        out["workersDevBlocked"] = json!(true);
    }
    finish(state, &inbox_url, out)
}

/// `fetchInboxMessages()` (direct fetch, secret in query).
async fn fetch_inbox_messages(
    cfg: &Value,
    to: Option<&str>,
    kind: Option<&str>,
) -> Result<Vec<Value>, GatewayError> {
    let inbox_url = s(cfg, "inboxUrl");
    let secret = s(cfg, "inboxSecret");
    if inbox_url.is_empty() || secret.is_empty() {
        return Err(err(400, "Worker inbox URL or secret is not configured"));
    }
    let mut url = format!("{inbox_url}?k={}", tempmail::percent_encode(&secret));
    if let Some(to) = to {
        url.push_str(&format!("&to={}", tempmail::percent_encode(to)));
        if let Some(kind) = kind {
            url.push_str(&format!("&kind={kind}"));
        }
    }
    let resp = RouteClient::direct()
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| err(502, format!("Worker inbox request failed: {e}")))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(err(
            if status == 401 { 401 } else { 502 },
            format!("Worker inbox answered HTTP {status}"),
        ));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    match body {
        Value::Array(list) => Ok(list),
        Value::Object(map)
            if !map.contains_key("error")
                && map.get("to").map(Value::is_string).unwrap_or(false) =>
        {
            Ok(vec![Value::Object(map)])
        }
        _ => Ok(Vec::new()),
    }
}

/// One verification poll round (code first, then link) against
/// the Cloudflare inbox worker; the generator loops this.
async fn poll_cloudflare_verification(cfg: &Value, email: &str, since_ms: i64) -> Option<Value> {
    let target = email.trim().to_ascii_lowercase();
    for (kind, field) in [("code", "code"), ("link", "link")] {
        let messages = fetch_inbox_messages(cfg, Some(&target), Some(kind))
            .await
            .ok()?;
        for m in messages {
            if s(&m, "to").to_ascii_lowercase() != target {
                continue;
            }
            let ts = m.get("ts").and_then(Value::as_i64).unwrap_or(0);
            if since_ms > 0 && ts < since_ms - 5_000 {
                continue;
            }
            let value = s(&m, field);
            let ok = if field == "code" {
                (4..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
            } else {
                !value.is_empty()
            };
            if ok {
                return Some(json!({ field: value }));
            }
        }
    }
    None
}

// --- mail provider selection --------------------------------------------------

pub fn mail_provider(settings: &Value) -> &'static str {
    match settings
        .pointer("/qwenwork/mailProvider")
        .and_then(Value::as_str)
    {
        Some("temptf") => "temptf",
        Some("tempmail_lol") => "tempmail_lol",
        _ => "cloudflare",
    }
}
pub fn temptf_settings(settings: &Value) -> Value {
    tempmail::normalize_temptf_settings(settings.pointer("/qwenwork/temptf"))
}
pub fn tempmail_lol_settings(settings: &Value) -> Value {
    tempmail::normalize_tempmail_lol_settings(settings.pointer("/qwenwork/tempmailLol"), None)
}
pub fn tempmail_lol_ready(settings: &Value) -> bool {
    !tempmail_lol_settings(settings)["apiKey"]
        .as_str()
        .unwrap_or("")
        .is_empty()
}

/// `updateQwenMailProvider()`.
fn update_mail_provider(state: &AppState, patch: &Value) -> Result<Value, GatewayError> {
    state.update_settings(|settings| {
        if let Some(provider) = patch.get("mailProvider") {
            let provider = provider.as_str().unwrap_or("");
            if !["cloudflare", "temptf", "tempmail_lol"].contains(&provider) {
                return Err(err(400, "Invalid QwenWork email provider."));
            }
            qw::ensure_qwenwork(settings).insert("mailProvider".into(), json!(provider));
        }
        if let Some(temptf) = patch.get("temptf") {
            if !temptf.is_object() {
                return Err(err(400, "Invalid temp.tf settings."));
            }
            let current = temptf_settings(settings);
            let mut merged = current.clone();
            if let Some(obj) = temptf.as_object() {
                for (k, v) in obj {
                    merged[k] = v.clone();
                }
            }
            let normalized = tempmail::normalize_temptf_settings(Some(&merged));
            qw::ensure_qwenwork(settings).insert("temptf".into(), normalized);
        }
        if let Some(lol) = patch.get("tempmailLol") {
            if !lol.is_object() {
                return Err(err(400, "Invalid TempMail.lol settings."));
            }
            let mut base = tempmail_lol_settings(settings);
            if lol.get("clearApiKey").and_then(Value::as_bool) == Some(true) {
                base["apiKey"] = json!("");
            }
            let normalized = tempmail::normalize_tempmail_lol_settings(Some(lol), Some(&base));
            qw::ensure_qwenwork(settings).insert("tempmailLol".into(), normalized);
        }
        Ok(())
    })?;
    let snapshot = state.settings_snapshot();
    Ok(json!({
        "mailProvider": mail_provider(&snapshot),
        "temptf": temptf_settings(&snapshot),
        "tempmailLol": tempmail::public_tempmail_lol_settings(
            snapshot.pointer("/qwenwork/tempmailLol")
        ),
    }))
}

fn mail_status_value(settings: &Value) -> Value {
    let mut out = mail_public(&mail_cfg(settings));
    out["mailProvider"] = json!(mail_provider(settings));
    out["temptf"] = temptf_settings(settings);
    out["tempmailLol"] =
        tempmail::public_tempmail_lol_settings(settings.pointer("/qwenwork/tempmailLol"));
    out
}

// --- signup generator (qwenwork-generator.ts) --------------------------------

const FIRST_NAMES: &[&str] = &[
    "James",
    "Mary",
    "Robert",
    "Patricia",
    "John",
    "Jennifer",
    "Michael",
    "Linda",
    "David",
    "Elizabeth",
    "William",
    "Barbara",
    "Richard",
    "Susan",
    "Joseph",
    "Jessica",
    "Thomas",
    "Sarah",
    "Charles",
    "Karen",
    "Christopher",
    "Nancy",
    "Daniel",
    "Margaret",
    "Matthew",
    "Lisa",
    "Anthony",
    "Betty",
    "Mark",
    "Sandra",
    "Donald",
    "Ashley",
    "Steven",
    "Kimberly",
    "Paul",
    "Emily",
    "Andrew",
    "Donna",
    "Joshua",
    "Michelle",
    "Kenneth",
    "Carol",
    "Kevin",
    "Amanda",
    "Brian",
    "Dorothy",
    "George",
    "Melissa",
    "Edward",
    "Deborah",
    "Ronald",
    "Stephanie",
    "Timothy",
    "Rebecca",
    "Jason",
    "Sharon",
    "Jeffrey",
    "Laura",
    "Ryan",
    "Cynthia",
    "Jacob",
    "Kathleen",
    "Gary",
    "Amy",
    "Nicholas",
    "Shirley",
    "Eric",
    "Angela",
    "Jonathan",
    "Helen",
    "Stephen",
    "Anna",
    "Larry",
    "Brenda",
    "Justin",
    "Pamela",
    "Scott",
    "Nicole",
    "Brandon",
    "Emma",
    "Benjamin",
    "Samantha",
    "Samuel",
    "Katherine",
    "Gregory",
    "Christine",
    "Frank",
    "Debra",
    "Alexander",
    "Rachel",
    "Raymond",
    "Catherine",
    "Patrick",
    "Carolyn",
    "Jack",
    "Janet",
    "Dennis",
    "Ruth",
    "Jerry",
    "Maria",
    "Tyler",
    "Heather",
    "Aaron",
    "Diane",
    "Henry",
    "Virginia",
    "Douglas",
    "Julie",
    "Jose",
    "Joyce",
    "Peter",
    "Victoria",
    "Adam",
    "Olivia",
    "Nathan",
    "Kelly",
    "Zachary",
    "Christina",
    "Walter",
    "Lauren",
    "Kyle",
    "Joan",
    "Harold",
    "Evelyn",
    "Carl",
    "Judith",
    "Arthur",
    "Andrea",
    "Gerald",
    "Hannah",
    "Roger",
    "Megan",
    "Keith",
    "Cheryl",
    "Jeremy",
    "Jacqueline",
    "Terry",
    "Martha",
    "Lawrence",
    "Gloria",
    "Sean",
    "Teresa",
    "Christian",
    "Ann",
    "Ethan",
    "Sara",
    "Austin",
    "Madison",
    "Joe",
    "Frances",
    "Albert",
    "Kathryn",
    "Jesse",
    "Janice",
    "Willie",
    "Jean",
    "Billy",
    "Abigail",
    "Bryan",
    "Alice",
    "Bruce",
    "Judy",
    "Jordan",
    "Sophia",
    "Dylan",
    "Grace",
    "Noah",
    "Denise",
    "Alan",
    "Amber",
    "Ralph",
    "Doris",
    "Gabriel",
    "Marilyn",
    "Logan",
    "Danielle",
    "Wayne",
    "Beverly",
    "Vincent",
    "Isabella",
    "Eugene",
    "Theresa",
    "Randy",
    "Diana",
    "Harry",
    "Natalie",
    "Philip",
    "Brittany",
    "Louis",
    "Charlotte",
    "Bobby",
    "Marie",
    "Johnny",
    "Kayla",
    "Mason",
    "Alexis",
    "Eduardo",
    "Lori",
];
const LAST_NAMES: &[&str] = &[
    "Smith",
    "Johnson",
    "Williams",
    "Brown",
    "Jones",
    "Garcia",
    "Miller",
    "Davis",
    "Rodriguez",
    "Martinez",
    "Hernandez",
    "Lopez",
    "Gonzalez",
    "Wilson",
    "Anderson",
    "Thomas",
    "Taylor",
    "Moore",
    "Jackson",
    "Martin",
    "Lee",
    "Perez",
    "Thompson",
    "White",
    "Harris",
    "Sanchez",
    "Clark",
    "Ramirez",
    "Lewis",
    "Robinson",
    "Walker",
    "Young",
    "Allen",
    "King",
    "Wright",
    "Scott",
    "Torres",
    "Nguyen",
    "Hill",
    "Flores",
    "Green",
    "Adams",
    "Nelson",
    "Baker",
    "Hall",
    "Rivera",
    "Campbell",
    "Mitchell",
    "Carter",
    "Roberts",
    "Gomez",
    "Phillips",
    "Evans",
    "Turner",
    "Diaz",
    "Parker",
    "Cruz",
    "Edwards",
    "Collins",
    "Reyes",
    "Stewart",
    "Morris",
    "Morales",
    "Murphy",
    "Cook",
    "Rogers",
    "Gutierrez",
    "Ortiz",
    "Morgan",
    "Cooper",
    "Peterson",
    "Bailey",
    "Reed",
    "Kelly",
    "Howard",
    "Ramos",
    "Kim",
    "Cox",
    "Ward",
    "Richardson",
    "Watson",
    "Brooks",
    "Chavez",
    "Wood",
    "James",
    "Bennett",
    "Gray",
    "Mendoza",
    "Ruiz",
    "Hughes",
    "Price",
    "Alvarez",
    "Castillo",
    "Sanders",
    "Patel",
    "Myers",
    "Long",
    "Ross",
    "Foster",
    "Jimenez",
    "Powell",
    "Jenkins",
    "Perry",
    "Russell",
    "Sullivan",
    "Bell",
    "Coleman",
    "Butler",
    "Henderson",
    "Barnes",
    "Gonzales",
    "Fisher",
    "Vasquez",
    "Simmons",
    "Romero",
    "Jordan",
    "Patterson",
    "Alexander",
    "Hamilton",
    "Graham",
    "Reynolds",
    "Griffin",
    "Wallace",
    "Moreno",
    "West",
    "Cole",
    "Hayes",
    "Bryant",
    "Herrera",
    "Gibson",
    "Ellis",
    "Tran",
    "Medina",
    "Aguilar",
    "Stevens",
    "Murray",
    "Ford",
    "Castro",
    "Marshall",
    "Owens",
    "Harrison",
    "Fernandez",
    "Mcdonald",
    "Woods",
    "Washington",
    "Kennedy",
    "Wells",
    "Vargas",
    "Henry",
    "Chen",
    "Freeman",
    "Webb",
    "Tucker",
    "Guzman",
    "Burns",
    "Crawford",
    "Olson",
    "Simpson",
    "Porter",
    "Hunter",
    "Gordon",
    "Mendez",
    "Silva",
    "Shaw",
    "Snyder",
    "Mills",
    "Pearson",
];

fn rand_below(n: usize) -> usize {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).expect("CSPRNG failure");
    (u64::from_le_bytes(buf) % n.max(1) as u64) as usize
}

pub fn generate_human_name() -> String {
    format!(
        "{} {}",
        FIRST_NAMES[rand_below(FIRST_NAMES.len())],
        LAST_NAMES[rand_below(LAST_NAMES.len())]
    )
}

pub fn generate_email_local(name: &str) -> String {
    let clean = |text: &str| -> Vec<String> {
        text.split_whitespace()
            .map(|p| {
                p.to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect::<String>()
            })
            .filter(|p| !p.is_empty())
            .collect()
    };
    let mut parts = clean(name);
    if parts.len() < 2 {
        parts = clean(&generate_human_name());
    }
    let first = parts[0].clone();
    let last = parts[parts.len() - 1].clone();
    let (lo, hi) = [(10, 100), (100, 1000), (1000, 10000)][rand_below(3)];
    let num = lo + rand_below(hi - lo);
    let formats = [
        format!("{first}.{last}{num}"),
        format!("{first}{last}{num}"),
        format!("{first}_{last}{num}"),
        format!("{}{last}{num}", &first[..1]),
        format!("{first}.{}{num}", &last[..1]),
        format!("{last}.{first}{num}"),
    ];
    let local: String = formats[rand_below(formats.len())]
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
        .take(40)
        .collect();
    let local = local.trim_matches(|c| c == '.' || c == '_').to_string();
    if local.is_empty() {
        format!("{first}{num}")
    } else {
        local
    }
}

pub fn generate_password(length: usize) -> String {
    let upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    let lower = "abcdefghijkmnopqrstuvwxyz";
    let digits = "23456789";
    let symbols = "!@#$%&*";
    let all = format!("{upper}{lower}{digits}{symbols}");
    let pick = |set: &str| set.as_bytes()[rand_below(set.len())] as char;
    let mut chars = vec![pick(upper), pick(lower), pick(digits), pick(symbols)];
    while chars.len() < length {
        chars.push(pick(&all));
    }
    for i in (1..chars.len()).rev() {
        let j = rand_below(i + 1);
        chars.swap(i, j);
    }
    chars.into_iter().collect()
}

/// Cloudflare-domain credentials; errors when mail is not ready.
pub fn generate_signup_credentials(
    settings: &Value,
    preferred_domain: Option<&str>,
) -> Result<Value, GatewayError> {
    let cfg = mail_cfg(settings);
    let domains = mail_usable_domains(&cfg);
    if !mail_ready(&cfg) || domains.is_empty() {
        return Err(err(
            409,
            "Configure and verify your Cloudflare mail inbox (QwenWork → Email setup) before auto-generating QwenWork emails.",
        ));
    }
    let preferred = preferred_domain.unwrap_or("").trim().to_ascii_lowercase();
    let domain = if domains.contains(&preferred) {
        preferred
    } else {
        domains[rand_below(domains.len())].clone()
    };
    let name = generate_human_name();
    Ok(json!({
        "name": name,
        "email": format!("{}@{}", generate_email_local(&name), domain),
        "password": generate_password(16),
        "domain": domain,
    }))
}

pub const EXIT_SOURCES: [&str; 7] = [
    "psiphon",
    "surfshark",
    "routes",
    "pool",
    "warp",
    "direct",
    "pin",
];

#[derive(Debug, Clone)]
pub struct ResolvedExit {
    pub source: String,
    pub key: String,
    pub exit_label: String,
    pub raw_proxy: String,
    pub pool_source: Option<&'static str>,
}

fn zai_verified_proxies(state: &AppState, settings: &Value) -> Vec<String> {
    let cfg = settings
        .pointer("/zai/proxyFilter")
        .cloned()
        .unwrap_or(json!({}));
    let used: HashSet<String> = cfg
        .get("usedProxies")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let bad: HashSet<String> = cfg
        .get("badProxies")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let dir = state.config.state_dir.join("zai-generator");
    let mut entries: Vec<Value> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(dir.join("pool.json")) {
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            match value {
                Value::Array(list) => entries.extend(list),
                Value::Object(map) => {
                    for (url, meta) in map {
                        let mut entry = if meta.is_object() { meta } else { json!({}) };
                        if s(&entry, "url").is_empty() {
                            entry["url"] = json!(url);
                        }
                        entries.push(entry);
                    }
                }
                _ => {}
            }
        }
    }
    entries
        .iter()
        .filter(|entry| {
            let url = s(entry, "url");
            !url.is_empty()
                && entry.get("last_ok").and_then(Value::as_i64).unwrap_or(0) > 0
                && entry.get("fails").and_then(Value::as_i64).unwrap_or(0) < 3
                && !used.contains(&url)
                && !bad.contains(&url)
        })
        .map(|entry| s(entry, "url"))
        .collect()
}

fn mark_zai_proxy_outcome(state: &AppState, proxy: &str, outcome: &str) {
    let key = if outcome == "used" {
        "usedProxies"
    } else {
        "badProxies"
    };
    let proxy = proxy.to_string();
    let _ = state.update_settings(|settings| {
        if !settings.is_object() {
            *settings = json!({});
        }
        let root = settings.as_object_mut().unwrap();
        let zai = root.entry("zai".to_string()).or_insert_with(|| json!({}));
        if !zai.is_object() {
            *zai = json!({});
        }
        let filter = zai
            .as_object_mut()
            .unwrap()
            .entry("proxyFilter".to_string())
            .or_insert_with(|| json!({}));
        if !filter.is_object() {
            *filter = json!({});
        }
        let list = filter
            .as_object_mut()
            .unwrap()
            .entry(key.to_string())
            .or_insert_with(|| json!([]));
        if let Some(list) = list.as_array_mut() {
            if !list.iter().any(|v| v.as_str() == Some(proxy.as_str())) {
                list.push(json!(proxy));
            }
        }
        Ok(())
    });
}

/// `qwenExitSummary()` for the signup panel.
pub fn exit_summary(state: &AppState, settings: &Value) -> Value {
    let (psiphon, surfshark, pool_ready, warp_ready) = {
        let engines = crate::engines::engines().lock().unwrap();
        let _ = engines.psiphon.status(settings);
        let psiphon: Vec<String> = engines
            .psiphon
            .sup
            .regions_ready()
            .into_iter()
            .map(|(region, _)| region)
            .collect();
        let surfshark: Vec<String> = engines
            .surfshark
            .group
            .regions_ready()
            .into_iter()
            .map(|(region, _)| region)
            .collect();
        let pool_ready = engines
            .pool
            .summary(settings, now_ms())
            .get("ready")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let warp_ready = !engines.warp.ready_ports().is_empty();
        (psiphon, surfshark, pool_ready, warp_ready)
    };
    let routes: Vec<Value> = settings
        .get("routes")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|r| {
                    r.get("ephemeral").and_then(Value::as_bool) != Some(true)
                        && r.get("enabled").and_then(Value::as_bool) == Some(true)
                        && s(r, "kind") == "proxy"
                        && s(r, "id") != "proxy-pool"
                        && s(r, "id") != crate::admin_deepai::DEEPAI_CLEAN_ROUTE_ID
                        && !s(r, "url").is_empty()
                })
                .map(|r| json!({ "id": s(r, "id"), "name": s(r, "name") }))
                .collect()
        })
        .unwrap_or_default();
    let poly_pool = settings
        .get("routes")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter().any(|r| {
                s(r, "id") == "proxy-pool"
                    && r.get("enabled").and_then(Value::as_bool) == Some(true)
            })
        })
        .unwrap_or(false);
    let pool_count = (if poly_pool { pool_ready } else { 0 })
        .max(zai_verified_proxies(state, settings).len() as i64);
    json!({
        "psiphon": psiphon,
        "surfshark": surfshark,
        "routes": routes,
        "poolCount": pool_count,
        "warpReady": warp_ready,
    })
}

fn last_exit_key() -> &'static Mutex<String> {
    static LAST: OnceLock<Mutex<String>> = OnceLock::new();
    LAST.get_or_init(|| Mutex::new(String::new()))
}

/// `resolveQwenExit()`: ready exits for the chosen sources,
/// spread/single selection avoiding active workers' exits and the
/// previous pick. `check_only` does not consume a pool proxy.
#[allow(clippy::too_many_arguments)] // mirrors resolveQwenExit() inputs
pub fn resolve_exit(
    state: &AppState,
    settings: &Value,
    sources: &[String],
    pinned_proxy: &str,
    vpn_mode: &str,
    vpn_pick: &str,
    exclude_keys: &HashSet<String>,
    check_only: bool,
) -> Option<ResolvedExit> {
    let mut choices: Vec<ResolvedExit> = Vec::new();
    for source in sources {
        match source.as_str() {
            "psiphon" | "surfshark" => {
                let rows: Vec<(String, String)> =
                    {
                        let engines = crate::engines::engines().lock().unwrap();
                        if source == "psiphon" {
                            let _ = engines.psiphon.status(settings);
                            engines
                                .psiphon
                                .sup
                                .regions_ready()
                                .into_iter()
                                .filter_map(|(region, _)| {
                                    engines
                                        .psiphon
                                        .sup
                                        .virtual_route(&region)
                                        .map(|route| (region, route.url))
                                })
                                .collect()
                        } else {
                            engines
                                .surfshark
                                .group
                                .regions_ready()
                                .into_iter()
                                .filter_map(|(region, _)| {
                                    engines.surfshark.group.virtual_route(&region).and_then(
                                        |route| {
                                            route
                                                .get("url")
                                                .and_then(Value::as_str)
                                                .map(|url| (region, url.to_string()))
                                        },
                                    )
                                })
                                .collect()
                        }
                    };
                for (region, url) in rows {
                    if !url.is_empty() {
                        choices.push(ResolvedExit {
                            source: source.clone(),
                            key: format!("{source}:{region}"),
                            exit_label: format!(
                                "{} · {region}",
                                if source == "psiphon" {
                                    "Psiphon"
                                } else {
                                    "Surfshark"
                                }
                            ),
                            raw_proxy: url,
                            pool_source: None,
                        });
                    }
                }
            }
            "routes" => {
                if let Some(routes) = settings.get("routes").and_then(Value::as_array) {
                    for r in routes {
                        if r.get("ephemeral").and_then(Value::as_bool) != Some(true)
                            && r.get("enabled").and_then(Value::as_bool) == Some(true)
                            && s(r, "kind") == "proxy"
                            && s(r, "id") != "proxy-pool"
                            && s(r, "id") != crate::admin_deepai::DEEPAI_CLEAN_ROUTE_ID
                            && !s(r, "url").is_empty()
                        {
                            choices.push(ResolvedExit {
                                source: "routes".into(),
                                key: format!("route:{}", s(r, "id")),
                                exit_label: s(r, "name"),
                                raw_proxy: s(r, "url"),
                                pool_source: None,
                            });
                        }
                    }
                }
            }
            "warp" => {
                let ports = crate::engines::engines().lock().unwrap().warp.ready_ports();
                if let Some(port) = ports.first() {
                    choices.push(ResolvedExit {
                        source: "warp".into(),
                        key: format!("warp:{port}"),
                        exit_label: "WARP".into(),
                        raw_proxy: format!("socks5://127.0.0.1:{port}"),
                        pool_source: None,
                    });
                }
            }
            "pool" => {
                let poly_route =
                    settings
                        .get("routes")
                        .and_then(Value::as_array)
                        .and_then(|list| {
                            list.iter()
                                .find(|r| {
                                    s(r, "id") == "proxy-pool"
                                        && r.get("enabled").and_then(Value::as_bool) == Some(true)
                                })
                                .cloned()
                        });
                if let Some(route) = poly_route {
                    let summary = crate::engines::engines()
                        .lock()
                        .unwrap()
                        .pool
                        .summary(settings, now_ms());
                    let ready = summary.get("ready").and_then(Value::as_i64).unwrap_or(0);
                    let clean = summary.get("clean").and_then(Value::as_i64).unwrap_or(0);
                    if ready > 0 || clean > 0 {
                        if check_only {
                            choices.push(ResolvedExit {
                                source: "pool".into(),
                                key: "pool:polygate".into(),
                                exit_label: "Proxy pool".into(),
                                raw_proxy: String::new(),
                                pool_source: Some("polygate"),
                            });
                        } else {
                            let picked = crate::engines::engines().lock().unwrap().pool.pick(
                                settings,
                                &route,
                                &HashSet::new(),
                                now_ms(),
                                0.5,
                            );
                            if let Some(picked) = picked {
                                choices.push(ResolvedExit {
                                    source: "pool".into(),
                                    key: format!("pool:{}", picked.url),
                                    exit_label: format!(
                                        "Proxy pool · {}",
                                        proxy_host(Some(&picked.proxy))
                                    ),
                                    raw_proxy: picked.proxy,
                                    pool_source: Some("polygate"),
                                });
                                continue;
                            }
                        }
                    }
                }
                if !zai_verified_proxies(state, settings).is_empty() {
                    choices.push(ResolvedExit {
                        source: "pool".into(),
                        key: "pool:zai".into(),
                        exit_label: "Proxy pool".into(),
                        raw_proxy: "pool".into(),
                        pool_source: Some("zai"),
                    });
                }
            }
            "direct" => choices.push(ResolvedExit {
                source: "direct".into(),
                key: "direct".into(),
                exit_label: "Direct".into(),
                raw_proxy: String::new(),
                pool_source: None,
            }),
            "pin" if !pinned_proxy.trim().is_empty() => {
                choices.push(ResolvedExit {
                    source: "pin".into(),
                    key: format!("pin:{}", pinned_proxy.trim()),
                    exit_label: "Pinned proxy".into(),
                    raw_proxy: pinned_proxy.trim().to_string(),
                    pool_source: None,
                });
            }
            _ => {}
        }
    }
    if choices.is_empty() {
        return None;
    }
    let mut chosen: Option<ResolvedExit> = None;
    if vpn_mode == "single" && !vpn_pick.is_empty() {
        chosen = choices
            .iter()
            .find(|c| c.key == vpn_pick || c.key.split(':').nth(1) == Some(vpn_pick))
            .cloned();
    }
    let chosen = match chosen {
        Some(c) => c,
        None => {
            let unused: Vec<ResolvedExit> = if exclude_keys.is_empty() {
                choices.clone()
            } else {
                choices
                    .iter()
                    .filter(|c| !exclude_keys.contains(&c.key))
                    .cloned()
                    .collect()
            };
            let pool = if unused.is_empty() { choices } else { unused };
            let last = last_exit_key().lock().unwrap().clone();
            let non_last: Vec<ResolvedExit> =
                pool.iter().filter(|c| c.key != last).cloned().collect();
            let candidates = if non_last.is_empty() { pool } else { non_last };
            let mut by_source: Vec<String> = Vec::new();
            for c in &candidates {
                if !by_source.contains(&c.source) {
                    by_source.push(c.source.clone());
                }
            }
            let picked_source = by_source[rand_below(by_source.len())].clone();
            let source_choices: Vec<ResolvedExit> = candidates
                .into_iter()
                .filter(|c| c.source == picked_source)
                .collect();
            source_choices[rand_below(source_choices.len())].clone()
        }
    };
    *last_exit_key().lock().unwrap() = chosen.key.clone();
    if !check_only && chosen.source == "pool" && chosen.pool_source == Some("zai") {
        let verified = zai_verified_proxies(state, settings);
        let picked = verified.get(rand_below(verified.len()))?.clone();
        return Some(ResolvedExit {
            key: format!("pool:{picked}"),
            exit_label: format!("Proxy pool · {}", {
                let host = proxy_host(Some(&picked));
                if host.is_empty() {
                    "proxy".to_string()
                } else {
                    host
                }
            }),
            raw_proxy: picked,
            ..chosen
        });
    }
    Some(chosen)
}

pub fn page_looks_real(status: u16, content_type: &str, body: &str) -> bool {
    (200..300).contains(&status)
        && content_type.contains("html")
        && body.len() >= 1500
        && body.to_ascii_lowercase().contains("qwenwork")
}

pub fn trusted_verification_link(raw: &str) -> String {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return String::new();
    };
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    if url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && (host == "qwenwork.ai" || host.ends_with(".qwenwork.ai"))
    {
        url.to_string()
    } else {
        String::new()
    }
}

/// Browser proxy split (server + optional credentials).
pub fn playwright_proxy(raw: &str) -> Result<Option<Value>, GatewayError> {
    if raw.is_empty() {
        return Ok(None);
    }
    let url = reqwest::Url::parse(raw)
        .map_err(|_| err(400, "Invalid proxy URL for the signup browser."))?;
    let (Some(host), Some(port)) = (url.host_str(), url.port()) else {
        return Err(err(400, "Invalid proxy URL for the signup browser."));
    };
    let mut out = json!({
        "server": format!("{}://{}:{}", url.scheme(), host, port),
    });
    if !url.username().is_empty() {
        out["username"] = json!(percent_decode(url.username()));
    }
    if let Some(password) = url.password() {
        out["password"] = json!(percent_decode(password));
    }
    Ok(Some(out))
}

fn percent_decode(text: &str) -> String {
    crate::gateway::percent_decode(text)
}

/// `usableProxy()`: SOCKS exits are bridged to a local HTTP
/// CONNECT proxy Chromium can use with credentials; http(s)
/// proxies pass through. Returns (browser_proxy, fallback_host).
fn usable_proxy(raw: &str) -> Result<String, GatewayError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if let Some(socks) = crate::transport::parse_socks_url(raw) {
        // Chromium speaks socks5 natively but not with auth.
        let has_auth = reqwest::Url::parse(raw)
            .map(|u| !u.username().is_empty())
            .unwrap_or(false);
        if !has_auth {
            return Ok(raw.to_string());
        }
        let dialer = Arc::new(crate::transport::SocksDialer { upstream: socks });
        return crate::transport::start_connect_bridge(dialer)
            .map_err(|e| err(502, format!("SOCKS bridge: {e}")));
    }
    Ok(raw.to_string())
}

// --- browser driver seam + CDP production driver ------------------------------

pub struct LaunchOptions {
    pub executable: PathBuf,
    pub profile_dir: PathBuf,
    pub headless: bool,
    pub args: Vec<String>,
    pub proxy: Option<Value>,
    pub identity: BrowserIdentity,
    pub cancel: Arc<AtomicBool>,
}

/// One signup page: navigate + evaluate a JS function expression
/// with a JSON argument (the original's SignupPage).
pub trait SignupPage: Send + Sync {
    fn goto<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn evaluate<'a>(
        &'a self,
        script: &'a str,
        arg: Option<Value>,
    ) -> BoxFuture<'a, Result<Value, String>>;
}

pub trait SignupContext: Send + Sync {
    fn page(&self) -> Arc<dyn SignupPage>;
    fn close<'a>(&'a self) -> BoxFuture<'a, ()>;
}

/// Injectable signup browser driver (tests inject a fake page;
/// production is [`CdpDriver`]).
pub trait SignupDriver: Send + Sync {
    fn launch<'a>(
        &'a self,
        opts: LaunchOptions,
    ) -> BoxFuture<'a, Result<Arc<dyn SignupContext>, String>>;
}

fn driver_slot() -> &'static Mutex<Option<Arc<dyn SignupDriver>>> {
    static SLOT: OnceLock<Mutex<Option<Arc<dyn SignupDriver>>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}
pub fn set_signup_driver(driver: Option<Arc<dyn SignupDriver>>) {
    *driver_slot().lock().unwrap() = driver;
}

/// Chromium discovery (browser.ts): full Playwright Chromium
/// builds first (headed window for manual captcha), then the
/// pinned CfT headless-shell from the captcha backend.
pub fn find_chromium_executable() -> Option<(PathBuf, bool)> {
    // (path, headed_capable)
    if let Ok(exe) = std::env::var("POLYGATE_QWEN_CHROMIUM_EXE") {
        let path = PathBuf::from(exe.trim());
        if path.is_file() {
            return Some((path, true));
        }
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("PLAYWRIGHT_BROWSERS_PATH") {
        if !dir.trim().is_empty() {
            dirs.push(PathBuf::from(dir.trim()));
        }
    }
    if cfg!(windows) {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("ms-playwright"));
        }
    } else if cfg!(target_os = "macos") {
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join("Library/Caches/ms-playwright"));
        }
    } else if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join(".cache/ms-playwright"));
    }
    let exes: &[&str] = if cfg!(windows) {
        &["chrome-win64/chrome.exe", "chrome-win/chrome.exe"]
    } else if cfg!(target_os = "macos") {
        &[
            "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
            "chrome-mac-arm64/Chromium.app/Contents/MacOS/Chromium",
        ]
    } else {
        &["chrome-linux/chrome", "chrome-linux64/chrome"]
    };
    for dir in dirs {
        let mut builds: Vec<(i64, PathBuf)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(rev) = name
                    .strip_prefix("chromium-")
                    .and_then(|n| n.parse::<i64>().ok())
                {
                    builds.push((rev, entry.path()));
                }
            }
        }
        builds.sort_by_key(|(rev, _)| std::cmp::Reverse(*rev));
        for (_, build) in builds {
            for rel in exes {
                let exe = build.join(rel);
                if exe.is_file() {
                    return Some((exe, true));
                }
            }
        }
    }
    let status = captcha_happy_rs::chromium::chromium_status();
    if status.installed {
        if let Some(path) = status.path {
            if path.is_file() {
                return Some((path, false));
            }
        }
    }
    None
}

pub fn require_chromium() -> Result<(PathBuf, bool), GatewayError> {
    find_chromium_executable().ok_or_else(|| {
        err_typed(
            409,
            "browser_missing",
            "Chromium is not installed. Use Install Chromium first.",
        )
    })
}

/// `/admin/browser` status shape.
pub fn browser_status() -> Value {
    let found = find_chromium_executable();
    let install = captcha_happy_rs::chromium::chromium_status();
    json!({
        "available": found.is_some(),
        "executable": found.as_ref().map(|(p, _)| p.display().to_string()).unwrap_or_default(),
        "installDir": captcha_happy_rs::chromium::chromium_dir().display().to_string(),
        "canInstall": true,
        "headedCapable": found.map(|(_, headed)| headed).unwrap_or(false),
        "install": {
            "running": install.state == captcha_happy_rs::chromium::InstallState::Installing,
            "ok": install.installed,
            "output": "",
            "error": install.error.clone().unwrap_or_default(),
            "startedAt": 0,
            "finishedAt": 0,
            "state": install.state.as_str(),
            "version": install.version,
        },
    })
}

pub fn install_status() -> Value {
    browser_status()["install"].clone()
}

/// Minimal WebSocket client for CDP (RFC 6455 client framing;
/// server frames unmasked, fragmentation reassembled, ping->pong).
struct WsReader {
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
}
struct WsWriter {
    inner: tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>,
}

impl WsReader {
    async fn connect(url: &str) -> Result<(Self, Arc<WsWriter>), String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let port = parsed.port().unwrap_or(80);
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("CDP WebSocket connection failed: {e}"))?;
        let (read, mut write) = stream.into_split();
        let key = {
            use base64::Engine;
            let mut buf = [0u8; 16];
            getrandom::fill(&mut buf).expect("CSPRNG failure");
            base64::engine::general_purpose::STANDARD.encode(buf)
        };
        let path = if parsed.path().is_empty() {
            "/".to_string()
        } else {
            parsed.path().to_string()
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        write
            .write_all(request.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut reader = tokio::io::BufReader::new(read);
        // Read headers byte-wise until CRLFCRLF.
        let mut header = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = reader.read(&mut byte).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("CDP WebSocket closed during connect.".into());
            }
            header.push(byte[0]);
            if header.ends_with(b"\r\n\r\n") {
                break;
            }
            if header.len() > 16384 {
                return Err("CDP WebSocket handshake too large.".into());
            }
        }
        let header = String::from_utf8_lossy(&header);
        if !header.contains(" 101") {
            return Err(format!(
                "CDP WebSocket handshake failed: {}",
                header.lines().next().unwrap_or("")
            ));
        }
        Ok((
            WsReader { reader },
            Arc::new(WsWriter {
                inner: tokio::sync::Mutex::new(write),
            }),
        ))
    }
}

impl WsWriter {
    async fn send_text(&self, text: &str) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let payload = text.as_bytes();
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x81); // FIN + text
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).expect("CSPRNG failure");
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.inner
            .lock()
            .await
            .write_all(&frame)
            .await
            .map_err(|e| e.to_string())
    }

    async fn send_pong(&self, payload: &[u8]) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;
        let mut frame = vec![0x8a, 0x80 | payload.len().min(125) as u8];
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).expect("CSPRNG failure");
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().take(125).enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.inner
            .lock()
            .await
            .write_all(&frame)
            .await
            .map_err(|e| e.to_string())
    }
}

impl WsReader {
    /// Next complete text message; `None` on close.
    async fn recv_text(&mut self, writer: &WsWriter) -> Result<Option<String>, String> {
        use tokio::io::AsyncReadExt;
        let mut assembled: Vec<u8> = Vec::new();
        loop {
            let mut head = [0u8; 2];
            match self.reader.read_exact(&mut head).await {
                Ok(_) => {}
                Err(_) => return Ok(None),
            }
            let fin = head[0] & 0x80 != 0;
            let opcode = head[0] & 0x0f;
            let masked = head[1] & 0x80 != 0;
            let mut len = (head[1] & 0x7f) as u64;
            if len == 126 {
                let mut buf = [0u8; 2];
                self.reader
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                len = u16::from_be_bytes(buf) as u64;
            } else if len == 127 {
                let mut buf = [0u8; 8];
                self.reader
                    .read_exact(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                len = u64::from_be_bytes(buf);
            }
            if len > 64 * 1024 * 1024 {
                return Err("CDP message too large.".into());
            }
            let mut mask = [0u8; 4];
            if masked {
                self.reader
                    .read_exact(&mut mask)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            let mut payload = vec![0u8; len as usize];
            self.reader
                .read_exact(&mut payload)
                .await
                .map_err(|e| e.to_string())?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match opcode {
                0x8 => return Ok(None), // close
                0x9 => {
                    writer.send_pong(&payload).await?;
                }
                0xA => {}
                0x0..=0x2 => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return Ok(Some(String::from_utf8_lossy(&assembled).into_owned()));
                    }
                }
                _ => {}
            }
        }
    }
}

struct CdpShared {
    ws: Arc<WsWriter>,
    pending: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<Result<Value, String>>>>,
    events: Mutex<HashMap<String, Vec<tokio::sync::oneshot::Sender<Value>>>>,
    next_id: std::sync::atomic::AtomicU64,
    proxy_auth: Option<(String, String)>,
}

impl CdpShared {
    async fn call(&self, method: &str, params: Value, timeout_ms: u64) -> Result<Value, String> {
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let message = json!({ "id": id, "method": method, "params": params }).to_string();
        if let Err(e) = self.ws.send_text(&message).await {
            self.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("Browser connection closed.".into()),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                Err(format!("CDP timeout waiting for {method}"))
            }
        }
    }
    fn once_event(&self, method: &str) -> tokio::sync::oneshot::Receiver<Value> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.events
            .lock()
            .unwrap()
            .entry(method.to_string())
            .or_default()
            .push(tx);
        rx
    }
}

struct CdpContext {
    shared: Arc<CdpShared>,
    child: Mutex<Option<tokio::process::Child>>,
    closed: AtomicBool,
}
struct CdpPage {
    shared: Arc<CdpShared>,
}

impl SignupPage for CdpPage {
    fn goto<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let loaded = self.shared.once_event("Page.domContentEventFired");
            let nav = self
                .shared
                .call("Page.navigate", json!({ "url": url }), 30_000)
                .await?;
            if let Some(error) = nav.get("errorText").and_then(Value::as_str) {
                if !error.is_empty() {
                    return Err(error.to_string());
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(30), loaded).await;
            Ok(())
        })
    }
    fn evaluate<'a>(
        &'a self,
        script: &'a str,
        arg: Option<Value>,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            let expression = match &arg {
                Some(value) => format!("({script})({value})"),
                None => format!("({script})()"),
            };
            let res = self
                .shared
                .call(
                    "Runtime.evaluate",
                    json!({
                        "expression": expression,
                        "returnByValue": true,
                        "awaitPromise": true,
                    }),
                    15_000,
                )
                .await?;
            if let Some(details) = res.get("exceptionDetails") {
                let message = details
                    .pointer("/exception/description")
                    .and_then(Value::as_str)
                    .or_else(|| details.get("text").and_then(Value::as_str))
                    .unwrap_or("Page evaluation failed");
                return Err(message.to_string());
            }
            Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
        })
    }
}

impl SignupContext for CdpContext {
    fn page(&self) -> Arc<dyn SignupPage> {
        Arc::new(CdpPage {
            shared: self.shared.clone(),
        })
    }
    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if self.closed.swap(true, Ordering::SeqCst) {
                return;
            }
            let child = self.child.lock().unwrap().take();
            if let Some(mut child) = child {
                kill_process_tree(&mut child);
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        })
    }
}

fn kill_process_tree(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        #[cfg(windows)]
        {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
            let taskkill = PathBuf::from(root).join("System32").join("taskkill.exe");
            let mut cmd = std::process::Command::new(taskkill);
            cmd.args(["/pid", &pid.to_string(), "/T", "/F"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            crate::hide_console_std(&mut cmd);
            let killed = cmd.status();
            if killed.map(|s| s.success()).unwrap_or(false) {
                return;
            }
        }
        #[cfg(unix)]
        {
            // Negative pid: the whole process group (spawned detached).
            unsafe {
                libc_kill(-(pid as i32), 9);
            }
        }
    }
    let _ = child.start_kill();
}

#[cfg(unix)]
unsafe fn libc_kill(pid: i32, signal: i32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    kill(pid, signal);
}

/// Production CDP driver: spawn Chromium with a disposable
/// profile, identity scripts, emulation overrides, and proxy-auth
/// handling — the original's native CDP driver, in Rust.
pub struct CdpDriver;

impl SignupDriver for CdpDriver {
    fn launch<'a>(
        &'a self,
        opts: LaunchOptions,
    ) -> BoxFuture<'a, Result<Arc<dyn SignupContext>, String>> {
        Box::pin(async move {
            if opts.cancel.load(Ordering::SeqCst) {
                return Err("Aborted".into());
            }
            let mut args: Vec<String> = opts
                .args
                .iter()
                .filter(|a| !(cfg!(windows) && a.as_str() == "--disable-setuid-sandbox"))
                .cloned()
                .collect();
            args.extend([
                "--no-default-browser-check".into(),
                "--disable-infobars".into(),
                "--noerrdialogs".into(),
                "--test-type=".into(),
                format!("--user-data-dir={}", opts.profile_dir.display()),
                "--remote-debugging-port=0".into(),
                format!("--user-agent={}", opts.identity.user_agent),
                format!("--lang={}", opts.identity.locale),
                format!(
                    "--window-size={},{}",
                    opts.identity.viewport.0, opts.identity.viewport.1
                ),
            ]);
            if opts.headless {
                args.push("--headless=new".into());
            }
            let proxy_server = opts
                .proxy
                .as_ref()
                .and_then(|p| p.get("server"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !proxy_server.is_empty() {
                args.push(format!("--proxy-server={proxy_server}"));
            }
            args.push("about:blank".into());
            let mut command = tokio::process::Command::new(&opts.executable);
            command
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);
            #[cfg(unix)]
            command.process_group(0);
            #[cfg(windows)]
            {
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                if opts.headless {
                    command.creation_flags(CREATE_NO_WINDOW);
                }
            }
            let mut child = command
                .spawn()
                .map_err(|e| format!("Chromium launch failed: {e}"))?;
            let result = async {
                let port = wait_for_cdp_port(&mut child, &opts.cancel).await?;
                let ws_url = find_page_target(port).await?;
                let (mut ws_reader, ws_writer) =
                    tokio::time::timeout(Duration::from_secs(10), WsReader::connect(&ws_url))
                        .await
                        .map_err(|_| "CDP WebSocket connection timed out.".to_string())??;
                let proxy_auth = opts.proxy.as_ref().and_then(|p| {
                    let user = p.get("username").and_then(Value::as_str)?;
                    let pass = p.get("password").and_then(Value::as_str).unwrap_or("");
                    Some((user.to_string(), pass.to_string()))
                });
                let shared = Arc::new(CdpShared {
                    ws: ws_writer,
                    pending: Mutex::new(HashMap::new()),
                    events: Mutex::new(HashMap::new()),
                    next_id: std::sync::atomic::AtomicU64::new(0),
                    proxy_auth,
                });
                // Reader task: responses + events + proxy auth.
                {
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        loop {
                            let text = match ws_reader.recv_text(&shared.ws).await {
                                Ok(Some(text)) => text,
                                _ => break,
                            };
                            let Ok(msg) = serde_json::from_str::<Value>(&text) else {
                                continue;
                            };
                            if let Some(id) = msg.get("id").and_then(Value::as_u64) {
                                if let Some(tx) = shared.pending.lock().unwrap().remove(&id) {
                                    let result = if let Some(error) = msg.get("error") {
                                        Err(error
                                            .get("message")
                                            .and_then(Value::as_str)
                                            .unwrap_or("CDP command failed")
                                            .to_string())
                                    } else {
                                        Ok(msg.get("result").cloned().unwrap_or(json!({})))
                                    };
                                    let _ = tx.send(result);
                                }
                                continue;
                            }
                            if let Some(method) = msg.get("method").and_then(Value::as_str) {
                                let params = msg.get("params").cloned().unwrap_or(json!({}));
                                if method == "Fetch.authRequired" {
                                    if let (Some((user, pass)), Some(request_id)) = (
                                        shared.proxy_auth.clone(),
                                        params
                                            .get("requestId")
                                            .and_then(Value::as_str)
                                            .map(str::to_string),
                                    ) {
                                        let shared2 = shared.clone();
                                        tokio::spawn(async move {
                                            let _ = shared2
                                                .call(
                                                    "Fetch.continueWithAuth",
                                                    json!({
                                                        "requestId": request_id,
                                                        "authChallengeResponse": {
                                                            "response": "ProvideCredentials",
                                                            "username": user,
                                                            "password": pass,
                                                        },
                                                    }),
                                                    15_000,
                                                )
                                                .await;
                                        });
                                    }
                                    continue;
                                }
                                if method == "Fetch.requestPaused" {
                                    if let Some(request_id) = params
                                        .get("requestId")
                                        .and_then(Value::as_str)
                                        .map(str::to_string)
                                    {
                                        let shared2 = shared.clone();
                                        tokio::spawn(async move {
                                            let _ = shared2
                                                .call(
                                                    "Fetch.continueRequest",
                                                    json!({ "requestId": request_id }),
                                                    15_000,
                                                )
                                                .await;
                                        });
                                    }
                                    continue;
                                }
                                let waiters = shared
                                    .events
                                    .lock()
                                    .unwrap()
                                    .remove(method)
                                    .unwrap_or_default();
                                for tx in waiters {
                                    let _ = tx.send(params.clone());
                                }
                            }
                        }
                        // Connection closed: fail every pending call.
                        let pending: Vec<_> = shared.pending.lock().unwrap().drain().collect();
                        for (_, tx) in pending {
                            let _ = tx.send(Err("Browser connection closed.".into()));
                        }
                    });
                }
                shared.call("Page.enable", json!({}), 15_000).await?;
                for script in [base_script(&opts.identity), noise_script(&opts.identity)] {
                    shared
                        .call(
                            "Page.addScriptToEvaluateOnNewDocument",
                            json!({ "source": script }),
                            15_000,
                        )
                        .await?;
                }
                let _ = shared
                    .call(
                        "Emulation.setDeviceMetricsOverride",
                        json!({
                            "width": opts.identity.viewport.0,
                            "height": opts.identity.viewport.1,
                            "deviceScaleFactor": 1,
                            "mobile": false,
                        }),
                        15_000,
                    )
                    .await;
                let _ = shared
                    .call(
                        "Emulation.setUserAgentOverride",
                        json!({
                            "userAgent": opts.identity.user_agent,
                            "acceptLanguage": opts.identity.locale,
                            "platform": "Win32",
                        }),
                        15_000,
                    )
                    .await;
                let _ = shared
                    .call(
                        "Emulation.setTimezoneOverride",
                        json!({ "timezoneId": opts.identity.timezone_id }),
                        15_000,
                    )
                    .await;
                let _ = shared
                    .call(
                        "Emulation.setLocaleOverride",
                        json!({ "locale": opts.identity.locale }),
                        15_000,
                    )
                    .await;
                if shared.proxy_auth.is_some() {
                    let _ = shared
                        .call(
                            "Fetch.enable",
                            json!({ "handleAuthRequests": true }),
                            15_000,
                        )
                        .await;
                }
                Ok::<Arc<CdpShared>, String>(shared)
            }
            .await;
            match result {
                Ok(shared) => Ok(Arc::new(CdpContext {
                    shared,
                    child: Mutex::new(Some(child)),
                    closed: AtomicBool::new(false),
                }) as Arc<dyn SignupContext>),
                Err(e) => {
                    kill_process_tree(&mut child);
                    Err(e)
                }
            }
        })
    }
}

async fn wait_for_cdp_port(
    child: &mut tokio::process::Child,
    cancel: &Arc<AtomicBool>,
) -> Result<u16, String> {
    use tokio::io::AsyncReadExt;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| "Chromium stderr unavailable.".to_string())?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    let mut buf = String::new();
    let mut chunk = [0u8; 1024];
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("Aborted".into());
        }
        if tokio::time::Instant::now() > deadline {
            return Err("Chromium CDP startup timed out after 25s.".into());
        }
        match tokio::time::timeout(Duration::from_millis(250), stderr.read(&mut chunk)).await {
            Ok(Ok(0)) => {
                let code = child
                    .try_wait()
                    .ok()
                    .flatten()
                    .and_then(|s| s.code())
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".into());
                return Err(format!(
                    "Chromium exited before CDP was ready (code {code})."
                ));
            }
            Ok(Ok(n)) => {
                buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if buf.len() > 8192 {
                    buf = buf[buf.len() - 8192..].to_string();
                }
                if let Some(at) = buf.find("DevTools listening on ws://127.0.0.1:") {
                    let rest = &buf[at + "DevTools listening on ws://127.0.0.1:".len()..];
                    let port: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(port) = port.parse::<u16>() {
                        // Drain stderr so the pipe never blocks Chromium.
                        tokio::spawn(async move {
                            let mut sink = [0u8; 4096];
                            loop {
                                match stderr.read(&mut sink).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {}
                                }
                            }
                        });
                        return Ok(port);
                    }
                }
            }
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => {}
        }
    }
}

async fn find_page_target(port: u16) -> Result<String, String> {
    let client = RouteClient::direct();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(resp) = client
            .get(format!("http://127.0.0.1:{port}/json/list"))
            .timeout(Duration::from_millis(1500))
            .send()
            .await
        {
            if let Ok(list) = resp.json::<Value>().await {
                if let Some(url) = list.as_array().and_then(|targets| {
                    targets.iter().find_map(|t| {
                        if s(t, "type") == "page" {
                            t.get("webSocketDebuggerUrl")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        } else {
                            None
                        }
                    })
                }) {
                    return Ok(url);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let resp = client
        .request(
            "PUT",
            &format!("http://127.0.0.1:{port}/json/new?about:blank"),
        )
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let created: Value = resp.json().await.map_err(|e| e.to_string())?;
    created
        .get("webSocketDebuggerUrl")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| "Chromium did not expose a debuggable page target.".to_string())
}
pub const DETECT_CAPTCHA: &str = r#"() => {
  const visible = (el) => {
    const s = window.getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || s.opacity === '0') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 40 && rect.height > 40;
  };
  const title = (document.title || '').toLowerCase();
  const bodyText = (document.body?.innerText || '').slice(0, 1200).toLowerCase();
  if (title === 'verification' || /real person|verify you are human|complete the captcha|slide to verify|人机验证/i.test(bodyText)) {
    return { captcha: true };
  }
  const aliyunPopup = [...document.querySelectorAll('#aliyunCaptcha-window-popup, [id*="aliyunCaptcha"], .aliyunCaptcha-window')].some(visible);
  if (aliyunPopup) return { captcha: true };
  const iframes = [...document.querySelectorAll('iframe')];
  const hasVisibleChallenge = iframes.some(el => {
    const src = (el.getAttribute('src') || '').toLowerCase();
    if (!/captcha|turnstile|hcaptcha|recaptcha|aliyun|waf|challenge/.test(src)) return false;
    return visible(el);
  });
  return { captcha: hasVisibleChallenge };
}"#;

pub const DRIVE_SIGNUP_STEP: &str = r#"(ctx) => {
  const visible = (el) => {
    if (!el) return false;
    const s = window.getComputedStyle(el);
    if (s.display === 'none' || s.visibility === 'hidden' || s.opacity === '0') return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const labelOf = (el) => ((el.textContent || el.value || el.getAttribute('aria-label') || '') + '').trim();
  const isDisabled = (el) => el.disabled || el.getAttribute('aria-disabled') === 'true';
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
  const setVal = (el, val) => {
    if (!val || el.value === val) return false;
    el.focus();
    if (setter) setter.call(el, val); else el.value = val;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  };

  const inputs = [...document.querySelectorAll('input')].filter(visible);
  const buttons = [...document.querySelectorAll('button, [role="button"], a, [role="tab"]')].filter(visible);
  const otpVisible = inputs.some(i =>
    i.getAttribute('maxlength') === '1'
    || i.getAttribute('maxlength') === '6'
    || i.matches('input[autocomplete="one-time-code"], input[inputmode="numeric"], input[placeholder*="verification" i], input[placeholder*="code" i], input[name*="code" i]')
  );

  // 1. OAuth / selectAccounts / consent screen
  if (location.pathname.includes('selectAccounts') || (!location.pathname.includes('sign') && !location.pathname.includes('register') && !inputs.length && !ctx.clickedConsent)) {
    const authBtn = buttons.find(b => !isDisabled(b) && /^(authorize|allow|confirm|grant|accept|approve|continue|授权|确认|同意)$/i.test(labelOf(b)));
    if (authBtn) { authBtn.click(); return { action: 'consent' }; }
    if (ctx.email) {
      const accountCard = buttons.find(b => !isDisabled(b) && labelOf(b).toLowerCase().includes(ctx.email.toLowerCase()));
      if (accountCard) { accountCard.click(); return { action: 'consent' }; }
    }
  }

  if (otpVisible) return { action: 'await_code' };

  if (!ctx.acceptedTerms) {
    const agreeBtn = buttons.find(b => !isDisabled(b) && /^(agree and continue|agree & continue|accept and continue|i agree|同意并继续)$/i.test(labelOf(b)));
    if (agreeBtn) { agreeBtn.click(); return { action: 'accept_terms' }; }
  }

  const pageText = (document.body?.innerText || '').slice(0, 1500);
  if ((ctx.onboardingSteps || 0) < 5 && (location.search.includes('onboarding') || /how will you use qwenwork|choose how you'd like to get started/i.test(pageText))) {
    const personalOpt = [...document.querySelectorAll('label, [role="radio"], button, div')].find(el => {
      if (!visible(el)) return false;
      const txt = (el.textContent || '').trim();
      return /^for personal use/i.test(txt) && txt.length < 120;
    });
    if (personalOpt) {
      const radio = personalOpt.querySelector('input[type="radio"]');
      if (radio ? !radio.checked : personalOpt.getAttribute('aria-checked') !== 'true') personalOpt.click();
    }
    const nextBtn = buttons.find(b => !isDisabled(b) && (
      b.matches('button[type="submit"]') || /^(continue|get started|finish|next|done|skip|继续|完成)$/i.test(labelOf(b))
    ));
    if (nextBtn) { nextBtn.click(); return { action: 'onboarding' }; }
  }

  const passwords = inputs.filter(i => i.type === 'password');
  const emailInput = inputs.find(i => i.matches('input[type="email"], input[name*="email" i], input[placeholder*="email" i], input[autocomplete="email"]'));
  const nameInput = inputs.find(i => i !== emailInput && i.type !== 'password' && i.type !== 'checkbox' && /name|nick/i.test(`${i.name} ${i.placeholder} ${i.getAttribute('aria-label') || ''}`));

  // 1b. Landing method picker before email input (e.g. "Continue with Email" / "Email")
  if (!inputs.length && !emailInput) {
    const emailMethodBtn = buttons.find(b => !isDisabled(b) && /^(continue with email|sign in with email|sign up with email|use email|email|邮箱登录|邮箱注册)$/i.test(labelOf(b)));
    if (emailMethodBtn) { emailMethodBtn.click(); return { action: 'switch_email' }; }
  }

  // 2. Switch from Sign-In to Sign-Up when on sign-in
  if (!ctx.switchedToSignup && passwords.length <= 1 && !nameInput) {
    const switchBtn = buttons.find(b => !isDisabled(b) && /^(sign up|create account|create an account|register|no account.*sign up|注册|立即注册)$/i.test(labelOf(b)));
    if (switchBtn && !switchBtn.matches('button[type="submit"]')) {
      switchBtn.click();
      return { action: 'switch_signup' };
    }
  }

  // 3. Fill visible form fields and terms checkboxes
  let changed = false;
  if (emailInput && ctx.email && setVal(emailInput, ctx.email)) changed = true;
  if (nameInput && ctx.name && setVal(nameInput, ctx.name)) changed = true;
  if (ctx.password) {
    for (const pw of passwords) {
      if (setVal(pw, ctx.password)) changed = true;
    }
  }
  const checkboxes = inputs.filter(i => i.type === 'checkbox');
  for (const cb of checkboxes) {
    if (!cb.checked) {
      const contextText = (cb.closest('label, form, div')?.textContent || '').toLowerCase();
      if (/agree|terms|privacy|policy|consent|条款|协议/.test(contextText) || checkboxes.length === 1) {
        cb.click();
        changed = true;
      }
    }
  }
  if (changed) return { action: 'filled' };

  // 4. Send verification code or submit signup form
  if (!ctx.requestedCode) {
    const codeBtn = buttons.find(b => !isDisabled(b) && /(send code|get code|send verification|verify email|发送验证码|获取验证码)/i.test(labelOf(b)));
    if (codeBtn) { codeBtn.click(); return { action: 'request_code' }; }
  }
  if (!ctx.submittedForm && (!emailInput || Boolean(emailInput.value.trim()))) {
    const submitBtn = buttons.find(b => !isDisabled(b) && (
      b.matches('button[type="submit"]') || /^(continue with email|sign in with email|sign up with email|sign up|create account|register|continue|next|submit|finish|注册|下一步|继续)$/i.test(labelOf(b))
    ));
    if (submitBtn) { submitBtn.click(); return { action: 'submit_form' }; }
  }
  return { action: 'idle' };
}"#;

pub const CLICK_VERIFY_SUBMIT: &str = r#"() => {
  const buttons = [...document.querySelectorAll('button, [role="button"]')].filter(el => {
    const s = window.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0 && !el.disabled;
  });
  const btn = buttons.find(b => b.matches('button[type="submit"]') || /^(verify|confirm|continue|submit|sign in|log in|verify & continue|verify and continue|sign up|create account|next|complete|确认|提交|验证)$/i.test((b.textContent || '').trim()));
  if (btn) { btn.click(); return true; }
  return false;
}"#;

pub const FILL_CODE: &str = r#"(code) => {
  const visible = (el) => {
    const s = window.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const inputs = [...document.querySelectorAll('input')].filter(visible);
  const single = inputs.filter(el => (el.getAttribute('maxlength') || '').trim() === '1');
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
  const type = (el, value) => {
    el.focus();
    if (setter) setter.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  if (single.length >= code.length) {
    for (let i = 0; i < code.length; i++) type(single[i], code[i]);
    return true;
  }
  const selectors = [
    'input[autocomplete="one-time-code"]',
    'input[maxlength="6"]',
    'input[inputmode="numeric"]',
    'input[placeholder*="verification" i]',
    'input[placeholder*="code" i]',
    'input[name*="code" i]',
    'input[type="tel"]',
    'input[type="number"]',
  ];
  for (const selector of selectors) {
    const el = inputs.find(input => input.matches(selector));
    if (el) { type(el, code); return true; }
  }
  return false;
}"#;

pub const AUTOFILL: &str = r#"(creds) => {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
  const set = (el, value) => {
    el.focus();
    if (setter) setter.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const visible = (el) => {
    const s = window.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    return s.display !== 'none' && s.visibility !== 'hidden' && r.width > 0 && r.height > 0;
  };
  const emailInput = document.querySelector('input[type="email"], input[name*="email" i], input[placeholder*="email" i]');
  if (!emailInput || !visible(emailInput)) return false;
  set(emailInput, creds.email);
  const passwordInput = document.querySelector('input[type="password"]');
  if (passwordInput && visible(passwordInput) && creds.password) set(passwordInput, creds.password);
  return true;
}"#;

// --- signup workers -----------------------------------------------------------

const MAX_LOGS: usize = 200;
const MAX_HISTORY: usize = 50;

fn poll_interval_ms() -> u64 {
    std::env::var("POLYGATE_QWEN_SIGNUP_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(3000)
}
fn fast_test() -> bool {
    std::env::var("POLYGATE_QWEN_SIGNUP_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .map(|n| n > 0)
        .unwrap_or(false)
}

#[derive(Clone)]
struct Worker {
    job: Value,
    cancel: Arc<AtomicBool>,
    mail_provider: String,
    inbox_token: Option<String>,
    pending_verification: Option<Value>,
    route_id: String,
    exit_key: String,
    login_state: String,
    profile_dir: PathBuf,
    pool_proxy: String,
    pool_source: Option<&'static str>,
    context: Option<Arc<dyn SignupContext>>,
    on_done: Option<Arc<dyn Fn(Value) + Send + Sync>>,
}

struct SignupRuntime {
    workers: HashMap<String, Worker>,
    batch_cancelled: bool,
}
fn signup_runtime() -> &'static Mutex<SignupRuntime> {
    static RT: OnceLock<Mutex<SignupRuntime>> = OnceLock::new();
    RT.get_or_init(|| {
        Mutex::new(SignupRuntime {
            workers: HashMap::new(),
            batch_cancelled: false,
        })
    })
}

fn is_terminal(state: &str) -> bool {
    matches!(state, "complete" | "failed" | "cancelled")
}
fn public_job(job: &Value) -> Value {
    let mut out = job.clone();
    if let Some(logs) = job.get("logs").and_then(Value::as_array) {
        let tail: Vec<Value> = logs.iter().rev().take(60).rev().cloned().collect();
        out["logs"] = Value::Array(tail);
    }
    out
}
pub fn list_signup_workers() -> Vec<Value> {
    let rt = signup_runtime().lock().unwrap();
    let mut jobs: Vec<Value> = rt.workers.values().map(|w| public_job(&w.job)).collect();
    jobs.sort_by_key(|j| {
        std::cmp::Reverse(j.get("startedAt").and_then(Value::as_i64).unwrap_or(0))
    });
    jobs
}
pub fn has_running_worker() -> bool {
    signup_runtime()
        .lock()
        .unwrap()
        .workers
        .values()
        .any(|w| !is_terminal(&s(&w.job, "state")))
}
fn active_exit_keys() -> HashSet<String> {
    signup_runtime()
        .lock()
        .unwrap()
        .workers
        .values()
        .filter(|w| !is_terminal(&s(&w.job, "state")) && !w.exit_key.is_empty())
        .map(|w| w.exit_key.clone())
        .collect()
}

fn say(id: &str, message: &str) {
    let mut rt = signup_runtime().lock().unwrap();
    if let Some(worker) = rt.workers.get_mut(id) {
        worker.job["message"] = json!(message);
        if let Some(logs) = worker.job.get_mut("logs").and_then(Value::as_array_mut) {
            logs.push(json!(format!("{} {}", qw::iso_utc(now_ms()), message)));
            if logs.len() > MAX_LOGS {
                logs.drain(..logs.len() - MAX_LOGS);
            }
        }
    }
}
fn set_job_state(id: &str, state: &str) {
    let mut rt = signup_runtime().lock().unwrap();
    if let Some(worker) = rt.workers.get_mut(id) {
        if !is_terminal(&s(&worker.job, "state")) {
            worker.job["state"] = json!(state);
        }
    }
}
fn job_state(id: &str) -> String {
    signup_runtime()
        .lock()
        .unwrap()
        .workers
        .get(id)
        .map(|w| s(&w.job, "state"))
        .unwrap_or_default()
}

/// Finish + cleanup: remove ephemeral route, delete profile and
/// TempMail.lol inbox, mark zai pool proxy used/bad, notify.
fn finish_worker(state: &AppState, id: &str, outcome: &str, message: &str, uid: Option<&str>) {
    let worker = {
        let mut rt = signup_runtime().lock().unwrap();
        let Some(worker) = rt.workers.get_mut(id) else {
            return;
        };
        if is_terminal(&s(&worker.job, "state")) {
            return;
        }
        worker.job["state"] = json!(outcome);
        worker.job["message"] = json!(message);
        worker.job["finishedAt"] = json!(now_ms());
        if let Some(uid) = uid {
            worker.job["uid"] = json!(uid);
        }
        worker.clone()
    };
    say(id, message);
    state.log_event(
        if outcome == "failed" { "warn" } else { "info" },
        "qwenwork-signup",
        message,
    );
    if outcome == "complete" {
        state.notify("QwenWork account generated", message, "success");
    }
    if outcome == "failed" {
        state.notify("QwenWork signup failed", message, "warning");
    }
    // Cleanup.
    qw::cancel_login(&worker.login_state);
    if worker.mail_provider == "tempmail_lol" {
        if let Some(token) = worker.inbox_token.clone() {
            let settings = state.settings_snapshot();
            let api_key = tempmail_lol_settings(&settings)["apiKey"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let route = settings
                .get("routes")
                .and_then(Value::as_array)
                .and_then(|list| list.iter().find(|r| s(r, "id") == worker.route_id).cloned());
            tokio::spawn(async move {
                let direct = RouteClient::direct();
                let route_client = route.as_ref().and_then(|r| client_for_route(r).ok());
                tempmail::tempmail_lol_delete_inbox(
                    &direct,
                    route_client.as_ref().map(|c| c as &dyn tempmail::MailHttp),
                    &token,
                    &api_key,
                )
                .await;
            });
        }
    }
    let route_id = worker.route_id.clone();
    let _ = state.update_settings(|settings| {
        if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
            routes.retain(|r| s(r, "id") != route_id);
        }
        Ok(())
    });
    let profile_dir = worker.profile_dir.clone();
    let context = worker.context.clone();
    tokio::spawn(async move {
        if let Some(context) = context {
            context.close().await;
        }
        let _ = std::fs::remove_dir_all(&profile_dir);
    });
    if !worker.pool_proxy.is_empty() && worker.pool_source == Some("zai") {
        match outcome {
            "complete" => mark_zai_proxy_outcome(state, &worker.pool_proxy, "used"),
            "failed" => mark_zai_proxy_outcome(state, &worker.pool_proxy, "bad"),
            _ => {}
        }
    }
    // Prune finished history.
    {
        let mut rt = signup_runtime().lock().unwrap();
        let mut finished: Vec<(i64, String)> = rt
            .workers
            .values()
            .filter(|w| is_terminal(&s(&w.job, "state")))
            .map(|w| {
                (
                    w.job.get("finishedAt").and_then(Value::as_i64).unwrap_or(0),
                    s(&w.job, "id"),
                )
            })
            .collect();
        finished.sort();
        while finished.len() > MAX_HISTORY {
            let (_, oldest) = finished.remove(0);
            rt.workers.remove(&oldest);
        }
    }
    if let Some(on_done) = &worker.on_done {
        on_done(public_job(&worker.job));
    }
}

pub fn cancel_signup(state: &AppState, id: Option<&str>) -> Value {
    if let Some(id) = id {
        let target = signup_runtime()
            .lock()
            .unwrap()
            .workers
            .get(id)
            .filter(|w| !is_terminal(&s(&w.job, "state")))
            .map(|w| w.cancel.clone());
        let Some(cancel) = target else {
            return json!({ "ok": false });
        };
        finish_worker(state, id, "cancelled", "Signup cancelled.", None);
        cancel.store(true, Ordering::SeqCst);
        return json!({ "ok": true });
    }
    signup_runtime().lock().unwrap().batch_cancelled = true;
    let ids: Vec<String> = signup_runtime()
        .lock()
        .unwrap()
        .workers
        .values()
        .filter(|w| !is_terminal(&s(&w.job, "state")))
        .map(|w| s(&w.job, "id"))
        .collect();
    let stopped = !ids.is_empty();
    for id in ids {
        let cancel = signup_runtime()
            .lock()
            .unwrap()
            .workers
            .get(&id)
            .map(|w| w.cancel.clone());
        finish_worker(state, &id, "cancelled", "Signup cancelled.", None);
        if let Some(cancel) = cancel {
            cancel.store(true, Ordering::SeqCst);
        }
    }
    json!({ "ok": stopped })
}

pub fn remove_signup_worker(id: &str) -> Result<Value, GatewayError> {
    let mut rt = signup_runtime().lock().unwrap();
    match rt.workers.get(id) {
        None => Ok(json!({ "removed": 0 })),
        Some(worker) if !is_terminal(&s(&worker.job, "state")) => {
            Err(err(409, "Stop the running worker before removing it."))
        }
        Some(_) => {
            rt.workers.remove(id);
            Ok(json!({ "removed": 1 }))
        }
    }
}

pub fn clear_finished_signup_workers() -> Value {
    let mut rt = signup_runtime().lock().unwrap();
    let before = rt.workers.len();
    rt.workers.retain(|_, w| !is_terminal(&s(&w.job, "state")));
    json!({ "removed": before - rt.workers.len() })
}

/// Shutdown hook: stop every running signup cleanly.
pub fn stop_signup_on_shutdown(state: &AppState) {
    signup_runtime().lock().unwrap().batch_cancelled = true;
    let ids: Vec<String> = signup_runtime()
        .lock()
        .unwrap()
        .workers
        .values()
        .filter(|w| !is_terminal(&s(&w.job, "state")))
        .map(|w| s(&w.job, "id"))
        .collect();
    for id in ids {
        let cancel = signup_runtime()
            .lock()
            .unwrap()
            .workers
            .get(&id)
            .map(|w| w.cancel.clone());
        finish_worker(
            state,
            &id,
            "cancelled",
            "Signup stopped because PolyGate is closing.",
            None,
        );
        if let Some(cancel) = cancel {
            cancel.store(true, Ordering::SeqCst);
        }
    }
    autogen().lock().unwrap().stop_internal(state);
}

pub fn signup_status(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    let list = list_signup_workers();
    let provider = mail_provider(&settings);
    let cfg = mail_cfg(&settings);
    let cf_ready = mail_ready(&cfg);
    let lol_ready = tempmail_lol_ready(&settings);
    json!({
        "job": list.first().cloned().unwrap_or(Value::Null),
        "workers": list,
        "mailProvider": provider,
        "cloudflareReady": cf_ready,
        "temptf": temptf_settings(&settings),
        "tempmailLolReady": lol_ready,
        "tempmailLol": tempmail::public_tempmail_lol_settings(
            settings.pointer("/qwenwork/tempmailLol")
        ),
        "mailReady": match provider {
            "temptf" => true,
            "tempmail_lol" => lol_ready,
            _ => cf_ready,
        },
        "usableDomains": mail_usable_domains(&cfg),
        "exitSummary": exit_summary(state, &settings),
    })
}

#[derive(Default, Clone)]
pub struct SignupOptions {
    pub source: Option<String>,
    pub sources: Option<Vec<String>>,
    pub vpn_mode: String,
    pub vpn_pick: String,
    pub proxy: String,
    pub mail_provider: Option<String>,
    pub domain: String,
    pub name: String,
    pub email: String,
    pub password: String,
    pub auto_credentials: bool,
    pub timeout_minutes: Option<i64>,
    pub headless: bool,
    pub kind: String,
    pub allow_concurrent: bool,
    pub on_done: Option<Arc<dyn Fn(Value) + Send + Sync>>,
}

fn normalize_sources(opts: &SignupOptions) -> Result<Vec<String>, GatewayError> {
    let raw: Vec<String> = if let Some(sources) = &opts.sources {
        if sources.is_empty() {
            vec!["direct".into()]
        } else {
            sources.clone()
        }
    } else if let Some(source) = &opts.source {
        vec![source.clone()]
    } else {
        vec!["direct".into()]
    };
    let mut unique: Vec<String> = Vec::new();
    for source in raw {
        if !EXIT_SOURCES.contains(&source.as_str()) {
            return Err(err(400, "Unknown signup IP source."));
        }
        if !unique.contains(&source) {
            unique.push(source);
        }
    }
    Ok(unique)
}

/// `startSignup()`: validate, reserve exit + ephemeral route,
/// allocate mail identity, start PKCE login, spawn the run loop.
/// Returns `{job}`.
pub async fn start_signup(
    state: &AppState,
    provider: &Value,
    opts: SignupOptions,
) -> Result<Value, GatewayError> {
    if !opts.allow_concurrent && has_running_worker() {
        return Err(err(
            409,
            "A QwenWork signup is already running. Finish or cancel it first.",
        ));
    }
    let sources = normalize_sources(&opts)?;
    let minutes = opts.timeout_minutes.unwrap_or(15);
    if !(1..=30).contains(&minutes) {
        return Err(err(400, "Signup timeout must be 1–30 minutes."));
    }
    let pinned = opts.proxy.trim().to_string();
    if sources.iter().any(|s| s == "pin")
        && ![
            "http://",
            "https://",
            "socks4://",
            "socks4a://",
            "socks5://",
            "socks5h://",
        ]
        .iter()
        .any(|p| pinned.starts_with(p))
    {
        return Err(err(400, "Pinned proxy must be an http(s) or socks URL."));
    }
    let settings = state.settings_snapshot();
    let mail_provider = match opts.mail_provider.as_deref() {
        Some(p @ ("temptf" | "tempmail_lol" | "cloudflare")) => p.to_string(),
        _ => mail_provider(&settings).to_string(),
    };
    let mut email = opts.email.trim().to_string();
    let mut password = opts.password.clone();
    let mut name = opts.name.trim().to_string();
    if opts.auto_credentials {
        if mail_provider == "cloudflare" {
            let generated = generate_signup_credentials(&settings, Some(&opts.domain))?;
            if name.is_empty() {
                name = s(&generated, "name");
            }
            email = s(&generated, "email");
            password = s(&generated, "password");
        } else {
            if mail_provider == "tempmail_lol" && !tempmail_lol_ready(&settings) {
                return Err(err(
                    409,
                    "Save your TempMail.lol API key in QwenWork → Email setup before starting signup.",
                ));
            }
            if name.is_empty() {
                name = generate_human_name();
            }
            password = generate_password(16);
        }
    } else {
        if !email.is_empty()
            && (email.len() > 254
                || !email.contains('@')
                || email.chars().any(char::is_whitespace)
                || !email
                    .rsplit('@')
                    .next()
                    .map(|host| host.contains('.'))
                    .unwrap_or(false))
        {
            return Err(err(400, "Invalid signup email."));
        }
        if password.len() > 200 {
            return Err(err(400, "Invalid signup password."));
        }
        if !email.is_empty() && name.is_empty() {
            name = generate_human_name();
        }
    }
    let (executable, headed_capable) = require_chromium()?;
    let exit = resolve_exit(
        state,
        &settings,
        &sources,
        &pinned,
        if opts.vpn_mode.is_empty() {
            if opts.vpn_pick.is_empty() {
                "spread"
            } else {
                "single"
            }
        } else {
            &opts.vpn_mode
        },
        &opts.vpn_pick,
        &active_exit_keys(),
        false,
    )
    .ok_or_else(|| {
        err(
            409,
            "The chosen IP source has no ready exit. Connect or rotate it first.",
        )
    })?;
    let raw_proxy = exit.raw_proxy.clone();
    let bridged = usable_proxy(&raw_proxy)?;
    let id = new_uuid();
    let route_id = format!("qwen-signup:{}", &id[..8]);
    let route = json!({
        "id": route_id,
        "name": format!("QwenWork signup · {}", exit.exit_label),
        "kind": if raw_proxy.is_empty() { "direct" } else { "proxy" },
        "url": raw_proxy,
        "enabled": true,
        "models": [],
        "managed": true,
        "ephemeral": true,
        "only": "qwenwork",
    });
    state.update_settings(|settings| {
        if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
            routes.push(route.clone());
        }
        Ok(())
    })?;
    let profile_dir = state.config.state_dir.join("qwenwork-signup").join(&id);
    let _ = std::fs::create_dir_all(&profile_dir);
    // Mail identity + PKCE login; roll back route/profile on error.
    let setup = async {
        let mut inbox_token = String::new();
        let route_client = client_for_route(&route)?;
        let direct = RouteClient::direct();
        if opts.auto_credentials && mail_provider == "temptf" {
            email = tempmail::temptf_new_email(
                &direct,
                Some(&route_client),
                Some(&temptf_settings(&settings)),
            )
            .await?;
        } else if opts.auto_credentials && mail_provider == "tempmail_lol" {
            let created = tempmail::tempmail_lol_create_inbox(
                &direct,
                Some(&route_client),
                &tempmail_lol_settings(&settings),
                Some(&generate_email_local(&name)),
            )
            .await?;
            email = s(&created, "address");
            inbox_token = s(&created, "token");
        }
        let login = qw::start_login(
            &shared(state),
            None,
            route.clone(),
            Some(minutes * 60_000),
            true,
        )
        .map_err(gw_err)?;
        Ok::<(String, Value), GatewayError>((inbox_token, login))
    }
    .await;
    let (inbox_token, login) = match setup {
        Ok(pair) => pair,
        Err(e) => {
            let route_id2 = route_id.clone();
            let _ = state.update_settings(|settings| {
                if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
                    routes.retain(|r| s(r, "id") != route_id2);
                }
                Ok(())
            });
            let _ = std::fs::remove_dir_all(&profile_dir);
            return Err(e);
        }
    };
    let job = json!({
        "id": id,
        "kind": if opts.kind.is_empty() { "manual" } else { &opts.kind },
        "mailProvider": mail_provider,
        "state": "starting",
        "source": exit.source,
        "exitLabel": exit.exit_label,
        "name": name,
        "email": email,
        "autoCredentials": opts.auto_credentials,
        "message": "Starting signup browser…",
        "logs": [],
        "startedAt": now_ms(),
        "finishedAt": 0,
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let worker = Worker {
        job: job.clone(),
        cancel: cancel.clone(),
        mail_provider: mail_provider.clone(),
        inbox_token: if inbox_token.is_empty() {
            None
        } else {
            Some(inbox_token)
        },
        pending_verification: None,
        route_id: route_id.clone(),
        exit_key: exit.key.clone(),
        login_state: s(&login, "state"),
        profile_dir: profile_dir.clone(),
        pool_proxy: if exit.source == "pool" {
            raw_proxy.clone()
        } else {
            String::new()
        },
        pool_source: exit.pool_source,
        context: None,
        on_done: opts.on_done.clone(),
    };
    signup_runtime()
        .lock()
        .unwrap()
        .workers
        .insert(id.clone(), worker);
    say(
        &id,
        &format!(
            "Reserved exit · {}{}",
            exit.exit_label,
            if raw_proxy.is_empty() {
                " · direct".to_string()
            } else {
                format!(" · {}", redact_error(&settings, &raw_proxy, 120))
            }
        ),
    );
    if opts.auto_credentials {
        let label = match mail_provider.as_str() {
            "temptf" => "Temp.tf email",
            "tempmail_lol" => "TempMail.lol inbox",
            _ => "Generated identity",
        };
        say(&id, &format!("{label} · {name} <{email}>"));
    }
    if !headed_capable && !opts.headless {
        say(
            &id,
            "Only headless-shell Chromium is installed: signup automation runs headless; a manual captcha click needs a full Chromium window.",
        );
    }
    // Timeout watchdog.
    {
        let state = state.clone();
        let id = id.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis((minutes * 60_000) as u64)).await;
            if !is_terminal(&job_state(&id)) && !job_state(&id).is_empty() {
                finish_worker(
                    &state,
                    &id,
                    "failed",
                    "Signup timed out. Start again.",
                    None,
                );
                cancel.store(true, Ordering::SeqCst);
            }
        });
    }
    let run = RunArgs {
        executable,
        profile_dir,
        bridged,
        fallback_host: proxy_host(Some(&raw_proxy)),
        login_url: s(&login, "url"),
        name,
        email,
        password,
        headless: opts.headless || !headed_capable,
        deadline: now_ms() + minutes * 60_000,
        route,
    };
    {
        let state = state.clone();
        let id = id.clone();
        let _ = provider;
        tokio::spawn(async move {
            if let Err(e) = run_signup(&state, &id, run).await {
                if !is_terminal(&job_state(&id)) && !job_state(&id).is_empty() {
                    let settings = state.settings_snapshot();
                    finish_worker(
                        &state,
                        &id,
                        "failed",
                        &redact_error(&settings, &e.message, 400),
                        None,
                    );
                    if let Some(worker) = signup_runtime().lock().unwrap().workers.get(&id) {
                        worker.cancel.store(true, Ordering::SeqCst);
                    }
                }
            }
        });
    }
    Ok(json!({ "job": public_job(&job) }))
}

/// `startSignupBatch()`: first worker now, the rest staggered
/// under the concurrency cap.
pub async fn start_signup_batch(
    state: &AppState,
    provider: &Value,
    mut opts: SignupOptions,
    count: i64,
    concurrency: i64,
) -> Result<Value, GatewayError> {
    if !(1..=20).contains(&count) {
        return Err(err(400, "Batch count must be between 1 and 20."));
    }
    let concurrency = concurrency.min(count);
    if !(1..=5).contains(&concurrency) {
        return Err(err(400, "Parallel browsers must be between 1 and 5."));
    }
    signup_runtime().lock().unwrap().batch_cancelled = false;
    opts.allow_concurrent = true;
    let first = start_signup(state, provider, opts.clone()).await?["job"].clone();
    let started = Arc::new(Mutex::new(vec![first.clone()]));
    if count == 1 {
        return Ok(json!({ "workers": [first.clone()], "job": first }));
    }
    let stagger = if fast_test() { 15 } else { 1200 };
    let state2 = state.clone();
    let provider2 = provider.clone();
    let started2 = started.clone();
    tokio::spawn(async move {
        let mut remaining = count - 1;
        while remaining > 0 {
            if signup_runtime().lock().unwrap().batch_cancelled {
                break;
            }
            // Wait for a free slot.
            loop {
                let running = signup_runtime()
                    .lock()
                    .unwrap()
                    .workers
                    .values()
                    .filter(|w| !is_terminal(&s(&w.job, "state")))
                    .count();
                if (running as i64) < concurrency
                    || signup_runtime().lock().unwrap().batch_cancelled
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if signup_runtime().lock().unwrap().batch_cancelled {
                break;
            }
            remaining -= 1;
            tokio::time::sleep(Duration::from_millis(stagger)).await;
            if signup_runtime().lock().unwrap().batch_cancelled {
                break;
            }
            match start_signup(&state2, &provider2, opts.clone()).await {
                Ok(started_job) => {
                    started2.lock().unwrap().push(started_job["job"].clone());
                }
                Err(e) => {
                    state2.log_event(
                        "warn",
                        "qwenwork-signup",
                        &format!("Batch worker failed to launch: {}", e.message),
                    );
                }
            }
        }
    });
    Ok(json!({
        "workers": started.lock().unwrap().clone(),
        "job": first,
    }))
}

struct RunArgs {
    executable: PathBuf,
    profile_dir: PathBuf,
    bridged: String,
    fallback_host: String,
    login_url: String,
    name: String,
    email: String,
    password: String,
    headless: bool,
    deadline: i64,
    route: Value,
}

async fn run_signup(state: &AppState, id: &str, args: RunArgs) -> Result<(), GatewayError> {
    let (cancel, login_state, mail_provider, inbox_token) = {
        let rt = signup_runtime().lock().unwrap();
        let worker = rt
            .workers
            .get(id)
            .ok_or_else(|| err(400, "Signup worker gone."))?;
        (
            worker.cancel.clone(),
            worker.login_state.clone(),
            worker.mail_provider.clone(),
            worker.inbox_token.clone(),
        )
    };
    let route_client = client_for_route(&args.route)?;
    // Verify the exit loads the real signup page before launching.
    // POLYGATE_QWEN_SITE is a test seam (mock upstream).
    let site = std::env::var("POLYGATE_QWEN_SITE").unwrap_or_else(|_| qw::QWEN_SITE.to_string());
    {
        let started = now_ms();
        let resp = route_client
            .get(site.clone())
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "text/html")
            .send()
            .await
            .map_err(|e| err(502, format!("Exit verification failed: {e}")))?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp.text().await.unwrap_or_default();
        if !page_looks_real(status, &content_type, &body) {
            return Err(err(
                502,
                "The exit cannot load the QwenWork signup page (blocked, hijacked or wrong content).",
            ));
        }
        say(
            id,
            &format!("Exit verified · {} · {} ms", site, now_ms() - started),
        );
    }
    if cancel.load(Ordering::SeqCst) {
        return Ok(());
    }
    let identity = make_identity(
        Some(&route_client),
        if args.bridged.is_empty() {
            None
        } else {
            Some(args.bridged.as_str())
        },
        if args.fallback_host.is_empty() {
            None
        } else {
            Some(args.fallback_host.as_str())
        },
        None,
    )
    .await;
    say(
        id,
        &format!("Browser identity · {}", identity_log_line(&identity)),
    );
    let driver: Arc<dyn SignupDriver> = driver_slot()
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| Arc::new(CdpDriver));
    let context = driver
        .launch(LaunchOptions {
            executable: args.executable.clone(),
            profile_dir: args.profile_dir.clone(),
            headless: args.headless,
            args: browser_args(args.headless),
            proxy: playwright_proxy(&args.bridged)?,
            identity,
            cancel: cancel.clone(),
        })
        .await
        .map_err(|e| err(502, e))?;
    if cancel.load(Ordering::SeqCst) || is_terminal(&job_state(id)) {
        context.close().await;
        return Ok(());
    }
    {
        let mut rt = signup_runtime().lock().unwrap();
        if let Some(worker) = rt.workers.get_mut(id) {
            worker.context = Some(context.clone());
        }
    }
    say(id, "Browser launched; opening QwenWork signup page…");
    let page = context.page();
    if page.goto(&args.login_url).await.is_err() {
        say(id, "Page load issue; continuing.");
    }
    if !args.email.is_empty() {
        match page
            .evaluate(
                AUTOFILL,
                Some(json!({ "email": args.email, "password": args.password })),
            )
            .await
        {
            Ok(filled) => say(
                id,
                if filled.as_bool() == Some(true) {
                    "Email entered in the signup form."
                } else {
                    "Signup form not shown yet; navigating signup flow."
                },
            ),
            Err(_) => say(id, "Could not prefill the form yet; continuing automation."),
        }
    }
    if !is_terminal(&job_state(id)) {
        set_job_state(id, "waiting");
        say(
            id,
            "Automating signup in the browser window. Click to solve if a captcha appears.",
        );
    }
    let mail_since = now_ms();
    let mut verification_done = false;
    let mut mail_attempt_at = 0i64;
    let mut step_at = 0i64;
    let mut switched = false;
    let mut submitted = false;
    let mut accepted_terms = false;
    let mut onboarding_steps = 0i64;
    let mut requested_code = false;
    let mut clicked_consent = false;
    let mut captcha_logged = false;
    let settings = shared(state);
    while now_ms() < args.deadline {
        if cancel.load(Ordering::SeqCst) {
            return Ok(());
        }
        let result = qw::poll_login(&route_client, &settings, &login_state)
            .await
            .map_err(gw_err)?;
        if result["done"].as_bool() == Some(true) {
            let _ = persist(state);
            if result["rejected"].as_bool() == Some(true) {
                finish_worker(
                    state,
                    id,
                    "failed",
                    result["reason"].as_str().unwrap_or("Skipped · 0 credits"),
                    None,
                );
                return Ok(());
            }
            let credit_note = result["credits"]
                .as_f64()
                .map(|c| format!(" · {c} credits"))
                .unwrap_or_default();
            let label = result["name"]
                .as_str()
                .filter(|n| !n.is_empty())
                .or_else(|| result["uid"].as_str())
                .unwrap_or(&args.email)
                .to_string();
            finish_worker(
                state,
                id,
                "complete",
                &format!("Account added · {label}{credit_note}"),
                result["uid"].as_str(),
            );
            return Ok(());
        }
        let captcha = page.evaluate(DETECT_CAPTCHA, None).await.ok();
        if captcha
            .as_ref()
            .and_then(|c| c.get("captcha"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            if job_state(id) != "captcha" {
                set_job_state(id, "captcha");
                if !captcha_logged {
                    say(id, "Captcha shown — click to solve in the browser window.");
                    captcha_logged = true;
                }
            }
            tokio::time::sleep(Duration::from_millis(poll_interval_ms())).await;
            continue;
        } else if job_state(id) == "captcha" {
            set_job_state(id, "waiting");
            captcha_logged = false;
            say(id, "Captcha cleared; continuing signup automation.");
        }
        if now_ms() - step_at >= 3500 {
            step_at = now_ms();
            let step = page
                .evaluate(
                    DRIVE_SIGNUP_STEP,
                    Some(json!({
                        "email": args.email,
                        "name": args.name,
                        "password": args.password,
                        "switchedToSignup": switched,
                        "submittedForm": submitted,
                        "acceptedTerms": accepted_terms,
                        "onboardingSteps": onboarding_steps,
                        "requestedCode": requested_code,
                        "clickedConsent": clicked_consent,
                    })),
                )
                .await
                .ok();
            if let Some(action) = step
                .as_ref()
                .and_then(|v| v.get("action"))
                .and_then(Value::as_str)
            {
                match action {
                    "switch_signup" => {
                        switched = true;
                        say(id, "Switched to Sign Up form.");
                    }
                    "switch_email" => say(id, "Selected Email login/signup method."),
                    "accept_terms" => {
                        accepted_terms = true;
                        say(id, "Accepted Terms of Service & Privacy Policy.");
                    }
                    "onboarding" => {
                        onboarding_steps += 1;
                        say(
                            id,
                            "Completed onboarding step (For personal use → Continue).",
                        );
                    }
                    "filled" => say(id, "Signup form filled automatically."),
                    "request_code" => {
                        requested_code = true;
                        say(id, "Requested email verification code.");
                    }
                    "submit_form" => {
                        submitted = true;
                        say(id, "Submitted signup form.");
                    }
                    "consent" => {
                        clicked_consent = true;
                        say(id, "Approved OAuth account authorization.");
                    }
                    _ => {}
                }
            }
        }
        let settings_now = state.settings_snapshot();
        let mail_ready_now = mail_provider == "temptf"
            || (mail_provider == "tempmail_lol" && inbox_token.is_some())
            || mail_ready(&mail_cfg(&settings_now));
        let has_pending = signup_runtime()
            .lock()
            .unwrap()
            .workers
            .get(id)
            .map(|w| w.pending_verification.is_some())
            .unwrap_or(false);
        let mail_gap = if has_pending {
            if fast_test() {
                20
            } else {
                1000
            }
        } else if fast_test() {
            50
        } else if mail_provider == "temptf" {
            5500
        } else {
            4000
        };
        if !args.email.is_empty()
            && !verification_done
            && mail_ready_now
            && now_ms() - mail_attempt_at >= mail_gap
        {
            mail_attempt_at = now_ms();
            verification_done =
                enter_verification(state, id, &page, &args.email, mail_since, &route_client)
                    .await?;
            if verification_done {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let _ = page.evaluate(CLICK_VERIFY_SUBMIT, None).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(poll_interval_ms())).await;
    }
    Err(err(408, "Signup timed out. Start again."))
}

async fn apply_verification_hit(
    id: &str,
    page: &Arc<dyn SignupPage>,
    hit: &Value,
    tag: &str,
) -> bool {
    if let Some(code) = hit.get("code").and_then(Value::as_str) {
        if let Ok(filled) = page.evaluate(FILL_CODE, Some(json!(code))).await {
            if filled.as_bool() == Some(true) {
                if let Some(worker) = signup_runtime().lock().unwrap().workers.get_mut(id) {
                    worker.pending_verification = None;
                }
                say(id, &format!("Verification code entered{tag}."));
                return true;
            }
        }
    }
    if let Some(link) = hit.get("link").and_then(Value::as_str) {
        let safe = trusted_verification_link(link);
        if let Some(worker) = signup_runtime().lock().unwrap().workers.get_mut(id) {
            worker.pending_verification = None;
        }
        if safe.is_empty() {
            say(id, "Skipped untrusted verification link host.");
            return false;
        }
        say(id, &format!("Opening the verification link{tag}."));
        let _ = page.goto(&safe).await;
        return true;
    }
    false
}

async fn enter_verification(
    state: &AppState,
    id: &str,
    page: &Arc<dyn SignupPage>,
    email: &str,
    since_ms: i64,
    route_client: &RouteClient,
) -> Result<bool, GatewayError> {
    let (mail_provider, inbox_token, pending) = {
        let rt = signup_runtime().lock().unwrap();
        let Some(worker) = rt.workers.get(id) else {
            return Ok(false);
        };
        (
            worker.mail_provider.clone(),
            worker.inbox_token.clone(),
            worker.pending_verification.clone(),
        )
    };
    let tag = match mail_provider.as_str() {
        "temptf" => " (temp.tf)",
        "tempmail_lol" => " (TempMail.lol)",
        _ => "",
    };
    if let Some(hit) = pending {
        return Ok(apply_verification_hit(id, page, &hit, tag).await);
    }
    let settings = state.settings_snapshot();
    let direct = RouteClient::direct();
    let hit: Option<Value> = match mail_provider.as_str() {
        "tempmail_lol" => {
            let Some(token) = inbox_token else {
                return Ok(false);
            };
            let api_key = tempmail_lol_settings(&settings)["apiKey"]
                .as_str()
                .unwrap_or("")
                .to_string();
            match tempmail::poll_tempmail_lol_verification(
                &direct,
                Some(route_client),
                &token,
                since_ms,
                &api_key,
            )
            .await
            {
                Ok(hit) => hit,
                Err(e) if e.status == 410 => return Err(e),
                Err(_) => None,
            }
        }
        "temptf" => {
            tempmail::poll_temptf_verification(&direct, Some(route_client), email, since_ms)
                .await
                .ok()
                .flatten()
        }
        _ => poll_cloudflare_verification(&mail_cfg(&settings), email, since_ms).await,
    };
    let Some(hit) = hit else {
        return Ok(false);
    };
    // Cache immediately: TempMail.lol v3 consumes messages on read.
    let cached = json!({
        "code": hit.get("code").cloned().unwrap_or(Value::Null),
        "link": hit.get("link").cloned().unwrap_or(Value::Null),
    });
    let mut clean = json!({});
    if let Some(code) = cached["code"].as_str() {
        clean["code"] = json!(code);
    }
    if let Some(link) = cached["link"].as_str() {
        clean["link"] = json!(link);
    }
    if let Some(worker) = signup_runtime().lock().unwrap().workers.get_mut(id) {
        worker.pending_verification = Some(clean.clone());
    }
    Ok(apply_verification_hit(id, page, &clean, tag).await)
}

// --- autogen ------------------------------------------------------------------

fn default_autogen_config() -> Value {
    json!({
        "mode": "goal",
        "target": 5,
        "attemptLimit": 20,
        "concurrency": 2,
        "cooldownSeconds": 15,
        "sources": ["psiphon", "surfshark", "routes", "direct"],
        "vpnMode": "spread",
        "vpnPick": "",
        "pinnedProxy": "",
        "domain": "",
        "timeoutMinutes": 10,
        "failureLimit": 5,
    })
}

const AUTOGEN_FIELDS: [&str; 13] = [
    "mode",
    "target",
    "attemptLimit",
    "concurrency",
    "cooldownSeconds",
    "sources",
    "vpnMode",
    "vpnPick",
    "pinnedProxy",
    "mailProvider",
    "domain",
    "timeoutMinutes",
    "failureLimit",
];

fn validate_autogen_config(input: &Value, base: &Value) -> Result<Value, GatewayError> {
    let input = if input.is_object() {
        input.clone()
    } else {
        json!({})
    };
    for key in input.as_object().unwrap().keys() {
        if !AUTOGEN_FIELDS.contains(&key.as_str()) {
            return Err(err(400, format!("Unknown autogen setting: {key}")));
        }
    }
    let pick = |key: &str| -> Value {
        input
            .get(key)
            .cloned()
            .unwrap_or_else(|| base.get(key).cloned().unwrap_or(Value::Null))
    };
    let mut config = default_autogen_config();
    let mode = pick("mode").as_str().unwrap_or("goal").to_string();
    if !["goal", "attempts"].contains(&mode.as_str()) {
        return Err(err(400, "Invalid autogen mode."));
    }
    config["mode"] = json!(mode);
    let bounded = |key: &str, lo: i64, hi: i64| -> Result<i64, GatewayError> {
        let value = pick(key);
        let Some(number) = value
            .as_i64()
            .filter(|_| value.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false))
        else {
            return Err(err(400, format!("Invalid autogen {key}.")));
        };
        if number < lo || number > hi {
            return Err(err(400, format!("Invalid autogen {key}.")));
        }
        Ok(number)
    };
    config["target"] = json!(bounded("target", 1, 1000)?);
    config["attemptLimit"] = json!(bounded("attemptLimit", 1, 10000)?);
    config["concurrency"] = json!(bounded("concurrency", 1, 5)?);
    config["cooldownSeconds"] = json!(bounded("cooldownSeconds", 0, 3600)?);
    config["timeoutMinutes"] = json!(bounded("timeoutMinutes", 1, 30)?);
    config["failureLimit"] = json!(bounded("failureLimit", 1, 100)?);
    let sources = pick("sources");
    let Some(sources) = sources.as_array() else {
        return Err(err(400, "Invalid autogen sources."));
    };
    if sources.is_empty() || sources.len() > 7 {
        return Err(err(400, "Invalid autogen sources."));
    }
    let mut unique: Vec<String> = Vec::new();
    for source in sources {
        let Some(source) = source.as_str() else {
            return Err(err(400, "Invalid autogen sources."));
        };
        if !EXIT_SOURCES.contains(&source) || unique.iter().any(|u| u == source) {
            return Err(err(400, "Invalid autogen sources."));
        }
        unique.push(source.to_string());
    }
    config["sources"] = json!(unique);
    let vpn_mode = pick("vpnMode").as_str().unwrap_or("spread").to_string();
    if !["spread", "single"].contains(&vpn_mode.as_str()) {
        return Err(err(400, "Invalid autogen vpnMode."));
    }
    config["vpnMode"] = json!(vpn_mode);
    let vpn_pick = pick("vpnPick");
    let Some(vpn_pick) = vpn_pick.as_str().filter(|v| v.len() <= 64) else {
        return Err(err(400, "Invalid autogen vpnPick."));
    };
    config["vpnPick"] = json!(vpn_pick);
    let pinned = pick("pinnedProxy");
    let Some(pinned) = pinned.as_str().filter(|v| v.len() <= 300) else {
        return Err(err(400, "Invalid autogen pinnedProxy."));
    };
    config["pinnedProxy"] = json!(pinned);
    if let Some(provider) = input
        .get("mailProvider")
        .or_else(|| base.get("mailProvider"))
    {
        if !provider.is_null() {
            let Some(provider) = provider
                .as_str()
                .filter(|p| ["cloudflare", "temptf", "tempmail_lol"].contains(p))
            else {
                return Err(err(400, "Invalid autogen mailProvider."));
            };
            config["mailProvider"] = json!(provider);
        }
    }
    let domain = pick("domain");
    let Some(domain) = domain.as_str().filter(|v| v.len() <= 253) else {
        return Err(err(400, "Invalid autogen domain."));
    };
    config["domain"] = json!(domain);
    if config["mode"] == "goal"
        && config["attemptLimit"].as_i64().unwrap_or(0) < config["target"].as_i64().unwrap_or(0)
    {
        return Err(err(
            400,
            "Autogen attempt limit must be at least the goal target.",
        ));
    }
    Ok(config)
}

struct Autogen {
    status: String,
    reason: String,
    run_id: String,
    config: Value,
    attempts: i64,
    completed_attempts: i64,
    succeeded: i64,
    failed: i64,
    consecutive_failures: i64,
    active_ids: HashSet<String>,
    ready_at: Vec<i64>,
    events: Vec<Value>,
    started_at: i64,
    finished_at: i64,
}
impl Autogen {
    fn new() -> Self {
        Autogen {
            status: "idle".into(),
            reason: String::new(),
            run_id: String::new(),
            config: default_autogen_config(),
            attempts: 0,
            completed_attempts: 0,
            succeeded: 0,
            failed: 0,
            consecutive_failures: 0,
            active_ids: HashSet::new(),
            ready_at: Vec::new(),
            events: Vec::new(),
            started_at: 0,
            finished_at: 0,
        }
    }
    fn active(&self) -> bool {
        matches!(self.status.as_str(), "running" | "paused" | "stopping")
    }
    fn event(&mut self, level: &str, message: &str) {
        self.events.push(json!({
            "id": new_uuid(),
            "ts": now_ms(),
            "level": level,
            "message": message,
        }));
        if self.events.len() > 80 {
            self.events.drain(..self.events.len() - 80);
        }
    }
    fn snapshot(&self) -> Value {
        json!({
            "status": self.status,
            "reason": self.reason,
            "runId": self.run_id,
            "config": self.config,
            "counts": {
                "attempts": self.attempts,
                "completedAttempts": self.completed_attempts,
                "succeeded": self.succeeded,
                "failed": self.failed,
                "consecutiveFailures": self.consecutive_failures,
            },
            "active": self.active_ids.len(),
            "events": self.events,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
        })
    }
    fn finish(&mut self, state: &AppState, status: &str, reason: &str) {
        self.status = status.into();
        self.reason = reason.into();
        self.finished_at = now_ms();
        self.event("info", &format!("Autogen {status}: {reason}"));
        if status == "completed" {
            state.notify(
                "QwenWork autogen complete",
                &format!("{} accounts added.", self.succeeded),
                "success",
            );
        }
        if status == "failed" {
            state.notify(
                "QwenWork autogen failed",
                &format!(
                    "Stopped after {} consecutive failures.",
                    self.consecutive_failures
                ),
                "warning",
            );
        }
    }
    fn stop_internal(&mut self, state: &AppState) {
        if !self.active() {
            return;
        }
        self.status = "stopping".into();
        let ids: Vec<String> = self.active_ids.iter().cloned().collect();
        for id in ids {
            cancel_signup(state, Some(&id));
        }
        if self.active_ids.is_empty() {
            self.status = "stopped".into();
            self.reason = "user_stop".into();
            self.finished_at = now_ms();
        }
    }
}
fn autogen() -> &'static Mutex<Autogen> {
    static AG: OnceLock<Mutex<Autogen>> = OnceLock::new();
    AG.get_or_init(|| Mutex::new(Autogen::new()))
}

fn saved_autogen_config(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    let saved = settings
        .pointer("/qwenwork/autogen")
        .cloned()
        .unwrap_or(json!({}));
    validate_autogen_config(&json!({}), &saved).unwrap_or_else(|_| default_autogen_config())
}

pub fn autogen_snapshot(state: &AppState) -> Value {
    let mut ag = autogen().lock().unwrap();
    if ag.status == "idle" {
        ag.config = saved_autogen_config(state);
    }
    ag.snapshot()
}

pub fn autogen_save_config(state: &AppState, input: &Value) -> Result<Value, GatewayError> {
    let config = validate_autogen_config(input, &saved_autogen_config(state))?;
    state.update_settings(|settings| {
        qw::ensure_qwenwork(settings)["autogen"] = config.clone();
        Ok(())
    })?;
    let mut ag = autogen().lock().unwrap();
    if !ag.active() {
        ag.config = config;
    }
    Ok(ag.snapshot())
}

pub async fn autogen_start(
    state: &AppState,
    provider: &Value,
    input: &Value,
) -> Result<Value, GatewayError> {
    {
        let ag = autogen().lock().unwrap();
        if ag.active() {
            return Err(err(409, "Autogen is already running."));
        }
    }
    let config = validate_autogen_config(input, &saved_autogen_config(state))?;
    let sources: Vec<String> = config["sources"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let pinned = config["pinnedProxy"].as_str().unwrap_or("");
    if sources.iter().any(|s| s == "pin")
        && ![
            "http://",
            "https://",
            "socks4://",
            "socks4a://",
            "socks5://",
            "socks5h://",
        ]
        .iter()
        .any(|p| pinned.starts_with(p))
    {
        return Err(err(400, "Pinned proxy must be an http(s) or socks URL."));
    }
    require_chromium()?;
    let settings = state.settings_snapshot();
    let mail_provider = config["mailProvider"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| mail_provider(&settings).to_string());
    if mail_provider == "cloudflare"
        && (!mail_ready(&mail_cfg(&settings))
            || mail_usable_domains(&mail_cfg(&settings)).is_empty())
    {
        return Err(err(
            409,
            "Cloudflare mail is not ready. Finish email setup first.",
        ));
    }
    if mail_provider == "tempmail_lol" && !tempmail_lol_ready(&settings) {
        return Err(err(
            409,
            "Save your TempMail.lol API key in QwenWork → Email setup before starting signup.",
        ));
    }
    if resolve_exit(
        state,
        &settings,
        &sources,
        pinned,
        config["vpnMode"].as_str().unwrap_or("spread"),
        config["vpnPick"].as_str().unwrap_or(""),
        &active_exit_keys(),
        true,
    )
    .is_none()
    {
        return Err(err(
            409,
            "None of the chosen PolyGate exits are ready right now.",
        ));
    }
    state.update_settings(|settings| {
        qw::ensure_qwenwork(settings)["autogen"] = config.clone();
        Ok(())
    })?;
    {
        let mut ag = autogen().lock().unwrap();
        ag.status = "running".into();
        ag.reason = String::new();
        ag.run_id = new_uuid()[..8].to_string();
        ag.config = config.clone();
        ag.attempts = 0;
        ag.completed_attempts = 0;
        ag.succeeded = 0;
        ag.failed = 0;
        ag.consecutive_failures = 0;
        ag.active_ids.clear();
        let concurrency = config["concurrency"].as_i64().unwrap_or(2) as usize;
        ag.ready_at = vec![0; concurrency];
        ag.events.clear();
        ag.started_at = now_ms();
        ag.finished_at = 0;
        ag.event("info", "Autogen started.");
    }
    let state2 = state.clone();
    let provider2 = provider.clone();
    tokio::spawn(async move {
        autogen_tick_loop(state2, provider2).await;
    });
    Ok(autogen_snapshot(state))
}

fn autogen_on_done(state: &AppState, job: &Value) {
    let mut ag = autogen().lock().unwrap();
    let id = s(job, "id");
    if !ag.active_ids.remove(&id) {
        return;
    }
    ag.completed_attempts += 1;
    let outcome = s(job, "state");
    let cooldown = ag.config["cooldownSeconds"].as_i64().unwrap_or(15) * 1000;
    let ready = if outcome == "cancelled" {
        0
    } else {
        now_ms() + cooldown
    };
    // Free the earliest slot.
    if let Some(slot) = ag.ready_at.iter_mut().min() {
        *slot = ready;
    }
    match outcome.as_str() {
        "complete" => {
            ag.succeeded += 1;
            ag.consecutive_failures = 0;
            ag.event(
                "info",
                &format!("Attempt succeeded · {}", s(job, "message")),
            );
        }
        "failed" => {
            ag.failed += 1;
            ag.consecutive_failures += 1;
            ag.event("warn", &format!("Attempt failed · {}", s(job, "message")));
        }
        _ => {
            ag.event("info", "Attempt cancelled.");
        }
    }
    let failure_limit = ag.config["failureLimit"].as_i64().unwrap_or(5);
    if ag.status == "running" && ag.consecutive_failures >= failure_limit {
        let ids: Vec<String> = ag.active_ids.iter().cloned().collect();
        ag.finish(state, "failed", "failure_limit");
        drop(ag);
        for id in ids {
            cancel_signup(state, Some(&id));
        }
        return;
    }
    if ag.status == "stopping" && ag.active_ids.is_empty() {
        ag.status = "stopped".into();
        ag.reason = "user_stop".into();
        ag.finished_at = now_ms();
    }
}

async fn autogen_tick_loop(state: AppState, provider: Value) {
    loop {
        tokio::time::sleep(Duration::from_millis(25)).await;
        // Decide under lock; launch outside.
        let launch: Option<SignupOptions> = {
            let mut ag = autogen().lock().unwrap();
            if ag.status == "paused" {
                continue;
            }
            if ag.status != "running" {
                if ag.active_ids.is_empty() {
                    return;
                }
                continue;
            }
            let config = ag.config.clone();
            let target = config["target"].as_i64().unwrap_or(5);
            let attempt_limit = config["attemptLimit"].as_i64().unwrap_or(20);
            if config["mode"] == "goal" && ag.succeeded >= target {
                ag.finish(&state, "completed", "goal_reached");
                return;
            }
            if ag.attempts >= attempt_limit && ag.active_ids.is_empty() {
                ag.finish(&state, "completed", "attempts_exhausted");
                return;
            }
            let concurrency = config["concurrency"].as_i64().unwrap_or(2);
            let slot_ready = ag.ready_at.iter().any(|t| *t <= now_ms());
            let goal_capacity =
                config["mode"] != "goal" || ag.succeeded + (ag.active_ids.len() as i64) < target;
            if (ag.active_ids.len() as i64) < concurrency
                && ag.attempts < attempt_limit
                && slot_ready
                && goal_capacity
            {
                ag.attempts += 1;
                if let Some(slot) = ag.ready_at.iter_mut().min() {
                    *slot = i64::MAX; // occupied until on_done
                }
                let state3 = state.clone();
                Some(SignupOptions {
                    sources: Some(
                        config["sources"]
                            .as_array()
                            .map(|list| {
                                list.iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    ),
                    vpn_mode: config["vpnMode"].as_str().unwrap_or("spread").into(),
                    vpn_pick: config["vpnPick"].as_str().unwrap_or("").into(),
                    proxy: config["pinnedProxy"].as_str().unwrap_or("").into(),
                    mail_provider: config["mailProvider"].as_str().map(str::to_string),
                    domain: config["domain"].as_str().unwrap_or("").into(),
                    auto_credentials: true,
                    timeout_minutes: config["timeoutMinutes"].as_i64(),
                    headless: false,
                    kind: "autogen".into(),
                    allow_concurrent: true,
                    on_done: Some(Arc::new(move |job: Value| {
                        autogen_on_done(&state3, &job);
                    })),
                    ..Default::default()
                })
            } else {
                None
            }
        };
        if let Some(opts) = launch {
            match start_signup(&state, &provider, opts).await {
                Ok(started) => {
                    let id = s(&started["job"], "id");
                    autogen().lock().unwrap().active_ids.insert(id);
                }
                Err(e) => {
                    // Launch failure counts as a failed attempt.
                    let job = json!({
                        "id": format!("launch-{}", new_uuid()),
                        "state": "failed",
                        "message": e.message,
                    });
                    let mut ag = autogen().lock().unwrap();
                    ag.active_ids.insert(s(&job, "id"));
                    drop(ag);
                    autogen_on_done(&state, &job);
                }
            }
        }
    }
}

pub fn autogen_pause() -> Value {
    let mut ag = autogen().lock().unwrap();
    if ag.status == "running" {
        ag.status = "paused".into();
        ag.event("info", "Autogen paused.");
    }
    ag.snapshot()
}
pub fn autogen_resume(state: &AppState) -> Value {
    let mut ag = autogen().lock().unwrap();
    if ag.status == "paused" {
        ag.status = "running".into();
        ag.consecutive_failures = 0;
        ag.event("info", "Autogen resumed.");
        let _ = state;
    }
    ag.snapshot()
}
pub fn autogen_stop(state: &AppState) -> Value {
    autogen().lock().unwrap().stop_internal(state);
    autogen_snapshot(state)
}

// --- admin route dispatch -----------------------------------------------------

fn qwen_provider_or_404(state: &AppState) -> Result<Value, GatewayError> {
    provider_of(&state.settings_snapshot()).ok_or_else(|| err(404, "QwenWork unavailable."))
}

/// Dispatch for `/admin/browser*` and `/admin/qwenwork/*`.
/// Returns `None` when the path is not ours.
pub async fn handle(
    state: &AppState,
    method: &axum::http::Method,
    path: &str,
    _query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    manager: bool,
) -> Option<GResult> {
    let local = local_direct(state, headers, manager);
    match (method.as_str(), path) {
        ("GET", "/admin/browser") => {
            let mut status = browser_status();
            if !local {
                status["executable"] = json!("");
                status["installDir"] = json!("");
            }
            Some(ok(status))
        }
        ("GET", "/admin/browser/install") => Some(ok(install_status())),
        ("POST", "/admin/browser/install") => {
            if !local {
                return Some(Err(err(
                    403,
                    "Browser install requires desktop or local manager access.",
                )));
            }
            let b = body_json(body).unwrap_or(json!({}));
            // Upstream `force` reinstalls; the pinned-Chromium
            // acquire is idempotent (ready/installing is a no-op),
            // so force is accepted but does not re-download.
            let _force = b["force"].as_bool() == Some(true);
            let _ = captcha_happy_rs::chromium::start_install();
            Some(ok(install_status()))
        }
        ("GET", "/admin/qwenwork/signup") => {
            let mut status = signup_status(state);
            status["autogen"] = autogen_snapshot(state);
            Some(ok(status))
        }
        ("POST", "/admin/qwenwork/signup") => Some(signup_action(state, local, body).await),
        ("GET", "/admin/qwenwork/mail") => Some(ok(mail_status_value(&state.settings_snapshot()))),
        ("POST", "/admin/qwenwork/mail/provider") => Some(mail_provider_action(state, body)),
        ("POST", "/admin/qwenwork/mail/temptf/test") => Some(temptf_test_action(state, body).await),
        ("POST", "/admin/qwenwork/mail/tempmail-lol/test") => {
            Some(tempmail_lol_test_action(state, body).await)
        }
        ("POST", "/admin/qwenwork/mail") => Some(mail_update_action(state, body)),
        // Cloudflare mail operations under the qwenwork scope
        // (admin_zai scoped helpers, withMailScope('qwenwork')).
        ("POST", "/admin/qwenwork/mail/delivery") => {
            let b = match body_json(body) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            Some(
                crate::admin_zai::mail_delivery_check_scoped(
                    state,
                    b.get("domain").and_then(Value::as_str).unwrap_or(""),
                    crate::admin_zai::MailScope::Qwenwork,
                )
                .await
                .and_then(ok),
            )
        }
        ("POST", "/admin/qwenwork/mail/preflight") => {
            if let Err(e) = body_json(body) {
                return Some(Err(e));
            }
            Some(
                crate::admin_zai::mail_preflight_scoped(
                    state,
                    crate::admin_zai::MailScope::Qwenwork,
                )
                .await
                .and_then(ok),
            )
        }
        ("POST", "/admin/qwenwork/mail/deploy") => {
            if let Err(e) = body_json(body) {
                return Some(Err(e));
            }
            Some(
                crate::admin_zai::mail_deploy_scoped(state, crate::admin_zai::MailScope::Qwenwork)
                    .await
                    .and_then(ok),
            )
        }
        ("POST", "/admin/qwenwork/mail/route") => {
            let b = match body_json(body) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            Some(
                crate::admin_zai::mail_route_scoped(
                    state,
                    &b,
                    crate::admin_zai::MailScope::Qwenwork,
                )
                .await
                .and_then(ok),
            )
        }
        ("POST", "/admin/qwenwork/mail/test") => {
            let b = match body_json(body) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            Some(ok(mail_test_inbox(
                state,
                b.get("inboxUrl").and_then(Value::as_str),
                b.get("inboxSecret").and_then(Value::as_str),
            )
            .await))
        }
        ("POST", "/admin/qwenwork/mail/blocked/clear") => {
            Some(mail_block(state, "", false).and_then(ok))
        }
        ("POST", "/admin/qwenwork/mail/block") => {
            let b = match body_json(body) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            Some(
                mail_block(
                    state,
                    b.get("domain").and_then(Value::as_str).unwrap_or(""),
                    true,
                )
                .and_then(ok),
            )
        }
        ("POST", "/admin/qwenwork/accounts") => Some(accounts_route(state, body).await),
        ("POST", "/admin/qwenwork/inspect") => Some(inspect_route(state).await),
        ("POST", "/admin/qwenwork/capacity") => Some(capacity_route(state, body)),
        _ => None,
    }
}

async fn signup_action(state: &AppState, local: bool, body: &Bytes) -> GResult {
    if !local {
        return Err(err(
            403,
            "Supervised signup browser launch requires desktop or local manager access",
        ));
    }
    let b = body_json(body)?;
    let provider = qwen_provider_or_404(state)?;
    match b["action"].as_str().unwrap_or("") {
        "cancel" => ok(cancel_signup(state, b.get("id").and_then(Value::as_str))),
        "remove" => ok(remove_signup_worker(
            b.get("id").and_then(Value::as_str).unwrap_or(""),
        )?),
        "clear" => ok(clear_finished_signup_workers()),
        "autogen-config" => ok(json!({
            "autogen": autogen_save_config(state, b.get("config").unwrap_or(&json!({})))?,
        })),
        "autogen-start" => ok(json!({
            "autogen": autogen_start(
                state,
                &provider,
                b.get("config").unwrap_or(&json!({})),
            )
            .await?,
        })),
        "autogen-pause" => ok(json!({ "autogen": autogen_pause() })),
        "autogen-resume" => ok(json!({ "autogen": autogen_resume(state) })),
        "autogen-stop" => ok(json!({ "autogen": autogen_stop(state) })),
        "start" => {
            let opts = SignupOptions {
                source: b.get("source").and_then(Value::as_str).map(str::to_string),
                sources: b.get("sources").and_then(Value::as_array).map(|list| {
                    list.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                }),
                vpn_mode: b["vpnMode"].as_str().unwrap_or("").into(),
                vpn_pick: b["vpnPick"].as_str().unwrap_or("").into(),
                proxy: b["proxy"].as_str().unwrap_or("").into(),
                mail_provider: b
                    .get("mailProvider")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                domain: b["domain"].as_str().unwrap_or("").into(),
                name: b["name"].as_str().unwrap_or("").into(),
                email: b["email"].as_str().unwrap_or("").into(),
                password: b["password"].as_str().unwrap_or("").into(),
                auto_credentials: b["autoCredentials"].as_bool() == Some(true),
                timeout_minutes: b.get("timeoutMinutes").and_then(Value::as_i64),
                headless: b["headless"].as_bool() == Some(true),
                ..Default::default()
            };
            let count = b.get("count").and_then(Value::as_i64).unwrap_or(1);
            let concurrency = b.get("concurrency").and_then(Value::as_i64).unwrap_or(1);
            if count > 1 || concurrency > 1 {
                ok(start_signup_batch(state, &provider, opts, count, concurrency).await?)
            } else {
                ok(start_signup(state, &provider, opts).await?)
            }
        }
        _ => Err(err(400, "Invalid QwenWork signup operation.")),
    }
}

fn mail_provider_action(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let updated = update_mail_provider(state, &b)?;
    let settings = state.settings_snapshot();
    let mut value = mail_public(&mail_cfg(&settings));
    for (key, v) in updated.as_object().cloned().unwrap_or_default() {
        value[key] = v;
    }
    ok(value)
}

async fn temptf_test_action(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let patch = b.get("temptf").cloned().unwrap_or(json!({}));
    let mut temptf = temptf_settings(&settings);
    if let (Some(dst), Some(src)) = (temptf.as_object_mut(), patch.as_object()) {
        for (key, v) in src {
            dst.insert(key.clone(), v.clone());
        }
    }
    let temptf = tempmail::normalize_temptf_settings(Some(&temptf));
    let direct = RouteClient::direct();
    let stats = tempmail::temptf_stats(&direct, None).await?;
    let sample = if b["previewEmail"].as_bool() == Some(true) {
        tempmail::temptf_new_email(&direct, None, Some(&temptf)).await?
    } else {
        String::new()
    };
    ok(json!({ "ok": true, "stats": stats, "sampleEmail": sample }))
}

async fn tempmail_lol_test_action(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let existing = tempmail_lol_settings(&settings);
    let incoming = b.get("tempmailLol").cloned().unwrap_or(json!({}));
    let normalized = tempmail::normalize_tempmail_lol_settings(Some(&incoming), Some(&existing));
    let direct = RouteClient::direct();
    let usage =
        tempmail::tempmail_lol_usage(&direct, normalized["apiKey"].as_str().unwrap_or("")).await?;
    let mut sample = String::new();
    if b["previewEmail"].as_bool() == Some(true) || usage["scopedOnly"].as_bool() == Some(true) {
        let created =
            tempmail::tempmail_lol_create_inbox(&direct, None, &normalized, Some("pg-test"))
                .await?;
        sample = s(&created, "address");
        let api_key = normalized["apiKey"].as_str().unwrap_or("").to_string();
        tempmail::tempmail_lol_delete_inbox(&direct, None, &s(&created, "token"), &api_key).await;
    }
    ok(json!({ "ok": true, "usage": usage, "sampleEmail": sample }))
}

fn mail_update_action(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    ok(mail_update(state, &b)?)
}

async fn accounts_route(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let provider = qwen_provider_or_404(state)?;
    accounts_action(state, &provider, &b).await.and_then(ok)
}

async fn inspect_route(state: &AppState) -> GResult {
    let provider = qwen_provider_or_404(state)?;
    let settings = state.settings_snapshot();
    let client = provider_client(state, &settings, &provider)?;
    let inspected = qw::inspect(&client, &shared(state)).await.map_err(gw_err)?;
    let _ = persist(state);
    ok(inspected)
}

fn capacity_route(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let _provider = qwen_provider_or_404(state)?;
    let id = b.get("id").and_then(Value::as_str).unwrap_or("");
    ok(qw::capacity(&state.settings_snapshot(), id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::sync::atomic::AtomicI64;

    static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_state(tag: &str) -> AppState {
        let dir = std::env::temp_dir().join(format!(
            "polygate-qwenwork-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let config = Config::from_lookup(|key| match key {
            "POLYGATE_STATE" => Some(dir.to_string_lossy().into_owned()),
            "POLYGATE_DESKTOP" => Some("1".into()),
            _ => None,
        });
        AppState::new(
            config,
            [7u8; 32],
            "test-token".into(),
            json!({
                "providers": [{
                    "id": "qwenwork", "name": "QwenWork", "kind": "qwenwork",
                    "enabled": true, "baseUrl": qw::QWEN_BASE, "apiKey": "",
                    "models": [], "routeId": "",
                }],
                "routes": [],
                "qwenwork": { "accounts": [], "strategy": "failover" },
            }),
        )
    }

    struct FakePage;
    impl SignupPage for FakePage {
        fn goto<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn evaluate<'a>(
            &'a self,
            _script: &'a str,
            _arg: Option<Value>,
        ) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
    }
    struct FakeContext;
    impl SignupContext for FakeContext {
        fn page(&self) -> Arc<dyn SignupPage> {
            Arc::new(FakePage)
        }
        fn close(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }
    struct FakeDriver;
    impl SignupDriver for FakeDriver {
        fn launch(
            &self,
            _opts: LaunchOptions,
        ) -> BoxFuture<'_, Result<Arc<dyn SignupContext>, String>> {
            Box::pin(async { Ok(Arc::new(FakeContext) as Arc<dyn SignupContext>) })
        }
    }

    /// Tiny mock upstream: site probe, deviceToken poll,
    /// account-context quota. `remaining` and `poll_done` steer it.
    async fn mock_upstream(remaining: Arc<AtomicI64>, poll_done: Arc<AtomicBool>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let remaining = remaining.clone();
                let poll_done = poll_done.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let (content_type, body) = if path.starts_with("/api/v1/deviceToken/poll") {
                        if poll_done.load(Ordering::SeqCst) {
                            (
                                "application/json",
                                json!({
                                    "user_id": "mock-user",
                                    "user_name": "Mock User",
                                    "token": "device-mock-user",
                                    "refresh_token": "refresh-mock-user",
                                    "expires_in": 3600,
                                })
                                .to_string(),
                            )
                        } else {
                            ("application/json", "{}".to_string())
                        }
                    } else if path.starts_with("/api/v1/adapter/user/account-context") {
                        (
                            "application/json",
                            json!({ "data": {
                                "plan": { "name": "Example plan" },
                                "quota": {
                                    "remaining": remaining.load(Ordering::SeqCst),
                                    "total": 200,
                                },
                            }})
                            .to_string(),
                        )
                    } else {
                        (
                            "text/html",
                            format!(
                                "<html><title>QwenWork</title>{}</html>",
                                "qwenwork signup ".repeat(200)
                            ),
                        )
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn set_mock_env(base: &str) {
        std::env::set_var("POLYGATE_QWEN_BASE", base);
        std::env::set_var("POLYGATE_QWEN_SITE", format!("{base}/"));
        std::env::set_var("POLYGATE_QWEN_SIGNUP_POLL_MS", "20");
        std::env::set_var("POLYGATE_QWEN_CHROMIUM_EXE", "/bin/true");
        set_signup_driver(Some(Arc::new(FakeDriver)));
    }

    async fn wait_terminal(id: &str) -> Value {
        for _ in 0..500 {
            let jobs = list_signup_workers();
            if let Some(job) = jobs.iter().find(|j| s(j, "id") == id) {
                if is_terminal(&s(job, "state")) {
                    return job.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("worker {id} never reached a terminal state");
    }

    fn manual_opts() -> SignupOptions {
        SignupOptions {
            sources: Some(vec!["direct".into()]),
            mail_provider: Some("cloudflare".into()),
            name: "Mock User".into(),
            email: "mock@example.com".into(),
            password: "secret-password".into(),
            timeout_minutes: Some(5),
            headless: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn supervised_signup_completes_and_cleans_up() {
        let _guard = TEST_LOCK.lock().await;
        clear_finished_signup_workers();
        let base = mock_upstream(
            Arc::new(AtomicI64::new(120)),
            Arc::new(AtomicBool::new(true)),
        )
        .await;
        set_mock_env(&base);
        let state = test_state("complete");
        let provider = provider_of(&state.settings_snapshot()).unwrap();
        let started = start_signup(&state, &provider, manual_opts())
            .await
            .unwrap();
        let id = s(&started["job"], "id");
        let job = wait_terminal(&id).await;
        assert_eq!(job["state"], "complete", "job: {job}");
        assert!(s(&job, "message").contains("Account added"));
        let settings = state.settings_snapshot();
        let accounts = qw::accounts(&settings);
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["uid"], "mock-user");
        assert_eq!(accounts[0]["credits"], 120.0);
        // Ephemeral route removed, profile cleaned.
        assert!(settings["routes"].as_array().unwrap().is_empty());
        for _ in 0..100 {
            if !state
                .config
                .state_dir
                .join("qwenwork-signup")
                .join(&id)
                .exists()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!state
            .config
            .state_dir
            .join("qwenwork-signup")
            .join(&id)
            .exists());
        // Job output never carries the password.
        assert!(!job.to_string().contains("secret-password"));
    }

    #[tokio::test]
    async fn zero_credit_signup_is_rejected_not_pooled() {
        let _guard = TEST_LOCK.lock().await;
        clear_finished_signup_workers();
        let base =
            mock_upstream(Arc::new(AtomicI64::new(0)), Arc::new(AtomicBool::new(true))).await;
        set_mock_env(&base);
        let state = test_state("zero");
        let provider = provider_of(&state.settings_snapshot()).unwrap();
        let started = start_signup(&state, &provider, manual_opts())
            .await
            .unwrap();
        let job = wait_terminal(&s(&started["job"], "id")).await;
        assert_eq!(job["state"], "failed");
        assert!(s(&job, "message").contains("0 credits"));
        assert!(qw::accounts(&state.settings_snapshot()).is_empty());
    }

    #[tokio::test]
    async fn cancel_and_bad_input() {
        let _guard = TEST_LOCK.lock().await;
        clear_finished_signup_workers();
        let base = mock_upstream(
            Arc::new(AtomicI64::new(50)),
            Arc::new(AtomicBool::new(false)),
        )
        .await;
        set_mock_env(&base);
        let state = test_state("cancel");
        let provider = provider_of(&state.settings_snapshot()).unwrap();
        // Unknown source / bad pin / no exit.
        let mut opts = manual_opts();
        opts.sources = Some(vec!["nope".into()]);
        assert_eq!(
            start_signup(&state, &provider, opts)
                .await
                .unwrap_err()
                .status,
            400
        );
        let mut opts = manual_opts();
        opts.sources = Some(vec!["pin".into()]);
        opts.proxy = "not-a-proxy".into();
        assert_eq!(
            start_signup(&state, &provider, opts)
                .await
                .unwrap_err()
                .status,
            400
        );
        let mut opts = manual_opts();
        opts.sources = Some(vec!["pool".into()]);
        assert_eq!(
            start_signup(&state, &provider, opts)
                .await
                .unwrap_err()
                .status,
            409
        );
        // Cancel a waiting worker.
        let started = start_signup(&state, &provider, manual_opts())
            .await
            .unwrap();
        let id = s(&started["job"], "id");
        // Second concurrent start is refused.
        assert_eq!(
            start_signup(&state, &provider, manual_opts())
                .await
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(cancel_signup(&state, Some(&id))["ok"], true);
        let job = wait_terminal(&id).await;
        assert_eq!(job["state"], "cancelled");
        assert_eq!(remove_signup_worker(&id).unwrap()["removed"], 1);
    }

    #[tokio::test]
    async fn batch_signup_and_clear() {
        let _guard = TEST_LOCK.lock().await;
        clear_finished_signup_workers();
        let base = mock_upstream(
            Arc::new(AtomicI64::new(80)),
            Arc::new(AtomicBool::new(true)),
        )
        .await;
        set_mock_env(&base);
        let state = test_state("batch");
        let provider = provider_of(&state.settings_snapshot()).unwrap();
        let started = start_signup_batch(&state, &provider, manual_opts(), 2, 2)
            .await
            .unwrap();
        let first = s(&started["job"], "id");
        assert_eq!(wait_terminal(&first).await["state"], "complete");
        // Second worker launches staggered; wait for two completes.
        for _ in 0..500 {
            let done = list_signup_workers()
                .iter()
                .filter(|j| j["state"] == "complete")
                .count();
            if done >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            list_signup_workers()
                .iter()
                .filter(|j| j["state"] == "complete")
                .count(),
            2
        );
        assert!(clear_finished_signup_workers()["removed"].as_u64().unwrap() >= 2);
    }

    #[test]
    fn autogen_validation() {
        let base = default_autogen_config();
        assert!(validate_autogen_config(&json!({ "bogus": 1 }), &base).is_err());
        assert!(validate_autogen_config(&json!({ "target": 0 }), &base).is_err());
        assert!(validate_autogen_config(&json!({ "concurrency": 6 }), &base).is_err());
        assert!(
            validate_autogen_config(&json!({ "sources": ["direct", "direct"] }), &base).is_err()
        );
        assert!(validate_autogen_config(
            &json!({ "mode": "goal", "target": 10, "attemptLimit": 5 }),
            &base
        )
        .is_err());
        let ok = validate_autogen_config(
            &json!({ "mode": "attempts", "attemptLimit": 3, "sources": ["direct"] }),
            &base,
        )
        .unwrap();
        assert_eq!(ok["mode"], "attempts");
    }

    #[tokio::test]
    async fn mail_settings_mask_and_block() {
        let _guard = TEST_LOCK.lock().await;
        let state = test_state("mail");
        let updated = mail_update(
            &state,
            &json!({
                "domains": [{ "domain": "Example.COM" }],
                "activeDomain": "example.com",
                "cfApiToken": "cf-secret-token",
                "inboxSecret": "inbox-secret",
                "inboxUrl": "https://inbox.example.com/",
            }),
        )
        .unwrap();
        assert_eq!(updated["cfApiToken"], MASK);
        assert_eq!(updated["cfApiTokenSet"], true);
        assert_eq!(updated["inboxSecret"], MASK);
        assert!(!updated.to_string().contains("cf-secret-token"));
        // Masked resubmit keeps the secret.
        let again = mail_update(&state, &json!({ "cfApiToken": MASK })).unwrap();
        assert_eq!(again["cfApiTokenSet"], true);
        let cfg = mail_cfg(&state.settings_snapshot());
        assert_eq!(cfg["cfApiToken"], "cf-secret-token");
        // Block / clear.
        let blocked = mail_block(&state, "example.com", true).unwrap();
        assert!(blocked.to_string().contains("example.com"));
        let cleared = mail_block(&state, "", false).unwrap();
        assert_eq!(
            cleared["blockedDomains"].as_array().map(|l| l.len()),
            Some(0)
        );
        // Provider switch keeps masked tempmail key.
        update_mail_provider(
            &state,
            &json!({ "tempmailLol": { "apiKey": "lol-secret" } }),
        )
        .unwrap();
        let switched = update_mail_provider(
            &state,
            &json!({ "mailProvider": "tempmail_lol", "tempmailLol": { "apiKey": MASK } }),
        )
        .unwrap();
        assert_eq!(switched["mailProvider"], "tempmail_lol");
        assert!(!switched.to_string().contains("lol-secret"));
        assert_eq!(
            tempmail_lol_settings(&state.settings_snapshot())["apiKey"],
            "lol-secret"
        );
    }

    #[tokio::test]
    async fn accounts_import_export_list() {
        let _guard = TEST_LOCK.lock().await;
        let state = test_state("accounts");
        let provider = provider_of(&state.settings_snapshot()).unwrap();
        let imported = accounts_action(
            &state,
            &provider,
            &json!({
                "action": "import",
                "text": json!({ "accounts": [{
                    "uid": "u1", "name": "User One", "token": "tok-u1",
                    "refresh": "ref-u1", "expires": 9999999999999i64,
                    "credits": 42, "total": 200,
                }]}).to_string(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(imported["imported"], 1);
        let listed = accounts_action(&state, &provider, &json!({ "action": "list" }))
            .await
            .unwrap();
        assert!(!listed.to_string().contains("tok-u1"));
        assert_eq!(listed["accounts"][0]["uid"], "u1");
        let exported = accounts_action(&state, &provider, &json!({ "action": "exportAll" }))
            .await
            .unwrap();
        assert_eq!(exported["format"], "polygate-qwenwork-accounts");
        assert!(exported.to_string().contains("tok-u1"));
        // Pause / resume / remove.
        accounts_action(
            &state,
            &provider,
            &json!({ "action": "pause", "uid": "u1" }),
        )
        .await
        .unwrap();
        assert_eq!(qw::accounts(&state.settings_snapshot())[0]["paused"], true);
        accounts_action(
            &state,
            &provider,
            &json!({ "action": "remove", "uid": "u1" }),
        )
        .await
        .unwrap();
        assert!(qw::accounts(&state.settings_snapshot()).is_empty());
        // Unknown action.
        assert_eq!(
            accounts_action(&state, &provider, &json!({ "action": "nope" }))
                .await
                .unwrap_err()
                .status,
            400
        );
    }

    #[test]
    fn generator_helpers() {
        let password = generate_password(16);
        assert_eq!(password.len(), 16);
        assert!(password.chars().any(|c| c.is_ascii_lowercase()));
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
        assert!(!generate_human_name().is_empty());
        assert!(page_looks_real(
            200,
            "text/html",
            &format!("<html>qwenwork{}</html>", "x".repeat(2000))
        ));
        assert!(!page_looks_real(200, "text/html", "<html>short</html>"));
        assert!(!page_looks_real(403, "text/html", &"qwenwork".repeat(500)));
        assert_eq!(
            trusted_verification_link("https://qwenwork.ai/verify?t=1"),
            "https://qwenwork.ai/verify?t=1"
        );
        assert_eq!(trusted_verification_link("https://evil.example/verify"), "");
        assert_eq!(
            trusted_verification_link("https://user@qwenwork.ai/verify"),
            ""
        );
        assert_eq!(usable_proxy("").unwrap(), "");
        assert_eq!(
            usable_proxy("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            usable_proxy("socks5://127.0.0.1:1080").unwrap(),
            "socks5://127.0.0.1:1080"
        );
    }
}
