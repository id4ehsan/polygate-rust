//! Admin surface (admin.ts). Real routes are implemented against
//! settings/models/activity/upstream; MCP hub, agent and HTTPS admin
//! are dispatched to [`crate::integration`] before this module.
//! Subsystems not ported yet (WARP/Psiphon data planes, agent
//! execution) answer an explicit 501 after the admin gate — never a
//! faked success. Relay deploy/inspect/update/remove are in
//! [`crate::relays`]; zai captcha-cards are in [`crate::admin_zai`].
//! Unknown admin paths (including unknown `/admin/zai/*`) answer the
//! original's 404 `Admin endpoint not found`.

use crate::gateway::{
    client_ip, iso_now, json_response, model_for, needs_of, now_ms, probe_model, probe_summary,
    query_param, read_json, route_for_provider, text_response, to_chat, AppState, GResult,
    GatewayError,
};
use crate::providers::{detect_ids, model_from_catalog, unsupported_kind, CatalogRequest};
use crate::settings::{
    initial_settings, new_uuid, public_settings, random_hex, redact_error, MASK,
};
use crate::vault::{create_backup, open_backup_validated, restore_merge};
use axum::body::Bytes;
use axum::http::{HeaderMap, Method};
use serde_json::{json, Map, Value};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}
fn ok() -> GResult {
    Ok(json_response(200, json!({ "ok": true })))
}
fn body_json(body: &Bytes) -> Result<Value, GatewayError> {
    read_json(body, 8 * 1024 * 1024)
}
fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn bounded(v: &Value, lo: i64, hi: i64) -> Result<i64, GatewayError> {
    let n = match v {
        Value::Number(n) => n.as_f64(),
        Value::String(text) if !text.trim().is_empty() => text.trim().parse::<f64>().ok(),
        _ => None,
    };
    match n {
        Some(n) if n.is_finite() && n >= lo as f64 && n <= hi as f64 => Ok(n.floor() as i64),
        _ => Err(err(400, format!("Expected a number between {lo} and {hi}"))),
    }
}
fn url(v: &Value, schemes: &[&str]) -> Result<String, GatewayError> {
    let raw = match v {
        Value::String(text) => text.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    };
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(err(400, "Enter a complete URL including its protocol"));
    };
    let scheme_colon = format!("{}:", scheme.to_ascii_lowercase());
    if !schemes.contains(&scheme_colon.as_str()) {
        return Err(err(400, "Unsupported URL protocol"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.chars().any(|c| c.is_whitespace()) {
        return Err(err(400, "Enter a complete URL including its protocol"));
    }
    // WHATWG URL normalisation approximated: lower-case scheme+host,
    // strip one trailing slash (admin.ts url()).
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let normalized = format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase(),
        tail
    );
    Ok(normalized
        .strip_suffix('/')
        .map(str::to_string)
        .unwrap_or(normalized))
}
fn same_server(a: &str, b: &str) -> bool {
    let origin = |raw: &str| -> Option<String> {
        let (scheme, rest) = raw.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        Some(format!(
            "{}://{}",
            scheme.to_ascii_lowercase(),
            authority.to_ascii_lowercase()
        ))
    };
    match (origin(a), origin(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// Routes answered 501 after gates, grouped by subsystem. Kept as data
/// so the README table and tests share one source of truth. Empty:
/// zai captcha-cards are ported (admin_zai.rs) and unknown
/// `/admin/zai/*` subroutes fall through to the original's 404, as
/// unknown deepai subroutes already did.
pub const UNSUPPORTED_ADMIN_PREFIXES: &[(&str, &str)] = &[];

pub async fn admin(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    manager: bool,
) -> GResult {
    // Implemented routes first (exact method+path, as in admin.ts).
    match (method.as_str(), path) {
        ("GET", "/admin/state") => return admin_state(state),
        ("GET", "/admin/metrics") => {
            let range = query_param(query, "range").unwrap_or_default();
            let hours = match range.as_str() {
                "1h" | "1" => 1,
                "6h" | "6" => 6,
                _ => 24,
            };
            let settings = state.settings_snapshot();
            let activity = state.activity.lock().unwrap();
            let now = now_ms();
            let mut value = crate::metrics::metrics(
                &activity,
                &settings,
                now,
                hours,
                state.started.elapsed().as_secs() as i64,
            )
            .map_err(|e| err(500, e.to_string()))?;
            if query_param(query, "view").as_deref() == Some("overview") {
                value["performance"] = crate::metrics::performance_history(&activity, now)
                    .map_err(|e| err(500, e.to_string()))?;
                value["providerHistory"] = crate::metrics::provider_history(&activity, now)
                    .map_err(|e| err(500, e.to_string()))?;
            }
            return Ok(json_response(200, value));
        }
        ("GET", "/admin/usage") => {
            let days = query_param(query, "days")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            let settings = state.settings_snapshot();
            let activity = state.activity.lock().unwrap();
            let value = crate::metrics::usage(&activity, &settings, now_ms(), days)
                .map_err(|e| err(500, e.to_string()))?;
            return Ok(json_response(200, value));
        }
        ("GET", "/admin/relays/report") => {
            let days = if query_param(query, "days").as_deref() == Some("30") {
                30
            } else {
                7
            };
            let settings = state.settings_snapshot();
            let activity = state.activity.lock().unwrap();
            let value = crate::metrics::relay_report(&activity, &settings, now_ms(), days)
                .map_err(|e| err(500, e.to_string()))?;
            return Ok(json_response(200, value));
        }
        ("POST", "/admin/backup/export") => {
            let b = body_json(body)?;
            state.require_password(manager, headers, b.get("password"))?;
            let settings = state.settings_snapshot();
            let passphrase = b
                .get("passphrase")
                .map(|v| match v {
                    Value::String(text) => text.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            let created = iso_now(now_ms());
            let content = create_backup(&settings, &passphrase, &created, crate::config::VERSION)
                .map_err(|e| err(400, e.to_string()))?;
            let count = |field: &str| {
                settings
                    .get(field)
                    .and_then(Value::as_array)
                    .map(|a| {
                        if field == "routes" {
                            a.iter()
                                .filter(|r| !crate::settings::is_ephemeral(r))
                                .count()
                        } else {
                            a.len()
                        }
                    })
                    .unwrap_or(0)
            };
            state.log_event("info", "backup", "Settings backup exported");
            return Ok(json_response(
                200,
                json!({
                    "filename": format!("polygate-backup-{}.pgbackup", &created[..10]),
                    "content": content,
                    "providers": count("providers"),
                    "routes": count("routes"),
                    "keys": count("keys"),
                }),
            ));
        }
        ("POST", "/admin/backup/restore") => {
            let b = read_json(body, 16 * 1024 * 1024)?;
            state.require_password(manager, headers, b.get("password"))?;
            let raw = b
                .get("content")
                .map(|v| match v {
                    Value::String(text) => text.clone(),
                    Value::Null => "null".into(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            let passphrase = b
                .get("passphrase")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let next = open_backup_validated(&raw, &passphrase, initial_settings())
                .map_err(|e| err(400, e.to_string()))?;
            let current = state.settings_snapshot();
            let merged = restore_merge(&current, next, state.can_manage_local(manager));
            // Keep the previous vault aside, as restoreBackup does.
            let mut kept = String::new();
            if let Some(vault) = &state.vault {
                let vault_path = vault.vault_path();
                if vault_path.exists() {
                    let before = vault
                        .dir
                        .join(format!("settings.vault.before-restore-{}", now_ms()));
                    if std::fs::copy(&vault_path, &before).is_ok() {
                        kept = before
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                    }
                }
            }
            state.replace_settings(merged)?;
            // A backup carries route flags, not running tunnels:
            // stopFreebuffRuntime() + startFreebuffMaintenance()
            // against the restored settings (admin.ts restore).
            crate::admin_freebuff::stop_runtime();
            crate::background::restart_freebuff_maintenance(state);
            let settings = state.settings_snapshot();
            let count = |field: &str| {
                settings
                    .get(field)
                    .and_then(Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0)
            };
            state.log_event("warn", "backup", "Settings restored from a backup");
            return Ok(json_response(
                200,
                json!({
                    "ok": true,
                    "providers": count("providers"),
                    "routes": count("routes"),
                    "keys": count("keys"),
                    "kept": kept,
                }),
            ));
        }
        ("GET", "/admin/events") => {
            return Ok(json_response(200, query_events(state, query)));
        }
        ("GET", "/admin/events/export") => {
            let format = if query_param(query, "format").as_deref() == Some("json") {
                "json"
            } else {
                "txt"
            };
            let events = query_events(state, query);
            let mut items = events
                .get("entries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            items.reverse(); // exportEvents() is oldest first
            let text = if format == "json" {
                items
                    .iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + if items.is_empty() { "" } else { "\n" }
            } else {
                items
                    .iter()
                    .map(|e| {
                        format!(
                            "{} {} {} {}",
                            iso_now(e.get("time").and_then(Value::as_i64).unwrap_or(0)),
                            e.get("level").and_then(Value::as_str).unwrap_or(""),
                            e.get("source").and_then(Value::as_str).unwrap_or(""),
                            e.get("message").and_then(Value::as_str).unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    + if items.is_empty() { "" } else { "\n" }
            };
            let stamp = iso_now(now_ms())[..19].replace([':', 'T'], "-");
            let mut resp = text_response(
                200,
                if format == "json" {
                    "application/x-ndjson; charset=utf-8"
                } else {
                    "text/plain; charset=utf-8"
                },
                text,
            );
            resp.headers_mut().insert(
                "content-disposition",
                axum::http::HeaderValue::from_str(&format!(
                    "attachment; filename=\"polygate-logs-{stamp}.{}\"",
                    if format == "json" { "ndjson" } else { "log" }
                ))
                .unwrap(),
            );
            return Ok(resp);
        }
        ("POST", "/admin/events/clear") => {
            body_json(body)?;
            state.events.lock().unwrap().clear();
            return ok();
        }
        ("GET", "/admin/request") => {
            let id = query_param(query, "id").unwrap_or_default();
            let activity = state.activity.lock().unwrap();
            let row = activity
                .request_detail(&id)
                .map_err(|e| err(500, e.to_string()))?;
            return match row {
                Some(row) => Ok(json_response(200, row)),
                None => Err(err(404, "Request not found")),
            };
        }
        ("GET", "/admin/diagnostics") => {
            let failures = query_param(query, "failures")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(20)
                .clamp(1, 100);
            let baseline = query_param(query, "baseline")
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(5)
                .clamp(1, 20);
            let activity = state.activity.lock().unwrap();
            return Ok(json_response(
                200,
                json!({
                    "failures": activity.recent_failure_details(failures)
                        .map_err(|e| err(500, e.to_string()))?,
                    "baseline": activity.recent_baseline_details(baseline)
                        .map_err(|e| err(500, e.to_string()))?,
                }),
            ));
        }
        ("POST", "/admin/settings") => return admin_settings(state, body),
        ("POST", "/admin/checklist/ack") => {
            let b = body_json(body)?;
            if b.get("clear").and_then(Value::as_bool) == Some(true) {
                state.update_settings(|settings| {
                    if let Some(obj) = settings.as_object_mut() {
                        obj.remove("checklistAck");
                    }
                    Ok(())
                })?;
                return ok();
            }
            let readiness = state.readiness();
            let id = b.get("id").and_then(Value::as_str).unwrap_or("");
            let item = readiness
                .get("checklist")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .find(|i| i.get("id").and_then(Value::as_str) == Some(id))
                        .cloned()
                })
                .ok_or_else(|| err(404, "That alert is no longer on the checklist."))?;
            if item.get("severity").and_then(Value::as_str) != Some("warning") {
                return Err(err(
                    400,
                    "This one stops requests, so it stays on the list until it is fixed.",
                ));
            }
            state.update_settings(|settings| {
                let mut ack = settings
                    .get("checklistAck")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                ack.remove(id);
                ack.insert(
                    id.to_string(),
                    item.get("detail").cloned().unwrap_or(Value::Null),
                );
                // Newest 200 kept.
                while ack.len() > 200 {
                    if let Some(first) = ack.keys().next().cloned() {
                        ack.remove(&first);
                    }
                }
                settings["checklistAck"] = Value::Object(ack);
                Ok(())
            })?;
            return ok();
        }
        ("POST", "/admin/chains/save") => return chains_save(state, body),
        ("POST", "/admin/chains/delete") => {
            let b = body_json(body)?;
            let id = b.get("id").cloned().unwrap_or(Value::Null);
            state.update_settings(|settings| {
                let chains = settings
                    .get("chains")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if !chains.iter().any(|c| c.get("id") == Some(&id)) {
                    return Err(err(404, "Chain not found"));
                }
                settings["chains"] = Value::Array(
                    chains
                        .into_iter()
                        .filter(|c| c.get("id") != Some(&id))
                        .collect(),
                );
                Ok(())
            })?;
            return ok();
        }
        ("POST", "/admin/route-preview") => return route_preview(state, body),
        ("POST", "/admin/discover") => {
            let b = body_json(body)?;
            let provider_id = b
                .get("providerId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let count = discover(state, provider_id.as_deref()).await?;
            return Ok(json_response(200, json!({ "ok": true, "count": count })));
        }
        ("POST", "/admin/probe") => {
            let b = body_json(body)?;
            let id = b.get("id").and_then(Value::as_str).unwrap_or("");
            let (model, status) = probe_model(state, id).await?;
            let summary = probe_summary(&model, status);
            let mut out = model.as_object().cloned().unwrap_or_default();
            out.insert("summary".into(), json!(summary));
            return Ok(json_response(200, Value::Object(out)));
        }
        ("POST", "/admin/model") => {
            let b = body_json(body)?;
            let id = b.get("id").and_then(Value::as_str).unwrap_or("");
            let mut model = state
                .models_snapshot()
                .into_iter()
                .find(|m| m.get("id").and_then(Value::as_str) == Some(id))
                .ok_or_else(|| err(404, "Model not found"))?;
            if let Some(priority) = b.get("priority") {
                model["priority"] = json!(bounded(priority, 0, 1000)?);
            }
            if let Some(score) = b.get("score") {
                model["score"] = json!(bounded(score, 0, 100)?);
            }
            state.save_model(&model);
            return ok();
        }
        ("POST", "/admin/providers") => return providers_save(state, body),
        ("POST", "/admin/providers/delete") => {
            let b = body_json(body)?;
            let id = b.get("id").and_then(Value::as_str).unwrap_or("");
            let settings = state.settings_snapshot();
            let builtin_pool = settings
                .get("providers")
                .and_then(Value::as_array)
                .map(|providers| {
                    providers.iter().any(|p| {
                        s(p, "id") == id
                            && ["workbuddy", "qwenwork"].contains(&s(p, "kind").as_str())
                    })
                })
                .unwrap_or(false);
            if ["opencode", "kilo", "zai", "deepai", "nexamodel", "freebuff"].contains(&id)
                || builtin_pool
            {
                return Err(err(
                    400,
                    "Disable the built-in provider instead of deleting it",
                ));
            }
            state.update_settings(|settings| {
                if let Some(providers) = settings.get_mut("providers").and_then(Value::as_array_mut)
                {
                    providers.retain(|p| p.get("id").and_then(Value::as_str) != Some(id));
                }
                Ok(())
            })?;
            state.remove_provider_models(id);
            return ok();
        }
        ("POST", "/admin/routes") => return routes_save(state, body),
        ("POST", "/admin/routes/toggle") => return routes_toggle(state, body).await,
        ("POST", "/admin/routes/resume") => {
            let b = body_json(body)?;
            let id = b
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            state.update_settings(|settings| {
                let route = settings
                    .get_mut("routes")
                    .and_then(Value::as_array_mut)
                    .and_then(|routes| {
                        routes
                            .iter_mut()
                            .find(|r| r.get("id").and_then(Value::as_str) == Some(&id))
                    })
                    .ok_or_else(|| err(404, "Route not found"))?;
                route["cooldownUntil"] = json!(0);
                route["failures"] = json!(0);
                route["opened"] = json!(0);
                Ok(())
            })?;
            return ok();
        }
        ("POST", "/admin/routes/delete") => return routes_delete(state, body),
        ("POST", "/admin/relays/inspect") => return relays_inspect(state, body).await,
        ("POST", "/admin/relays/deploy") => return relays_deploy(state, body).await,
        ("POST", "/admin/relays/update") => return relays_update(state, body).await,
        ("POST", "/admin/relays/remove") => return relays_remove(state, body).await,
        ("POST", "/admin/relays/token/forget") => {
            let b = body_json(body)?;
            state.update_settings(|settings| {
                if let Some(platform) = b.get("platform").and_then(Value::as_str) {
                    if !["vercel", "netlify", "cloudflare", "deno"].contains(&platform) {
                        return Err(err(
                            400,
                            "Choose Vercel, Netlify, Cloudflare or Deno Deploy",
                        ));
                    }
                    if let Some(tokens) = settings
                        .get_mut("deployTokens")
                        .and_then(Value::as_object_mut)
                    {
                        tokens.remove(platform);
                    }
                    if ["cloudflare", "deno"].contains(&platform) {
                        if let Some(accounts) = settings
                            .get_mut("deployAccounts")
                            .and_then(Value::as_object_mut)
                        {
                            accounts.remove(platform);
                        }
                    }
                } else if let Some(obj) = settings.as_object_mut() {
                    obj.remove("deployTokens");
                    obj.remove("deployAccounts");
                }
                for field in ["deployTokens", "deployAccounts"] {
                    let empty = settings
                        .get(field)
                        .and_then(Value::as_object)
                        .map(|o| o.is_empty())
                        .unwrap_or(false);
                    if empty {
                        if let Some(obj) = settings.as_object_mut() {
                            obj.remove(field);
                        }
                    }
                }
                Ok(())
            })?;
            return ok();
        }
        ("POST", "/admin/keys") => {
            let b = body_json(body)?;
            let key = create_key(state, &b)?;
            return Ok(json_response(200, json!({ "ok": true, "key": key })));
        }
        ("POST", "/admin/keys/update") => {
            let b = body_json(body)?;
            let id = b
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let key = update_key(state, &id, &b)?;
            return Ok(json_response(200, json!({ "ok": true, "key": key })));
        }
        ("POST", "/admin/keys/delete") => {
            let b = body_json(body)?;
            let id = b.get("id").cloned().unwrap_or(Value::Null);
            state.update_settings(|settings| {
                let keys = settings
                    .get("keys")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if !keys.iter().any(|k| k.get("id") == Some(&id)) {
                    return Err(err(404, "Key not found"));
                }
                if keys.len() <= 1 {
                    return Err(err(409, "Keep at least one API key"));
                }
                settings["keys"] = Value::Array(
                    keys.into_iter()
                        .filter(|k| k.get("id") != Some(&id))
                        .collect(),
                );
                // MCP key lists: emptied lists switch the feature off
                // rather than opening it to every key.
                if let Some(mcp) = settings.get_mut("mcp").and_then(Value::as_object_mut) {
                    let gone = |list: Option<&Value>| -> (Option<Value>, bool) {
                        let items = list.and_then(Value::as_array).cloned().unwrap_or_default();
                        let next: Vec<Value> =
                            items.iter().filter(|x| *x != &id).cloned().collect();
                        (
                            if next.is_empty() {
                                None
                            } else {
                                Some(Value::Array(next))
                            },
                            !items.is_empty() && items.iter().all(|x| x == &id),
                        )
                    };
                    let (next, emptied) = gone(mcp.get("builtinKeys"));
                    match next {
                        Some(v) => {
                            mcp.insert("builtinKeys".into(), v);
                        }
                        None => {
                            mcp.remove("builtinKeys");
                        }
                    }
                    if emptied {
                        mcp.insert("builtin".into(), json!(false));
                    }
                    if let Some(servers) = mcp.get_mut("servers").and_then(Value::as_array_mut) {
                        for server in servers.iter_mut() {
                            let (next, emptied) = gone(server.get("keys"));
                            if let Some(obj) = server.as_object_mut() {
                                match next {
                                    Some(v) => {
                                        obj.insert("keys".into(), v);
                                    }
                                    None => {
                                        obj.remove("keys");
                                    }
                                }
                                if emptied {
                                    obj.insert("enabled".into(), json!(false));
                                }
                            }
                        }
                    }
                }
                Ok(())
            })?;
            return ok();
        }
        ("POST", "/admin/logs/clear") => {
            body_json(body)?;
            state
                .activity
                .lock()
                .unwrap()
                .clear_requests()
                .map_err(|e| err(500, e.to_string()))?;
            return ok();
        }
        ("GET", "/admin/notifications") => {
            let items = state.notifications.lock().unwrap().clone();
            let unread = items
                .iter()
                .filter(|n| n.get("read").and_then(Value::as_bool) != Some(true))
                .count();
            return Ok(json_response(
                200,
                json!({
                    "items": items.into_iter().take(100).collect::<Vec<_>>(),
                    "unread": unread,
                }),
            ));
        }
        ("POST", "/admin/notifications/read") => {
            body_json(body)?;
            for item in state.notifications.lock().unwrap().iter_mut() {
                item["read"] = json!(true);
            }
            state.save_notifications();
            return ok();
        }
        ("POST", "/admin/notifications/dismiss") => {
            let b = body_json(body)?;
            let ids = b
                .get("ids")
                .and_then(Value::as_array)
                .filter(|ids| ids.len() <= 100 && ids.iter().all(Value::is_string));
            let Some(ids) = ids else {
                return Err(err(400, "Choose notifications to dismiss"));
            };
            let dismissed: Vec<String> = ids
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
            state
                .notifications
                .lock()
                .unwrap()
                .retain(|n| !dismissed.contains(&s(n, "id")));
            state.save_notifications();
            return ok();
        }
        ("POST", "/admin/notifications/clear") => {
            body_json(body)?;
            state.notifications.lock().unwrap().clear();
            state.save_notifications();
            return ok();
        }
        ("POST", "/admin/notify/settings") => {
            let b = body_json(body)?;
            state.update_settings(|settings| {
                let current = settings
                    .pointer("/notify/webhookUrl")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let webhook = if b.get("webhookUrl").and_then(Value::as_str) == Some(MASK) {
                    current
                } else {
                    b.get("webhookUrl")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string()
                };
                if !webhook.is_empty() {
                    url(&json!(webhook), &["https:", "http:"])?;
                }
                let min_level = match b.get("minLevel").and_then(Value::as_str) {
                    Some(level @ ("info" | "success" | "warning" | "error")) => level.to_string(),
                    _ => settings
                        .pointer("/notify/minLevel")
                        .and_then(Value::as_str)
                        .unwrap_or("warning")
                        .to_string(),
                };
                let mut notify = Map::new();
                if !webhook.is_empty() {
                    notify.insert("webhookUrl".into(), json!(webhook));
                }
                notify.insert("minLevel".into(), json!(min_level));
                settings["notify"] = Value::Object(notify);
                Ok(())
            })?;
            return ok();
        }
        ("POST", "/admin/pool/settings") => return pool_settings(state, body),
        ("GET", "/admin/proxies/sources") => {
            let settings = state.settings_snapshot();
            let lists = settings.get("proxyLists").cloned().unwrap_or(json!({}));
            return Ok(json_response(
                200,
                json!({
                    "builtin": lists.get("builtin").and_then(Value::as_bool) != Some(false),
                    // PROXY_SOURCES length in proxy-sources.ts; the list
                    // itself belongs to the unported pool engine.
                    "builtinCount": proxy_sources_count(),
                    "sources": lists.get("sources").cloned().unwrap_or(json!([])),
                }),
            ));
        }
        ("POST", "/admin/proxies/sources") => return proxy_sources_save(state, body),
        _ => {}
    }

    // Detect needs the upstream catalog: implemented here (not 501) for
    // openai providers; kept out of the match because it is async.
    if method == Method::POST && path == "/admin/providers/detect" {
        return providers_detect(state, body).await;
    }
    if method == Method::POST && path == "/admin/notify/test" {
        return notify_test(state, body).await;
    }
    // syncIdentity(): free provider route when enabled, else direct.
    if method == Method::POST && path == "/admin/identity/refresh" {
        let settings = state.settings_snapshot();
        let free = settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|list| {
                list.iter()
                    .find(|p| {
                        p.get("kind").and_then(Value::as_str) == Some("free")
                            && p.get("enabled").and_then(Value::as_bool) == Some(true)
                    })
                    .cloned()
            });
        let route = match &free {
            Some(provider) => Some(route_for_provider(state, &settings, provider)?),
            None => None,
        };
        return match state.upstream.refresh_identity(route).await {
            Ok(value) => Ok(json_response(200, value)),
            Err(crate::providers::UpstreamError::Unsupported(message)) => {
                Err(GatewayError::not_ported(&message))
            }
            Err(crate::providers::UpstreamError::Gateway(status, ty, message)) => {
                Err(GatewayError::typed(status, ty, message))
            }
            Err(crate::providers::UpstreamError::Transport(message)) => {
                Err(GatewayError::typed(502, "upstream_error", message))
            }
        };
    }

    // Sidecar control + updates (status/settings real, data planes
    // explicit 501) — see crate::sidecars.
    if let Some(result) = crate::sidecars::admin_sidecars(state, method, path, body, manager).await
    {
        return result;
    }

    // QwenWork pool/mail/signup/autogen + browser install
    // (admin_qwenwork.rs: /admin/qwenwork/*, /admin/browser*).
    if let Some(result) =
        crate::admin_qwenwork::handle(state, method, path, query, headers, body, manager).await
    {
        return result;
    }

    // Freebuff pool/login/workspace/device-worker (admin_freebuff.rs:
    // /admin/freebuff/*).
    if let Some(result) =
        crate::admin_freebuff::handle(state, method, path, query, headers, body, manager).await
    {
        return result;
    }

    // WorkBuddy accounts/inspect/capacity (admin_workbuddy.rs).
    if let Some(result) = crate::admin_workbuddy::handle(state, method, path, body).await {
        return result;
    }

    // Non-direct transport engines: pool/proxy/probe/relay/route test
    // (see crate::engines); unsupported data planes fail closed there.
    if let Some(result) = crate::engines::admin_engines(state, method, path, query, body).await {
        return result;
    }

    // Remaining Z.ai surfaces (admin_zai.rs: device login, captcha,
    // claims, mail, generator/autogen, doctor, client-sync, proxies)
    // before admin_providers, whose login status/cancel were idle
    // stubs superseded by the real runtime state there.
    if let Some(result) =
        crate::admin_zai::handle(state, method, path, query, headers, body, manager).await
    {
        return result;
    }

    // Remaining DeepAI surfaces (admin_deepai.rs: OAuth login,
    // import-app/app-status, routing/*) before admin_providers,
    // whose login status/cancel were idle stubs superseded by the
    // real runtime state there.
    if let Some(result) =
        crate::admin_deepai::handle(state, method, path, query, headers, body, manager).await
    {
        return result;
    }

    // Z.ai / DeepAI account+pool admin (admin_providers.rs);
    // unimplemented subroutes fall through to the 404 below, as in
    // the original (unknown /admin/zai/* included).
    if let Some(result) =
        crate::admin_providers::handle(state, method, path, query, headers, body, manager).await
    {
        return result;
    }

    for (prefix, what) in UNSUPPORTED_ADMIN_PREFIXES {
        // Segment-boundary match: /admin/zaiXYZ is unknown (404), not zai.
        if path == *prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(GatewayError::not_ported(what));
        }
    }
    let _ = client_ip(state, headers);
    Err(err(404, "Admin endpoint not found"))
}

fn proxy_sources_count() -> usize {
    // Counted from original/backend/proxy-sources.ts at port time; see
    // README. Kept as a constant because the list is pool-engine data.
    crate::admin::PROXY_SOURCES_COUNT
}

pub const PROXY_SOURCES_COUNT: usize = 36;

fn admin_state(state: &AppState) -> GResult {
    let settings = state.settings_snapshot();
    let (logs, stats) = {
        let activity = state.activity.lock().unwrap();
        (
            activity.logs(150).map_err(|e| err(500, e.to_string()))?,
            activity
                .stats(now_ms())
                .map_err(|e| err(500, e.to_string()))?,
        )
    };
    let (active, waiting) = state.queue.counts();
    let unread = state
        .notifications
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n.get("read").and_then(Value::as_bool) != Some(true))
        .count();
    let now = now_ms();
    let pool_accounts = |kind: &str| -> Vec<Value> {
        settings
            .pointer(&format!("/{kind}/accounts"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let qwen_accounts = pool_accounts("qwenwork");
    let workbuddy_accounts = pool_accounts("workbuddy");
    let ready = |a: &Value| {
        a.get("paused").and_then(Value::as_bool) != Some(true)
            && a.get("disabled").and_then(Value::as_bool) != Some(true)
            && a.get("credits").and_then(Value::as_f64) != Some(0.0)
    };
    let q_ready = qwen_accounts
        .iter()
        .filter(|a| {
            ready(a)
                && a.get("exceeded").and_then(Value::as_bool) != Some(true)
                && a.get("cooldown").and_then(Value::as_i64).unwrap_or(0) <= now
        })
        .count();
    let w_ready = workbuddy_accounts.iter().filter(|a| ready(a)).count();
    let inbox_warnings: Vec<&str> = ["zai", "qwenwork"]
        .into_iter()
        .filter(|kind| {
            let mail = settings.pointer(&format!("/{kind}/mail"));
            let warned = mail
                .and_then(|m| m.get("inboxUrl"))
                .and_then(Value::as_str)
                .map(|url| !url.is_empty())
                .unwrap_or(false)
                && mail.and_then(|m| m.get("inboxOk")).and_then(Value::as_bool) != Some(true);
            warned
                && (*kind == "zai"
                    || settings
                        .pointer("/qwenwork/mailProvider")
                        .and_then(Value::as_str)
                        .map(|p| p == "cloudflare")
                        .unwrap_or(true))
        })
        .collect();
    Ok(json_response(
        200,
        json!({
            "settings": public_settings(&settings),
            "surfsharkEnabled": settings.pointer("/surfshark/enabled")
                .and_then(Value::as_bool).unwrap_or(false),
            "inboxWarnings": inbox_warnings,
            "poolCounts": {
                "qwenwork": q_ready, "workbuddy": w_ready,
                "qwenTotal": qwen_accounts.len(),
                "workbuddyTotal": workbuddy_accounts.len(),
            },
            "models": state.ranked_models(),
            "logs": logs,
            "stats": stats,
            "queue": { "active": active, "waiting": waiting },
            // identityState() from the free bridge identity unit
            // (providers_free.rs / identity-rs cutover).
            "identity": crate::providers_free::identity_state(),
            "ready": state.readiness(),
            "notices": unread,
            "server": {
                "platform": std::env::consts::OS,
                "mode": state.config.mode(),
            },
            "version": crate::config::VERSION,
            "runtime": "rust",
            "routeInfo": describe_routes(&settings),
            "backup": backup_chain(&settings),
            "spread": if settings.get("rotate").and_then(Value::as_bool).unwrap_or(false) {
                settings.get("routes").and_then(Value::as_array)
                    .map(|routes| routes.iter()
                        .filter(|r| !crate::settings::is_ephemeral(r)
                            && r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                            && (r.get("kind").and_then(Value::as_str) != Some("direct")
                                || settings.get("spreadDirect").and_then(Value::as_bool) == Some(true)))
                        .filter_map(|r| r.get("id").cloned())
                        .collect::<Vec<_>>())
                    .unwrap_or_default()
            } else {
                Vec::new()
            },
            "checks": crate::engines::engines().lock().unwrap().probe.check_runs(now_ms()),
        }),
    ))
}

/// describeRoutes() simplified to settings-derived facts (no exit-group
/// or pool live state; those subsystems are 501 above).
fn describe_routes(settings: &Value) -> Value {
    let now = now_ms();
    let backup_on = settings.get("exhaustedFailover").and_then(Value::as_bool) != Some(false);
    let current = settings
        .get("routeId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut out = Map::new();
    if let Some(routes) = settings.get("routes").and_then(Value::as_array) {
        for route in routes {
            if crate::settings::is_ephemeral(route) {
                continue;
            }
            let id = s(route, "id");
            let enabled = route
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let kind = s(route, "kind");
            let role = if !enabled {
                "off"
            } else if id == current {
                "active"
            } else if backup_on
                && (id == "proxy-pool"
                    || kind != "direct"
                    || settings.get("allowDirect").and_then(Value::as_bool) == Some(true))
            {
                "backup"
            } else {
                "off"
            };
            let status = route.get("status").and_then(Value::as_str).unwrap_or("");
            let (label, tone) = if !enabled {
                ("Disabled".to_string(), "neutral")
            } else if route
                .get("cooldownUntil")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                > now
            {
                ("Cooling down".to_string(), "cooldown")
            } else if status == "healthy" {
                ("Healthy".to_string(), "healthy")
            } else if status.starts_with("HTTP") {
                (status.to_string(), "cooldown")
            } else if !status.is_empty() {
                (status.to_string(), "error")
            } else {
                ("Not tested".to_string(), "neutral")
            };
            out.insert(
                id,
                json!({ "role": role, "label": label, "tone": tone, "detail": "" }),
            );
        }
    }
    Value::Object(out)
}

fn backup_chain(settings: &Value) -> Value {
    if settings.get("exhaustedFailover").and_then(Value::as_bool) == Some(false) {
        return json!([]);
    }
    let now = now_ms();
    let current = settings
        .get("routeId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut chain: Vec<Value> = Vec::new();
    if let Some(routes) = settings.get("routes").and_then(Value::as_array) {
        for route in routes {
            let id = s(route, "id");
            if crate::settings::is_ephemeral(route) || id == current || s(route, "kind") == "direct"
            {
                continue;
            }
            let enabled = route
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cooling = route
                .get("cooldownUntil")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                > now;
            chain.push(json!({
                "id": id,
                "name": s(route, "name"),
                "usable": enabled && !cooling,
                "why": if !enabled { "disabled" } else if cooling { "cooling down" } else { "ready" },
            }));
        }
        if let Some(direct) = routes
            .iter()
            .find(|r| s(r, "kind") == "direct" && s(r, "id") != current)
        {
            let enabled = direct
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let allowed = settings.get("allowDirect").and_then(Value::as_bool) == Some(true);
            chain.push(json!({
                "id": s(direct, "id"),
                "name": s(direct, "name"),
                "usable": enabled && allowed,
                "why": if !enabled {
                    "disabled"
                } else if allowed {
                    "allowed as last resort"
                } else {
                    "not a backup (see Your own address)"
                },
            }));
        }
    }
    Value::Array(chain)
}

/// `queryEvents()` (logbook.ts): `{entries, more, levels, sources,
/// total}`, newest first, numeric ids. The Logs page reads
/// `r.entries[0]` and calls `.toLocaleString()` on the facet counts
/// unguarded, so every field must be present. Stored events carry a
/// uuid id; the dashboard pages with `before`/`after` numeric ids, so
/// the position in the chronological store is the id it sees.
fn query_events(state: &AppState, query: &str) -> Value {
    let list = |name: &str| -> Vec<String> {
        query_param(query, name)
            .unwrap_or_default()
            .split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .filter(|x| !x.is_empty())
            .collect()
    };
    let levels = list("level");
    let sources = list("source");
    let q = query_param(query, "q")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let num = |name: &str| {
        query_param(query, name)
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|n| *n > 0)
    };
    let (from, to, before, after) = (num("from"), num("to"), num("before"), num("after"));
    let limit = num("limit").unwrap_or(200).clamp(1, 500) as usize;
    let events = state.events.lock().unwrap().clone();
    // Facet counts ignore the level/source filters (but not time/search),
    // so each filter chip shows what choosing it would add.
    let in_scope = |e: &Value| {
        let time = e.get("time").and_then(Value::as_i64).unwrap_or(0);
        from.map(|f| time >= f).unwrap_or(true)
            && to.map(|t| time <= t).unwrap_or(true)
            && (q.is_empty()
                || e.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&q)
                || e.get("detail")
                    .map(|d| d.to_string().to_ascii_lowercase().contains(&q))
                    .unwrap_or(false))
    };
    let mut level_counts = json!({});
    let mut source_counts: Vec<(String, i64)> = Vec::new();
    for e in events.iter().filter(|e| in_scope(e)) {
        let level = e.get("level").and_then(Value::as_str).unwrap_or("");
        let count = level_counts.get(level).and_then(Value::as_i64).unwrap_or(0);
        level_counts[level] = json!(count + 1);
        let source = e.get("source").and_then(Value::as_str).unwrap_or("");
        match source_counts.iter_mut().find(|(name, _)| name == source) {
            Some((_, count)) => *count += 1,
            None => source_counts.push((source.to_string(), 1)),
        }
    }
    source_counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let matched: Vec<Value> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            in_scope(e)
                && (levels.is_empty()
                    || levels.contains(
                        &e.get("level")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    ))
                && (sources.is_empty()
                    || sources.contains(
                        &e.get("source")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    ))
        })
        .map(|(i, e)| {
            json!({
                "id": i + 1,
                "time": e.get("time").and_then(Value::as_i64).unwrap_or(0),
                "level": e.get("level").and_then(Value::as_str).unwrap_or("info"),
                "source": e.get("source").and_then(Value::as_str).unwrap_or("gateway"),
                "message": e.get("message").and_then(Value::as_str).unwrap_or(""),
                "detail": e.get("detail").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    let total = matched.len();
    // "after" takes the oldest rows newer than the last one seen, so a
    // burst larger than one page is read in order over the next polls.
    let (entries, more): (Vec<Value>, bool) = if let Some(after) = after {
        let mut rows: Vec<Value> = matched
            .into_iter()
            .filter(|e| e["id"].as_i64().unwrap_or(0) > after)
            .take(limit)
            .collect();
        rows.reverse();
        (rows, false)
    } else {
        let mut rows: Vec<Value> = matched
            .into_iter()
            .rev()
            .filter(|e| {
                before
                    .map(|b| e["id"].as_i64().unwrap_or(0) < b)
                    .unwrap_or(true)
            })
            .collect();
        let more = rows.len() > limit;
        rows.truncate(limit);
        (rows, more)
    };
    json!({
        "entries": entries,
        "more": more,
        "levels": level_counts,
        "sources": source_counts
            .into_iter()
            .map(|(source, count)| json!({ "source": source, "count": count }))
            .collect::<Vec<_>>(),
        "total": total,
    })
}

fn admin_settings(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let mut next = Map::new();
    for key in [
        "enabled",
        "fallback",
        "rotate",
        "autoProbe",
        "failover",
        "allowDirect",
        "cooldowns",
        "trimTools",
        "exhaustedFailover",
        "relayRecheck",
        "catalogDirect",
        "spreadDirect",
        "agentBackups",
        "agentFreeAllowDrift",
    ] {
        if let Some(v) = b.get(key) {
            if !v.is_boolean() {
                return Err(err(400, "Expected a boolean"));
            }
            next.insert(key.into(), v.clone());
        }
    }
    for (key, lo, hi) in [
        ("maxConcurrent", 0, 64),
        ("maxQueue", 0, 512),
        ("timeoutMs", 1000, 600000),
        ("retries", 0, 2),
        ("refreshMinutes", 5, 1440),
        ("warpProxyPort", 1024, 65535),
        ("queueWaitMs", 0, 120000),
        ("relayRotations", 0, 10),
    ] {
        if let Some(v) = b.get(key) {
            next.insert(key.into(), json!(bounded(v, lo, hi)?));
        }
    }
    if let Some(strategy) = b.get("strategy") {
        if !strategy.is_null() && strategy.as_str() != Some("") {
            if !["single", "round_robin", "random", "fastest"]
                .contains(&strategy.as_str().unwrap_or(""))
            {
                return Err(err(400, "Unknown selection strategy"));
            }
            next.insert("strategy".into(), strategy.clone());
        }
    }
    let settings = state.settings_snapshot();
    if let Some(route_id) = b.get("routeId") {
        let route_id = route_id.as_str().unwrap_or("");
        let enabled = settings
            .get("routes")
            .and_then(Value::as_array)
            .map(|routes| {
                routes.iter().any(|r| {
                    r.get("id").and_then(Value::as_str) == Some(route_id)
                        && !crate::settings::is_ephemeral(r)
                        && r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if !enabled {
            return Err(err(400, "Select an enabled route"));
        }
        next.insert("routeId".into(), json!(route_id));
        let current = settings
            .get("routeId")
            .and_then(Value::as_str)
            .unwrap_or("");
        if (route_id == "proxy-pool" || route_id == "psiphon" || route_id == "surfshark")
            && current != route_id
        {
            next.insert("previousRouteId".into(), json!(current));
        }
    }
    let route_changed = next
        .get("routeId")
        .and_then(Value::as_str)
        .map(|route_id| {
            route_id
                != settings
                    .get("routeId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
        })
        .unwrap_or(false);
    let cooldowns_off = next.get("cooldowns").and_then(Value::as_bool) == Some(false);
    state.update_settings(|settings| {
        for (k, v) in next {
            settings[k] = v;
        }
        if let Some(obj) = settings.as_object_mut() {
            if b.get("routeId").is_some() {
                obj.remove("managedChoice");
            }
        }
        Ok(())
    })?;
    if route_changed {
        // The Freebuff maintenance runtime holds a planned exit
        // client; re-plan it against the new global route (the
        // original reads freebuffRouteId() lazily per tick).
        crate::background::restart_freebuff_maintenance(state);
    }
    if cooldowns_off {
        for mut model in state.models_snapshot() {
            if model
                .get("cooldownUntil")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                != 0
                || model.get("state").and_then(Value::as_str) == Some("cooldown")
            {
                model["cooldownUntil"] = json!(0);
                model["failCount"] = json!(0);
                if model.get("state").and_then(Value::as_str) == Some("cooldown") {
                    model["state"] = json!("unchecked");
                }
                state.save_model(&model);
            }
        }
    }
    ok()
}

// --- chains (chains.ts) -------------------------------------------------------

fn chains_save(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let existing = b.get("id").and_then(|id| {
        settings
            .get("chains")
            .and_then(Value::as_array)
            .and_then(|chains| chains.iter().find(|c| c.get("id") == Some(id)).cloned())
    });
    if b.get("id").map(|v| !v.is_null()).unwrap_or(false) && existing.is_none() {
        return Err(err(404, "Chain not found"));
    }
    if existing.is_none()
        && settings
            .get("chains")
            .and_then(Value::as_array)
            .map(|c| c.len())
            .unwrap_or(0)
            >= 30
    {
        return Err(GatewayError::typed(
            400,
            "invalid_chain",
            "Up to 30 chains are supported.",
        ));
    }
    let chain = clean_chain(state, &settings, &b, existing.as_ref())?;
    let chain_id = chain.get("id").cloned().unwrap_or(Value::Null);
    let saved = chain.clone();
    state.update_settings(|settings| {
        let mut chains = settings
            .get("chains")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(slot) = chains.iter_mut().find(|c| c.get("id") == Some(&chain_id)) {
            *slot = saved.clone();
        } else {
            chains.push(saved.clone());
        }
        settings["chains"] = Value::Array(chains);
        Ok(())
    })?;
    Ok(json_response(200, json!({ "ok": true, "chain": chain })))
}

fn clean_chain(
    state: &AppState,
    settings: &Value,
    raw: &Value,
    existing: Option<&Value>,
) -> Result<Value, GatewayError> {
    let invalid = |msg: String| GatewayError::typed(400, "invalid_chain", msg);
    let name = raw
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let name_ok = !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if !name_ok {
        return Err(invalid(
            "Give the chain a short name of letters, numbers, dots, dashes or underscores, such as my-coding.".into(),
        ));
    }
    if name == "auto" {
        return Err(invalid(
            "\"auto\" is already built in. Pick another name.".into(),
        ));
    }
    if model_for(state, &name).is_some() {
        return Err(invalid(format!(
            "A model is already called \"{name}\". Pick another name."
        )));
    }
    if settings
        .get("chains")
        .and_then(Value::as_array)
        .map(|chains| {
            chains.iter().any(|c| {
                c.get("name").and_then(Value::as_str) == Some(&name)
                    && c.get("id") != existing.and_then(|e| e.get("id"))
            })
        })
        .unwrap_or(false)
    {
        return Err(invalid(format!(
            "A chain called \"{name}\" already exists."
        )));
    }
    let models = raw.get("models").and_then(Value::as_array);
    let Some(models) = models.filter(|m| !m.is_empty()) else {
        return Err(invalid("Add at least one model to the chain.".into()));
    };
    if models.len() > 8 {
        return Err(invalid("A chain can have up to 8 steps.".into()));
    }
    let existing_steps: Vec<String> = existing
        .and_then(|e| e.get("models"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut steps: Vec<String> = Vec::new();
    for entry in models {
        let step = entry.as_str().unwrap_or("").trim().to_string();
        if !["auto", "auto:smart", "auto:fast"].contains(&step.as_str())
            && model_for(state, &step).is_none()
            && !existing_steps.contains(&step)
        {
            return Err(invalid(format!(
                "\"{}\" is not a model Polygate knows. Pick one from the Models page.",
                &step[..step.len().min(80)]
            )));
        }
        if steps.contains(&step) {
            return Err(invalid(format!("\"{step}\" is in the chain twice.")));
        }
        steps.push(step);
    }
    if let Some(enabled) = raw.get("enabled") {
        if !enabled.is_boolean() {
            return Err(GatewayError::typed(
                400,
                "invalid_chain",
                "Expected a boolean",
            ));
        }
    }
    let description = raw
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .chars()
        .take(200)
        .collect::<String>();
    let mut chain = json!({
        "id": existing.and_then(|e| e.get("id").cloned()).unwrap_or_else(|| json!(new_uuid())),
        "name": name,
        "enabled": raw.get("enabled").and_then(Value::as_bool)
            .or_else(|| existing.and_then(|e| e.get("enabled")).and_then(Value::as_bool))
            .unwrap_or(true),
        "models": steps,
        "created": existing.and_then(|e| e.get("created").cloned())
            .unwrap_or_else(|| json!(now_ms())),
    });
    if !description.is_empty() {
        // JS key order: id,name,description,enabled,models,created.
        let mut obj = Map::new();
        obj.insert("id".into(), chain["id"].clone());
        obj.insert("name".into(), chain["name"].clone());
        obj.insert("description".into(), json!(description));
        obj.insert("enabled".into(), chain["enabled"].clone());
        obj.insert("models".into(), chain["models"].clone());
        obj.insert("created".into(), chain["created"].clone());
        chain = Value::Object(obj);
    }
    Ok(chain)
}

// --- route preview (plan.ts, simplified judging) ------------------------------

fn route_preview(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let key = match b
        .get("keyId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        Some(key_id) => Some(
            settings
                .get("keys")
                .and_then(Value::as_array)
                .and_then(|keys| {
                    keys.iter()
                        .find(|k| k.get("id").and_then(Value::as_str) == Some(key_id))
                        .cloned()
                })
                .ok_or_else(|| err(404, "That client key does not exist"))?,
        ),
        None => None,
    };
    let needs = if let Some(request) = b.get("request").filter(|r| r.is_object()) {
        let protocol = b
            .get("protocol")
            .and_then(Value::as_str)
            .filter(|p| matches!(*p, "chat" | "responses" | "anthropic"))
            .unwrap_or("chat");
        let chat = to_chat(request, protocol).map_err(|e| {
            err(
                400,
                format!("That request cannot be previewed: {}", e.message),
            )
        })?;
        needs_of(&chat)
    } else {
        let tokens = b.get("tokens").and_then(Value::as_f64).unwrap_or(0.0);
        crate::gateway::Needs {
            tools: b.get("tools").and_then(Value::as_bool) == Some(true),
            images: b.get("images").and_then(Value::as_bool) == Some(true),
            tokens: if tokens.is_finite() && tokens > 0.0 {
                (tokens.round() as i64).min(5_000_000)
            } else {
                0
            },
        }
    };
    let asked_raw = b.get("model").and_then(Value::as_str).unwrap_or("auto");
    let asked = if asked_raw.trim().is_empty() {
        "auto"
    } else {
        asked_raw.trim()
    };
    let ranked = state.ranked_models();
    let now = now_ms();
    let judge = |model: &Value, capability: bool| -> (bool, String, String, Option<String>) {
        let provider = settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|providers| {
                providers
                    .iter()
                    .find(|p| p.get("id") == model.get("providerId"))
                    .cloned()
            });
        match &provider {
            Some(p) if p.get("enabled").and_then(Value::as_bool).unwrap_or(false) => {}
            _ => {
                return (
                    false,
                    "provider off".into(),
                    "its provider is switched off or removed".into(),
                    None,
                )
            }
        }
        if model.get("state").and_then(Value::as_str) == Some("unavailable") {
            let detail = model.get("error").and_then(Value::as_str).unwrap_or("");
            return (
                false,
                "unavailable".into(),
                if detail.is_empty() {
                    "it is marked unavailable".into()
                } else {
                    format!(
                        "it is marked unavailable ({})",
                        &detail[..detail.len().min(90)]
                    )
                },
                None,
            );
        }
        if model
            .get("cooldownUntil")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            > now
        {
            return (
                false,
                "resting".into(),
                format!(
                    "it is resting until {}",
                    &iso_now(
                        model
                            .get("cooldownUntil")
                            .and_then(Value::as_i64)
                            .unwrap_or(0)
                    )[11..16]
                ),
                None,
            );
        }
        if let Some(key) = &key {
            if !crate::gateway::model_allowed(
                state,
                key,
                model.get("id").and_then(Value::as_str).unwrap_or(""),
            ) {
                return (
                    false,
                    "key not allowed".into(),
                    "this client key does not allow that model".into(),
                    None,
                );
            }
        }
        let lacks = if needs.tools && model.get("tools").and_then(Value::as_bool) == Some(false) {
            Some((
                "no tool support",
                "the request needs tool support and this model is listed without it",
            ))
        } else if needs.images && model.get("images").and_then(Value::as_bool) == Some(false) {
            Some((
                "text only",
                "the request has an image and this model is listed as text only",
            ))
        } else {
            None
        };
        if let Some((short, long)) = lacks {
            if capability {
                return (false, short.into(), long.into(), None);
            }
        }
        let provider = provider.unwrap();
        match route_for_provider(state, &settings, &provider) {
            Ok(route) => (
                true,
                String::new(),
                match lacks {
                    Some((_, long)) => {
                        format!("eligible, but {long}; it is tried anyway because it was named")
                    }
                    None => "eligible".into(),
                },
                route
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            ),
            Err(e) => (
                false,
                "route unavailable".into(),
                format!("its configured route is unavailable: {}", e.message),
                None,
            ),
        }
    };
    let mut notes: Vec<String> = Vec::new();
    if let Some(key) = &key {
        let problem = if !key.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
            Some("it is switched off")
        } else if key.get("expiresAt").and_then(Value::as_i64).unwrap_or(0) != 0
            && key.get("expiresAt").and_then(Value::as_i64).unwrap_or(0) <= now
        {
            Some("it has expired")
        } else if key.get("budget").and_then(Value::as_i64).unwrap_or(0) != 0
            && key.get("used").and_then(Value::as_i64).unwrap_or(0)
                >= key.get("budget").and_then(Value::as_i64).unwrap_or(0)
        {
            Some("its token budget is used up")
        } else {
            None
        };
        if let Some(problem) = problem {
            notes.push(format!(
                "This client key cannot be used right now: {problem}."
            ));
        }
    }
    // Rows: (model id, provider name, ok, chosen, reason, via, from)
    type Row = (
        String,
        String,
        bool,
        bool,
        String,
        Option<String>,
        Option<String>,
    );
    let mut rows: Vec<Row> = Vec::new();
    let provider_name = |model: &Value| -> String {
        settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|providers| {
                providers
                    .iter()
                    .find(|p| p.get("id") == model.get("providerId"))
            })
            .and_then(|p| p.get("name").and_then(Value::as_str))
            .unwrap_or_else(|| {
                model
                    .get("providerId")
                    .and_then(Value::as_str)
                    .unwrap_or("-")
            })
            .to_string()
    };
    let alias = |name: &str, limit: usize, rows: &mut Vec<Row>, notes: &mut Vec<String>| {
        let list: Vec<Value> = match name {
            "auto:smart" => ranked
                .iter()
                .filter(|m| {
                    m.get("reasoning").and_then(Value::as_bool).unwrap_or(false)
                        || m.get("score").and_then(Value::as_i64).unwrap_or(0) >= 65
                })
                .cloned()
                .collect(),
            _ => ranked.clone(),
        };
        if list.is_empty() {
            notes.push(format!("No model is available for \"{name}\" right now."));
        }
        let mut chosen = 0usize;
        for (index, model) in list.iter().enumerate() {
            if chosen >= limit && index >= 12 {
                break;
            }
            let (ok, _short, reason, via) = judge(model, true);
            let is_chosen = ok && chosen < limit;
            if is_chosen {
                chosen += 1;
            }
            if index < 12 || is_chosen {
                rows.push((
                    s(model, "id"),
                    provider_name(model),
                    ok,
                    is_chosen,
                    reason,
                    via,
                    if name == asked {
                        None
                    } else {
                        Some(name.to_string())
                    },
                ));
            }
        }
    };
    let chain = settings
        .get("chains")
        .and_then(Value::as_array)
        .and_then(|chains| {
            chains
                .iter()
                .find(|c| c.get("name").and_then(Value::as_str) == Some(asked))
                .cloned()
        });
    let kind = if chain.is_some() {
        "chain"
    } else if ["auto", "auto:smart", "auto:fast"].contains(&asked) {
        "auto"
    } else {
        "model"
    };
    if let Some(chain) = chain {
        if !chain
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            notes.push(format!(
                "The chain \"{asked}\" is switched off, so a request for it is refused."
            ));
        }
        if let Some(steps) = chain.get("models").and_then(Value::as_array) {
            for step in steps {
                let Some(step) = step.as_str() else { continue };
                if ["auto", "auto:smart", "auto:fast"].contains(&step) {
                    alias(step, 3, &mut rows, &mut notes);
                    continue;
                }
                match model_for(state, step) {
                    None => rows.push((
                        step.to_string(),
                        "-".into(),
                        false,
                        false,
                        "Polygate no longer lists this model".into(),
                        None,
                        None,
                    )),
                    Some(model) => {
                        let (ok, _short, reason, via) = judge(&model, false);
                        rows.push((
                            s(&model, "id"),
                            provider_name(&model),
                            ok,
                            ok,
                            reason,
                            via,
                            None,
                        ));
                    }
                }
            }
        }
    } else if kind == "auto" {
        let limit = if settings
            .get("fallback")
            .and_then(Value::as_bool)
            .unwrap_or(true)
        {
            3
        } else {
            1
        };
        alias(asked, limit, &mut rows, &mut notes);
    } else {
        match model_for(state, asked) {
            None => rows.push((
                asked.to_string(),
                "-".into(),
                false,
                false,
                "Polygate does not know a model or chain with this name".into(),
                None,
                None,
            )),
            Some(model) => {
                let (ok, _short, reason, via) = judge(&model, false);
                rows.push((
                    s(&model, "id"),
                    provider_name(&model),
                    ok,
                    ok,
                    reason,
                    via,
                    None,
                ));
            }
        }
    }
    let mut first = true;
    let steps: Vec<Value> = rows
        .into_iter()
        .map(|(model, provider, ok, chosen, reason, via, from)| {
            let status = if !ok && !chosen {
                "skip"
            } else if !chosen {
                "later"
            } else if first {
                first = false;
                "try"
            } else {
                "backup"
            };
            let mut step = json!({
                "model": model, "provider": provider, "status": status,
                "reason": if status == "later" {
                    "not reached: the models before it are tried first".to_string()
                } else {
                    reason
                },
            });
            if let Some(via) = via {
                if status == "try" || status == "backup" {
                    step["via"] = json!(via);
                }
            }
            if let Some(from) = from {
                step["from"] = json!(from);
            }
            step
        })
        .collect();
    let head = steps
        .iter()
        .find(|step| step.get("status").and_then(Value::as_str) == Some("try"));
    let summary = match head {
        Some(step) => format!(
            "Would try {} first{}.",
            step.get("model").and_then(Value::as_str).unwrap_or(""),
            step.get("via")
                .and_then(Value::as_str)
                .map(|via| format!(", through {via}"))
                .unwrap_or_default()
        ),
        None => "No model can take this request right now.".into(),
    };
    Ok(json_response(
        200,
        json!({
            "request": asked, "kind": kind,
            "key": key.as_ref().and_then(|k| k.get("name").cloned()).unwrap_or(Value::Null),
            "needs": { "tools": needs.tools, "images": needs.images, "tokens": needs.tokens },
            "steps": steps, "notes": notes, "summary": summary, "sent": false,
        }),
    ))
}

// --- discover / detect (providers.ts) -----------------------------------------

/// Automatic catalog discovery, as in main.ts: `discover()` once at
/// startup unless `POLYGATE_NO_DISCOVERY=1`
/// (`config.no_discovery`), then a timer that checks every
/// `check_interval` (60 s in production) and re-runs discovery once
/// `settings.refreshMinutes` (default 60, re-read every cycle) has
/// elapsed since the last run was due. The original installs the
/// periodic timer unconditionally — `POLYGATE_NO_DISCOVERY=1` skips
/// only the startup run — and so does this. Runs in desktop mode
/// too; failures are logged and never block or crash serving (the
/// task is detached and `discover` keeps existing models for any
/// provider whose catalog cannot be read). Spawned at most once
/// per state; a no-op outside a tokio runtime.
pub(crate) fn start_discovery_background(state: &AppState, check_interval: Duration) {
    if tokio::runtime::Handle::try_current().is_err() {
        eprintln!("[catalog] discovery scheduler not started: no tokio runtime");
        return;
    }
    if state.discovery_started.swap(true, Ordering::SeqCst) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        // The original anchors the refresh timer at boot, while the
        // startup discovery runs concurrently.
        let mut last = Instant::now();
        if !state.config.no_discovery {
            if let Err(e) = discover(&state, None).await {
                // discover().catch(e => console.error('[catalog]', …))
                eprintln!(
                    "[catalog] {}",
                    redact_error(&state.settings_snapshot(), &e.message, 2000)
                );
            }
        }
        loop {
            tokio::time::sleep(check_interval).await;
            if last.elapsed() >= discovery_refresh_interval(&state.settings_snapshot()) {
                last = Instant::now();
                // Periodic failures are silent on the console in the
                // original (discover().catch(() => {})); the
                // per-provider warnings are logged inside discover().
                let _ = discover(&state, None).await;
            }
        }
    });
}

/// `settings.refreshMinutes * 60000` (main.ts), defaulting to the
/// settings default of 60 when missing/invalid. Fractional values
/// are honored exactly as the original's JS number arithmetic
/// honors them (the settings API validates 5..=1440 for saves);
/// the cap only keeps a hand-edited absurd value from overflowing
/// `Duration`.
fn discovery_refresh_interval(settings: &Value) -> Duration {
    let minutes = settings
        .get("refreshMinutes")
        .and_then(Value::as_f64)
        .filter(|m| m.is_finite() && *m > 0.0)
        .unwrap_or(60.0)
        .min(525_600.0);
    Duration::from_secs_f64(minutes * 60.0)
}

/// Catalog discovery (providers.ts `discover()`), serialized on the
/// state's discovery gate so startup, periodic and manual
/// (`POST /admin/discover`) runs never overlap. The original
/// dedupes a full run onto the in-flight promise instead; queueing
/// preserves the no-overlap guarantee and a manual refresh still
/// gets a fresh result once the in-flight run finishes.
pub(crate) async fn discover(
    state: &AppState,
    provider_id: Option<&str>,
) -> Result<usize, GatewayError> {
    let _guard = state.discovery_gate.lock().await;
    discover_inner(state, provider_id).await
}

async fn discover_inner(
    state: &AppState,
    provider_id: Option<&str>,
) -> Result<usize, GatewayError> {
    let settings = state.settings_snapshot();
    let providers: Vec<Value> = settings
        .get("providers")
        .and_then(Value::as_array)
        .map(|providers| {
            providers
                .iter()
                .filter(|p| {
                    p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                        && provider_id
                            .map(|id| p.get("id").and_then(Value::as_str) == Some(id))
                            .unwrap_or(true)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let mut errors: Vec<String> = Vec::new();
    // A single-provider discover surfaces its error as-is (status and
    // message unchanged); it is returned after the summary log below,
    // as in the original, instead of short-circuiting the loop.
    let mut single_error: Option<GatewayError> = None;
    for provider in &providers {
        let kind = s(provider, "kind");
        let name = s(provider, "name");
        let result: Result<Option<Vec<Value>>, GatewayError> = async {
            if let Some(reason) = unsupported_kind(&kind) {
                // Typed models still list for opencode-kind in the
                // original; free/zai/deepai catalogs are pool/bridge work.
                if kind == "opencode" {
                    return Ok(Some(
                        provider
                            .get("models")
                            .and_then(Value::as_array)
                            .map(|models| {
                                models
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(|id| json!({ "id": id }))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    ));
                }
                return Err(GatewayError::new(501, reason));
            }
            let mut route = route_for_provider(state, &settings, provider)?;
            // Original transport.ts:647: read-only catalog requests on
            // the proxy-pool route bypass the slow shared proxies and
            // go direct while Direct is on (catalogDirect !== false).
            // The port never consulted catalogDirect, so a dead pool
            // proxy failed discovery the original would have served.
            if route.get("id").and_then(Value::as_str) == Some("proxy-pool")
                && settings.get("catalogDirect").and_then(Value::as_bool) != Some(false)
                && crate::transport::direct_on(&settings)
            {
                if let Some(direct) =
                    settings
                        .get("routes")
                        .and_then(Value::as_array)
                        .and_then(|routes| {
                            routes.iter().find(|r| {
                                r.get("kind").and_then(Value::as_str) == Some("direct")
                                    && r.get("enabled").and_then(Value::as_bool) == Some(true)
                            })
                        })
                {
                    route = direct.clone();
                }
            }
            let config_at_start = json!([
                provider.get("baseUrl").cloned().unwrap_or(Value::Null),
                provider.get("apiKey").cloned().unwrap_or(Value::Null),
                provider.get("selected").cloned().unwrap_or(Value::Null),
            ]);
            let mut found = state
                .upstream
                .catalog(CatalogRequest {
                    provider: provider.clone(),
                    route,
                })
                .await
                .map_err(|e| match e {
                    crate::providers::UpstreamError::Unsupported(m) => GatewayError::new(501, m),
                    crate::providers::UpstreamError::Transport(m) => {
                        GatewayError::typed(502, "catalog_error", m)
                    }
                    crate::providers::UpstreamError::Gateway(status, ty, m) => {
                        GatewayError::typed(status, ty, m)
                    }
                })?;
            if kind == "qwenwork" || kind == "workbuddy" {
                // The provider may have been disabled/edited while the
                // catalog read ran; a stale read must not retire or
                // resurrect models (providers.ts discover guards).
                let current = state.settings_snapshot();
                let still =
                    current
                        .get("providers")
                        .and_then(Value::as_array)
                        .and_then(|providers| {
                            providers
                                .iter()
                                .find(|p| p.get("id") == provider.get("id"))
                                .cloned()
                        });
                let config_now = still.as_ref().map(|p| {
                    json!([
                        p.get("baseUrl").cloned().unwrap_or(Value::Null),
                        p.get("apiKey").cloned().unwrap_or(Value::Null),
                        p.get("selected").cloned().unwrap_or(Value::Null),
                    ])
                });
                let enabled_now = still
                    .as_ref()
                    .and_then(|p| p.get("enabled").and_then(Value::as_bool))
                    .unwrap_or(false);
                if !enabled_now
                    || (kind == "workbuddy" && config_now.as_ref() != Some(&config_at_start))
                {
                    // Stale read: signal "keep existing models" with
                    // None, distinct from an authoritative empty
                    // catalog after the selected/paid filter.
                    return Ok(None);
                }
                let selected: Vec<String> = provider
                    .get("selected")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if kind == "qwenwork" {
                    if !selected.is_empty() {
                        found.retain(|x| selected.contains(&s(x, "id")));
                    }
                } else if !selected.is_empty() {
                    found.retain(|x| selected.contains(&s(x, "id")));
                } else {
                    // Explicitly paid alternatives must be chosen.
                    found.retain(|x| s(x, "paidVariantOf").is_empty());
                }
            }
            if kind == "openai" {
                if let Some(selected) = provider
                    .get("selected")
                    .and_then(Value::as_array)
                    .filter(|s| !s.is_empty())
                {
                    let keep: Vec<&str> = selected.iter().filter_map(Value::as_str).collect();
                    found.retain(|x| {
                        x.get("id")
                            .and_then(Value::as_str)
                            .map(|id| keep.contains(&id))
                            .unwrap_or(false)
                    });
                }
                let listed: Vec<String> = found
                    .iter()
                    .filter_map(|x| x.get("id").and_then(Value::as_str).map(str::to_string))
                    .collect();
                if let Some(models) = provider.get("models").and_then(Value::as_array) {
                    for id in models.iter().filter_map(Value::as_str) {
                        if !listed.iter().any(|listed| listed == id) {
                            found.push(json!({ "id": id }));
                        }
                    }
                }
            }
            Ok(Some(found))
        }
        .await;
        match result {
            Err(e) => {
                // A failed catalog read leaves that provider's existing
                // models untouched (providers.ts); warn like the
                // original, then surface (single) or collect (full
                // refresh, 502 catalog_error at the end).
                state.log_event(
                    "warn",
                    "models",
                    &format!("{name} catalog could not be read: {}", e.message),
                );
                if provider_id.is_some() {
                    single_error = Some(e);
                } else {
                    errors.push(format!("{name}: {}", e.message));
                }
            }
            Ok(None) => continue,
            Ok(Some(found)) => {
                let free_catalog = [
                    "free",
                    "kilo",
                    "zai",
                    "deepai",
                    "qwenwork",
                    "workbuddy",
                    "freebuff",
                ]
                .contains(&kind.as_str());
                if found.is_empty() && !free_catalog {
                    let message = if kind == "opencode" {
                        "List this OpenCode server's provider/model IDs in Model IDs"
                    } else {
                        "Provider returned an empty catalog; existing models were kept"
                    };
                    state.log_event(
                        "warn",
                        "models",
                        &format!("{name} catalog could not be read: {message}"),
                    );
                    if provider_id.is_some() {
                        single_error = Some(GatewayError::typed(502, "catalog_error", message));
                    } else {
                        errors.push(format!("{name}: {message}"));
                    }
                    continue;
                }
                let provider_id_value = s(provider, "id");
                let mut seen: Vec<String> = Vec::new();
                for entry in &found {
                    let upstream_id = entry.get("id").and_then(Value::as_str).unwrap_or("");
                    if upstream_id.is_empty() {
                        continue;
                    }
                    let id = format!("{provider_id_value}/{upstream_id}");
                    seen.push(id.clone());
                    let prior = state
                        .models_snapshot()
                        .into_iter()
                        .find(|m| m.get("id").and_then(Value::as_str) == Some(&id));
                    let model = model_from_catalog(provider, entry, prior.as_ref());
                    state.save_model(&model);
                }
                // Retire models absent from the catalog.
                let selected = provider
                    .get("selected")
                    .and_then(Value::as_array)
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                for model in state.models_snapshot() {
                    if model.get("providerId").and_then(Value::as_str) != Some(&provider_id_value) {
                        continue;
                    }
                    let id = s(&model, "id");
                    if seen.contains(&id) {
                        continue;
                    }
                    if free_catalog || selected {
                        state.remove_model(&id);
                        continue;
                    }
                    if kind == "openai"
                        && model.get("state").and_then(Value::as_str) == Some("available")
                        && model.get("checkedAt").and_then(Value::as_i64).unwrap_or(0)
                            > now_ms() - 7 * 86_400_000
                    {
                        continue;
                    }
                    let mut retired = model.clone();
                    retired["state"] = json!("unavailable");
                    retired["error"] = json!("Absent from latest provider catalog");
                    state.save_model(&retired);
                }
            }
        }
    }
    // Summary log (providers.ts), emitted even when some providers
    // failed: models listed for enabled providers, excluding retired.
    let settings = state.settings_snapshot();
    let listed = state
        .models_snapshot()
        .iter()
        .filter(|m| {
            m.get("state").and_then(Value::as_str) != Some("unavailable")
                && settings
                    .get("providers")
                    .and_then(Value::as_array)
                    .map(|providers| {
                        providers.iter().any(|p| {
                            p.get("id") == m.get("providerId")
                                && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                        })
                    })
                    .unwrap_or(false)
        })
        .count();
    state.log_event(
        "info",
        "models",
        &format!("Model catalog refreshed: {listed} model(s) listed"),
    );
    if let Some(e) = single_error {
        return Err(e);
    }
    if !errors.is_empty() {
        return Err(GatewayError::typed(502, "catalog_error", errors.join("; ")));
    }
    Ok(state.models_snapshot().len())
}

async fn providers_detect(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let old = settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers
                .iter()
                .find(|p| p.get("id") == b.get("id"))
                .cloned()
        });
    let kind = old
        .as_ref()
        .map(|p| s(p, "kind"))
        .unwrap_or_else(|| s(&b, "kind"));
    if kind != "openai" {
        return Err(err(
            400,
            "Only an OpenAI-compatible server lists its models. For other types, type the model IDs.",
        ));
    }
    let base_url = url(
        b.get("baseUrl").unwrap_or(&Value::Null),
        &["http:", "https:"],
    )?;
    let mut api_key = s(&b, "apiKey");
    if api_key == MASK {
        match &old {
            Some(old) if same_server(&base_url, &s(old, "baseUrl")) => {
                api_key = s(old, "apiKey");
            }
            _ => {
                return Err(err(
                    400,
                    "You changed the server address. Enter the API key again so the saved key is not sent to the new server.",
                ))
            }
        }
    }
    let route_id = match &old {
        Some(old) => old
            .pointer("/routes/ids/0")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let route = s(old, "routeId");
                if route.is_empty() {
                    None
                } else {
                    Some(route)
                }
            })
            .unwrap_or_else(|| s(&settings, "routeId")),
        None => {
            let asked = s(&b, "routeId");
            if asked.is_empty() {
                s(&settings, "routeId")
            } else {
                asked
            }
        }
    };
    let route = settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| {
            routes
                .iter()
                .find(|r| {
                    r.get("id").and_then(Value::as_str) == Some(&route_id)
                        && r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                })
                .cloned()
        })
        .ok_or_else(|| {
            err(
                400,
                "The network route chosen for this provider is switched off. Choose another.",
            )
        })?;
    let provider = json!({
        "id": old.as_ref().map(|p| s(p, "id")).unwrap_or_default(),
        "kind": "openai", "baseUrl": base_url, "apiKey": api_key,
    });
    let list = state
        .upstream
        .catalog(CatalogRequest { provider, route })
        .await
        .map_err(|e| match e {
            crate::providers::UpstreamError::Unsupported(m) => GatewayError::new(501, m),
            crate::providers::UpstreamError::Transport(m) => {
                if m.starts_with("Catalog HTTP") {
                    let status = m.trim_start_matches("Catalog HTTP ");
                    err(
                        502,
                        format!(
                            "The server answered HTTP {status} for its model list{}",
                            if status == "401" || status == "403" {
                                ". Check the API key."
                            } else {
                                ". Check the address (it usually ends in /v1)."
                            }
                        ),
                    )
                } else if m.contains("no model list") {
                    err(
                        502,
                        "The server answered, but not with a model list. Check the address (it usually ends in /v1).",
                    )
                } else {
                    err(502, format!("The server could not be reached: {m}"))
                }
            }
            crate::providers::UpstreamError::Gateway(status, ty, m) => {
                GatewayError::typed(status, ty, m)
            }
        })?;
    Ok(json_response(200, json!({ "models": detect_ids(&list) })))
}

// --- providers save (admin.ts chosenRoutes/providerPrefix) --------------------

fn chosen_routes(
    settings: &Value,
    b: &Value,
    old: Option<&Value>,
) -> Result<Option<Value>, GatewayError> {
    let raw: Option<Value> = if b.get("routes").map(Value::is_null).unwrap_or(false) {
        None
    } else if let Some(routes) = b.get("routes") {
        Some(routes.clone())
    } else if let Some(route_id) = b.get("routeId").and_then(Value::as_str) {
        if route_id.is_empty() {
            None
        } else {
            Some(json!({
                "ids": [route_id],
                "backups": old.map(|o| o.get("routes").is_none()).unwrap_or(true),
            }))
        }
    } else {
        return Ok(old.and_then(|o| o.get("routes").cloned()));
    };
    let Some(raw) = raw else {
        return Ok(None);
    };
    let Some(ids_raw) = raw.get("ids").and_then(Value::as_array) else {
        return Err(err(400, "Choose the routes as a list of route ids"));
    };
    if ids_raw.is_empty() {
        return Ok(None);
    }
    let mut ids: Vec<String> = Vec::new();
    for id in ids_raw {
        let id = match id {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    if ids.len() > 50 {
        return Err(err(400, "At most 50 routes"));
    }
    let kind = s(b, "kind");
    for id in &ids {
        let route = settings
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(id))
                    .cloned()
            })
            .filter(|route| !crate::settings::is_ephemeral(route))
            .ok_or_else(|| err(400, "Provider route does not exist"))?;
        if let Some(only) = route.get("only").and_then(Value::as_str) {
            if only != kind
                && !(only == "kilo"
                    && [
                        "openai",
                        "workbuddy",
                        "qwenwork",
                        "zai",
                        "deepai",
                        "freebuff",
                    ]
                    .contains(&kind.as_str()))
            {
                return Err(err(
                    400,
                    "This relay cannot carry that provider: OpenCode refuses a Cloudflare Worker. Choose a Vercel or Netlify relay, Direct, a proxy or WARP.",
                ));
            }
        }
    }
    let paused: Vec<String> = raw
        .get("paused")
        .and_then(Value::as_array)
        .map(|a| {
            let mut out: Vec<String> = Vec::new();
            for id in a {
                let id = match id {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                if ids.contains(&id) && !out.contains(&id) {
                    out.push(id);
                }
            }
            out
        })
        .unwrap_or_default();
    let mut routes = json!({
        "ids": ids,
        "spread": raw.get("spread").and_then(Value::as_bool) == Some(true),
        "backups": (kind == "free" || kind == "kilo")
            && raw.get("backups").and_then(Value::as_bool) == Some(true),
    });
    if !paused.is_empty() {
        routes["paused"] = json!(paused);
    }
    Ok(Some(routes))
}

fn provider_prefix(settings: &Value, b: &Value) -> Result<String, GatewayError> {
    const RESERVED: [&str; 10] = [
        "opencode",
        "kilo",
        "zai",
        "deepai",
        "nexamodel",
        "workbuddy",
        "qwenwork",
        "freebuff",
        "free",
        "auto",
    ];
    // Note: admin.ts also reserves "chain".
    let typed = s(b, "idPrefix").trim().to_ascii_lowercase();
    let taken = |candidate: &str| {
        RESERVED.contains(&candidate)
            || candidate == "chain"
            || settings
                .get("providers")
                .and_then(Value::as_array)
                .map(|providers| {
                    providers
                        .iter()
                        .any(|p| p.get("id").and_then(Value::as_str) == Some(candidate))
                })
                .unwrap_or(false)
    };
    if !typed.is_empty() {
        let ok = typed.len() <= 30
            && typed
                .chars()
                .next()
                .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                .unwrap_or(false)
            && typed
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !ok {
            return Err(err(
                400,
                "The model prefix can use lowercase letters, numbers and dashes, up to 30 characters.",
            ));
        }
        if taken(&typed) {
            return Err(err(
                400,
                format!("The prefix \"{typed}\" is already used. Choose another."),
            ));
        }
        return Ok(typed);
    }
    let mut base = String::new();
    let mut last_dash = true;
    for c in s(b, "name").to_ascii_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            base.push(c);
            last_dash = false;
        } else if !last_dash {
            base.push('-');
            last_dash = true;
        }
    }
    let base: String = base.trim_matches('-').chars().take(24).collect();
    let base = base.trim_end_matches('-').to_string();
    if !base.is_empty() && !taken(&base) {
        return Ok(base);
    }
    Ok(format!(
        "{}-{}",
        if base.is_empty() {
            "p".to_string()
        } else {
            base
        },
        random_hex(3)
    ))
}

fn providers_save(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let old = settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers
                .iter()
                .find(|p| p.get("id") == b.get("id"))
                .cloned()
        });
    let mut b = b;
    let kind = s(&b, "kind");
    if ![
        "free",
        "openai",
        "opencode",
        "kilo",
        "zai",
        "deepai",
        "workbuddy",
        "qwenwork",
        "freebuff",
    ]
    .contains(&kind.as_str())
    {
        return Err(err(400, "Unknown provider type"));
    }
    if kind == "qwenwork" {
        if old.as_ref().map(|o| s(o, "kind")).as_deref() != Some("qwenwork") {
            return Err(err(400, "Use the built-in QwenWork provider."));
        }
        b["baseUrl"] = json!(crate::settings::QWEN_BASE);
        b["apiKey"] = json!("");
        b["models"] = json!([]);
    }
    if kind == "workbuddy" {
        if old.as_ref().map(|o| s(o, "kind")).as_deref() != Some("workbuddy") {
            return Err(err(400, "Use the built-in WorkBuddy provider."));
        }
        b["baseUrl"] = json!(crate::settings::WORKBUDDY_BASE);
        b["apiKey"] = json!("");
        b["models"] = json!([]);
    }
    if kind == "zai" && old.is_none() {
        return Err(err(
            400,
            "Z.ai (ZCode) is built in: switch it on and import accounts there",
        ));
    }
    if kind == "deepai" && old.is_none() {
        return Err(err(
            400,
            "DeepAI Code is built in: switch it on and add accounts there",
        ));
    }
    if kind == "freebuff" && old.is_none() {
        return Err(err(
            400,
            "Freebuff is built in: switch it on and configure accounts or workspace there",
        ));
    }
    if let Some(old) = &old {
        if s(old, "kind") != kind {
            return Err(err(
                400,
                "A provider's type cannot be changed. Add a new provider instead.",
            ));
        }
    }
    let routes = chosen_routes(&settings, &b, old.as_ref())?;
    let selected: Option<Vec<String>> = match b.get("selected") {
        None => old.as_ref().and_then(|o| {
            o.get("selected").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
        }),
        Some(Value::Array(items)) => {
            let mut out: Vec<String> = Vec::new();
            for item in items {
                if let Some(text) = item.as_str() {
                    if text.chars().count() < 200 && !out.iter().any(|x| x == text) {
                        out.push(text.to_string());
                    }
                }
            }
            out.truncate(2000);
            Some(out)
        }
        Some(_) => None,
    };
    if let Some(auto_check) = b.get("autoCheckMinutes") {
        let value = auto_check.as_f64().unwrap_or(-1.0);
        if ![0.0, 60.0, 360.0, 1440.0].contains(&value) {
            return Err(err(400, "Choose how often to check from the list"));
        }
    }
    if kind == "kilo"
        && old.is_none()
        && settings
            .get("providers")
            .and_then(Value::as_array)
            .map(|providers| providers.iter().any(|p| s(p, "kind") == "kilo"))
            .unwrap_or(false)
    {
        return Err(err(400, "Only one Kilo provider is supported"));
    }
    let id = match &old {
        Some(old) => s(old, "id"),
        None => match kind.as_str() {
            "kilo" => "kilo".into(),
            "zai" => "zai".into(),
            "deepai" => "deepai".into(),
            "freebuff" => crate::settings::FREEBUFF_ID.into(),
            _ => provider_prefix(&settings, &b)?,
        },
    };
    let name_raw = s(&b, "name");
    let name = if name_raw.is_empty() {
        match kind.as_str() {
            "kilo" => "Kilo Free",
            "deepai" => "DeepAI Code",
            "freebuff" => "Freebuff",
            _ => "New provider",
        }
        .to_string()
    } else {
        name_raw.chars().take(80).collect()
    };
    let base_url = match kind.as_str() {
        "free" => String::new(),
        "zai" => crate::settings::ZAI_BASE.to_string(),
        "freebuff" => crate::settings::FREEBUFF_BASE.to_string(),
        "deepai" => {
            if b.get("baseUrl")
                .and_then(Value::as_str)
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                url(b.get("baseUrl").unwrap(), &["http:", "https:"])?
            } else {
                old.as_ref()
                    .map(|o| s(o, "baseUrl"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| crate::settings::DEEPAI_BASE.to_string())
            }
        }
        "kilo"
            if !b
                .get("baseUrl")
                .and_then(Value::as_str)
                .map(|s| !s.is_empty())
                .unwrap_or(false) =>
        {
            crate::settings::KILO_BASE.to_string()
        }
        _ => url(
            b.get("baseUrl").unwrap_or(&Value::Null),
            &["http:", "https:"],
        )?,
    };
    let api_key = if b.get("apiKey").and_then(Value::as_str) == Some(MASK) {
        old.as_ref().map(|o| s(o, "apiKey")).unwrap_or_default()
    } else {
        s(&b, "apiKey")
    };
    let models: Vec<String> = b
        .get("models")
        .and_then(Value::as_array)
        .map(|models| {
            models
                .iter()
                .filter_map(Value::as_str)
                .filter(|text| text.chars().count() < 200)
                .take(500)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut provider = json!({
        "id": id, "name": name, "kind": kind,
        "enabled": match b.get("enabled") {
            None => old.as_ref()
                .and_then(|o| o.get("enabled").and_then(Value::as_bool))
                .unwrap_or(true),
            Some(v) => v.as_bool() != Some(false),
        },
        "baseUrl": base_url, "apiKey": api_key, "models": models,
        "routeId": routes.as_ref()
            .and_then(|r| r.pointer("/ids/0").and_then(Value::as_str))
            .unwrap_or(""),
    });
    if let Some(routes) = &routes {
        provider["routes"] = routes.clone();
    }
    if let Some(auto_check) = b.get("autoCheckMinutes") {
        provider["autoCheckMinutes"] = json!(auto_check.as_f64().unwrap_or(0.0) as i64);
    }
    if let Some(selected) = &selected {
        if !selected.is_empty() {
            provider["selected"] = json!(selected);
        }
    }
    if kind == "free"
        && settings
            .get("providers")
            .and_then(Value::as_array)
            .map(|providers| {
                providers
                    .iter()
                    .any(|p| s(p, "kind") == "free" && s(p, "id") != id)
            })
            .unwrap_or(false)
    {
        return Err(err(400, "Only one adaptive Free provider is supported"));
    }
    if let Some(old) = &old {
        if b.get("apiKey").and_then(Value::as_str) == Some(MASK)
            && !s(old, "apiKey").is_empty()
            && !base_url.is_empty()
            && !s(old, "baseUrl").is_empty()
            && !same_server(&base_url, &s(old, "baseUrl"))
        {
            return Err(err(
                400,
                "You changed the server address. Enter the API key again so the saved key is not sent to the new server.",
            ));
        }
    }
    let provider_id = id.clone();
    let is_freebuff = kind == "freebuff";
    state.update_settings(|settings| {
        let providers = settings
            .get_mut("providers")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| err(500, "settings.providers is not a list"))?;
        if let Some(slot) = providers
            .iter_mut()
            .find(|p| p.get("id").and_then(Value::as_str) == Some(&provider_id))
        {
            // Object.assign(old, p) after deleting routes/selected when
            // cleared: other saved fields survive.
            if routes.is_none() {
                if let Some(obj) = slot.as_object_mut() {
                    obj.remove("routes");
                }
            }
            if selected.as_ref().map(|s| s.is_empty()).unwrap_or(true) {
                if let Some(obj) = slot.as_object_mut() {
                    obj.remove("selected");
                }
            }
            if let (Some(dst), Some(src)) = (slot.as_object_mut(), provider.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        } else {
            providers.push(provider.clone());
        }
        Ok(())
    })?;
    if is_freebuff {
        // persist(); if(p.kind==='freebuff')startFreebuffMaintenance();
        crate::background::restart_freebuff_maintenance(state);
    }
    Ok(json_response(200, json!({ "ok": true, "id": id })))
}

// --- routes -------------------------------------------------------------------

fn sole_route_of(settings: &Value, route_id: &str) -> Vec<String> {
    settings
        .get("providers")
        .and_then(Value::as_array)
        .map(|providers| {
            providers
                .iter()
                .filter(|p| {
                    let ids: Vec<String> = p
                        .pointer("/routes/ids")
                        .and_then(Value::as_array)
                        .filter(|ids| !ids.is_empty())
                        .map(|ids| {
                            ids.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_else(|| {
                            let route = s(p, "routeId");
                            if route.is_empty() {
                                Vec::new()
                            } else {
                                vec![route]
                            }
                        });
                    let paused: Vec<String> = p
                        .pointer("/routes/paused")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    ids.iter().any(|id| id == route_id)
                        && !ids.iter().any(|id| {
                            id != route_id
                                && !paused.contains(id)
                                && settings
                                    .get("routes")
                                    .and_then(Value::as_array)
                                    .map(|routes| {
                                        routes.iter().any(|r| {
                                            r.get("id").and_then(Value::as_str) == Some(id)
                                                && r.get("enabled")
                                                    .and_then(Value::as_bool)
                                                    .unwrap_or(false)
                                        })
                                    })
                                    .unwrap_or(false)
                        })
                })
                .map(|p| s(p, "name"))
                .collect()
        })
        .unwrap_or_default()
}

fn routes_save(state: &AppState, body: &Bytes) -> GResult {
    let mut b = body_json(body)?;
    let kind = s(&b, "kind");
    if !["proxy", "relay", "warp"].contains(&kind.as_str()) {
        return Err(err(400, "Choose proxy, relay, or WARP"));
    }
    let settings = state.settings_snapshot();
    let old = settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| routes.iter().find(|r| r.get("id") == b.get("id")).cloned());
    if let Some(old) = &old {
        let old_id = s(old, "id");
        if old_id == "direct"
            || old_id == "proxy-pool"
            || old_id == "deepai-proxy-pool"
            || old.get("managed").and_then(Value::as_bool) == Some(true)
            || crate::settings::is_ephemeral(old)
        {
            return Err(err(
                409,
                "This route is managed by Polygate and cannot be edited",
            ));
        }
        // Masked URL sent back unchanged keeps the saved URL.
        let public = public_settings(&settings);
        let public_url = public
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(&old_id))
            })
            .and_then(|r| r.get("url").and_then(Value::as_str).map(str::to_string));
        if b.get("url").and_then(Value::as_str) == public_url.as_deref() {
            b["url"] = json!(s(old, "url"));
        }
    }
    let route_url = if kind == "warp" {
        if b.get("url")
            .and_then(Value::as_str)
            .map(|s| !s.is_empty())
            .unwrap_or(false)
        {
            url(b.get("url").unwrap(), &["http:", "https:", "socks5:"])?
        } else {
            format!(
                "socks5://127.0.0.1:{}",
                settings
                    .get("warpProxyPort")
                    .and_then(Value::as_i64)
                    .unwrap_or(40000)
            )
        }
    } else if kind == "proxy" {
        url(
            b.get("url").unwrap_or(&Value::Null),
            &["http:", "https:", "socks4:", "socks5:"],
        )?
    } else {
        url(b.get("url").unwrap_or(&Value::Null), &["https:", "http:"])?
    };
    let token = if b.get("token").and_then(Value::as_str) == Some(MASK) {
        old.as_ref().and_then(|o| o.get("token").cloned())
    } else {
        Some(json!(s(&b, "token")))
    };
    let name_raw = s(&b, "name");
    let route = json!({
        "id": old.as_ref().map(|o| s(o, "id"))
            .unwrap_or_else(|| format!("r-{}", random_hex(4))),
        "name": if name_raw.is_empty() {
            "New route".to_string()
        } else {
            name_raw.chars().take(80).collect()
        },
        "kind": kind, "url": route_url, "token": token,
        "enabled": b.get("enabled").and_then(Value::as_bool) != Some(false),
        "models": b.get("models").and_then(Value::as_array)
            .map(|models| models.iter().take(100)
                .map(|m| match m {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>())
            .unwrap_or_default(),
        "buffered": b.get("buffered").and_then(Value::as_bool).unwrap_or(false),
    });
    if kind == "relay" && route_url.starts_with("http:") {
        let host = route_url
            .split("://")
            .nth(1)
            .unwrap_or("")
            .split(['/', ':', '?', '#'])
            .next()
            .unwrap_or("");
        if !["127.0.0.1", "localhost", "[::1]"].contains(&host) {
            return Err(err(
                400,
                "A relay must use https://, because its access token is sent with every request. Plain http:// is only allowed for a relay on this computer.",
            ));
        }
    }
    if let Some(old) = &old {
        if b.get("token").and_then(Value::as_str) == Some(MASK)
            && old
                .get("token")
                .and_then(Value::as_str)
                .map(|t| !t.is_empty())
                .unwrap_or(false)
            && !same_server(&route_url, &s(old, "url"))
        {
            return Err(err(
                400,
                "You changed the address. Enter the access token again so the saved token is not sent to the new server.",
            ));
        }
        let disabling = route.get("enabled").and_then(Value::as_bool) != Some(true)
            && old.get("enabled").and_then(Value::as_bool).unwrap_or(false);
        if disabling {
            if s(old, "id") == s(&settings, "routeId") {
                return Err(err(409, "Select another route before disabling this one"));
            }
            let only = sole_route_of(&settings, &s(old, "id"));
            if !only.is_empty() {
                return Err(err(
                    409,
                    format!(
                        "Select another route before disabling this one: it is the only route chosen for {}. Add another route to that provider first.",
                        only.join(", ")
                    ),
                ));
            }
        }
    }
    let route_id = s(&route, "id");
    state.update_settings(|settings| {
        let routes = settings
            .get_mut("routes")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| err(500, "settings.routes is not a list"))?;
        if let Some(slot) = routes
            .iter_mut()
            .find(|r| r.get("id").and_then(Value::as_str) == Some(&route_id))
        {
            if let (Some(dst), Some(src)) = (slot.as_object_mut(), route.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        } else {
            routes.push(route.clone());
        }
        Ok(())
    })?;
    Ok(json_response(200, json!({ "ok": true, "id": route_id })))
}

async fn routes_toggle(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let id = b
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let settings = state.settings_snapshot();
    let route = settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| {
            routes
                .iter()
                .find(|r| r.get("id").and_then(Value::as_str) == Some(&id))
                .cloned()
        })
        .ok_or_else(|| err(404, "Route not found"))?;
    if crate::settings::is_ephemeral(&route) {
        return Err(err(
            409,
            "This exit belongs to a running signup and cannot be switched here.",
        ));
    }
    let enabled = b
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| err(400, "Expected a boolean"))?;
    if !enabled && id == s(&settings, "routeId") {
        return Err(err(409, "Select another route before disabling this one"));
    }
    if !enabled {
        let only = sole_route_of(&settings, &id);
        if !only.is_empty() {
            return Err(err(
                409,
                format!(
                    "Select another route before disabling this one: it is the only route chosen for {}. Add another route to that provider first.",
                    only.join(", ")
                ),
            ));
        }
    }
    if !enabled
        && id == "direct"
        && !settings
            .get("routes")
            .and_then(Value::as_array)
            .map(|routes| {
                routes.iter().any(|r| {
                    s(r, "id") != "direct"
                        && !crate::settings::is_ephemeral(r)
                        && r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                })
            })
            .unwrap_or(false)
    {
        return Err(err(
            409,
            "Turn on another route first (a proxy, a relay or WARP): with Direct off, requests need somewhere else to go",
        ));
    }
    // The Psiphon/Surfshark route is on exactly while the exit runs:
    // switching it is connecting or disconnecting the exit (admin.ts).
    if id == "psiphon" {
        crate::sidecars::psiphon_op(state, if enabled { "connect" } else { "disconnect" }, body)
            .await?;
        return ok();
    }
    if id == "surfshark" {
        crate::sidecars::surfshark_op(state, if enabled { "connect" } else { "disconnect" }, body)?;
        return ok();
    }
    if id == "tor" {
        // Tor route toggle delegates to connect/disconnect like
        // Psiphon/Surfshark (never not_ported). Enabling the route
        // row also enables the opt-in Tor settings, otherwise
        // connect would refuse its own toggle.
        if enabled {
            state.update_settings(|settings| {
                if !settings.get("tor").is_some_and(Value::is_object) {
                    settings["tor"] = json!({});
                }
                settings["tor"]["enabled"] = json!(true);
                Ok(())
            })?;
        }
        crate::sidecars::tor_op(state, if enabled { "connect" } else { "disconnect" }).await?;
        return ok();
    }
    let _ = route;
    state.update_settings(|settings| {
        if let Some(route) = settings
            .get_mut("routes")
            .and_then(Value::as_array_mut)
            .and_then(|routes| {
                routes
                    .iter_mut()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(&id))
            })
        {
            route["enabled"] = json!(enabled);
            if enabled {
                route["cooldownUntil"] = json!(0);
                route["failures"] = json!(0);
                route["opened"] = json!(0);
            }
        }
        Ok(())
    })?;
    ok()
}

/// Deleting a route is refused while a provider or the main
/// selection depends on it; shared with removing a relay from its
/// platform (admin.ts `assertRouteDeletable`).
fn assert_route_deletable(settings: &Value, id: &str) -> Result<(), GatewayError> {
    if settings
        .get("routes")
        .and_then(Value::as_array)
        .map(|routes| {
            routes
                .iter()
                .any(|r| s(r, "id") == id && crate::settings::is_ephemeral(r))
        })
        .unwrap_or(false)
    {
        return Err(err(
            409,
            "This exit belongs to a running signup and is removed when it ends.",
        ));
    }
    if settings
        .pointer("/mcp/servers")
        .and_then(Value::as_array)
        .map(|servers| {
            servers.iter().any(|server| {
                server.get("transport").and_then(Value::as_str) != Some("stdio")
                    && server.get("routeId").and_then(Value::as_str) == Some(id)
            })
        })
        .unwrap_or(false)
    {
        return Err(err(
            409,
            "Select another route for the MCP servers using this one before deleting it.",
        ));
    }
    if id == "psiphon" {
        return Err(err(
            409,
            "The Psiphon route belongs to Psiphon. Disconnect it, or turn Psiphon off, under Routing → Psiphon.",
        ));
    }
    if id == "surfshark" {
        return Err(err(
            409,
            "The Surfshark route belongs to Surfshark. Disconnect it, or turn Surfshark off, under Routing → Surfshark.",
        ));
    }
    if id == "tor" {
        return Err(err(
            409,
            "The Tor route belongs to Tor. Disconnect it, or turn Tor off, under Routing \u{2192} Tor.",
        ));
    }
    if id == "direct" || id == s(settings, "routeId") {
        return Err(err(409, "Select another route before deleting this one"));
    }
    let only = sole_route_of(settings, id);
    if !only.is_empty() {
        return Err(err(
            409,
            format!(
                "Select another route before deleting this one: it is the only route chosen for {}.",
                only.join(", ")
            ),
        ));
    }
    let route = settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| {
            routes
                .iter()
                .find(|r| r.get("id").and_then(Value::as_str) == Some(id))
                .cloned()
        });
    if let Some(route) = &route {
        if route.get("managed").and_then(Value::as_bool) == Some(true) && id == "warp" {
            return Err(err(
                409,
                "The WARP route is managed by Polygate. Disable WARP in its panel instead.",
            ));
        }
    }
    Ok(())
}

fn delete_route_mut(settings: &mut Value, id: &str) {
    if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
        routes.retain(|r| r.get("id").and_then(Value::as_str) != Some(id));
    }
    if let Some(providers) = settings.get_mut("providers").and_then(Value::as_array_mut) {
        for provider in providers.iter_mut() {
            let ids: Vec<String> = provider
                .pointer("/routes/ids")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if ids.iter().any(|x| x == id) {
                let next: Vec<String> = ids.into_iter().filter(|x| x != id).collect();
                if let Some(routes) = provider.get_mut("routes") {
                    routes["ids"] = json!(next);
                    if let Some(paused) = routes.get("paused").and_then(Value::as_array).cloned() {
                        routes["paused"] = Value::Array(
                            paused
                                .into_iter()
                                .filter(|x| x.as_str() != Some(id))
                                .collect(),
                        );
                    }
                }
                provider["routeId"] = json!(next.first().cloned().unwrap_or_default());
            }
        }
    }
}

fn routes_delete(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let id = b
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let settings = state.settings_snapshot();
    assert_route_deletable(&settings, &id)?;
    state.update_settings(|settings| {
        delete_route_mut(settings, &id);
        Ok(())
    })?;
    ok()
}

// --- relays (relay-deploy.ts + admin.ts relay handlers) -----------------------

fn platform_label(platform: &str) -> &'static str {
    match platform {
        "netlify" => "Netlify",
        "cloudflare" => "Cloudflare",
        "deno" => "Deno Deploy",
        _ => "Vercel",
    }
}
fn platform_of(raw: Option<&Value>) -> Result<String, GatewayError> {
    match raw.and_then(Value::as_str) {
        Some(platform @ ("vercel" | "netlify" | "cloudflare" | "deno")) => Ok(platform.to_string()),
        _ => Err(err(
            400,
            "Choose Vercel, Netlify, Cloudflare or Deno Deploy",
        )),
    }
}
/// JS `b.x ? String(b.x) : undefined` for request fields.
fn truthy_string(b: &Value, field: &str) -> Option<String> {
    match b.get(field) {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Number(n)) if n.as_f64() != Some(0.0) => Some(n.to_string()),
        Some(Value::Bool(true)) => Some("true".into()),
        _ => None,
    }
}
/// A token the user chose to remember (useSaved) is read from the
/// encrypted settings here and never sent to the dashboard. Without
/// that choice a token is used for the one call and dropped.
fn deploy_token(settings: &Value, b: &Value) -> Result<String, GatewayError> {
    if b.get("useSaved").and_then(Value::as_bool) != Some(true) {
        return Ok(match b.get("token") {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        });
    }
    let platform = platform_of(b.get("platform"))?;
    match settings
        .pointer(&format!("/deployTokens/{platform}"))
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
    {
        Some(saved) => Ok(saved.to_string()),
        None => Err(err(
            400,
            format!(
                "No {} token is saved. Paste a token to continue.",
                platform_label(&platform)
            ),
        )),
    }
}
fn deploy_account(settings: &Value, b: &Value) -> Result<String, GatewayError> {
    let platform = platform_of(b.get("platform"))?;
    let raw = truthy_string(b, "accountId")
        .or_else(|| truthy_string(b, "orgDomain"))
        .unwrap_or_default()
        .trim()
        .to_string();
    if !raw.is_empty() {
        return Ok(raw);
    }
    if b.get("useSaved").and_then(Value::as_bool) == Some(true) {
        return Ok(settings
            .pointer(&format!("/deployAccounts/{platform}"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string());
    }
    Ok(String::new())
}
/// An existing relay is changed only in the account it was deployed
/// to; a remembered/typed account for another Cloudflare/Deno
/// account would update or remove a same-named relay there instead.
fn relay_account(settings: &Value, b: &Value, deployed: &Value) -> Result<String, GatewayError> {
    let asked = deploy_account(settings, b)?.to_lowercase();
    let account = s(deployed, "account");
    if !account.is_empty() {
        if !asked.is_empty()
            && asked != account.to_lowercase()
            && asked.split('.').next().unwrap_or_default() != account.to_lowercase()
        {
            return Err(GatewayError::typed(
                409,
                "wrong_account",
                format!(
                    "This relay was deployed to {} {}. Use a token for that account; nothing was changed.",
                    if s(b, "platform") == "deno" {
                        "Deno organization"
                    } else {
                        "Cloudflare account"
                    },
                    account
                ),
            ));
        }
        return Ok(account);
    }
    deploy_account(settings, b)
}
fn remember_deploy(settings: &mut Value, platform: &str, token: &str, account: Option<&str>) {
    if settings
        .get("deployTokens")
        .and_then(Value::as_object)
        .is_none()
    {
        settings["deployTokens"] = json!({});
    }
    settings["deployTokens"][platform] = json!(token.trim());
    if matches!(platform, "cloudflare" | "deno") {
        if let Some(account) = account.filter(|a| !a.is_empty()) {
            if settings
                .get("deployAccounts")
                .and_then(Value::as_object)
                .is_none()
            {
                settings["deployAccounts"] = json!({});
            }
            settings["deployAccounts"][platform] = json!(account.trim().to_lowercase());
        }
    }
}
/// What a deployed relay is called on its platform: stored when
/// Polygate deployed it, or read from the route's name for relays
/// deployed by earlier versions.
fn deployed_of(route: &Value) -> Option<Value> {
    if s(route, "kind") != "relay" {
        return None;
    }
    if let Some(deployed) = route.get("deployed").filter(|d| d.is_object()) {
        return Some(deployed.clone());
    }
    // /^(Vercel|Netlify|Cloudflare|Deno Deploy) relay(?: ([a-z]{3}\d))? \(([a-z0-9][a-z0-9-]*)\)$/
    let name = s(route, "name");
    let (label, rest) = ["Deno Deploy", "Vercel", "Netlify", "Cloudflare"]
        .iter()
        .find_map(|label| {
            name.strip_prefix(&format!("{label} relay"))
                .map(|rest| (*label, rest))
        })?;
    let after = rest.strip_prefix(' ')?;
    let (region, rest) = {
        if after.len() > 5
            && after.is_ascii()
            && after[..3].chars().all(|c| c.is_ascii_lowercase())
            && after[3..4].chars().all(|c| c.is_ascii_digit())
            && after[4..].starts_with(" (")
        {
            (Some(after[..4].to_string()), &after[4..])
        } else if after.starts_with('(') {
            (None, rest)
        } else {
            return None;
        }
    };
    let inner = rest.strip_prefix(" (")?.strip_suffix(')')?;
    if inner.is_empty()
        || !inner
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        || !inner
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return None;
    }
    let platform = if label == "Deno Deploy" {
        "deno".to_string()
    } else {
        label.to_lowercase()
    };
    let mut deployed = json!({ "platform": platform, "name": inner });
    if let Some(region) = region {
        deployed["region"] = json!(region);
    }
    Some(deployed)
}
fn relay_route(settings: &Value, id: Option<&Value>) -> Result<Value, GatewayError> {
    settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| {
            routes
                .iter()
                .find(|r| Some(&r["id"]) == id && s(r, "kind") == "relay")
                .cloned()
        })
        .ok_or_else(|| err(404, "Relay not found"))
}
fn with_platform(b: &Value, platform: &str) -> Value {
    let mut body = b.clone();
    body["platform"] = json!(platform);
    body
}

async fn relays_inspect(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    if s(&b, "platform") != "vercel" {
        return Err(err(400, "Only Vercel accounts can be inspected"));
    }
    let settings = state.settings_snapshot();
    let token = deploy_token(&settings, &b)?;
    let plan = crate::relays::RelayDeployer::production()
        .inspect_vercel(&token, truthy_string(&b, "teamId").as_deref())
        .await?;
    Ok(json_response(200, plan))
}

async fn relays_deploy(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let platform = platform_of(b.get("platform"))?;
    let settings = state.settings_snapshot();
    let token = deploy_token(&settings, &b)?;
    let account_id = deploy_account(&settings, &b)?;
    let result = crate::relays::RelayDeployer::production()
        .deploy_relay(&crate::relays::DeployInput {
            platform: platform.clone(),
            token: token.clone(),
            name: truthy_string(&b, "name"),
            region: truthy_string(&b, "region"),
            team_id: truthy_string(&b, "teamId"),
            runtime: if s(&b, "runtime") == "node" {
                Some("node".into())
            } else {
                None
            },
            account_id: if account_id.is_empty() {
                None
            } else {
                Some(account_id)
            },
            update: None,
        })
        .await?;
    let mut deployed = json!({ "platform": platform, "name": result.name });
    if let Some(region) = &result.region {
        deployed["region"] = json!(region);
    }
    if let Some(site_id) = &result.site_id {
        deployed["siteId"] = json!(site_id);
    }
    if let Some(account) = &result.account {
        deployed["account"] = json!(account);
    }
    if platform == "vercel" {
        if let Some(team) = truthy_string(&b, "teamId") {
            deployed["team"] = json!(team);
        }
        deployed["runtime"] = json!(if s(&b, "runtime") == "node" {
            "node"
        } else {
            "bun"
        });
    }
    let route_id = format!("r-{}", random_hex(4));
    let route_name: String = format!(
        "{} relay{} ({})",
        platform_label(&platform),
        result
            .region
            .as_ref()
            .map(|r| format!(" {r}"))
            .unwrap_or_default(),
        result.name
    )
    .chars()
    .take(80)
    .collect();
    let mut route = json!({
        "id": route_id,
        "name": route_name,
        "kind": "relay",
        "url": result.url,
        "token": result.access_token,
        "enabled": true,
        "models": [],
        "deployed": deployed,
    });
    if result.buffered {
        route["buffered"] = json!(true);
    }
    if let Some(only) = &result.only {
        route["only"] = json!(only);
    }
    let remember = b.get("remember").and_then(Value::as_bool) == Some(true)
        && b.get("useSaved").and_then(Value::as_bool) != Some(true);
    let account = result.account.clone();
    state.update_settings(|settings| {
        if settings.get("routes").and_then(Value::as_array).is_none() {
            settings["routes"] = json!([]);
        }
        if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
            routes.push(route);
        }
        if remember {
            remember_deploy(settings, &platform, &token, account.as_deref());
        }
        Ok(())
    })?;
    let mut out = json!({
        "ok": true,
        "id": route_id,
        "name": result.name,
        "url": result.url,
        "platform": result.platform,
        "runtime": result.runtime,
        "reachable": result.reachable,
        "status": result.status,
        "detail": result.detail,
    });
    if let Some(region) = &result.region {
        out["region"] = json!(region);
    }
    if let Some(only) = &result.only {
        out["only"] = json!(only);
    }
    Ok(json_response(200, out))
}

async fn relays_update(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let route = relay_route(&settings, b.get("id"))?;
    let deployed = deployed_of(&route).ok_or_else(|| {
        err(
            400,
            "Polygate did not deploy this relay, so it cannot update it. Deploy a new one instead.",
        )
    })?;
    if s(&route, "token").is_empty() {
        return Err(err(
            400,
            "This relay has no access token saved, so it cannot be updated",
        ));
    }
    let platform = s(&deployed, "platform");
    let body_with_platform = with_platform(&b, &platform);
    let token = deploy_token(&settings, &body_with_platform)?;
    let account_id = relay_account(&settings, &body_with_platform, &deployed)?;
    let result = crate::relays::RelayDeployer::production()
        .deploy_relay(&crate::relays::DeployInput {
            platform: platform.clone(),
            token: token.clone(),
            name: Some(s(&deployed, "name")),
            region: truthy_string(&deployed, "region"),
            team_id: truthy_string(&deployed, "team"),
            runtime: truthy_string(&deployed, "runtime"),
            account_id: if account_id.is_empty() {
                None
            } else {
                Some(account_id)
            },
            update: Some(crate::relays::DeployUpdate {
                access: s(&route, "token"),
                site_id: truthy_string(&deployed, "siteId"),
            }),
        })
        .await?;
    let route_id = s(&route, "id");
    let route_name = s(&route, "name");
    let remember = b.get("remember").and_then(Value::as_bool) == Some(true)
        && b.get("useSaved").and_then(Value::as_bool) != Some(true);
    let mut next_deployed = deployed.clone();
    next_deployed["name"] = json!(result.name);
    if let Some(site_id) = &result.site_id {
        next_deployed["siteId"] = json!(site_id);
    }
    if let Some(account) = &result.account {
        next_deployed["account"] = json!(account);
    }
    let account = result.account.clone();
    let url = result.url.clone();
    let buffered = result.buffered;
    let reachable = result.reachable;
    state.update_settings(|settings| {
        if let Some(route) = settings
            .get_mut("routes")
            .and_then(Value::as_array_mut)
            .and_then(|routes| {
                routes
                    .iter_mut()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(&route_id))
            })
        {
            route["url"] = json!(url);
            if buffered {
                route["buffered"] = json!(true);
            } else if let Some(obj) = route.as_object_mut() {
                obj.remove("buffered");
            }
            route["deployed"] = next_deployed;
            if reachable {
                route["status"] = json!("healthy");
            }
        }
        if remember {
            remember_deploy(settings, &platform, &token, account.as_deref());
        }
        Ok(())
    })?;
    state.log_event(
        "info",
        "relays",
        &format!(
            "{route_name} updated to the current relay code{}",
            if reachable {
                ""
            } else {
                " (not answering yet)"
            }
        ),
    );
    Ok(json_response(
        200,
        json!({
            "ok": true,
            "id": route_id,
            "url": result.url,
            "reachable": result.reachable,
            "status": result.status,
            "detail": result.detail,
        }),
    ))
}

async fn relays_remove(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let route = relay_route(&settings, b.get("id"))?;
    let deployed = deployed_of(&route).ok_or_else(|| {
        err(
            400,
            "Polygate did not deploy this relay, so there is nothing for it to remove on a platform. Delete the route instead.",
        )
    })?;
    // Nothing is removed from the platform while the route cannot
    // be deleted here.
    assert_route_deletable(&settings, &s(&route, "id"))?;
    let platform = s(&deployed, "platform");
    let body_with_platform = with_platform(&b, &platform);
    let token = deploy_token(&settings, &body_with_platform)?;
    let account_id = relay_account(&settings, &body_with_platform, &deployed)?;
    crate::relays::RelayDeployer::production()
        .remove_from_platform(
            &platform,
            &token,
            &s(&deployed, "name"),
            truthy_string(&deployed, "siteId").as_deref(),
            if account_id.is_empty() {
                None
            } else {
                Some(account_id.as_str())
            },
            truthy_string(&deployed, "team").as_deref(),
        )
        .await?;
    let route_id = s(&route, "id");
    let route_name = s(&route, "name");
    let remember = b.get("remember").and_then(Value::as_bool) == Some(true)
        && b.get("useSaved").and_then(Value::as_bool) != Some(true);
    state.update_settings(|settings| {
        if remember {
            remember_deploy(
                settings,
                &platform,
                &token,
                if account_id.is_empty() {
                    None
                } else {
                    Some(account_id.as_str())
                },
            );
        }
        delete_route_mut(settings, &route_id);
        Ok(())
    })?;
    state.log_event(
        "info",
        "relays",
        &format!(
            "{route_name} removed from {} and from Polygate",
            platform_label(&platform)
        ),
    );
    ok()
}

// --- keys (keys.ts) -------------------------------------------------------------

fn whole(v: &Value, lo: i64, hi: i64, label: &str) -> Result<Option<i64>, GatewayError> {
    match v {
        Value::Null => Ok(None),
        Value::String(text) if text.is_empty() => Ok(None),
        Value::Number(n) if n.as_f64() == Some(0.0) => Ok(None),
        _ => {
            let n = match v {
                Value::Number(n) => n.as_f64(),
                Value::String(text) => text.parse::<f64>().ok(),
                _ => None,
            };
            match n {
                Some(n) if n.is_finite() && n >= lo as f64 && n <= hi as f64 => {
                    Ok(Some(n.floor() as i64))
                }
                _ => Err(err(400, format!("{label} must be between {lo} and {hi}"))),
            }
        }
    }
}

fn key_fields(
    state: &AppState,
    b: &Value,
    saved: Option<&Value>,
) -> Result<Map<String, Value>, GatewayError> {
    let mut out = Map::new();
    if let Some(name) = b.get("name") {
        let name = name.as_str().unwrap_or("");
        out.insert(
            "name".into(),
            json!(if name.is_empty() {
                "API key".to_string()
            } else {
                name.chars().take(80).collect()
            }),
        );
    }
    if let Some(limit) = b.get("limit") {
        out.insert(
            "limit".into(),
            json!(whole(limit, 1, 64, "Concurrent limit")?.unwrap_or(0)),
        );
    }
    for (field, lo, hi, label) in [
        ("rpm", 1, 100000, "Requests per minute"),
        ("tpm", 1, 1_000_000_000, "Tokens per minute"),
        ("budget", 1, 1_000_000_000_000, "Token budget"),
    ] {
        if let Some(v) = b.get(field) {
            match whole(v, lo, hi, label)? {
                Some(n) => {
                    out.insert(field.into(), json!(n));
                }
                None => {
                    out.insert(field.into(), Value::Null);
                }
            }
        }
    }
    if let Some(models) = b.get("models") {
        let grants: Vec<String> = models
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter(|text| text.chars().count() < 200)
                    .take(200)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let catalog = state.models_snapshot();
        let mut kinds = Map::new();
        for grant in &grants {
            let saved_kind = saved.and_then(|saved| {
                let saved_models: Vec<&str> = saved
                    .get("models")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                if saved_models.contains(&grant.as_str()) {
                    Some(
                        saved
                            .pointer(&format!(
                                "/modelGrantKinds/{}",
                                grant.replace('~', "~0").replace('/', "~1")
                            ))
                            .and_then(Value::as_str)
                            .map(|k| {
                                if k == "upstream" {
                                    "upstream"
                                } else {
                                    "qualified"
                                }
                            })
                            .unwrap_or(if grant.contains('/') {
                                "qualified"
                            } else {
                                "upstream"
                            }),
                    )
                } else {
                    None
                }
            });
            let kind = saved_kind.unwrap_or_else(|| {
                if catalog
                    .iter()
                    .any(|m| m.get("id").and_then(Value::as_str) == Some(grant))
                {
                    "qualified"
                } else if catalog
                    .iter()
                    .any(|m| m.get("upstreamId").and_then(Value::as_str) == Some(grant))
                {
                    "upstream"
                } else if grant.contains('/') {
                    "qualified"
                } else {
                    "upstream"
                }
            });
            kinds.insert(grant.clone(), json!(kind));
        }
        out.insert("models".into(), json!(grants));
        out.insert("modelGrantKinds".into(), Value::Object(kinds));
    }
    if let Some(expires) = b.get("expiresAt") {
        if expires.is_null() || expires.as_str() == Some("") || expires.as_i64() == Some(0) {
            out.insert("expiresAt".into(), Value::Null);
        } else {
            let t = expires
                .as_i64()
                .or_else(|| expires.as_str().and_then(parse_date_ms))
                .ok_or_else(|| err(400, "Expiry must be a date in the future"))?;
            if t < now_ms() {
                return Err(err(400, "Expiry must be a date in the future"));
            }
            out.insert("expiresAt".into(), json!(t));
        }
    }
    if let Some(enabled) = b.get("enabled") {
        out.insert("enabled".into(), json!(enabled.as_bool().unwrap_or(false)));
    }
    Ok(out)
}

/// Date.parse subset: ISO date / datetime (Z or ±hh:mm offset).
/// Other Date.parse formats are rejected (documented gap).
fn parse_date_ms(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    let (date, time) = match raw.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (raw, None),
    };
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days-from-civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut ms = days * 86_400_000;
    if let Some(time) = time {
        let (time, offset_ms) = if let Some(t) = time.strip_suffix('Z') {
            (t, 0i64)
        } else if let Some(i) = time.rfind(['+', '-']) {
            let (t, off) = time.split_at(i);
            let sign = if off.starts_with('+') { 1 } else { -1 };
            let mut op = off[1..].split(':');
            let oh: i64 = op.next()?.parse().ok()?;
            let om: i64 = op.next().unwrap_or("0").parse().ok()?;
            (t, sign * (oh * 60 + om) * 60_000)
        } else {
            (time, 0)
        };
        let mut tp = time.split(':');
        let h: i64 = tp.next()?.parse().ok()?;
        let m: i64 = tp.next().unwrap_or("0").parse().ok()?;
        let sec: f64 = tp.next().unwrap_or("0").parse().ok()?;
        if h > 24 || m > 59 || sec >= 60.0 {
            return None;
        }
        ms += ((h * 60 + m) * 60) * 1000 + (sec * 1000.0) as i64 - offset_ms;
    }
    Some(ms)
}

fn create_key(state: &AppState, b: &Value) -> Result<Value, GatewayError> {
    let fields = key_fields(state, b, None)?;
    let mut key = json!({
        "id": new_uuid(), "name": "Coding client",
        "value": format!("pg_{}", random_hex(24)),
        "enabled": true, "limit": 0, "created": now_ms(),
        "used": 0, "requests": 0,
    });
    if let Some(obj) = key.as_object_mut() {
        for (k, v) in fields {
            if v.is_null() {
                obj.remove(&k);
            } else {
                obj.insert(k, v);
            }
        }
    }
    let saved = key.clone();
    let make_default = b.get("default").and_then(Value::as_bool) == Some(true);
    state.update_settings(|settings| {
        if let Some(keys) = settings.get_mut("keys").and_then(Value::as_array_mut) {
            keys.push(saved.clone());
        }
        if make_default {
            settings["defaultKeyId"] = saved["id"].clone();
        }
        Ok(())
    })?;
    Ok(key)
}

fn update_key(state: &AppState, id: &str, b: &Value) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let saved = settings
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("id").and_then(Value::as_str) == Some(id))
                .cloned()
        })
        .ok_or_else(|| err(404, "Key not found"))?;
    let fields = key_fields(state, b, Some(&saved))?;
    let id_owned = id.to_string();
    let reset = b.get("resetUsage").and_then(Value::as_bool) == Some(true);
    let regenerate = b.get("regenerate").and_then(Value::as_bool) == Some(true);
    let make_default = b.get("default").and_then(Value::as_bool) == Some(true);
    state.update_settings(|settings| {
        if let Some(key) = settings
            .get_mut("keys")
            .and_then(Value::as_array_mut)
            .and_then(|keys| {
                keys.iter_mut()
                    .find(|k| k.get("id").and_then(Value::as_str) == Some(&id_owned))
            })
        {
            if let Some(obj) = key.as_object_mut() {
                for (k, v) in fields {
                    if v.is_null() {
                        obj.remove(&k);
                    } else {
                        obj.insert(k, v);
                    }
                }
            }
            if reset {
                key["used"] = json!(0);
                key["requests"] = json!(0);
            }
            if regenerate {
                key["value"] = json!(format!("pg_{}", random_hex(24)));
            }
        }
        if make_default {
            settings["defaultKeyId"] = json!(id_owned);
        }
        Ok(())
    })?;
    let settings = state.settings_snapshot();
    Ok(settings
        .get("keys")
        .and_then(Value::as_array)
        .and_then(|keys| {
            keys.iter()
                .find(|k| k.get("id").and_then(Value::as_str) == Some(id))
                .cloned()
        })
        .unwrap_or(json!({})))
}

// --- pool settings / proxy sources / notify test --------------------------------

fn pool_settings(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    state.update_settings(|settings| {
        let mut next = settings.get("pool").cloned().unwrap_or(json!({
            "mode": "ready", "deepTest": false, "recheckMinutes": 60,
            "maxTested": 100, "concurrency": 8, "retries": 3,
        }));
        if let Some(mode) = b.get("mode") {
            if !["ready", "selected"].contains(&mode.as_str().unwrap_or("")) {
                return Err(err(400, "Unknown pool mode"));
            }
            next["mode"] = mode.clone();
        }
        for field in ["deepTest", "standby", "keepWarm", "apiCheck"] {
            if let Some(v) = b.get(field) {
                if !v.is_boolean() {
                    return Err(err(400, "Expected a boolean"));
                }
                next[field] = v.clone();
            }
        }
        for (field, lo, hi) in [
            ("recheckMinutes", 5, 1440),
            ("maxTested", 1, 500),
            ("concurrency", 1, 32),
            ("retries", 1, 8),
            ("standbyTarget", 1, 20),
            ("standbyFreshMinutes", 5, 240),
            ("apiMaxLatencyMs", 200, 30000),
            ("apiTimeoutSec", 2, 30),
            ("apiRecheckMinutes", 5, 1440),
        ] {
            if let Some(v) = b.get(field) {
                next[field] = json!(bounded(v, lo, hi)?);
            }
        }
        settings["pool"] = next;
        Ok(())
    })?;
    ok()
}

fn proxy_sources_save(state: &AppState, body: &Bytes) -> GResult {
    let b = body_json(body)?;
    let settings = state.settings_snapshot();
    let current = settings.get("proxyLists").cloned().unwrap_or(json!({
        "builtin": true, "sources": [],
    }));
    let mut next = current.clone();
    if let Some(builtin) = b.get("builtin") {
        next["builtin"] = json!(builtin.as_bool().unwrap_or(false));
    }
    if let Some(sources) = b.get("sources").and_then(Value::as_array) {
        if sources.len() > 200 {
            return Err(err(400, "At most 200 list links"));
        }
        let prior_sources = current
            .get("sources")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut seen: Vec<String> = Vec::new();
        let mut out: Vec<Value> = Vec::new();
        for item in sources {
            let link = url(
                item.get("url").unwrap_or(&Value::Null),
                &["http:", "https:"],
            )?;
            if seen.contains(&link) {
                return Err(err(400, format!("{link} is listed twice")));
            }
            seen.push(link.clone());
            let proto = item
                .get("proto")
                .and_then(Value::as_str)
                .filter(|p| matches!(*p, "http" | "https" | "socks4" | "socks5" | "all"))
                .unwrap_or("all");
            let prior = prior_sources.iter().find(|source| {
                source.get("id") == item.get("id")
                    || source.get("url").and_then(Value::as_str) == Some(&link)
            });
            let mut source = json!({
                "id": prior.and_then(|p| p.get("id").cloned())
                    .unwrap_or_else(|| json!(random_hex(6))),
                "url": link, "proto": proto,
                "enabled": item.get("enabled").and_then(Value::as_bool) != Some(false),
            });
            let label = item
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .chars()
                .take(60)
                .collect::<String>();
            if !label.is_empty() {
                source["label"] = json!(label);
            }
            if let Some(prior) = prior {
                if prior.get("url").and_then(Value::as_str) == Some(&link)
                    && prior.get("proto").and_then(Value::as_str) == Some(proto)
                {
                    for field in ["lastAt", "lastCount", "lastError"] {
                        if let Some(v) = prior.get(field) {
                            source[field] = v.clone();
                        }
                    }
                }
            }
            out.push(source);
        }
        next["sources"] = Value::Array(out);
    }
    let saved = next.clone();
    state.update_settings(|settings| {
        settings["proxyLists"] = saved.clone();
        Ok(())
    })?;
    Ok(json_response(
        200,
        json!({
            "builtin": next.get("builtin").and_then(Value::as_bool) != Some(false),
            "builtinCount": PROXY_SOURCES_COUNT,
            "sources": next.get("sources").cloned().unwrap_or(json!([])),
        }),
    ))
}

async fn notify_test(state: &AppState, body: &Bytes) -> GResult {
    body_json(body)?;
    let settings = state.settings_snapshot();
    if settings
        .pointer("/notify/webhookUrl")
        .and_then(Value::as_str)
        .unwrap_or("")
        .is_empty()
    {
        return Err(err(400, "Save a webhook URL first"));
    }
    // testWebhook(): insert the item, deliver forced (ignores the
    // minimum level), and report what really happened.
    state.push_notice(
        "Test notification",
        "If you can read this, the webhook works.",
        "warning",
    );
    state
        .deliver_webhook(
            "Test notification",
            "If you can read this, the webhook works.",
            "warning",
            true,
        )
        .await
        .map_err(|e| {
            GatewayError::typed(
                502,
                "webhook_failed",
                format!("The webhook did not accept the test message: {e}"),
            )
        })?;
    ok()
}
