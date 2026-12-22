//! Z.ai / DeepAI admin surface + DeepAI extension endpoints
//! (original `backend/admin.ts` zai/deepai blocks and
//! `backend/deepai.ts` extension handlers).
//!
//! Implemented: account/pool state, availability, settings, account
//! CRUD, zai import/import-bulk/refresh/refresh-all/export/export-all/
//! purge-drained/breaker-reset, deepai add/probe/probe-all/usage/
//! detect-lane/settings, and the five DeepAI extensions. Remaining
//! zai surfaces are in `admin_zai.rs`, remaining deepai surfaces
//! (OAuth login, import-app/app-status, routing/*) in
//! `admin_deepai.rs`, both dispatched before this module; zai
//! captcha-cards are ported in `admin_zai.rs` and unknown zai
//! subroutes answer the original 404.
//!
//! Upstream calls ride the provider's resolved exit plan
//! (`RouteClient::planned`: direct/proxy/relay/pool/WARP/Psiphon/
//! Surfshark/Tor), fail-closed, never a silent direct dial. Account
//! mutations made by
//! inference land in shared in-memory settings; admin routes here
//! persist immediately via `AppState::update_settings`.
//!
//! Password disclosure: the original gates on loopback client IP with
//! no forwarded headers. This gateway has no ConnectInfo in the admin
//! path, so the existing local-trust signal is used instead — desktop
//! mode or the local manager token (`can_manage_local`) AND no
//! forwarded headers. Conservative: never looser than manager trust.

use crate::gateway::{json_response, now_ms, route_for_provider, AppState, GResult, GatewayError};
use crate::providers_deepai as deepai;
use crate::providers_zai as zai;
use axum::body::Bytes;
use axum::http::{HeaderMap, Method};
use axum::response::Response;
use serde_json::{json, Value};

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}
fn err_typed(status: u16, ty: &str, message: impl Into<String>) -> GatewayError {
    GatewayError::typed(status, ty, message)
}

fn body_json(body: &Bytes) -> Result<Value, GatewayError> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
        .map_err(|_| err_typed(400, "invalid_request_error", "Request body must be JSON"))
}

/// `{...a, ...b}` object merge (b wins).
fn merge(a: Value, b: Value) -> Value {
    let mut out = match a {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    if let Value::Object(map) = b {
        for (k, v) in map {
            out.insert(k, v);
        }
    }
    Value::Object(out)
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

fn forwarded(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("forwarded")
        || headers.contains_key("x-real-ip")
}

fn local_direct(state: &AppState, headers: &HeaderMap, manager: bool) -> bool {
    !forwarded(headers) && state.can_manage_local(manager)
}

fn provider_by_kind(settings: &Value, kind: &str) -> Option<Value> {
    settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|p| zai::s(p, "kind") == kind || zai::s(p, "id") == kind)
                .cloned()
        })
}

/// Exit-plan client for one provider's resolved route (original
/// transport.ts routeForProvider + networkFetch): relay/proxy/pool/
/// WARP/Psiphon/Surfshark/Tor plans ride `RouteClient::planned`,
/// fail-closed — never a silent direct dial, never a not-ported stub.
fn client_for(
    state: &AppState,
    settings: &Value,
    provider: &Value,
    kind: &str,
    target: &str,
) -> Result<crate::providers::RouteClient, GatewayError> {
    let route = route_for_provider(state, settings, provider)?;
    crate::providers::RouteClient::planned(&route, kind, target).map_err(|e| match e {
        crate::providers::UpstreamError::Unsupported(m) => err(501, m),
        crate::providers::UpstreamError::Gateway(status, ty, m) => err_typed(status, ty, m),
        crate::providers::UpstreamError::Transport(m) => err_typed(502, "upstream_error", m),
    })
}

fn deepai_client(
    state: &AppState,
    settings: &Value,
    provider: Option<&Value>,
) -> Result<crate::providers::RouteClient, GatewayError> {
    let fallback = json!({ "id": "deepai", "kind": "deepai" });
    let provider = provider.unwrap_or(&fallback);
    let target = deepai::model_url(settings, Some(provider), "");
    client_for(state, settings, provider, "deepai", &target)
}

fn persist_now(state: &AppState) -> Result<(), GatewayError> {
    state.update_settings(|_| Ok(()))
}

fn zai_public(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    let now = now_ms();
    merge(
        zai::public_accounts(&settings, now),
        json!({ "pool": zai::availability(&settings, now) }),
    )
}

fn known_zai(settings: &Value, id: &Value) -> Result<String, GatewayError> {
    let id = id.as_str().unwrap_or_default();
    if zai::accounts(settings)
        .iter()
        .any(|a| zai::s(a, "id") == id)
    {
        Ok(id.to_string())
    } else {
        Err(err(404, "That Z.ai account is not in the list"))
    }
}

fn known_deepai(settings: &Value, id: &Value) -> Result<String, GatewayError> {
    let id = id.as_str().unwrap_or_default();
    if deepai::accounts(settings)
        .iter()
        .any(|a| deepai::s(a, "id") == id)
    {
        Ok(id.to_string())
    } else {
        Err(err(404, "That DeepAI account is not in the list"))
    }
}

/// importAccount(): parse, balance-check against the provider base,
/// then save. Balance failure aborts before saving, as the original.
async fn zai_import_one(
    state: &AppState,
    raw: &Value,
    source: &str,
) -> Result<Value, GatewayError> {
    let now = now_ms();
    let imported = zai::parse_import(raw, now).map_err(|m| err(400, m))?;
    let settings = state.settings_snapshot();
    let provider = provider_by_kind(&settings, "zai").unwrap_or_else(|| json!({}));
    let client = client_for(
        state,
        &settings,
        &provider,
        "zai",
        &zai::base_url(&provider),
    )?;
    let old = zai::accounts(&settings)
        .into_iter()
        .find(|a| zai::s(a, "id") == zai::s(&imported, "id"));
    let device_mid = {
        let from_import = zai::s(&imported, "deviceMid");
        if !from_import.is_empty() {
            from_import
        } else if let Some(old) = &old {
            let from_old = zai::s(old, "deviceMid");
            if from_old.is_empty() {
                crate::settings::new_uuid()
            } else {
                from_old
            }
        } else {
            crate::settings::new_uuid()
        }
    };
    let mut imported = imported;
    imported["deviceMid"] = json!(device_mid);
    let balance = zai::fetch_balance(
        &client,
        &settings,
        &zai::base_url(&provider),
        &zai::s(&imported, "token"),
        &device_mid,
    )
    .await
    .map_err(|(status, message)| err(status, message))?;
    let source = source.to_string();
    state.update_settings(|settings| {
        zai::save_imported(settings, &imported, &source, Some(&balance), now_ms())
            .map_err(|(status, message)| err(status, message))
    })
}

async fn zai_refresh_one(state: &AppState, id: &str) -> Result<(), GatewayError> {
    let settings = state.settings_snapshot();
    let account = zai::accounts(&settings)
        .into_iter()
        .find(|a| zai::s(a, "id") == id)
        .ok_or_else(|| err(404, "That Z.ai account is not in the list"))?;
    let provider = provider_by_kind(&settings, "zai").unwrap_or_else(|| json!({}));
    let client = client_for(
        state,
        &settings,
        &provider,
        "zai",
        &zai::base_url(&provider),
    )?;
    let balance = zai::fetch_balance(
        &client,
        &settings,
        &zai::base_url(&provider),
        &zai::s(&account, "token"),
        &zai::s(&account, "deviceMid"),
    )
    .await
    .map_err(|(status, message)| err(status, message))?;
    let id = id.to_string();
    state.update_settings(|settings| {
        let z = zai::ensure_zai(settings);
        if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
            if let Some(account) = list.iter_mut().find(|a| zai::s(a, "id") == id) {
                zai::commit_balance(account, &balance, now_ms());
            }
        }
        Ok(())
    })
}

/// Admin dispatch for the implemented zai/deepai routes. `None` means
/// "not implemented here" — the caller falls through to explicit 501.
#[allow(clippy::too_many_arguments)]
pub async fn handle(
    state: &AppState,
    method: &Method,
    path: &str,
    _query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    manager: bool,
) -> Option<GResult> {
    let route = (method.as_str(), path);
    let result: GResult = match route {
        // ---- Z.ai ----
        ("GET", "/admin/zai") => {
            let settings = state.settings_snapshot();
            let now = now_ms();
            let mut out = merge(
                zai::public_accounts(&settings, now),
                json!({ "pool": zai::availability(&settings, now) }),
            );
            out["settings"] = zai::settings_public(&settings);
            Ok(json_response(200, out))
        }
        ("GET", "/admin/zai/availability") => {
            let settings = state.settings_snapshot();
            Ok(json_response(200, zai::availability(&settings, now_ms())))
        }
        ("GET", "/admin/zai/login/status") => Ok(json_response(200, json!({ "state": "idle" }))),
        ("POST", "/admin/zai/login/cancel") => {
            let _ = body_json(body);
            Ok(json_response(200, json!({ "state": "idle" })))
        }
        ("POST", "/admin/zai/import") => match body_json(body) {
            Ok(b) => {
                match zai_import_one(state, b.get("text").unwrap_or(&Value::Null), "import").await {
                    Ok(r) => {
                        let settings = state.settings_snapshot();
                        Ok(json_response(
                            200,
                            merge(r, zai::public_accounts(&settings, now_ms())),
                        ))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/import-bulk") => match body_json(body) {
            Ok(b) => zai_import_bulk(state, &b).await,
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/account") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_zai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => match state.update_settings(|settings| {
                        zai::update_account(settings, &id, &b).map_err(|m| err(400, m))
                    }) {
                        Ok(()) => Ok(json_response(200, zai_public(state))),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/refresh") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_zai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => match zai_refresh_one(state, &id).await {
                        Ok(()) => Ok(json_response(200, zai_public(state))),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/refresh-all") => {
            let _ = body_json(body);
            let settings = state.settings_snapshot();
            let ids: Vec<String> = zai::accounts(&settings)
                .iter()
                .map(|a| zai::s(a, "id"))
                .collect();
            let mut refreshed = 0;
            let mut failed: Vec<Value> = Vec::new();
            for id in &ids {
                match zai_refresh_one(state, id).await {
                    Ok(()) => refreshed += 1,
                    Err(e) => failed.push(json!({ "id": id, "error": e.message })),
                }
            }
            let settings = state.settings_snapshot();
            let now = now_ms();
            let mut out = merge(
                json!({ "refreshed": refreshed, "failed": failed }),
                zai::public_accounts(&settings, now),
            );
            out["pool"] = zai::availability(&settings, now);
            Ok(json_response(200, out))
        }
        ("POST", "/admin/zai/remove") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_zai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => match state.update_settings(|settings| {
                        zai::remove_account(settings, &id);
                        Ok(())
                    }) {
                        Ok(()) => Ok(json_response(200, zai_public(state))),
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/purge-drained") => match body_json(body) {
            Ok(b) => {
                let include_dead = b.get("includeDead").and_then(Value::as_bool) == Some(true);
                let reviewed: Option<std::collections::HashSet<String>> =
                    b.get("reviewed").map(|reviewed| {
                        reviewed
                            .as_array()
                            .map(|ids| {
                                ids.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default()
                    });
                match state.update_settings(|settings| {
                    Ok(zai::purge_drained_reviewed(
                        settings,
                        include_dead,
                        reviewed.as_ref(),
                        now_ms(),
                    ))
                }) {
                    Ok(r) => Ok(json_response(200, merge(r, zai_public(state)))),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/export") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_zai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => {
                        let include = local_direct(state, headers, manager);
                        match zai::export_account(&settings, &id, include) {
                            Some(out) => Ok(no_store(json_response(200, out))),
                            None => Err(err(404, "That Z.ai account is not in the list")),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/export-all") => {
            let _ = body_json(body);
            let settings = state.settings_snapshot();
            let include = local_direct(state, headers, manager);
            Ok(no_store(json_response(
                200,
                zai::export_all(&settings, include, now_ms()),
            )))
        }
        ("POST", "/admin/zai/account/password") => {
            if !local_direct(state, headers, manager) {
                Err(err(
                    403,
                    "Account passwords are available on the gateway computer only",
                ))
            } else {
                match body_json(body) {
                    Ok(b) => {
                        let settings = state.settings_snapshot();
                        match known_zai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                            Ok(id) => {
                                let password = zai::accounts(&settings)
                                    .into_iter()
                                    .find(|a| zai::s(a, "id") == id)
                                    .and_then(|a| {
                                        a.get("password")
                                            .cloned()
                                            .filter(|p| zai::usable_password(Some(p)))
                                    })
                                    .unwrap_or_else(|| json!(""));
                                Ok(no_store(json_response(
                                    200,
                                    json!({ "password": password }),
                                )))
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
        ("POST", "/admin/zai/breaker/reset") => {
            let _ = body_json(body);
            zai::breaker_reset();
            Ok(json_response(
                200,
                json!({ "ok": true, "breaker": zai::breaker_status(now_ms()) }),
            ))
        }
        ("POST", "/admin/zai/settings") => match body_json(body) {
            Ok(b) => zai_settings_save(state, &b),
            Err(e) => Err(e),
        },
        // ---- DeepAI ----
        ("GET", "/admin/deepai") => {
            let settings = state.settings_snapshot();
            Ok(json_response(
                200,
                deepai::state_payload(&settings, now_ms()),
            ))
        }
        ("GET", "/admin/deepai/availability") => {
            let settings = state.settings_snapshot();
            Ok(json_response(
                200,
                deepai::availability(&settings, now_ms()),
            ))
        }
        ("GET", "/admin/deepai/login/status") => Ok(json_response(
            200,
            json!({ "id": "", "running": false, "status": "idle" }),
        )),
        ("POST", "/admin/deepai/login/cancel") => {
            let _ = body_json(body);
            Ok(json_response(
                200,
                json!({ "id": "", "running": false, "status": "idle" }),
            ))
        }
        ("POST", "/admin/deepai/add") => match body_json(body) {
            Ok(b) => {
                let null = Value::Null;
                match state.update_settings(|settings| {
                    deepai::add_manual_account(
                        settings,
                        b.get("apiKey").unwrap_or(&null),
                        b.get("name").unwrap_or(&null),
                        b.get("group").unwrap_or(&null),
                        b.get("isPro").unwrap_or(&null),
                        now_ms(),
                    )
                    .map_err(|(status, message)| err(status, message))
                }) {
                    Ok(r) => {
                        let settings = state.settings_snapshot();
                        Ok(json_response(
                            200,
                            merge(r, deepai::state_payload(&settings, now_ms())),
                        ))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/account") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_deepai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => match state.update_settings(|settings| {
                        deepai::update_account(settings, &id, &b, now_ms())
                            .map_err(|(status, message)| err(status, message))
                    }) {
                        Ok(updated) => {
                            let settings = state.settings_snapshot();
                            Ok(json_response(
                                200,
                                merge(
                                    json!({ "account": updated }),
                                    deepai::state_payload(&settings, now_ms()),
                                ),
                            ))
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/remove") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_deepai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => match state.update_settings(|settings| {
                        deepai::remove_account(settings, &id)
                            .map_err(|(status, message)| err(status, message))
                    }) {
                        Ok(()) => {
                            let settings = state.settings_snapshot();
                            Ok(json_response(
                                200,
                                deepai::state_payload(&settings, now_ms()),
                            ))
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/probe") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_deepai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => {
                        let account = deepai::accounts(&settings)
                            .into_iter()
                            .find(|a| deepai::s(a, "id") == id)
                            .unwrap_or_else(|| json!({}));
                        let provider = deepai::provider_of(&settings);
                        match deepai_client(state, &settings, provider.as_ref()) {
                            Ok(client) => {
                                let probe = deepai::probe_theos(
                                    &client,
                                    &state.settings,
                                    provider.as_ref(),
                                    &account,
                                    true,
                                )
                                .await;
                                let _ = persist_now(state);
                                let settings = state.settings_snapshot();
                                Ok(json_response(
                                    200,
                                    merge(
                                        json!({ "probe": probe }),
                                        deepai::state_payload(&settings, now_ms()),
                                    ),
                                ))
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/probe-all") => match body_json(body) {
            Ok(b) => {
                let stale_only = b.get("staleOnly").and_then(Value::as_bool) == Some(true);
                let group = b
                    .get("group")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let settings = state.settings_snapshot();
                let provider = deepai::provider_of(&settings);
                match deepai_client(state, &settings, provider.as_ref()) {
                    Ok(client) => {
                        let now = now_ms();
                        let targets: Vec<Value> = deepai::accounts(&settings)
                            .into_iter()
                            .filter(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
                            .filter(|a| {
                                group.is_empty()
                                    || deepai::s(a, "group").eq_ignore_ascii_case(&group)
                                    || (deepai::s(a, "group").is_empty()
                                        && group.eq_ignore_ascii_case("default"))
                            })
                            .filter(|a| {
                                !stale_only
                                    || a.get("theos")
                                        .and_then(|t| t.get("checkedAt"))
                                        .and_then(Value::as_i64)
                                        .map(|checked| now - checked > 15 * 60_000)
                                        .unwrap_or(true)
                            })
                            .collect();
                        let mut probed = 0;
                        let mut ok_count = 0;
                        let mut results: Vec<Value> = Vec::new();
                        for account in &targets {
                            let probe = deepai::probe_theos(
                                &client,
                                &state.settings,
                                provider.as_ref(),
                                account,
                                false,
                            )
                            .await;
                            probed += 1;
                            if probe.get("ok").and_then(Value::as_bool) == Some(true) {
                                ok_count += 1;
                            }
                            results.push(json!({
                                "id": deepai::s(account, "id"),
                                "ok": probe.get("ok").cloned().unwrap_or(json!(false)),
                                "error": probe.get("error").cloned().unwrap_or(json!("")),
                            }));
                        }
                        let _ = persist_now(state);
                        let settings = state.settings_snapshot();
                        Ok(json_response(
                            200,
                            merge(
                                json!({ "summary": {
                                    "probed": probed, "ok": ok_count,
                                    "failed": probed - ok_count, "results": results,
                                }}),
                                deepai::state_payload(&settings, now_ms()),
                            ),
                        ))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/usage") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_deepai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => {
                        let account = deepai::accounts(&settings)
                            .into_iter()
                            .find(|a| deepai::s(a, "id") == id)
                            .unwrap_or_else(|| json!({}));
                        let provider = deepai::provider_of(&settings);
                        match deepai_client(state, &settings, provider.as_ref()) {
                            Ok(client) => match deepai::usage_summary(
                                &client,
                                &settings,
                                provider.as_ref(),
                                &account,
                            )
                            .await
                            {
                                Ok(usage) => Ok(json_response(
                                    200,
                                    json!({
                                        "account": id,
                                        "username": deepai::s(&account, "name"),
                                        "usage": usage,
                                    }),
                                )),
                                Err((status, message)) => Err(err(status, message)),
                            },
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/detect-lane") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                let wanted = b.get("id").and_then(Value::as_str).unwrap_or_default();
                let account = if !wanted.is_empty() {
                    deepai::accounts(&settings)
                        .into_iter()
                        .find(|a| deepai::s(a, "id") == wanted)
                } else {
                    deepai::accounts(&settings)
                        .into_iter()
                        .find(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
                };
                match account {
                    None => Err(err(
                        400,
                        "Add or enable a DeepAI account first to probe the lane version",
                    )),
                    Some(account) => {
                        let provider = deepai::provider_of(&settings);
                        match deepai_client(state, &settings, provider.as_ref()) {
                            Ok(client) => {
                                let result = deepai::detect_lane(
                                    &client,
                                    &state.settings,
                                    provider.as_ref(),
                                    &account,
                                )
                                .await;
                                let lane = deepai::s(&result, "lane");
                                if lane.is_empty() {
                                    let message = deepai::s(&result, "error");
                                    Err(err_typed(
                                        502,
                                        "upstream_error",
                                        if message.is_empty() {
                                            "Lane detection failed".to_string()
                                        } else {
                                            message
                                        },
                                    ))
                                } else {
                                    let _ = persist_now(state);
                                    let settings = state.settings_snapshot();
                                    Ok(json_response(
                                        200,
                                        merge(
                                            json!({ "ok": true, "lane": lane }),
                                            deepai::state_payload(&settings, now_ms()),
                                        ),
                                    ))
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/settings") => match body_json(body) {
            Ok(b) => deepai_settings_save(state, headers, manager, &b),
            Err(e) => Err(e),
        },
        _ => return None,
    };
    Some(result)
}

fn no_store(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store, private"),
    );
    resp
}

async fn zai_import_bulk(state: &AppState, b: &Value) -> GResult {
    let raw = b.get("text").or_else(|| b.get("accounts"));
    let items: Vec<String> = match raw {
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.starts_with('{') {
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(parsed)
                        if zai::s(&parsed, "format") == "autozcoder-accounts"
                            && parsed.get("accounts").and_then(Value::as_array).is_some() =>
                    {
                        parsed["accounts"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|x| x.to_string())
                            .collect()
                    }
                    _ => vec![trimmed.to_string()],
                }
            } else if trimmed.starts_with('[') {
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(Value::Array(arr)) => arr
                        .iter()
                        .map(|x| match x {
                            Value::String(text) => text.clone(),
                            other => other.to_string(),
                        })
                        .collect(),
                    _ => return Err(err(400, "Expected a JSON array of accounts.")),
                }
            } else if trimmed.contains("access_token") {
                zai::split_snapshot_blocks(trimmed)
            } else {
                trimmed
                    .lines()
                    .map(|line| line.trim().to_string())
                    .filter(|line| !line.is_empty())
                    .collect()
            }
        }
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|x| match x {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            })
            .collect(),
        _ => {
            return Err(err(
                400,
                "Provide an autozcoder-accounts bundle, JSON array, or lines of tokens.",
            ))
        }
    };
    let mut imported = 0;
    let mut updated = 0;
    let mut failed: Vec<Value> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        match zai_import_one(state, &Value::String(item.clone()), "import").await {
            Ok(r) => {
                if r.get("updated").and_then(Value::as_bool) == Some(true) {
                    updated += 1;
                } else {
                    imported += 1;
                }
            }
            Err(e) => failed.push(json!({ "index": index, "error": e.message })),
        }
    }
    let settings = state.settings_snapshot();
    let now = now_ms();
    let mut out = merge(
        json!({ "imported": imported, "updated": updated, "failed": failed }),
        zai::public_accounts(&settings, now),
    );
    out["pool"] = zai::availability(&settings, now);
    Ok(json_response(200, out))
}

fn zai_settings_save(state: &AppState, b: &Value) -> GResult {
    let settings = state.settings_snapshot();
    let current = zai::zai_state(&settings);
    let mut patch = serde_json::Map::new();
    if let Some(v) = b.get("poolMode") {
        let v = v.as_str().unwrap_or_default();
        if !["pool", "single"].contains(&v) {
            return Err(err(400, "poolMode must be pool or single"));
        }
        patch.insert("poolMode".into(), json!(v));
    }
    if let Some(v) = b.get("strategy") {
        let v = v.as_str().unwrap_or_default();
        if ![
            "drain_first",
            "quota_aware",
            "least_in_flight",
            "lru",
            "round_robin",
        ]
        .contains(&v)
        {
            return Err(err(400, "Unknown Z.ai pool strategy"));
        }
        patch.insert("strategy".into(), json!(v));
    }
    for (field, lo, hi) in [
        ("maxInFlightPerAccount", 0, 64),
        ("maxAttempts", 1, 20),
        ("acquireWaitMs", 0, 60000),
        ("cooldownSec", 0, 3600),
        ("blockedModelCooldownSec", 10, 86400),
        ("balancePollSec", 10, 3600),
        ("refreshLeadSec", 0, 86400),
        ("affinityTtlMs", 0, 86400000),
        ("upstreamReadTimeoutMs", 1, 600000),
    ] {
        if let Some(v) = b.get(field) {
            patch.insert(field.into(), json!(bounded(v, lo, hi)?));
        }
    }
    for field in ["allowTokenRefresh", "bootstrapHarness"] {
        if let Some(v) = b.get(field) {
            patch.insert(field.into(), json!(v.as_bool().unwrap_or(false)));
        }
    }
    if let Some(v) = b.get("clientVersion").and_then(Value::as_str) {
        if !v.trim().is_empty() {
            patch.insert(
                "clientVersion".into(),
                json!(v.trim().chars().take(32).collect::<String>()),
            );
        }
    }
    if let Some(p) = b.get("glm54Reasoning") {
        if !p.is_object() {
            return Err(err(400, "Invalid GLM-5.4 reasoning policy"));
        }
        if let Some(v) = p.get("maxEffort") {
            if !["low", "high", "max"].contains(&v.as_str().unwrap_or_default()) {
                return Err(err(400, "Maximum effort must be low, high or max"));
            }
        }
        if let Some(v) = p.get("thinkingHistory") {
            if !["follow_client", "clear", "preserve"].contains(&v.as_str().unwrap_or_default()) {
                return Err(err(400, "Unknown thinking history policy"));
            }
        }
        for k in ["enabled", "discussBeforeDiverging", "executionPacing"] {
            if let Some(v) = p.get(k) {
                if !v.is_boolean() {
                    return Err(err(400, format!("{k} must be a boolean")));
                }
            }
        }
        let mut merged = current.get("glm54Reasoning").cloned().unwrap_or_else(|| {
            json!({
                "enabled": false, "maxEffort": "high",
                "thinkingHistory": "follow_client",
                "discussBeforeDiverging": false, "executionPacing": false,
            })
        });
        for k in [
            "enabled",
            "maxEffort",
            "thinkingHistory",
            "discussBeforeDiverging",
            "executionPacing",
        ] {
            if let Some(v) = p.get(k) {
                merged[k] = v.clone();
            }
        }
        patch.insert("glm54Reasoning".into(), merged);
    }
    if let Some(pacing) = b.get("pacing").filter(|p| p.is_object()) {
        let cur = current
            .get("pacing")
            .cloned()
            .unwrap_or_else(|| json!({ "enabled": false, "minGapMs": 0, "maxGapMs": 0 }));
        let pick_bool = |field: &str| {
            pacing
                .get(field)
                .and_then(Value::as_bool)
                .unwrap_or_else(|| cur.get(field).and_then(Value::as_bool).unwrap_or(false))
        };
        let pick_num = |field: &str| -> Result<i64, GatewayError> {
            match pacing.get(field) {
                Some(v) => bounded(v, 0, 10000),
                None => Ok(cur.get(field).and_then(Value::as_i64).unwrap_or(0)),
            }
        };
        patch.insert(
            "pacing".into(),
            json!({
                "enabled": pick_bool("enabled"),
                "minGapMs": pick_num("minGapMs")?,
                "maxGapMs": pick_num("maxGapMs")?,
            }),
        );
    }
    state.update_settings(|settings| {
        let z = zai::ensure_zai(settings);
        for (k, v) in patch {
            z.insert(k, v);
        }
        Ok(())
    })?;
    let settings = state.settings_snapshot();
    Ok(json_response(
        200,
        json!({
            "ok": true,
            "settings": zai::settings_public(&settings),
            "pool": zai::availability(&settings, now_ms()),
        }),
    ))
}

fn deepai_settings_save(
    state: &AppState,
    headers: &HeaderMap,
    manager: bool,
    b: &Value,
) -> GResult {
    let settings = state.settings_snapshot();
    let current = deepai::deepai_state(&settings);
    let mut patch = serde_json::Map::new();
    if let Some(v) = b.get("origin") {
        let text = v.as_str().unwrap_or_default().trim();
        if text.is_empty() {
            patch.insert("origin".into(), json!(""));
        } else {
            if !(text.starts_with("http://") || text.starts_with("https://")) {
                return Err(err(400, "Enter a complete URL including its protocol"));
            }
            patch.insert(
                "origin".into(),
                json!(text.trim_end_matches('/').to_string()),
            );
        }
    }
    if let Some(v) = b.get("lane") {
        let lane = match v {
            Value::String(text) => text.trim().to_string(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
        if !lane.is_empty()
            && !(lane.len() <= 16 && lane.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            return Err(err(
                400,
                "DeepAI lane must be 1 to 16 alphanumeric characters",
            ));
        }
        patch.insert("lane".into(), json!(lane));
    }
    for (field, lo, hi) in [
        ("checkInBudgetMs", 500, 60000),
        ("maxRetries", 0, 10),
        ("maxInFlightPerAccount", 0, 64),
        ("contextBodyBytes", 16384, 2097152),
        ("requestTimeoutMs", 1000, 600000),
    ] {
        if let Some(v) = b.get(field) {
            patch.insert(field.into(), json!(bounded(v, lo, hi)?));
        }
    }
    if let Some(v) = b.get("bodyCapMode") {
        let v = v.as_str().unwrap_or_default();
        if !["warn", "reject"].contains(&v) {
            return Err(err(400, "bodyCapMode must be warn or reject"));
        }
        patch.insert("bodyCapMode".into(), json!(v));
    }
    if let Some(v) = b.get("presetDesktopShape") {
        let Some(flag) = v.as_bool() else {
            return Err(err(400, "presetDesktopShape must be a boolean"));
        };
        patch.insert("presetDesktopShape".into(), json!(flag));
    }
    if let Some(v) = b.get("proofHelper") {
        let helper = v.as_str().unwrap_or_default().trim().to_string();
        if helper != deepai::s(&current, "proofHelper") {
            if !local_direct(state, headers, manager) {
                return Err(err(
                    403,
                    "Configuring local proof helper requires desktop or local manager access",
                ));
            }
            if !helper.is_empty() && !deepai::is_valid_proof_helper_path(&helper) {
                return Err(err(400, "Proof helper path must be an absolute path"));
            }
            patch.insert("proofHelper".into(), json!(helper));
        }
    }
    if let Some(v) = b.get("proofMode") {
        let mode = v.as_str().unwrap_or_default();
        if !["off", "random", "helper"].contains(&mode) {
            return Err(err(400, "proofMode must be off, random, or helper"));
        }
        if mode == "helper" && !local_direct(state, headers, manager) {
            return Err(err(
                403,
                "Enabling local proof helper requires desktop or local manager access",
            ));
        }
        if deepai::s(&current, "proofMode") != mode {
            patch.insert("proofMode".into(), json!(mode));
        }
    }
    let proof_changed = patch.contains_key("proofHelper") || patch.contains_key("proofMode");
    state.update_settings(|settings| {
        let d = deepai::ensure_deepai(settings);
        for (k, v) in patch {
            d.insert(k, v);
        }
        Ok(())
    })?;
    if proof_changed {
        // closeDeepaiProofHelpers(): the next proof ask respawns
        // from the new configuration.
        deepai::close_proof_helpers();
    }
    let settings = state.settings_snapshot();
    Ok(json_response(
        200,
        merge(
            json!({ "ok": true }),
            deepai::state_payload(&settings, now_ms()),
        ),
    ))
}

// ---- DeepAI extension endpoints -------------------------------------------

fn query_param(query: &str, name: &str) -> Option<String> {
    let query = query.strip_prefix('?').unwrap_or(query);
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == name {
            return Some(v.replace('+', " ").replace("%20", " ").replace("%40", "@"));
        }
    }
    None
}

fn raw_response(status: u16, content_type: &str, body: Vec<u8>) -> Response {
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() =
        axum::http::StatusCode::from_u16(status).unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
    if let Ok(value) = axum::http::HeaderValue::from_str(content_type) {
        resp.headers_mut().insert("content-type", value);
    }
    resp.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

/// requireEnabledDeepai(): gateway on, provider enabled, account present.
fn require_enabled_deepai(settings: &Value, group: &str) -> Result<Value, GatewayError> {
    if settings.get("enabled").and_then(Value::as_bool) == Some(false) {
        return Err(err_typed(
            503,
            "gateway_paused",
            "Gateway is paused. Resume it in Polygate.",
        ));
    }
    let provider = deepai::provider_of(settings);
    match &provider {
        Some(p) if p.get("enabled").and_then(Value::as_bool) != Some(false) => {}
        _ => {
            return Err(err_typed(
                503,
                "provider_unavailable",
                "DeepAI Code provider is disabled. Enable it in Providers.",
            ))
        }
    }
    if !deepai::accounts(settings)
        .iter()
        .any(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
    {
        let (status, ty, message) = deepai::no_account_error(settings, group, false, now_ms());
        return Err(err_typed(status, &ty, message));
    }
    Ok(provider.unwrap())
}

/// Extension dispatch. Caller (gateway) has already authenticated the
/// client key, exactly as the original `clientKey(req)` gate.
pub async fn deepai_extension(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> GResult {
    match (method.as_str(), path) {
        ("POST", "/v1/audio/transcriptions") => transcribe(state, headers, body).await,
        ("POST", "/v1/deepai/web_search") => {
            json_extension(state, headers, body, "/web_search").await
        }
        ("POST", "/v1/deepai/find_service") => {
            json_extension(state, headers, body, "/find_service").await
        }
        ("GET", "/v1/deepai/theos") => theos_extension(state, query, headers).await,
        ("GET", "/v1/deepai/usage") => usage_extension(state, query, headers).await,
        _ => Err(err(404, "Endpoint not found")),
    }
}

async fn json_extension(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    sub_path: &str,
) -> GResult {
    let group = headers
        .get("x-deepai-group")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let settings = state.settings_snapshot();
    let provider = require_enabled_deepai(&settings, &group)?;
    if body.len() > 8 * 1024 * 1024 {
        return Err(err_typed(413, "request_too_large", "Request exceeds 8 MiB"));
    }
    let parsed: Result<Value, _> = serde_json::from_slice(body);
    match parsed {
        Ok(Value::Object(_)) => {}
        _ => {
            return Err(err_typed(
                400,
                "invalid_request_error",
                "Request body must be a JSON object",
            ))
        }
    }
    // Extensions send no proof header in the original
    // (buildDeepaiHeaders without proof), whatever the proof mode.
    let attempts = deepai::accounts(&settings).len().clamp(1, 3);
    let mut exclude = std::collections::HashSet::new();
    let mut last_status = 502u16;
    let mut last_body = String::new();
    for _ in 0..attempts {
        let snapshot = state.settings_snapshot();
        let Some(account) = deepai::pick_account(&snapshot, &exclude, &group, false, now_ms())
        else {
            break;
        };
        let account_id = deepai::s(&account, "id");
        exclude.insert(account_id.clone());
        let url = deepai::model_url(&snapshot, Some(&provider), sub_path);
        let client = deepai_client(state, &snapshot, Some(&provider))?;
        let mut builder = client.post(url).body(body.to_vec());
        for (k, v) in deepai::headers(&snapshot, &account, None, "", "", false) {
            builder = builder.header(k, v);
        }
        match builder.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let content_type = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("application/json; charset=utf-8")
                    .to_string();
                let text = resp.text().await.unwrap_or_default();
                if (200..300).contains(&status) {
                    deepai::record_success(&state.settings, &account_id, now_ms());
                    let _ = persist_now(state);
                    return Ok(raw_response(status, &content_type, text.into_bytes()));
                }
                last_status = status;
                last_body = text.clone();
                let parsed_err = deepai::parse_error(status, &text, &content_type);
                deepai::record_failure(
                    &state.settings,
                    &account_id,
                    status,
                    &text,
                    &parsed_err,
                    now_ms(),
                );
                if status >= 500 || status == 429 || status == 401 || status == 403 {
                    continue;
                }
                break;
            }
            Err(e) => {
                last_status = 502;
                last_body = json!({
                    "error": { "type": "upstream_error", "message": e.to_string() }
                })
                .to_string();
                continue;
            }
        }
    }
    let _ = persist_now(state);
    let err_json = if !last_body.is_empty() && serde_json::from_str::<Value>(&last_body).is_ok() {
        crate::settings::redact_error(&settings, &last_body, 4096)
    } else if !last_body.is_empty() {
        let parsed = deepai::parse_error(last_status, &last_body, "text/plain");
        json!({
            "error": {
                "type": "upstream_error",
                "message": crate::settings::redact_error(
                    &settings,
                    if parsed.message.is_empty() {
                        "DeepAI extension request failed"
                    } else {
                        &parsed.message
                    },
                    500,
                ),
            }
        })
        .to_string()
    } else {
        json!({
            "error": { "type": "upstream_error", "message": "DeepAI extension request failed" }
        })
        .to_string()
    };
    Ok(raw_response(
        last_status,
        "application/json; charset=utf-8",
        err_json.into_bytes(),
    ))
}

struct MultipartFile {
    filename: String,
    content_type: String,
    bytes: Vec<u8>,
    response_format: String,
}

fn parse_multipart(body: &[u8], content_type: &str) -> Result<MultipartFile, GatewayError> {
    let boundary = content_type
        .split(';')
        .find_map(|part| part.trim().strip_prefix("boundary="))
        .map(|b| b.trim().trim_matches('"').to_string())
        .filter(|b| !b.is_empty())
        .ok_or_else(|| err_typed(400, "invalid_request_error", "Invalid multipart form data"))?;
    let delimiter = format!("--{boundary}").into_bytes();
    let mut file: Option<(String, String, Vec<u8>)> = None;
    let mut response_format = String::new();
    let mut pos = 0usize;
    while let Some(start) = find_bytes(&body[pos..], &delimiter) {
        let part_start = pos + start + delimiter.len();
        if body[part_start..].starts_with(b"--") {
            break;
        }
        let header_start = if body[part_start..].starts_with(b"\r\n") {
            part_start + 2
        } else {
            part_start
        };
        let Some(header_end_rel) = find_bytes(&body[header_start..], b"\r\n\r\n") else {
            break;
        };
        let header_end = header_start + header_end_rel;
        let header_text = String::from_utf8_lossy(&body[header_start..header_end]).to_string();
        let data_start = header_end + 4;
        let data_end = find_bytes(&body[data_start..], &delimiter)
            .map(|rel| data_start + rel)
            .unwrap_or(body.len());
        let mut data = &body[data_start..data_end];
        if data.ends_with(b"\r\n") {
            data = &data[..data.len() - 2];
        }
        if header_text.contains("name=\"file\"") {
            let filename = header_text
                .split("filename=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or("rec.webm")
                .to_string();
            let part_type = header_text
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.trim().eq_ignore_ascii_case("content-type") {
                        Some(value.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            file = Some((filename, part_type, data.to_vec()));
        } else if header_text.contains("name=\"response_format\"") {
            response_format = String::from_utf8_lossy(data).trim().to_ascii_lowercase();
        }
        pos = data_end;
        if pos >= body.len() {
            break;
        }
    }
    let (filename, part_type, bytes) = file.ok_or_else(|| {
        err_typed(
            400,
            "invalid_request_error",
            "Missing audio \"file\" field in multipart body",
        )
    })?;
    if bytes.is_empty() {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "Audio file is empty",
        ));
    }
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(err_typed(
            413,
            "request_too_large",
            "Audio file exceeds 8 MB maximum",
        ));
    }
    let mime = part_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    Ok(MultipartFile {
        filename: if filename.is_empty() {
            "rec.webm".into()
        } else {
            filename
        },
        content_type: if mime.is_empty() {
            "audio/webm".into()
        } else {
            mime
        },
        bytes,
        response_format: if response_format.is_empty() {
            "json".into()
        } else {
            response_format
        },
    })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn transcribe(state: &AppState, headers: &HeaderMap, body: &Bytes) -> GResult {
    let settings = state.settings_snapshot();
    let provider = require_enabled_deepai(&settings, "")?;
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if !content_type
        .to_ascii_lowercase()
        .contains("multipart/form-data")
    {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "multipart/form-data request required",
        ));
    }
    if body.len() > 10 * 1024 * 1024 {
        return Err(err_typed(
            413,
            "request_too_large",
            "Request exceeds 10 MiB",
        ));
    }
    let file = parse_multipart(body, &content_type)?;
    let attempts = deepai::accounts(&settings).len().clamp(1, 3);
    let mut exclude = std::collections::HashSet::new();
    let mut last_err: Option<GatewayError> = None;
    for _ in 0..attempts {
        let snapshot = state.settings_snapshot();
        let Some(account) = deepai::pick_account(&snapshot, &exclude, "", false, now_ms()) else {
            break;
        };
        let account_id = deepai::s(&account, "id");
        exclude.insert(account_id.clone());
        let boundary = format!(
            "----PolygateDeepAI{}",
            crate::settings::new_uuid().replace('-', "")
        );
        let safe_name: String = file
            .filename
            .chars()
            .map(|c| {
                if ['\\', '"', '\r', '\n'].contains(&c) {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let mut packed = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"voiceRecording\"; filename=\"{safe_name}\"\r\nContent-Type: {}\r\n\r\n",
            file.content_type.replace(['\r', '\n'], "")
        )
        .into_bytes();
        packed.extend_from_slice(&file.bytes);
        packed.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let url = deepai::root_url(&snapshot, Some(&provider), "/speech_to_text");
        let client = deepai_client(state, &snapshot, Some(&provider))?;
        let resp = client
            .post(url)
            .header("api-key", deepai::s(&account, "apiKey"))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(packed)
            .send()
            .await;
        match resp {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let resp_type = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                let text = resp.text().await.unwrap_or_default();
                if !(200..300).contains(&status) {
                    let parsed = deepai::parse_error(status, &text, &resp_type);
                    last_err = Some(err(
                        if (400..500).contains(&status) {
                            status
                        } else {
                            502
                        },
                        format!("Speech-to-text failed (HTTP {status}): {}", parsed.message),
                    ));
                    if status >= 500 || status == 429 || status == 401 || status == 403 {
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
                let parsed: Value = serde_json::from_str(&text).map_err(|_| {
                    err_typed(
                        502,
                        "upstream_error",
                        "DeepAI transcription response was not valid JSON",
                    )
                })?;
                let transcript = deepai::s(&parsed, "text").trim().to_string();
                if transcript.is_empty() {
                    return Err(err_typed(
                        502,
                        "upstream_error",
                        "Upstream returned no transcription text",
                    ));
                }
                deepai::record_success(&state.settings, &account_id, now_ms());
                let _ = persist_now(state);
                if file.response_format == "text" {
                    return Ok(raw_response(
                        200,
                        "text/plain; charset=utf-8",
                        transcript.into_bytes(),
                    ));
                }
                return Ok(no_store(json_response(200, json!({ "text": transcript }))));
            }
            Err(e) => {
                deepai::mutate_account(&state.settings, &account_id, |a| {
                    let failures = a.get("failures").and_then(Value::as_i64).unwrap_or(0);
                    a["failures"] = json!(failures + 1);
                });
                last_err = Some(err_typed(502, "upstream_error", e.to_string()));
                continue;
            }
        }
    }
    let _ = persist_now(state);
    Err(last_err.unwrap_or_else(|| {
        let (status, ty, message) = deepai::no_account_error(&settings, "", false, now_ms());
        err_typed(status, &ty, message)
    }))
}

async fn theos_extension(state: &AppState, query: &str, headers: &HeaderMap) -> GResult {
    let group = query_param(query, "group")
        .filter(|g| !g.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-deepai-group")
                .and_then(|v| v.to_str().ok())
                .map(|g| g.to_string())
        })
        .unwrap_or_default()
        .trim()
        .to_string();
    let force = query_param(query, "force").as_deref() == Some("1");
    let settings = state.settings_snapshot();
    let provider = require_enabled_deepai(&settings, &group)?;
    let now = now_ms();
    let target = deepai::pick_account(
        &settings,
        &std::collections::HashSet::new(),
        &group,
        false,
        now,
    )
    .or_else(|| {
        deepai::accounts(&settings).into_iter().find(|a| {
            a.get("enabled").and_then(Value::as_bool) == Some(true)
                && (group.is_empty()
                    || deepai::s(a, "group").eq_ignore_ascii_case(&group)
                    || (deepai::s(a, "group").is_empty() && group.eq_ignore_ascii_case("default")))
        })
    });
    let Some(target) = target else {
        let (status, ty, message) = deepai::no_account_error(&settings, &group, false, now);
        return Err(err_typed(status, &ty, message));
    };
    let checked_at = target
        .get("theos")
        .and_then(|t| t.get("checkedAt"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if force || checked_at == 0 || now - checked_at >= 10 * 60_000 {
        let probe = deepai::probe_theos(
            &deepai_client(state, &settings, Some(&provider))?,
            &state.settings,
            Some(&provider),
            &target,
            false,
        )
        .await;
        let _ = persist_now(state);
        if probe.get("ok").and_then(Value::as_bool) != Some(true) && target.get("theos").is_none() {
            let message = deepai::s(&probe, "error");
            return Err(err_typed(
                probe.get("status").and_then(Value::as_u64).unwrap_or(502) as u16,
                "upstream_error",
                if message.is_empty() {
                    "Failed to query DeepAI Theos balance".to_string()
                } else {
                    message
                },
            ));
        }
    }
    let settings = state.settings_snapshot();
    let target_id = deepai::s(&target, "id");
    let target = deepai::accounts(&settings)
        .into_iter()
        .find(|a| deepai::s(a, "id") == target_id)
        .unwrap_or(target);
    let group_accounts: Vec<Value> = deepai::accounts(&settings)
        .into_iter()
        .filter(|a| {
            a.get("enabled").and_then(Value::as_bool) == Some(true)
                && (group.is_empty()
                    || deepai::s(a, "group").eq_ignore_ascii_case(&group)
                    || (deepai::s(a, "group").is_empty() && group.eq_ignore_ascii_case("default")))
        })
        .collect();
    let total: f64 = group_accounts
        .iter()
        .map(|a| {
            let theos = a.get("theos").cloned().unwrap_or_else(|| json!({}));
            let remaining = theos
                .get("remaining")
                .and_then(Value::as_f64)
                .or_else(|| theos.get("balance").and_then(Value::as_f64))
                .unwrap_or(0.0);
            remaining.max(0.0)
        })
        .sum();
    Ok(no_store(json_response(
        200,
        json!({
            "account": target_id,
            "username": deepai::s(&target, "name"),
            "theos": target.get("theos").cloned().unwrap_or(Value::Null),
            "totalRemaining": (total * 100.0).round() / 100.0,
            "accounts": group_accounts
                .iter()
                .map(|a| deepai::public_account(a, now_ms()))
                .collect::<Vec<_>>(),
            "cached": false,
            "checkedAt": now_ms(),
        }),
    )))
}

async fn usage_extension(state: &AppState, query: &str, headers: &HeaderMap) -> GResult {
    let group = query_param(query, "group")
        .filter(|g| !g.trim().is_empty())
        .or_else(|| {
            headers
                .get("x-deepai-group")
                .and_then(|v| v.to_str().ok())
                .map(|g| g.to_string())
        })
        .unwrap_or_default()
        .trim()
        .to_string();
    let requested = query_param(query, "account")
        .unwrap_or_default()
        .trim()
        .to_string();
    let settings = state.settings_snapshot();
    let provider = require_enabled_deepai(&settings, &group)?;
    let in_group = |a: &Value| {
        group.is_empty()
            || deepai::s(a, "group").eq_ignore_ascii_case(&group)
            || (deepai::s(a, "group").is_empty() && group.eq_ignore_ascii_case("default"))
    };
    let account = if !requested.is_empty() {
        deepai::accounts(&settings).into_iter().find(|a| {
            deepai::s(a, "id") == requested
                && a.get("enabled").and_then(Value::as_bool) == Some(true)
                && in_group(a)
        })
    } else {
        deepai::pick_account(
            &settings,
            &std::collections::HashSet::new(),
            &group,
            false,
            now_ms(),
        )
        .or_else(|| {
            deepai::accounts(&settings)
                .into_iter()
                .find(|a| a.get("enabled").and_then(Value::as_bool) == Some(true) && in_group(a))
        })
    };
    let Some(account) = account else {
        if !requested.is_empty() {
            return Err(err_typed(
                404,
                "invalid_request_error",
                format!("DeepAI account \"{requested}\" not found or disabled"),
            ));
        }
        let (status, ty, message) = deepai::no_account_error(&settings, &group, false, now_ms());
        return Err(err_typed(status, &ty, message));
    };
    let usage = deepai::usage_summary(
        &deepai_client(state, &settings, Some(&provider))?,
        &settings,
        Some(&provider),
        &account,
    )
    .await
    .map_err(|(status, message)| err(status, message))?;
    deepai::record_success(&state.settings, &deepai::s(&account, "id"), now_ms());
    let _ = persist_now(state);
    Ok(no_store(json_response(
        200,
        json!({
            "account": deepai::s(&account, "id"),
            "username": deepai::s(&account, "name"),
            "usage": usage,
        }),
    )))
}
