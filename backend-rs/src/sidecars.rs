//! Sidecar control + updates admin surface (original
//! `/admin/warp/*`, `/admin/psiphon/*`, `/admin/surfshark/*`,
//! `/admin/updates*` in admin.ts over warp.ts/psiphon.ts/
//! surfshark.ts/updates.ts + desktop/releases.cjs).
//!
//! Honest scope: status shapes and settings persistence are real
//! (read from / written to the vault settings, private keys never
//! returned). Psiphon control is wired to engines::PsiphonEngine
//! over the bundled official `psiphon-tunnel-core` sidecar
//! (ADR-018, Bob-approved 2026-12-19; live tunnel test still
//! mandatory before cutover) and Surfshark control to
//! engines::SurfsharkEngine over the wireproxy-rs netstack
//! (offline-tested; live Surfshark test still mandatory). WARP
//! control is wired to the Aether sidecar supervisor
//! (`crate::warp_aether`, ADR-020 replacing usque; live tunnel
//! test still mandatory).
//!
//! Updates: the release checker is ported (stable-only, asset URL
//! pinning, cache/retry windows) with an injectable fetcher;
//! `canInstall` stays false — install needs Bob's updater
//! signing/flavour decision, so no install path exists here.

use crate::config::VERSION;
use crate::gateway::{json_response, now_ms, read_json, AppState, GResult, GatewayError};
use axum::body::Bytes;
use axum::http::Method;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}
fn body_json(body: &Bytes) -> Result<Value, GatewayError> {
    read_json(body, 8 * 1024 * 1024)
}
/// Merge `patch` fields (only the listed keys, as admin.ts does)
/// into settings[section], persist, return the new settings.
fn save_patch(
    state: &AppState,
    section: &str,
    body: &Value,
    fields: &[&str],
) -> Result<Value, GatewayError> {
    state.update_settings(|settings| {
        let mut next = settings
            .get(section)
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        for field in fields {
            if let Some(v) = body.get(field) {
                next[field] = v.clone();
            }
        }
        settings[section] = next;
        Ok(settings.clone())
    })
}

// --- WARP (warp.ts) ----------------------------------------------------------

fn warp_config(settings: &Value) -> Value {
    let saved = settings.get("warp").cloned().unwrap_or_else(|| json!({}));
    let engine = if saved.get("engine").and_then(Value::as_str) == Some("disabled") {
        "disabled"
    } else {
        "embedded"
    };
    let split = saved
        .get("split")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "auto" | "off" | "on"))
        .unwrap_or("auto");
    json!({
        "engine": engine,
        "autoStart": saved.get("autoStart").and_then(Value::as_bool).unwrap_or(false),
        "pool": saved.get("pool").and_then(Value::as_i64).unwrap_or(2),
        "rotateMinutes": saved.get("rotateMinutes").and_then(Value::as_i64).unwrap_or(0),
        "helperPath": saved.get("helperPath").and_then(Value::as_str).unwrap_or(""),
        "endpoint": saved.get("endpoint").and_then(Value::as_str).unwrap_or("").trim(),
        "split": split,
    })
}

fn warp_manager() -> crate::warp_aether::AetherManager {
    crate::engines::engines().lock().unwrap().warp.clone()
}

fn warp_status(state: &AppState, manager: bool) -> Value {
    let settings = state.settings_snapshot();
    let status = warp_manager().status(&settings, state.can_manage_local(manager));
    // Original refreshStatus(): connected => ensureRoute(). This also
    // heals a tunnel connected before the route row existed.
    if status.get("state").and_then(Value::as_str) == Some("connected") {
        persist_warp_route(state, false);
    }
    status
}

fn warp_error(e: crate::warp_aether::WarpError) -> GatewayError {
    GatewayError::typed(e.status, &e.code, e.message)
}

/// Original warp.ts `ensureRoute()` + `clearExhausted()`: keeps one
/// managed route ('warp') in settings.routes pointing at the live
/// SOCKS endpoint so Routing, rotation and failover can treat WARP
/// like any other route. The Aether port never ported this, so a
/// connected WARP was invisible in Routing (Bob, 2026-12-21).
/// Returns true when settings changed.
pub(crate) fn ensure_warp_route(settings: &mut Value, clear_exhausted: bool) -> bool {
    if warp_config(settings)["engine"] == "disabled" {
        return false;
    }
    let port = settings
        .get("warpProxyPort")
        .and_then(Value::as_i64)
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(40000);
    // Saved URL is only a label (live tunnel chosen per request), so
    // it must not depend on the rotating pick: base port, as original.
    let url = format!("socks5://127.0.0.1:{port}");
    if !settings.get("routes").is_some_and(Value::is_array) {
        settings["routes"] = json!([]);
    }
    let routes = settings["routes"].as_array_mut().unwrap();
    match routes
        .iter_mut()
        .find(|r| r.get("id").and_then(Value::as_str) == Some("warp"))
    {
        None => {
            routes.push(json!({
                "id": "warp", "name": "Cloudflare WARP", "kind": "warp",
                "url": url, "enabled": true, "models": [], "managed": true,
            }));
            true
        }
        Some(route) => {
            let mut changed = false;
            if route.get("managed").and_then(Value::as_bool) == Some(true)
                && route.get("url").and_then(Value::as_str) != Some(url.as_str())
            {
                route["url"] = json!(url);
                changed = true;
            }
            // clearExhausted: a new connection can land on another
            // exit, so the used-up mark is dropped on connect.
            if clear_exhausted
                && route
                    .get("exhaustedUntil")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    != 0
            {
                route["exhaustedUntil"] = json!(0);
                route["status"] = json!("");
                changed = true;
            }
            changed
        }
    }
}

/// Persist `ensure_warp_route` (connect/rotate/status-connected/
/// settings port move, mirroring original call sites).
pub(crate) fn persist_warp_route(state: &AppState, clear_exhausted: bool) {
    let _ = state.update_settings(|settings| {
        ensure_warp_route(settings, clear_exhausted);
        Ok(())
    });
}

// --- Psiphon / Surfshark shared shape ----------------------------------------

fn psiphon_engine() -> crate::engines::PsiphonEngine {
    // Clone the supervisor out of the engines lock so a long
    // operation (update-nodes can wait 90 s) never blocks plan
    // resolution for live traffic.
    let sup = crate::engines::engines()
        .lock()
        .unwrap()
        .psiphon
        .sup
        .clone();
    crate::engines::PsiphonEngine::with_supervisor(sup)
}

fn psiphon_error(e: psiphon_rs::PsiphonError) -> GatewayError {
    let code = e.code();
    GatewayError::typed(
        e.http_status(),
        if code.is_empty() {
            "gateway_error"
        } else {
            code
        },
        e.to_string(),
    )
}

/// Persist what the supervisor learned (available regions, update
/// stamp, used-up marks) into `settings.psiphon`, like the
/// original's `saveRegions`/`persist()` on notice.
pub(crate) fn persist_psiphon_learned(state: &AppState, engine: &crate::engines::PsiphonEngine) {
    let learned = engine.settings_value();
    let current = state.settings_snapshot();
    let differs = ["available", "updatedAt", "spent"].iter().any(|key| {
        current.pointer(&format!("/psiphon/{key}")) != learned.get(key)
            && learned.get(key).is_some()
    });
    if !differs {
        return;
    }
    let _ = state.update_settings(|settings| {
        if !settings.get("psiphon").is_some_and(Value::is_object) {
            settings["psiphon"] = json!({});
        }
        for key in ["available", "updatedAt", "spent"] {
            if let Some(value) = learned.get(key) {
                settings["psiphon"][key] = value.clone();
            }
        }
        Ok(())
    });
}

/// `ensureRoute` from psiphon.ts/surfshark.ts: the managed route
/// exists and is enabled while a client runs; an explicit stop hands
/// requests back to the previous route (remembering the managed
/// choice). Pure settings mutation for regression tests.
pub(crate) fn ensure_managed_route(
    settings: &mut Value,
    id: &str,
    name: &str,
    url: &str,
    route_on: bool,
    explicit_stop: bool,
) {
    if !settings.get("routes").is_some_and(Value::is_array) {
        settings["routes"] = json!([]);
    }
    let routes = settings["routes"].as_array_mut().unwrap();
    let existing = routes
        .iter_mut()
        .find(|r| r.get("id").and_then(Value::as_str) == Some(id));
    match existing {
        None => {
            if route_on {
                routes.push(json!({
                    "id": id, "name": name, "kind": "proxy",
                    "url": url, "enabled": true,
                    "models": [], "managed": true,
                }));
            }
        }
        Some(route) => {
            if route.get("enabled").and_then(Value::as_bool) != Some(route_on) {
                route["enabled"] = json!(route_on);
                if route_on {
                    route["cooldownUntil"] = json!(0);
                    route["failures"] = json!(0);
                    route["opened"] = json!(0);
                }
            }
        }
    }
    if route_on && settings.get("managedChoice").and_then(Value::as_str) == Some(id) {
        settings["routeId"] = json!(id);
        if let Some(obj) = settings.as_object_mut() {
            obj.remove("managedChoice");
        }
    }
    if !route_on && explicit_stop && settings.get("routeId").and_then(Value::as_str) == Some(id) {
        let routes = settings["routes"].as_array().cloned().unwrap_or_default();
        let on = |candidate: Option<&str>| {
            candidate.is_some_and(|candidate| {
                candidate != id
                    && routes.iter().any(|r| {
                        r.get("id").and_then(Value::as_str) == Some(candidate)
                            && r.get("enabled").and_then(Value::as_bool) == Some(true)
                    })
            })
        };
        let previous = settings
            .get("previousRouteId")
            .and_then(Value::as_str)
            .map(str::to_string);
        let fallback = if on(previous.as_deref()) {
            previous.unwrap()
        } else if on(Some("direct")) {
            "direct".to_string()
        } else {
            routes
                .iter()
                .find(|r| {
                    r.get("enabled").and_then(Value::as_bool) == Some(true)
                        && r.get("id").and_then(Value::as_str) != Some(id)
                })
                .and_then(|r| r.get("id").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| id.to_string())
        };
        if fallback != id {
            settings["managedChoice"] = json!(id);
            settings["routeId"] = json!(fallback);
        }
    }
}

fn persist_managed_route(
    state: &AppState,
    id: &str,
    name: &str,
    url: &str,
    status: &Value,
    explicit_stop: bool,
) {
    let running = status
        .get("running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let enabled = status
        .pointer("/config/enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let route_on = running && enabled;
    let _ = state.update_settings(|settings| {
        ensure_managed_route(settings, id, name, url, route_on, explicit_stop);
        Ok(())
    });
}

pub(crate) fn persist_psiphon_route(state: &AppState, status: &Value, explicit_stop: bool) {
    persist_managed_route(
        state,
        "psiphon",
        "Psiphon",
        "psiphon://local",
        status,
        explicit_stop,
    );
}

/// Surfshark manual connect/disconnect/settings previously never
/// reconciled the managed route (only background autostart did), so
/// a manually connected Surfshark was missing from Routing too.
pub(crate) fn persist_surfshark_route(state: &AppState, status: &Value, explicit_stop: bool) {
    persist_managed_route(
        state,
        "surfshark",
        "Surfshark",
        "surfshark://local",
        status,
        explicit_stop,
    );
}

fn psiphon_status(state: &AppState) -> Value {
    let engine = psiphon_engine();
    let status = engine.status(&state.settings_snapshot());
    persist_psiphon_learned(state, &engine);
    status
}

pub(crate) async fn psiphon_op(state: &AppState, op: &'static str, body: &Bytes) -> GResult {
    let settings = state.settings_snapshot();
    let region = body_json(body)
        .ok()
        .and_then(|b| b.get("region").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default();
    let engine = psiphon_engine();
    let result = tokio::task::spawn_blocking(move || {
        let result = match op {
            "connect" => engine.connect(&settings),
            "disconnect" => engine.disconnect(&settings),
            "renew" => engine.renew(&settings, &region),
            "update" => engine.update(&settings),
            _ => unreachable!(),
        };
        (engine, result)
    })
    .await
    .map_err(|e| err(502, format!("Psiphon operation failed: {e}")))?;
    let (engine, result) = result;
    let status = result.map_err(psiphon_error)?;
    persist_psiphon_learned(state, &engine);
    persist_psiphon_route(state, &status, op == "disconnect");
    Ok(json_response(200, psiphon_status(state)))
}

fn psiphon_settings(state: &AppState, body: &Bytes) -> GResult {
    let patch = body_json(body)?;
    let settings = state.settings_snapshot();
    let engine = psiphon_engine();
    let status = engine
        .set_settings(&settings, &patch)
        .map_err(psiphon_error)?;
    // Persist the validated settings (original setPsiphonSettings).
    let next = engine.settings_value();
    state.update_settings(|settings| {
        settings["psiphon"] = next;
        Ok(())
    })?;
    let explicit_stop = patch.get("enabled").and_then(Value::as_bool) == Some(false)
        || patch
            .get("regions")
            .and_then(Value::as_array)
            .is_some_and(|r| r.is_empty());
    persist_psiphon_route(state, &status, explicit_stop);
    Ok(json_response(200, psiphon_status(state)))
}

// --- Tor (opt-in prototype, Bob 2026-12-22) ----------------------------------
//
// Mirror of the Psiphon shapes: status/connect/disconnect/settings,
// managed route row id 'tor' (socks5://127.0.0.1:<allocated port>)
// ensured on connect and healed on status while running, disabled
// (not deleted) on explicit stop with fallback to the previous
// route. Tor is excluded from auto-rotation/default selection in
// transport.rs — manual selection only.

pub(crate) fn tor_manager() -> crate::tor::TorManager {
    crate::engines::engines().lock().unwrap().tor.clone()
}

fn tor_error(e: crate::tor::TorError) -> GatewayError {
    GatewayError::typed(e.status, &e.code, e.message)
}

/// Persist the managed Tor route from a status value. The URL
/// carries the allocated port, so it is rewritten whenever the
/// supervisor (re)allocates — unlike psiphon://local.
pub(crate) fn persist_tor_route(state: &AppState, status: &Value, explicit_stop: bool) {
    let running = status
        .get("running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let enabled = status
        .pointer("/config/enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let port = status.get("port").and_then(Value::as_u64).unwrap_or(0);
    let route_on = running && enabled && port != 0;
    let url = format!("socks5://127.0.0.1:{port}");
    let _ = state.update_settings(|settings| {
        if route_on {
            // ensure_managed_route creates/enables; refresh the
            // allocated-port URL on an existing managed row first.
            if let Some(route) = settings
                .get_mut("routes")
                .and_then(Value::as_array_mut)
                .and_then(|routes| {
                    routes
                        .iter_mut()
                        .find(|r| r.get("id").and_then(Value::as_str) == Some("tor"))
                })
            {
                if route.get("managed").and_then(Value::as_bool) == Some(true) {
                    route["url"] = json!(url);
                    route["name"] = json!("Tor");
                }
            }
        }
        ensure_managed_route(settings, "tor", "Tor", &url, route_on, explicit_stop);
        Ok(())
    });
}

pub(crate) fn tor_status(state: &AppState) -> Value {
    let status = tor_manager().status(&state.settings_snapshot());
    // Status-heal: a Tor connected before the route row existed
    // (or after a port move) gets its row back, like WARP.
    if status.get("running").and_then(Value::as_bool) == Some(true) {
        persist_tor_route(state, &status, false);
        return tor_manager().status(&state.settings_snapshot());
    }
    status
}

pub(crate) async fn tor_op(state: &AppState, op: &'static str) -> GResult {
    let settings = state.settings_snapshot();
    let manager = tor_manager();
    let result = tokio::task::spawn_blocking(move || match op {
        "connect" => manager.connect(&settings),
        "disconnect" => Ok(manager.disconnect(&settings)),
        _ => unreachable!(),
    })
    .await
    .map_err(|e| err(502, format!("Tor operation failed: {e}")))?;
    let status = result.map_err(tor_error)?;
    persist_tor_route(state, &status, op == "disconnect");
    Ok(json_response(200, tor_status(state)))
}

fn tor_settings(state: &AppState, body: &Bytes) -> GResult {
    let patch = body_json(body)?;
    let settings = state.settings_snapshot();
    let current = crate::tor::tor_config(&settings);
    let next = crate::tor::apply_tor_patch(&current, &patch).map_err(tor_error)?;
    state.update_settings(|settings| {
        settings["tor"] = next.to_json();
        Ok(())
    })?;
    let manager = tor_manager();
    let explicit_stop = !next.enabled;
    if explicit_stop && manager.is_running() {
        let status = manager.disconnect(&state.settings_snapshot());
        persist_tor_route(state, &status, true);
    } else if manager.is_running()
        && (next.mode != current.mode
            || next.bridges != current.bridges
            || next.bridge_lines != current.bridge_lines)
    {
        // Running shape changed: restart so the panel never shows
        // settings the process is not actually using.
        let settings = state.settings_snapshot();
        match manager.connect(&settings) {
            Ok(status) => persist_tor_route(state, &status, false),
            Err(e) => return Err(tor_error(e)),
        }
    }
    Ok(json_response(200, tor_status(state)))
}

fn surfshark_status(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    crate::engines::engines()
        .lock()
        .unwrap()
        .surfshark
        .status(&settings)
}

pub(crate) fn surfshark_op(state: &AppState, op: &str, body: &Bytes) -> GResult {
    let settings = state.settings_snapshot();
    let result = {
        let mut engines = crate::engines::engines().lock().unwrap();
        match op {
            "connect" => engines.surfshark.connect(&settings),
            "disconnect" => Ok(engines.surfshark.disconnect(&settings)),
            "renew" => {
                let region = body_json(body)
                    .ok()
                    .and_then(|b| b.get("region").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_default();
                engines.surfshark.renew(&settings, &region)
            }
            _ => unreachable!(),
        }
    };
    match result {
        Ok(status) => {
            persist_surfshark_route(state, &status, op == "disconnect");
            Ok(json_response(200, surfshark_status(state)))
        }
        Err(crate::transport::TransportError::Invalid(m)) => Err(err(400, m)),
        Err(crate::transport::TransportError::Unavailable(m)) => {
            Err(GatewayError::typed(503, "surfshark_unavailable", m))
        }
        Err(crate::transport::TransportError::Unsupported(m)) => {
            Err(GatewayError::typed(501, "surfshark_unsupported", m))
        }
        Err(crate::transport::TransportError::Io(m)) => {
            Err(GatewayError::typed(502, "surfshark_error", m))
        }
    }
}

async fn surfshark_update(state: &AppState) -> GResult {
    let servers = crate::engines::surfshark_fetch_servers()
        .await
        .map_err(|e| GatewayError::typed(502, "surfshark_error", e.to_string()))?;
    if servers.is_empty() {
        return Err(GatewayError::typed(502, "surfshark_error",
            "Surfshark's server list could not be read (the list was empty). Check this computer's connection and try again."));
    }
    let offered: std::collections::HashSet<&str> = servers.iter().map(|s| s.id.as_str()).collect();
    let list: Vec<Value> = servers
        .iter()
        .map(|srv| {
            json!({
                "id": srv.id, "host": srv.host, "country": srv.country,
                "countryCode": srv.country_code, "location": srv.location,
                "pubKey": srv.pub_key, "load": srv.load,
            })
        })
        .collect();
    state.update_settings(|settings| {
        let c = settings.get_mut("surfshark").filter(|v| v.is_object());
        if let Some(c) = c {
            let regions: Vec<Value> = c
                .get("regions")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|r| r.as_str().is_some_and(|id| offered.contains(id)))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let pinned_ok = c
                .get("pinned")
                .and_then(Value::as_str)
                .is_some_and(|id| offered.contains(id));
            if !pinned_ok {
                c["pinned"] = regions.first().cloned().unwrap_or(json!(""));
            }
            c["regions"] = json!(regions);
            c["servers"] = json!(list);
            c["updatedAt"] = json!(now_ms());
        }
        Ok(())
    })?;
    Ok(json_response(200, surfshark_status(state)))
}

// --- updates (updates.ts + desktop/releases.cjs) -----------------------------

pub const RELEASES_URL: &str = "https://github.com/B3hnamR/Polygate/releases/latest";
pub const RELEASES_API_URL: &str = "https://api.github.com/repos/B3hnamR/Polygate/releases/latest";

fn version_parts(value: &str) -> Option<([u64; 3], String)> {
    let v = value.strip_prefix('v').unwrap_or(value);
    let (core, rest) = match v.split_once('-') {
        Some((c, r)) => (c, Some(r)),
        None => (v, None),
    };
    let core = core.split('+').next().unwrap_or(core);
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut numbers = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        numbers[i] = p.parse().ok()?;
    }
    let prerelease = rest
        .map(|r| r.split('+').next().unwrap_or(r).to_string())
        .unwrap_or_default();
    Some((numbers, prerelease))
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    let (Some((a, a_pre)), Some((b, b_pre))) = (version_parts(latest), version_parts(current))
    else {
        return false;
    };
    for i in 0..3 {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    a_pre.is_empty() && !b_pre.is_empty()
}

/// releaseInfo(): stable published releases only, asset URLs pinned
/// to this repo's download prefix.
pub fn release_info(data: &Value) -> Result<Value, String> {
    let tag = data.get("tag_name").and_then(Value::as_str).unwrap_or("");
    let stable_tag = tag
        .strip_prefix('v')
        .is_some_and(|v| version_parts(v).is_some_and(|(_, pre)| pre.is_empty()));
    if data.get("draft").and_then(Value::as_bool) != Some(false)
        || data.get("prerelease").and_then(Value::as_bool) != Some(false)
        || !stable_tag
    {
        return Err("No published stable release is available".into());
    }
    let prefix = format!("https://github.com/B3hnamR/Polygate/releases/download/{tag}/");
    let assets: Vec<Value> = data
        .get("assets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|asset| {
            let name = asset.get("name").and_then(Value::as_str)?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return None;
            }
            let url = asset.get("browser_download_url").and_then(Value::as_str)?;
            if url != format!("{prefix}{name}") {
                return None;
            }
            let size = asset.get("size").and_then(Value::as_i64)?;
            if size <= 0 || size > 1536 * 1024 * 1024 {
                return None;
            }
            let mut out = json!({ "name": name, "url": url, "size": size });
            if let Some(digest) = asset
                .get("digest")
                .and_then(Value::as_str)
                .and_then(|d| d.strip_prefix("sha256:"))
                .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                out["digest"] = json!(digest);
            }
            Some(out)
        })
        .collect();
    Ok(json!({
        "version": tag.strip_prefix('v').unwrap_or(tag),
        "url": format!("https://github.com/B3hnamR/Polygate/releases/tag/{tag}"),
        "assets": assets,
    }))
}

#[async_trait::async_trait]
pub trait ReleaseFetcher: Send + Sync {
    /// Ok(release_info) or Err(message) with the original's wording.
    async fn fetch_latest(&self) -> Result<Value, String>;
}

pub struct GithubReleaseFetcher;
#[async_trait::async_trait]
impl ReleaseFetcher for GithubReleaseFetcher {
    async fn fetch_latest(&self) -> Result<Value, String> {
        let client = crate::transport::apply_env_proxies(
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(15)),
        )
        .build()
        .map_err(|_| {
            "Could not reach GitHub to check for updates. Check your connection and try again."
                .to_string()
        })?;
        let resp = client
            .get(RELEASES_API_URL)
            .header("accept", "application/vnd.github+json")
            .header("user-agent", "Polygate-update-check")
            .send()
            .await
            .map_err(|_| {
                "Could not reach GitHub to check for updates. Check your connection and try again."
                    .to_string()
            })?;
        match resp.status().as_u16() {
            404 => return Err("No published stable release is available".into()),
            403 | 429 => return Err("GitHub is limiting update checks. Try again later.".into()),
            s if !(200..300).contains(&s) => {
                return Err("GitHub could not check for updates. Try again later.".into())
            }
            _ => {}
        }
        let bytes = resp.bytes().await.map_err(|_| {
            "Could not reach GitHub to check for updates. Check your connection and try again."
                .to_string()
        })?;
        if bytes.len() > 2 * 1024 * 1024 {
            return Err("Release response is too large".into());
        }
        let data: Value = serde_json::from_slice(&bytes)
            .map_err(|_| "No published stable release is available".to_string())?;
        release_info(&data)
    }
}

fn install_kind() -> &'static str {
    if std::env::var("POLYGATE_INSTALL_KIND").as_deref() == Ok("docker")
        || std::path::Path::new("/.dockerenv").exists()
    {
        return "docker";
    }
    if std::env::consts::OS == "linux" {
        if let Ok(text) = std::fs::read_to_string("/usr/local/bin/polygate") {
            if text.contains("polygate-cli") {
                return "linux";
            }
        }
    }
    "manual"
}

/// createReleaseChecker(): cached state, 6 h success / 15 min error
/// retry windows, force bypasses only after 60 s. `canInstall` is
/// always false (updater signing/flavour is Bob's pending decision).
pub struct UpdateChecker {
    fetcher: Arc<dyn ReleaseFetcher>,
    state: Mutex<Value>,
    retry_at: Mutex<i64>,
    checking: tokio::sync::Mutex<()>,
}

impl UpdateChecker {
    pub fn new(fetcher: Arc<dyn ReleaseFetcher>) -> Arc<Self> {
        Arc::new(UpdateChecker {
            fetcher,
            state: Mutex::new(json!({
                "currentVersion": VERSION, "latestVersion": "",
                "available": false, "releaseUrl": RELEASES_URL,
                "checkedAt": 0, "status": "idle", "error": "",
                "kind": install_kind(), "canInstall": false,
            })),
            retry_at: Mutex::new(0),
            checking: tokio::sync::Mutex::new(()),
        })
    }
    pub fn state(&self) -> Value {
        self.state.lock().unwrap().clone()
    }
    pub async fn check(&self, force: bool) -> Value {
        // Single-flight: concurrent checks share the first one's work
        // by serialising here and re-reading the cache afterwards.
        let _guard = self.checking.lock().await;
        let now = now_ms();
        {
            let state = self.state.lock().unwrap();
            let checked_at = state.get("checkedAt").and_then(Value::as_i64).unwrap_or(0);
            if now < *self.retry_at.lock().unwrap() && (!force || now - checked_at < 60_000) {
                return state.clone();
            }
        }
        {
            let mut state = self.state.lock().unwrap();
            state["status"] = json!("checking");
            state["error"] = json!("");
        }
        let next = match self.fetcher.fetch_latest().await {
            Ok(latest) => {
                *self.retry_at.lock().unwrap() = now_ms() + 6 * 3600 * 1000;
                let version = latest
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let available = is_newer(&version, VERSION);
                json!({
                    "latestVersion": version,
                    "available": available,
                    "releaseUrl": latest.get("url").cloned().unwrap_or(json!(RELEASES_URL)),
                    "checkedAt": now_ms(),
                    "status": if available { "available" } else { "current" },
                    "error": "",
                })
            }
            Err(message) => {
                *self.retry_at.lock().unwrap() = now_ms() + 15 * 60 * 1000;
                json!({
                    "status": "error", "checkedAt": now_ms(),
                    "error": message,
                })
            }
        };
        let mut state = self.state.lock().unwrap();
        if let (Some(dst), Some(src)) = (state.as_object_mut(), next.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        state["canInstall"] = json!(false);
        state.clone()
    }
}

// --- route dispatch ------------------------------------------------------------

/// Returns Some(result) for sidecar/updates routes, None to fall
/// through to the rest of the admin surface. Called after the admin
/// gate, before the 501 prefix table.
pub async fn admin_sidecars(
    state: &AppState,
    method: &Method,
    path: &str,
    body: &Bytes,
    manager: bool,
) -> Option<GResult> {
    let result = match (method.as_str(), path) {
        ("GET", "/admin/warp/status") => Ok(json_response(200, warp_status(state, manager))),
        ("POST", "/admin/warp/connect") => {
            if warp_config(&state.settings_snapshot())["engine"] == "disabled" {
                Err(err(
                    400,
                    "WARP is turned off. Turn it on in the WARP settings first.",
                ))
            } else {
                let settings = state.settings_snapshot();
                match warp_manager().connect(&settings).await {
                    Ok(_) => {
                        persist_warp_route(state, true);
                        Ok(json_response(200, warp_status(state, manager)))
                    }
                    Err(e) => Err(warp_error(e)),
                }
            }
        }
        ("POST", "/admin/warp/rotate") => {
            if warp_config(&state.settings_snapshot())["engine"] == "disabled" {
                Err(err(
                    400,
                    "WARP is turned off. Turn it on in the WARP settings first.",
                ))
            } else {
                let settings = state.settings_snapshot();
                match warp_manager().rotate(&settings).await {
                    Ok(_) => {
                        persist_warp_route(state, true);
                        Ok(json_response(200, warp_status(state, manager)))
                    }
                    Err(e) => Err(warp_error(e)),
                }
            }
        }
        ("POST", "/admin/warp/disconnect") => {
            let settings = state.settings_snapshot();
            warp_manager().disconnect(&settings).await;
            Ok(json_response(200, warp_status(state, manager)))
        }
        ("POST", "/admin/warp/install") => {
            let settings = state.settings_snapshot();
            match warp_manager().install(&settings) {
                Ok(mut out) => {
                    out["installed"] = json!(true);
                    Ok(json_response(200, out))
                }
                Err(e) => Err(warp_error(e)),
            }
        }
        ("POST", "/admin/warp/settings") => warp_settings(state, body, manager),
        ("GET", "/admin/psiphon/status") => Ok(json_response(200, psiphon_status(state))),
        ("POST", "/admin/psiphon/connect") => psiphon_op(state, "connect", body).await,
        ("POST", "/admin/psiphon/disconnect") => psiphon_op(state, "disconnect", body).await,
        ("POST", "/admin/psiphon/update") => psiphon_op(state, "update", body).await,
        ("POST", "/admin/psiphon/renew") => psiphon_op(state, "renew", body).await,
        ("POST", "/admin/psiphon/settings") => psiphon_settings(state, body),
        ("GET", "/admin/tor/status") => Ok(json_response(200, tor_status(state))),
        ("POST", "/admin/tor/connect") => tor_op(state, "connect").await,
        ("POST", "/admin/tor/disconnect") => tor_op(state, "disconnect").await,
        ("POST", "/admin/tor/settings") => tor_settings(state, body),
        ("GET", "/admin/surfshark/status") => Ok(json_response(200, surfshark_status(state))),
        ("POST", "/admin/surfshark/keys") => surfshark_keys(state, body, false),
        ("POST", "/admin/surfshark/keys/remove") => surfshark_keys(state, body, true),
        ("POST", "/admin/surfshark/connect") => surfshark_op(state, "connect", body),
        ("POST", "/admin/surfshark/renew") => surfshark_op(state, "renew", body),
        ("POST", "/admin/surfshark/update") => surfshark_update(state).await,
        ("POST", "/admin/surfshark/disconnect") => surfshark_op(state, "disconnect", body),
        ("POST", "/admin/surfshark/settings") => {
            let explicit_stop = body_json(body).is_ok_and(|b| {
                b.get("enabled").and_then(Value::as_bool) == Some(false)
                    || b.get("regions")
                        .and_then(Value::as_array)
                        .is_some_and(|r| r.is_empty())
            });
            exit_settings(state, body, "surfshark").map(|_| {
                let status = surfshark_status(state);
                persist_surfshark_route(state, &status, explicit_stop);
                json_response(200, surfshark_status(state))
            })
        }
        ("GET", "/admin/updates") => Ok(json_response(
            200,
            state.integration.updates.check(false).await,
        )),
        ("POST", "/admin/updates/check") => match body_json(body) {
            Ok(_) => Ok(json_response(
                200,
                state.integration.updates.check(true).await,
            )),
            Err(e) => Err(e),
        },
        _ => return None,
    };
    Some(result)
}

fn warp_settings(state: &AppState, body: &Bytes, manager: bool) -> GResult {
    let b = body_json(body)?;
    // checkHelperPath: only desktop/manager may point the helper
    // somewhere else.
    if let Some(requested) = b.get("helperPath") {
        let current = warp_config(&state.settings_snapshot())["helperPath"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if !state.can_manage_local(manager) && requested.as_str().unwrap_or("") != current {
            return Err(GatewayError::typed(
                403,
                "forbidden",
                "The WARP helper program can be changed in the Windows app, or on a server with the admin token, not from a dashboard session.",
            ));
        }
    }
    let port = match b.get("port") {
        Some(v) => {
            let n = v.as_i64().unwrap_or(0);
            if !(1024..=65535).contains(&n) {
                return Err(err(400, "port must be between 1024 and 65535"));
            }
            Some(n)
        }
        None => None,
    };
    save_patch(
        state,
        "warp",
        &b,
        &[
            "engine",
            "autoStart",
            "pool",
            "rotateMinutes",
            "helperPath",
            "endpoint",
            "split",
        ],
    )?;
    if let Some(port) = port {
        state.update_settings(|settings| {
            settings["warpProxyPort"] = json!(port);
            // Original: only move an existing managed route; saving
            // settings must not create one before WARP ever connected.
            let exists = settings
                .get("routes")
                .and_then(Value::as_array)
                .is_some_and(|routes| {
                    routes
                        .iter()
                        .any(|r| r.get("id").and_then(Value::as_str) == Some("warp"))
                });
            if exists {
                ensure_warp_route(settings, false);
            }
            Ok(())
        })?;
    }
    Ok(json_response(200, warp_status(state, manager)))
}

fn exit_settings(state: &AppState, body: &Bytes, section: &str) -> Result<(), GatewayError> {
    let b = body_json(body)?;
    save_patch(
        state,
        section,
        &b,
        &[
            "enabled",
            "autoStart",
            "regions",
            "mode",
            "pinned",
            "skip",
            "renew",
        ],
    )?;
    Ok(())
}

fn surfshark_keys(state: &AppState, body: &Bytes, remove: bool) -> GResult {
    let b = if remove { json!({}) } else { body_json(body)? };
    state.update_settings(|settings| {
        let mut next = settings
            .get("surfshark")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        if remove {
            next["privateKey"] = json!("");
            next["publicKey"] = json!("");
        } else {
            if let Some(k) = b.get("privateKey") {
                next["privateKey"] = k.clone();
            }
            if let Some(k) = b.get("publicKey") {
                next["publicKey"] = k.clone();
            }
        }
        settings["surfshark"] = next;
        Ok(())
    })?;
    Ok(json_response(200, surfshark_status(state)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_route_listed_in_routing_regression_2026_12_21() {
        // Bob: "Warp get connected but doesn't list in Routing".
        // Routing page renders settings.routes; ensureRoute was
        // never ported, so no warp row existed to render/select.
        let mut settings = json!({
            "routeId": "direct",
            "routes": [{ "id": "direct", "name": "Direct connection",
                         "kind": "direct", "url": "", "enabled": true, "models": [] }],
        });
        assert!(ensure_warp_route(&mut settings, true));
        let routes = settings["routes"].as_array().unwrap();
        let warp = routes.iter().find(|r| r["id"] == "warp").unwrap();
        assert_eq!(warp["name"], "Cloudflare WARP");
        assert_eq!(warp["kind"], "warp");
        assert_eq!(warp["url"], "socks5://127.0.0.1:40000");
        assert_eq!(warp["enabled"], true);
        assert_eq!(warp["managed"], true);
        assert_eq!(warp["models"], json!([]));
        // Idempotent; custom base port moves the managed label.
        assert!(!ensure_warp_route(&mut settings, false));
        settings["warpProxyPort"] = json!(41000);
        assert!(ensure_warp_route(&mut settings, false));
        assert_eq!(settings["routes"][1]["url"], "socks5://127.0.0.1:41000");
        // Connect clears the used-up mark (clearExhausted).
        settings["routes"][1]["exhaustedUntil"] = json!(9999999999999i64);
        settings["routes"][1]["status"] = json!("used up");
        assert!(ensure_warp_route(&mut settings, true));
        assert_eq!(settings["routes"][1]["exhaustedUntil"], 0);
        assert_eq!(settings["routes"][1]["status"], "");
        // Disabled engine never creates the route.
        let mut off = json!({ "warp": { "engine": "disabled" }, "routes": [] });
        assert!(!ensure_warp_route(&mut off, true));
        assert_eq!(off["routes"], json!([]));
        // A user-made warp route (not managed) keeps its URL.
        let mut user = json!({ "routes": [{ "id": "warp", "kind": "warp",
            "url": "socks5://127.0.0.1:9999", "enabled": true, "models": [] }] });
        assert!(!ensure_warp_route(&mut user, false));
        assert_eq!(user["routes"][0]["url"], "socks5://127.0.0.1:9999");
    }

    #[test]
    fn managed_exit_routes_listed_when_connected() {
        // Whole class: psiphon/surfshark managed rows appear on
        // connect, disable (not vanish) on explicit stop with
        // fallback to previous/direct.
        for (id, name, url) in [
            ("psiphon", "Psiphon", "psiphon://local"),
            ("surfshark", "Surfshark", "surfshark://local"),
        ] {
            let mut settings = json!({
                "routeId": "direct",
                "routes": [{ "id": "direct", "kind": "direct", "url": "",
                             "enabled": true, "models": [] }],
            });
            ensure_managed_route(&mut settings, id, name, url, false, false);
            assert_eq!(settings["routes"].as_array().unwrap().len(), 1, "{id} idle");
            ensure_managed_route(&mut settings, id, name, url, true, false);
            let row = settings["routes"].as_array().unwrap()[1].clone();
            assert_eq!(row["id"], id);
            assert_eq!(row["name"], name);
            assert_eq!(row["url"], url);
            assert_eq!(row["enabled"], true);
            assert_eq!(row["managed"], true);
            settings["routeId"] = json!(id);
            ensure_managed_route(&mut settings, id, name, url, false, true);
            assert_eq!(settings["routes"][1]["enabled"], false, "{id} stopped");
            assert_eq!(settings["routeId"], "direct", "{id} fallback");
            assert_eq!(settings["managedChoice"], id);
            ensure_managed_route(&mut settings, id, name, url, true, false);
            assert_eq!(settings["routes"][1]["enabled"], true, "{id} reconnect");
            assert_eq!(settings["routeId"], id, "{id} choice restored");
        }
    }

    #[test]
    fn version_compare_and_release_info() {
        assert!(is_newer("0.7.3", "0.7.2"));
        assert!(!is_newer("0.7.2", "0.7.2"));
        assert!(is_newer("0.7.2", "0.7.2-beta.1"));
        assert!(!is_newer("0.7.2-beta.1", "0.7.2"));
        let info = release_info(&json!({
            "draft": false, "prerelease": false, "tag_name": "v0.8.0",
            "assets": [
                { "name": "polygate.tar.gz", "size": 10,
                  "browser_download_url": "https://github.com/B3hnamR/Polygate/releases/download/v0.8.0/polygate.tar.gz",
                  "digest": format!("sha256:{}", "a".repeat(64)) },
                { "name": "evil.sh", "size": 10,
                  "browser_download_url": "https://example.com/evil.sh" },
            ],
        }))
        .unwrap();
        assert_eq!(info["version"], "0.8.0");
        assert_eq!(info["assets"].as_array().unwrap().len(), 1);
        assert!(release_info(&json!({
            "draft": false, "prerelease": true, "tag_name": "v0.8.0", "assets": [],
        }))
        .is_err());
    }
}
