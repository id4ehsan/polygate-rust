//! Freebuff admin surface (upstream admin.ts `/admin/freebuff/*`):
//! account pool CRUD/import/export, CLI login, probe, dynamic
//! catalog refresh, device-key rotation, ads/proposals/hosted tools,
//! web threads, workspace reconcile, device-worker derive/start/stop
//! and the settings patch. Secrets never appear in public shapes;
//! `/export` is the one deliberate exception (no-store), as upstream.
//!
//! Integration: dispatched from admin.rs before the generic admin
//! fallthrough, mirroring admin_deepai/admin_zai. Mutations run
//! upstream `syncFreebuffCatalogIfEnabled` (`discover(FREEBUFF_ID)`,
//! detached) so the gateway model list tracks the pool.

use crate::gateway::{
    json_response, now_ms, read_json, route_for_provider, AppState, GResult, GatewayError,
};
use crate::providers::RouteClient;
use crate::providers_freebuff as fb;
use crate::settings::MASK;
use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue, Method};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}
fn map_fb(e: fb::FbError) -> GatewayError {
    GatewayError::typed(e.status, &e.ty, e.message)
}
fn body_json(body: &Bytes) -> Result<Value, GatewayError> {
    read_json(body, 8 * 1024 * 1024)
}
fn s(v: &Value, field: &str) -> String {
    fb::s(v, field)
}
fn merge(a: Value, b: Value) -> Value {
    let mut out = match a {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    if let Value::Object(map) = b {
        for (k, v) in map {
            out.insert(k, v);
        }
    }
    Value::Object(out)
}
fn forwarded(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("forwarded")
        || headers.contains_key("x-real-ip")
}
fn local_direct(state: &AppState, headers: &HeaderMap, manager: bool) -> bool {
    !forwarded(headers) && state.can_manage_local(manager)
}
fn provider_of(settings: &Value) -> Value {
    fb::provider_of(settings).unwrap_or_else(
        || json!({ "id": fb::FREEBUFF_ID, "kind": "freebuff", "baseUrl": fb::FREEBUFF_BASE }),
    )
}
/// freebuffRouteId(): provider route, else the global route, else
/// direct. Exit-plan failures fail closed (501), never silent direct
/// for a non-direct route.
fn client_for(
    state: &AppState,
    settings: &Value,
    target: &str,
) -> Result<RouteClient, GatewayError> {
    let provider = provider_of(settings);
    let route = match route_for_provider(state, settings, &provider) {
        Ok(route) => route,
        Err(_) => {
            let route_id = s(settings, "routeId");
            settings
                .get("routes")
                .and_then(Value::as_array)
                .and_then(|routes| {
                    routes
                        .iter()
                        .find(|r| s(r, "id") == route_id && !route_id.is_empty())
                        .cloned()
                })
                .unwrap_or_else(|| json!({ "id": "direct", "kind": "direct" }))
        }
    };
    RouteClient::planned(&route, fb::FREEBUFF_ID, target).map_err(|e| match e {
        crate::providers::UpstreamError::Unsupported(m) => err(501, m),
        crate::providers::UpstreamError::Gateway(status, ty, m) => {
            GatewayError::typed(status, ty, m)
        }
        crate::providers::UpstreamError::Transport(m) => {
            GatewayError::typed(502, "upstream_error", m)
        }
    })
}
fn persist(state: &AppState) -> Result<(), GatewayError> {
    state.update_settings(|_| Ok(()))
}
fn persist_fn(state: &AppState) -> fb::PersistFn {
    let state = state.clone();
    Arc::new(move || {
        let _ = persist(&state);
    })
}
/// syncFreebuffCatalogIfEnabled(): `void discover(FREEBUFF_ID)`
/// when the provider is enabled, so catalog mutations reach the
/// gateway model list (discover also refreshes the dynamic
/// catalog cache via providers_freebuff::catalog).
fn sync_catalog_if_enabled(state: &AppState) {
    let snapshot = state.settings_snapshot();
    let provider_id = snapshot
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers.iter().find(|p| {
                s(p, "kind") == "freebuff"
                    && p.get("enabled").and_then(Value::as_bool) == Some(true)
            })
        })
        .map(|p| s(p, "id"));
    let Some(provider_id) = provider_id else {
        return;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let _ = crate::admin::discover(&state, Some(&provider_id)).await;
    });
}

/// `stopFreebuffRuntime()` (shutdown / backup restore): timers,
/// CLI login and the device worker.
pub fn stop_runtime() {
    let _ = cancel_login();
    fb::stop_runtime();
}
fn payload(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    let now = now_ms();
    let f = fb::freebuff_state(&settings);
    let pending = fb::resolve_pending_path(
        &state.config.state_dir,
        f.pointer("/workspace/pendingPath").and_then(Value::as_str),
    )
    .ok()
    .and_then(|path| fb::read_pending_journal(&path));
    json!({
        "accounts": fb::accounts(&settings).iter().map(|a| fb::public_account(a, now)).collect::<Vec<_>>(),
        "pool": fb::availability(&settings, now),
        "settings": fb::public_settings(&settings),
        "models": fb::list_models(now, &fb::live_catalog_rows(&settings, now), fb::freebucks_prices(&settings).as_ref()),
        "catalog": fb::catalog_summary(&settings, now),
        "deviceKey": fb::device_key_status(&state.config.state_dir),
        "login": login_status(),
        "ads": fb::ads_snapshot(),
        "pending": pending,
        "deviceWorker": fb::device_worker_status(),
    })
}
fn known_account(settings: &Value, id: &Value) -> Result<Value, GatewayError> {
    let id = id.as_str().unwrap_or("");
    fb::accounts(settings)
        .into_iter()
        .find(|a| s(a, "id") == id)
        .ok_or_else(|| err(404, "Freebuff account not found"))
}
fn pick_bearer(settings: &Value, id: &Value) -> Result<Value, GatewayError> {
    if let Some(id) = id.as_str().filter(|id| !id.is_empty()) {
        let account = known_account(settings, &json!(id))?;
        if s(&account, "kind") != "bearer" {
            return Err(err(400, "This action applies only to Bearer PAT accounts"));
        }
        return Ok(account);
    }
    fb::peek_account(settings, "bearer", &HashSet::new(), now_ms())
        .or_else(|| {
            fb::accounts(settings)
                .into_iter()
                .find(|a| s(a, "kind") == "bearer")
        })
        .ok_or_else(|| err(400, "Add or enable a Freebuff Bearer PAT account first"))
}

// --- CLI login (freebuff-auth.ts) ------------------------------------------------

struct LoginState {
    state: String,
    launch_url: String,
    hosted_login_url: String,
    loopback_active: bool,
    expires_at: Value,
    email: String,
    account_id: String,
    error: String,
    generation: u64,
    loopback: Option<fb::LoopbackLogin>,
}
impl Default for LoginState {
    fn default() -> Self {
        LoginState {
            state: "idle".into(),
            launch_url: String::new(),
            hosted_login_url: String::new(),
            loopback_active: false,
            expires_at: Value::Null,
            email: String::new(),
            account_id: String::new(),
            error: String::new(),
            generation: 0,
            loopback: None,
        }
    }
}
static LOGIN: Mutex<Option<LoginState>> = Mutex::new(None);
fn login_status() -> Value {
    let guard = LOGIN.lock().unwrap();
    match guard.as_ref() {
        Some(login) => json!({
            "state": login.state,
            "launchUrl": if login.launch_url.is_empty() { Value::Null } else { json!(login.launch_url) },
            "hostedLoginUrl": if login.hosted_login_url.is_empty() { Value::Null } else { json!(login.hosted_login_url) },
            "loopbackActive": login.loopback_active,
            "expiresAt": login.expires_at,
            "email": if login.email.is_empty() { Value::Null } else { json!(login.email) },
            "accountId": if login.account_id.is_empty() { Value::Null } else { json!(login.account_id) },
            "error": if login.error.is_empty() { Value::Null } else { json!(login.error) },
        }),
        None => json!({
            "state": "idle", "launchUrl": Value::Null, "hostedLoginUrl": Value::Null,
            "loopbackActive": false, "expiresAt": Value::Null, "email": Value::Null,
            "accountId": Value::Null, "error": Value::Null,
        }),
    }
}
fn login_update(generation: u64, f: impl FnOnce(&mut LoginState)) -> bool {
    let mut guard = LOGIN.lock().unwrap();
    match guard.as_mut() {
        Some(login) if login.generation == generation => {
            f(login);
            true
        }
        _ => false,
    }
}
fn cancel_login() -> Value {
    {
        let mut guard = LOGIN.lock().unwrap();
        if let Some(login) = guard.as_mut() {
            login.generation += 1;
            if matches!(login.state.as_str(), "starting" | "awaiting_user") {
                login.state = "cancelled".into();
            }
            login.loopback_active = false;
            if let Some(loopback) = login.loopback.take() {
                loopback.stop();
            }
        }
    }
    login_status()
}
async fn start_login(state: &AppState, allow_loopback: bool) -> Result<Value, GatewayError> {
    let generation = {
        let mut guard = LOGIN.lock().unwrap();
        let login = guard.get_or_insert_with(LoginState::default);
        if let Some(loopback) = login.loopback.take() {
            loopback.stop();
        }
        login.generation += 1;
        login.state = "starting".into();
        login.launch_url.clear();
        login.hosted_login_url.clear();
        login.loopback_active = false;
        login.expires_at = Value::Null;
        login.email.clear();
        login.account_id.clear();
        login.error.clear();
        login.generation
    };
    let snapshot = state.settings_snapshot();
    let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
    // Loopback launch server: Windows/macOS + local manager only.
    let mut loopback = None;
    if allow_loopback && (cfg!(windows) || cfg!(target_os = "macos")) {
        loopback = fb::start_loopback_login().await.ok();
    }
    let code = match fb::cli_login_code(&client, &snapshot).await {
        Ok(code) => code,
        Err(e) => {
            if let Some(loopback) = loopback {
                loopback.stop();
            }
            login_update(generation, |login| {
                login.state = "error".into();
                login.error = e.message.clone();
            });
            return Err(map_fb(e));
        }
    };
    let hosted = s(&code, "hostedLoginUrl");
    let launch_url = if let Some(server) = &loopback {
        server.set_hosted_url(hosted.clone());
        server.set_fingerprint_hash(s(&code, "fingerprintHash"));
        server.launch_url()
    } else {
        hosted.clone()
    };
    let loopback_active = loopback.is_some();
    login_update(generation, |login| {
        login.state = "awaiting_user".into();
        login.launch_url = launch_url;
        login.hosted_login_url = hosted;
        login.loopback_active = loopback_active;
        login.expires_at = code.get("expiresAt").cloned().unwrap_or(Value::Null);
        login.loopback = loopback;
    });
    // Poll cli/status every 3s until token / expiry / cancel.
    let poll_state = state.clone();
    tokio::spawn(async move {
        let fingerprint_id = s(&code, "fingerprintId");
        let fingerprint_hash = s(&code, "fingerprintHash");
        let expires_at = code.get("expiresAt").cloned().unwrap_or(Value::Null);
        let deadline = fb::login_deadline_ms(&expires_at, now_ms());
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let still_current = LOGIN
                .lock()
                .unwrap()
                .as_ref()
                .map(|login| login.generation == generation && login.state == "awaiting_user")
                .unwrap_or(false);
            if !still_current {
                return;
            }
            if now_ms() > deadline {
                login_update(generation, |login| {
                    login.state = "expired".into();
                    // Original sets this; without it the frontend banner
                    // condition hides the prompt with no explanation.
                    login.error = "Sign-in link expired before approval.".into();
                    login.loopback_active = false;
                    if let Some(loopback) = login.loopback.take() {
                        loopback.stop();
                    }
                });
                return;
            }
            let snapshot = poll_state.settings_snapshot();
            let Ok(client) = client_for(&poll_state, &snapshot, &fb::codebuff_base_of(&snapshot))
            else {
                continue;
            };
            let user = fb::cli_login_poll_once(
                &client,
                &snapshot,
                &fingerprint_id,
                &fingerprint_hash,
                &expires_at,
            )
            .await;
            if let Ok(Some(user)) = user {
                let token = s(&user, "authToken");
                let email = s(&user, "email");
                let name = {
                    let name = s(&user, "name");
                    if !name.is_empty() {
                        name
                    } else if !email.is_empty() {
                        email.clone()
                    } else {
                        "Freebuff login".into()
                    }
                };
                let added = poll_state.update_settings(|settings| {
                    let (account, _) =
                        fb::add_account(settings, &token, Some(&name), Some("bearer"), now_ms())
                            .map_err(map_fb)?;
                    let account_id = s(&account, "id");
                    fb::mutate_account_in(settings, &account_id, |stored| {
                        if !email.is_empty() {
                            stored["email"] = json!(email);
                        }
                        let user_id = s(&user, "id");
                        if !user_id.is_empty() {
                            stored["userId"] = json!(user_id);
                        }
                        stored["fingerprintId"] = json!(fingerprint_id);
                        stored["fingerprintHash"] = json!(fingerprint_hash);
                    });
                    Ok(account_id)
                });
                match added {
                    Ok(account_id) => {
                        login_update(generation, |login| {
                            login.state = "done".into();
                            login.email = email;
                            login.account_id = account_id.clone();
                            login.loopback_active = false;
                            if let Some(loopback) = login.loopback.take() {
                                loopback.stop();
                            }
                        });
                        // Probe the fresh account (upstream behavior).
                        let snapshot = poll_state.settings_snapshot();
                        if let Some(account) = fb::accounts(&snapshot)
                            .into_iter()
                            .find(|a| s(a, "id") == account_id)
                        {
                            if let Ok(client) =
                                client_for(&poll_state, &snapshot, &fb::codebuff_base_of(&snapshot))
                            {
                                let _ = fb::probe_account(
                                    &client,
                                    &poll_state.settings,
                                    &poll_state.config.state_dir,
                                    &account,
                                )
                                .await;
                                let _ = persist(&poll_state);
                            }
                        }
                        sync_catalog_if_enabled(&poll_state);
                    }
                    Err(e) => {
                        login_update(generation, |login| {
                            login.state = "error".into();
                            login.error = e.message.clone();
                            login.loopback_active = false;
                            if let Some(loopback) = login.loopback.take() {
                                loopback.stop();
                            }
                        });
                    }
                }
                return;
            }
        }
    });
    Ok(login_status())
}

// --- settings patch ---------------------------------------------------------------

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
fn url_value(v: &Value) -> Result<String, GatewayError> {
    let raw = match v {
        Value::String(text) => text.trim().to_string(),
        Value::Null => "null".into(),
        other => other.to_string(),
    };
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(err(400, "Enter a complete URL including its protocol"));
    };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err(err(400, "Unsupported URL protocol"));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(err(400, "Enter a complete URL including its protocol"));
    }
    Ok(raw.trim_end_matches('/').to_string())
}
fn patch_settings(state: &AppState, b: &Value, local: bool) -> Result<(), GatewayError> {
    let snapshot = state.settings_snapshot();
    let f = fb::freebuff_state(&snapshot);
    let mut next = f.clone();
    if let Some(mode) = b.get("transportMode") {
        let mode = mode.as_str().unwrap_or("");
        if !matches!(mode, "auto" | "workspace" | "web_cookie" | "bearer") {
            return Err(err(
                400,
                "transportMode must be auto, workspace, web_cookie, or bearer",
            ));
        }
        next["transportMode"] = json!(mode);
    }
    if let Some(base) = b.get("baseUrl") {
        next["baseUrl"] = if base.as_str().map(|x| x.trim().is_empty()).unwrap_or(true) {
            json!(fb::CODEBUFF_API_BASE)
        } else {
            json!(url_value(base)?)
        };
    }
    if let Some(host) = b.get("webHost") {
        next["webHost"] = if host.as_str().map(|x| x.trim().is_empty()).unwrap_or(true) {
            json!(fb::FREEBUFF_BASE)
        } else {
            json!(url_value(host)?)
        };
    }
    if let Some(chain) = b.get("fallbackChain").and_then(Value::as_array) {
        let chain: Vec<String> = chain
            .iter()
            .map(|x| x.as_str().unwrap_or("").trim().to_string())
            .filter(|x| !x.is_empty())
            .take(20)
            .collect();
        next["fallbackChain"] = json!(chain);
    }
    for key in [
        "keepalive",
        "catalogEnabled",
        "deviceSigningEnabled",
        "compressRequests",
        "multiSession",
    ] {
        if let Some(value) = b.get(key) {
            next[key] = json!(value.as_bool().unwrap_or(false));
        }
    }
    if let Some(value) = b.get("threadCleanupIntervalSec") {
        next["threadCleanupIntervalSec"] = json!(bounded(value, 0, 86_400)?);
    }
    if let Some(value) = b.get("requestTimeoutMs") {
        next["requestTimeoutMs"] = json!(bounded(value, 1000, 600_000)?);
    }
    if let Some(value) = b.get("cliVersion") {
        let version = value.as_str().unwrap_or("").trim().to_string();
        if version.is_empty() || version.chars().count() > 32 {
            return Err(err(400, "cliVersion must be 1-32 characters"));
        }
        next["cliVersion"] = json!(version);
    }
    // Workspace subpatch.
    if let Some(ws) = b.get("workspace").filter(|v| v.is_object()) {
        let mut cur = f.get("workspace").cloned().unwrap_or_else(|| {
            json!({
                "enabled": false, "workspaceId": "", "projectId": "",
                "deviceSessionId": "", "bindingId": "", "instanceId": "",
                "model": "deepseek/deepseek-v4-flash", "effort": "high",
            })
        });
        if let Some(pending) = ws.get("pendingPath") {
            let raw = pending.as_str().unwrap_or("").trim().to_string();
            if !raw.is_empty() {
                if !local {
                    return Err(err(
                        403,
                        "Configuring workspace pendingPath requires desktop or local manager access",
                    ));
                }
                fb::resolve_pending_path(&state.config.state_dir, Some(&raw)).map_err(map_fb)?;
            }
            cur["pendingPath"] = json!(raw);
        }
        if let Some(enabled) = ws.get("enabled") {
            cur["enabled"] = json!(enabled.as_bool().unwrap_or(false));
        }
        for key in [
            "workspaceId",
            "projectId",
            "deviceSessionId",
            "bindingId",
            "instanceId",
            "model",
            "cookieAccountId",
        ] {
            if let Some(value) = ws.get(key) {
                cur[key] = json!(value.as_str().unwrap_or("").trim());
            }
        }
        if let Some(effort) = ws.get("effort") {
            let effort = effort.as_str().unwrap_or("");
            cur["effort"] = json!(if matches!(effort, "low" | "medium" | "high") {
                effort
            } else {
                "high"
            });
        }
        let raw_cookie = ws
            .get("cookie")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if ws.get("clearCookie").and_then(Value::as_bool) == Some(true) {
            cur["cookie"] = json!("");
        } else if !raw_cookie.is_empty() && raw_cookie != MASK {
            cur["cookie"] = json!(raw_cookie);
        }
        if cur.get("enabled").and_then(Value::as_bool) == Some(true) {
            // Validate against a candidate settings view (cookie
            // account lookup reads settings.freebuff.accounts).
            let mut candidate = snapshot.clone();
            candidate["freebuff"] = next.clone();
            fb::validate_workspace_config(&candidate, &cur, true).map_err(map_fb)?;
        }
        next["workspace"] = cur;
    }
    // Device-worker subpatch (local only).
    if let Some(dw) = b.get("deviceWorker").filter(|v| v.is_object()) {
        if !local {
            return Err(err(
                403,
                "Configuring the local device worker requires desktop or local manager access",
            ));
        }
        let mut cur = f.get("deviceWorker").cloned().unwrap_or_else(|| {
            json!({
                "enabled": false, "cwd": "", "deviceId": "", "bindingId": "",
                "projectId": "", "projectName": "Freebuff",
            })
        });
        if let Some(enabled) = dw.get("enabled") {
            cur["enabled"] = json!(enabled.as_bool().unwrap_or(false));
        }
        for key in [
            "cwd",
            "deviceId",
            "bindingId",
            "projectId",
            "bearerAccountId",
            "installId",
        ] {
            if let Some(value) = dw.get(key) {
                cur[key] = json!(value.as_str().unwrap_or("").trim());
            }
        }
        if let Some(name) = dw.get("projectName") {
            let name = name.as_str().unwrap_or("").trim();
            cur["projectName"] = json!(if name.is_empty() { "Freebuff" } else { name });
        }
        let raw_token = dw
            .get("bearerToken")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if dw.get("clearBearerToken").and_then(Value::as_bool) == Some(true) {
            cur["bearerToken"] = json!("");
        } else if !raw_token.is_empty() && raw_token != MASK {
            cur["bearerToken"] = json!(raw_token);
        }
        if let Some(api_base) = dw.get("apiBase") {
            cur["apiBase"] = if api_base
                .as_str()
                .map(|x| x.trim().is_empty())
                .unwrap_or(true)
            {
                json!(fb::CODEBUFF_API_BASE)
            } else {
                json!(url_value(api_base)?)
            };
        }
        if let Some(mode) = dw.get("safetyMode") {
            let mode = mode.as_str().unwrap_or("");
            if !matches!(mode, "read_only" | "full_tools") {
                return Err(err(
                    400,
                    "deviceWorker.safetyMode must be read_only or full_tools",
                ));
            }
            cur["safetyMode"] = json!(mode);
        }
        if cur.get("enabled").and_then(Value::as_bool) == Some(true) {
            let mut candidate = snapshot.clone();
            candidate["freebuff"] = next.clone();
            fb::validate_device_worker_config(&candidate, &cur, true).map_err(map_fb)?;
        }
        next["deviceWorker"] = cur;
    }
    state.update_settings(|settings| {
        fb::ensure_state(settings);
        settings["freebuff"] = next;
        Ok(())
    })?;
    // startFreebuffMaintenance() + discover when enabled.
    let snapshot = state.settings_snapshot();
    if let Ok(client) = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot)) {
        fb::start_maintenance(
            client,
            state.settings.clone(),
            state.config.state_dir.clone(),
            persist_fn(state),
        );
    }
    sync_catalog_if_enabled(state);
    Ok(())
}

// --- dispatch ----------------------------------------------------------------------

pub async fn handle(
    state: &AppState,
    method: &Method,
    path: &str,
    _query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    manager: bool,
) -> Option<GResult> {
    if path != "/admin/freebuff" && !path.starts_with("/admin/freebuff/") {
        return None;
    }
    Some(handle_inner(state, method, path, headers, body, manager).await)
}
async fn handle_inner(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: &Bytes,
    manager: bool,
) -> GResult {
    let local = local_direct(state, headers, manager);
    let route = (method.as_str(), path);
    let ok = |value: Value| Ok(json_response(200, value));
    match route {
        ("GET", "/admin/freebuff") => ok(payload(state)),
        ("GET", "/admin/freebuff/availability") => {
            ok(fb::availability(&state.settings_snapshot(), now_ms()))
        }
        ("GET", "/admin/freebuff/login/status") => ok(json!({ "login": login_status() })),
        ("POST", "/admin/freebuff/login/start") => {
            body_json(body)?;
            let login = start_login(state, local).await?;
            ok(merge(json!({ "login": login }), payload(state)))
        }
        ("POST", "/admin/freebuff/login/cancel") => {
            body_json(body)?;
            let login = cancel_login();
            ok(merge(json!({ "login": login }), payload(state)))
        }
        ("POST", "/admin/freebuff/add") => {
            let b = body_json(body)?;
            let kind = match b.get("kind").and_then(Value::as_str) {
                Some("cookie") => Some("cookie"),
                Some("bearer") => Some("bearer"),
                _ => None,
            };
            let created = state.update_settings(|settings| {
                let (_, created) = fb::add_account(
                    settings,
                    b.get("token").and_then(Value::as_str).unwrap_or(""),
                    b.get("name").and_then(Value::as_str),
                    kind,
                    now_ms(),
                )
                .map_err(map_fb)?;
                Ok(created)
            })?;
            sync_catalog_if_enabled(state);
            ok(merge(json!({ "created": created }), payload(state)))
        }
        ("POST", "/admin/freebuff/import") => {
            let b = read_json(body, 4 * 1024 * 1024)?;
            let raw = b
                .get("text")
                .cloned()
                .or_else(|| b.get("tokens").cloned())
                .or_else(|| b.get("accounts").cloned())
                .unwrap_or_else(|| b.clone());
            let result = state.update_settings(|settings| {
                fb::import_accounts(settings, &raw, now_ms()).map_err(map_fb)
            })?;
            sync_catalog_if_enabled(state);
            ok(merge(result, payload(state)))
        }
        ("POST", "/admin/freebuff/export") => {
            body_json(body)?;
            let mut resp = json_response(
                200,
                fb::export_accounts(&state.settings_snapshot(), now_ms()),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            );
            Ok(resp)
        }
        ("POST", "/admin/freebuff/account") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = known_account(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let id = s(&account, "id");
            if b.get("resetBreaker").and_then(Value::as_bool) == Some(true) {
                fb::reset_breaker(&state.settings, &id);
            }
            let kind = match b.get("kind").and_then(Value::as_str) {
                Some("cookie") => Some("cookie"),
                Some("bearer") => Some("bearer"),
                _ => None,
            };
            let updated = state.update_settings(|settings| {
                fb::update_account(
                    settings,
                    &id,
                    b.get("name").and_then(Value::as_str),
                    b.get("enabled").and_then(Value::as_bool),
                    kind,
                )
                .map_err(map_fb)
            })?;
            sync_catalog_if_enabled(state);
            ok(merge(
                json!({ "account": fb::public_account(&updated, now_ms()) }),
                payload(state),
            ))
        }
        ("POST", "/admin/freebuff/account/logout") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = pick_bearer(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            fb::cli_logout(&client, &snapshot, &account)
                .await
                .map_err(map_fb)?;
            let id = s(&account, "id");
            state.update_settings(|settings| {
                fb::mutate_account_in(settings, &id, |stored| {
                    stored["sessionStatus"] = Value::Null;
                    stored["instanceId"] = Value::Null;
                    stored["fingerprintId"] = Value::Null;
                    stored["fingerprintHash"] = Value::Null;
                });
                Ok(())
            })?;
            fb::sessions_clear_active(&id);
            ok(merge(json!({ "ok": true }), payload(state)))
        }
        ("POST", "/admin/freebuff/account/session") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = pick_bearer(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let action = s(&b, "action");
            let model = {
                let model = s(&b, "model");
                if model.is_empty() {
                    "deepseek/deepseek-v4-flash".to_string()
                } else {
                    model
                }
            };
            match action.as_str() {
                "renew" => {
                    let instance_id = fb::session_renew(
                        &client,
                        &state.settings,
                        &state.config.state_dir,
                        &account,
                        &model,
                    )
                    .await
                    .map_err(map_fb)?;
                    persist(state)?;
                    ok(merge(
                        json!({ "ok": true, "instanceId": instance_id }),
                        payload(state),
                    ))
                }
                "takeover" => {
                    let takeover = s(&b, "takeoverInstanceId").trim().to_string();
                    if takeover.is_empty() {
                        return Err(err(400, "takeoverInstanceId is required"));
                    }
                    let instance_id = fb::session_takeover(
                        &client,
                        &state.settings,
                        &state.config.state_dir,
                        &account,
                        &model,
                        &takeover,
                    )
                    .await
                    .map_err(map_fb)?;
                    persist(state)?;
                    ok(merge(
                        json!({ "ok": true, "instanceId": instance_id }),
                        payload(state),
                    ))
                }
                "reuse" => {
                    let session = fb::session_reuse(&client, &state.settings, &account)
                        .await
                        .map_err(map_fb)?;
                    persist(state)?;
                    ok(merge(
                        json!({ "ok": true, "session": session }),
                        payload(state),
                    ))
                }
                "release" => {
                    let released = fb::session_release(
                        &client,
                        &state.settings,
                        &state.config.state_dir,
                        &account,
                    )
                    .await;
                    persist(state)?;
                    ok(merge(json!({ "ok": released }), payload(state)))
                }
                _ => Err(err(
                    400,
                    "session action must be renew, takeover, reuse, or release",
                )),
            }
        }
        ("POST", "/admin/freebuff/remove") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = known_account(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let id = s(&account, "id");
            state.update_settings(|settings| fb::remove_account(settings, &id).map_err(map_fb))?;
            sync_catalog_if_enabled(state);
            ok(payload(state))
        }
        ("POST", "/admin/freebuff/probe") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = known_account(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let probe =
                fb::probe_account(&client, &state.settings, &state.config.state_dir, &account)
                    .await;
            persist(state)?;
            ok(merge(json!({ "probe": probe }), payload(state)))
        }
        ("POST", "/admin/freebuff/probe-all") => {
            body_json(body)?;
            let snapshot = state.settings_snapshot();
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let summary =
                fb::probe_all_accounts(&client, &state.settings, &state.config.state_dir).await;
            persist(state)?;
            ok(merge(json!({ "summary": summary }), payload(state)))
        }
        ("POST", "/admin/freebuff/catalog/refresh") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let targets: Vec<Value> = if b
                .get("id")
                .and_then(Value::as_str)
                .map(|id| !id.is_empty())
                .unwrap_or(false)
            {
                vec![pick_bearer(&snapshot, b.get("id").unwrap_or(&Value::Null))?]
            } else {
                fb::accounts(&snapshot)
                    .into_iter()
                    .filter(|a| {
                        a.get("enabled").and_then(Value::as_bool) == Some(true)
                            && s(a, "kind") == "bearer"
                    })
                    .collect()
            };
            if targets.is_empty() {
                return Err(err(
                    400,
                    "No enabled Bearer PAT accounts available to fetch catalog",
                ));
            }
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let (mut ok_count, mut unsupported, mut error) = (0, 0, 0);
            for account in &targets {
                match fb::catalog_fetch_for_account(
                    &client,
                    &snapshot,
                    &state.config.state_dir,
                    account,
                )
                .await
                {
                    fb::CatalogOutcome::Ok(_) => ok_count += 1,
                    fb::CatalogOutcome::Unsupported(_) => unsupported += 1,
                    fb::CatalogOutcome::Error(_, _) => error += 1,
                }
            }
            sync_catalog_if_enabled(state);
            ok(merge(
                json!({ "result": { "ok": ok_count, "unsupported": unsupported, "error": error } }),
                payload(state),
            ))
        }
        ("POST", "/admin/freebuff/device-key/rotate") => {
            if !local {
                return Err(err(
                    403,
                    "Rotating the device signing key requires desktop or local manager access",
                ));
            }
            body_json(body)?;
            let rotated = fb::rotate_device_key(&state.config.state_dir);
            ok(merge(json!({ "rotated": rotated }), payload(state)))
        }
        ("POST", "/admin/freebuff/ads/policy") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = pick_bearer(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let policy = fb::ads_fetch_policy(&client, &snapshot, &s(&account, "token"))
                .await
                .map_err(map_fb)?;
            ok(merge(json!({ "policy": policy }), payload(state)))
        }
        ("POST", "/admin/freebuff/proposals") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = pick_bearer(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let result = fb::fetch_proposals(
                &client,
                &snapshot,
                &s(&account, "token"),
                b.get("workspace").and_then(Value::as_str),
                b.get("repo").and_then(Value::as_str),
            )
            .await
            .map_err(map_fb)?;
            ok(merge(json!({ "result": result }), payload(state)))
        }
        ("POST", "/admin/freebuff/tools/run") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = pick_bearer(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let tool = s(&b, "tool");
            let input = b
                .get("input")
                .filter(|v| v.is_object())
                .cloned()
                .unwrap_or_else(|| b.clone());
            let result =
                fb::dispatch_tool(&client, &snapshot, &s(&account, "token"), &tool, &input)
                    .await
                    .map_err(map_fb)?;
            ok(merge(
                json!({ "ok": true, "tool": tool, "result": result }),
                payload(state),
            ))
        }
        ("POST", "/admin/freebuff/ad-refresh") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = known_account(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            if s(&account, "kind") != "bearer" {
                return Err(err(400, "Ad refresh applies only to Bearer PAT accounts"));
            }
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let refreshed = fb::ads_refresh(&client, &snapshot, &s(&account, "token")).await;
            ok(merge(json!({ "ok": refreshed }), payload(state)))
        }
        ("POST", "/admin/freebuff/threads") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = known_account(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            if s(&account, "kind") != "cookie" {
                return Err(err(400, "Threads belong to Web Cookie accounts"));
            }
            let client = client_for(state, &snapshot, &fb::web_host_of(&snapshot))?;
            let data = fb::web_list_threads(&client, &snapshot, &s(&account, "token"))
                .await
                .map_err(map_fb)?;
            ok(merge(json!({ "accountId": s(&account, "id") }), data))
        }
        ("POST", "/admin/freebuff/threads/delete") => {
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let account = known_account(&snapshot, b.get("id").unwrap_or(&Value::Null))?;
            if s(&account, "kind") != "cookie" {
                return Err(err(400, "Threads belong to Web Cookie accounts"));
            }
            let thread_id = s(&b, "threadId").trim().to_string();
            if thread_id.is_empty() {
                return Err(err(400, "threadId is required"));
            }
            let client = client_for(state, &snapshot, &fb::web_host_of(&snapshot))?;
            let deleted =
                fb::web_delete_thread(&client, &snapshot, &s(&account, "token"), &thread_id)
                    .await
                    .map_err(map_fb)?;
            ok(json!({ "ok": true, "deleted": deleted }))
        }
        ("POST", "/admin/freebuff/workspace/reconcile") => {
            body_json(body)?;
            let snapshot = state.settings_snapshot();
            let client = client_for(state, &snapshot, &fb::web_host_of(&snapshot))?;
            let workspace = fb::WorkspaceClient::configured(&snapshot, &state.config.state_dir)
                .map_err(map_fb)?;
            let result = workspace.reconcile_pending(&client).await.map_err(map_fb)?;
            ok(merge(json!({ "result": result }), payload(state)))
        }
        ("POST", "/admin/freebuff/workspace/clear-pending") => {
            body_json(body)?;
            let snapshot = state.settings_snapshot();
            let f = fb::freebuff_state(&snapshot);
            let path = fb::resolve_pending_path(
                &state.config.state_dir,
                f.pointer("/workspace/pendingPath").and_then(Value::as_str),
            )
            .map_err(map_fb)?;
            let cleared = fb::clear_pending_journal(&path);
            ok(merge(json!({ "cleared": cleared }), payload(state)))
        }
        ("POST", "/admin/freebuff/device-worker/derive") => {
            if !local {
                return Err(err(
                    403,
                    "Inspecting local folder identity requires desktop or local manager access",
                ));
            }
            let b = body_json(body)?;
            let snapshot = state.settings_snapshot();
            let f = fb::freebuff_state(&snapshot);
            let cwd = {
                let cwd = s(&b, "cwd");
                if cwd.is_empty() {
                    f.pointer("/deviceWorker/cwd")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                } else {
                    cwd
                }
            };
            let api_base = b
                .get("apiBase")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| fb::codebuff_base_of(&snapshot));
            let account_key = b
                .get("bearerAccountId")
                .and_then(Value::as_str)
                .and_then(|id| {
                    fb::accounts(&snapshot)
                        .into_iter()
                        .find(|a| s(a, "id") == id)
                        .map(|a| {
                            let user_id = s(&a, "userId");
                            if user_id.is_empty() {
                                s(&a, "id")
                            } else {
                                user_id
                            }
                        })
                })
                .unwrap_or_default();
            let install_id = b
                .get("installId")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| s(&f, "installId"));
            let derived = fb::derive_device_binding(&cwd, &install_id, &api_base, &account_key)
                .map_err(map_fb)?;
            ok(json!({ "ok": true, "derived": derived }))
        }
        ("POST", "/admin/freebuff/device-worker/start") => {
            if !local {
                return Err(err(
                    403,
                    "Starting the local device worker requires desktop or local manager access",
                ));
            }
            body_json(body)?;
            let snapshot = state.settings_snapshot();
            let client = client_for(state, &snapshot, &fb::codebuff_base_of(&snapshot))?;
            let status = fb::start_device_worker(client, &snapshot, &state.config.state_dir)
                .map_err(map_fb)?;
            ok(merge(
                json!({ "ok": true, "status": status }),
                payload(state),
            ))
        }
        ("POST", "/admin/freebuff/device-worker/stop") => {
            body_json(body)?;
            let stopped = fb::stop_device_worker();
            ok(merge(
                json!({ "ok": true, "stopped": stopped }),
                payload(state),
            ))
        }
        ("POST", "/admin/freebuff/settings") => {
            let b = body_json(body)?;
            patch_settings(state, &b, local)?;
            ok(merge(json!({ "ok": true }), payload(state)))
        }
        _ => Err(err(404, "Endpoint not found")),
    }
}
