//! Remaining Z.ai admin surfaces (original `backend/admin.ts` zai
//! block beyond account CRUD): device login, local ZCode import,
//! captcha pool, claims, mail, generator/autogen, doctor,
//! client-sync, signup proxies. Native state machines + admin shapes
//! over settings (`settings.zai.*`, persisted through the vault) and
//! process runtime state, with upstream calls riding the zai
//! provider's resolved exit plan (`RouteClient::planned` — WARP/
//! Psiphon fail closed, never a silent direct dial).
//!
//! Honesty boundaries:
//! - Captcha mint goes through `captcha_happy_rs::CaptchaBackend`;
//!   production backend is chromiumoxide (Bob decision 2026-12-19)
//!   driving a pinned Chrome-for-Testing headless-shell downloaded at
//!   runtime on the user machine from Google (never bundled). Until
//!   installed (`POST /admin/zai/captcha/install`), mint/pool fail
//!   with that explicit install error — no fake tickets, no silent
//!   system-browser fallback. The original's `ZAI_CAPTCHA_PARAM`
//!   forced-param env is preserved.
//! - Generator/autogen are native Rust (2026-12-29, Bob: port
//!   generator scripts too, no bundled Python `main.py`): a worker
//!   prepares a signup address on the user's routed domain, the
//!   user completes Z.ai signup/captcha in their own browser, and
//!   the worker polls the inbox worker for the verification
//!   link/code. No Python, Playwright, captcha solving, fake
//!   identity, proxy rotation or invite farming is ported; those
//!   parts of the Python generator are a named exception.
//! - Claims/mail upstream logic is implemented against the same
//!   endpoints/shapes as the original and tested only against local
//!   mocks (provider `baseUrl` / `POLYGATE_CF_API_BASE` seams).
//! - Captcha-cards (in-app human-solve hub) are ported below;
//!   they mint nothing and do not change the mint 501.

use crate::gateway::{
    json_response, now_ms, query_param, read_json, route_for_provider, AppState, GResult,
    GatewayError,
};
use crate::providers::RouteClient;
use crate::providers_zai as zai;
use crate::settings::{new_uuid, random_hex, redact_error, MASK};
use axum::body::Bytes;
use axum::http::HeaderMap;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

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
    zai::s(v, field)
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
    settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|p| s(p, "kind") == "zai" || s(p, "id") == "zai")
                .cloned()
        })
        .unwrap_or_else(|| json!({ "id": "zai", "kind": "zai" }))
}
fn base_of(settings: &Value) -> String {
    zai::base_url(&provider_of(settings))
}
/// Exit-plan client for zai upstream calls. Unsupported exits
/// (WARP/Psiphon data planes) fail closed as 501.
fn zai_client(
    state: &AppState,
    settings: &Value,
    target: &str,
) -> Result<RouteClient, GatewayError> {
    let provider = provider_of(settings);
    let route = route_for_provider(state, settings, &provider)?;
    RouteClient::planned(&route, "zai", target).map_err(|e| match e {
        crate::providers::UpstreamError::Unsupported(m) => err(501, m),
        crate::providers::UpstreamError::Gateway(status, ty, m) => err_typed(status, ty, m),
        crate::providers::UpstreamError::Transport(m) => err_typed(502, "upstream_error", m),
    })
}
fn direct_client() -> RouteClient {
    RouteClient::direct()
}
fn known_zai(settings: &Value, id: &Value) -> Result<String, GatewayError> {
    let id = id.as_str().unwrap_or_default();
    if zai::accounts(settings).iter().any(|a| s(a, "id") == id) {
        Ok(id.to_string())
    } else {
        Err(err(404, "That Z.ai account is not in the list"))
    }
}
/// Read a `settings.zai.<key>` sub-object ({} when absent).
fn zai_sub(settings: &Value, key: &str) -> Value {
    settings
        .pointer(&format!("/zai/{key}"))
        .cloned()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}
fn set_zai_sub(state: &AppState, key: &str, value: Value) -> Result<(), GatewayError> {
    let key = key.to_string();
    state.update_settings(|settings| {
        zai::ensure_zai(settings).insert(key, value);
        Ok(())
    })
}

// --- runtime state -----------------------------------------------------------

#[derive(Clone)]
struct LoginSession {
    state: String,
    verification_url: String,
    email: String,
    error: String,
    expires_at: i64,
    interval_sec: i64,
    poll_token: String,
    flow_id: String,
    device_mid: String,
    cancelled: bool,
}
impl LoginSession {
    fn public(&self) -> Value {
        json!({
            "state": self.state,
            "verificationUrl": if self.verification_url.is_empty() { Value::Null } else { json!(self.verification_url) },
            "email": if self.email.is_empty() { Value::Null } else { json!(self.email) },
            "error": if self.error.is_empty() { Value::Null } else { json!(self.error) },
            "expiresAt": self.expires_at,
        })
    }
}

#[derive(Clone)]
struct CaptchaTicket {
    param: String,
    region: String,
    minted_at: i64,
    scene: String,
}
#[derive(Clone, Default)]
struct CaptchaPool {
    size: i64,
    ttl_seconds: i64,
    tickets: Vec<CaptchaTicket>,
    minted: i64,
    failed: i64,
    running: bool,
    last_error: String,
}
impl CaptchaPool {
    fn enabled(&self) -> bool {
        self.size > 0 && self.ttl_seconds * 1000 > 5_000
    }
    fn prune(&mut self) {
        let now = now_ms();
        let ttl_ms = self.ttl_seconds.min(90) * 1000;
        self.tickets.retain(|t| now - t.minted_at <= ttl_ms - 5_000);
    }
    fn stats(&mut self) -> Value {
        self.prune();
        let chromium = captcha_happy_rs::chromium::chromium_status();
        json!({
            "enabled": self.enabled(),
            "size": self.size,
            "ttlSeconds": self.ttl_seconds.min(90),
            "ready": self.tickets.len(),
            "minted": self.minted,
            "failed": self.failed,
            "backend": "chromiumoxide",
            "backendCanSolve": chromium.installed,
            "chromium": chromium.to_json(),
            "lastError": self.last_error,
        })
    }
}

#[derive(Clone, Default)]
struct ClaimBatch {
    running: bool,
    stop_requested: bool,
    total: i64,
    done: i64,
    succeeded: i64,
    already_claimed: i64,
    failed: i64,
    needs_captcha: i64,
    started_at: i64,
    finished_at: i64,
    current_email: String,
    last_error: String,
    batch_error: String,
    results: Vec<Value>,
}
impl ClaimBatch {
    fn public(&self) -> Value {
        json!({
            "running": self.running, "stopRequested": self.stop_requested,
            "total": self.total, "done": self.done, "succeeded": self.succeeded,
            "alreadyClaimed": self.already_claimed, "failed": self.failed,
            "needsCaptcha": self.needs_captcha, "startedAt": self.started_at,
            "finishedAt": self.finished_at, "currentEmail": self.current_email,
            "lastError": self.last_error, "batchError": self.batch_error,
            "results": self.results,
        })
    }
}

#[derive(Clone, Default)]
struct Worker {
    id: String,
    kind: String,
    status: String,
    started_at: i64,
    finished_at: i64,
    exit_code: Option<i64>,
    ip_source: String,
    exit_label: String,
    proxy_used: String,
    imported: i64,
    category: String,
    account_id: String,
    logs: Vec<String>,
    email: String,
    starter: bool,
    start_plan: bool,
    global_build: bool,
    giveaway500: bool,
    giveaway500_unavailable: bool,
    password: String,
    log_path: String,
}
#[derive(Clone, Default)]
struct AutoGen {
    status: String,
    reason: String,
    run_id: String,
    config: Value,
    counts: Value,
    categories: Value,
    events: Vec<Value>,
    event_seq: i64,
    started_at: i64,
    finished_at: i64,
    active: Vec<String>,
}
impl AutoGen {
    fn snapshot(&self) -> Value {
        json!({
            "status": if self.status.is_empty() { "idle" } else { &self.status },
            "reason": self.reason, "runId": self.run_id,
            "config": if self.config.is_object() { self.config.clone() } else { autogen_default_config() },
            "counts": if self.counts.is_object() { self.counts.clone() } else { autogen_zero_counts() },
            "categories": if self.categories.is_object() { self.categories.clone() } else { json!({}) },
            "active": self.active.len(),
            "events": self.events.iter().rev().take(60).rev().cloned().collect::<Vec<_>>(),
            "startedAt": self.started_at, "finishedAt": self.finished_at,
        })
    }
    fn push_event(&mut self, level: &str, message: &str) {
        self.event_seq += 1;
        self.events.push(json!({
            "id": self.event_seq, "ts": now_ms(), "level": level, "message": message,
        }));
        if self.events.len() > 200 {
            self.events.remove(0);
        }
    }
}
fn autogen_default_config() -> Value {
    json!({
        "mode": "goal", "target": 20, "attemptLimit": 100, "concurrency": 1,
        "cooldownSeconds": 60, "ipSource": "direct", "ipSources": [],
        "ipMode": "spread", "ipPick": "", "captcha": "ai",
        "timeoutSeconds": 900, "failureLimit": 5, "browserDisplay": "background",
    })
}
fn autogen_zero_counts() -> Value {
    json!({
        "attempts": 0, "completedAttempts": 0, "qualified": 0, "failed": 0,
        "duplicates": 0, "noPlan": 0, "consecutiveFailures": 0,
        "interruptedAttempts": 0,
    })
}

#[derive(Default)]
struct Runtime {
    login: Option<LoginSession>,
    captcha: CaptchaPool,
    claims: ClaimBatch,
    claim_stop: Arc<AtomicBool>,
    workers: Vec<Worker>,
    worker_children: HashMap<String, tokio::process::Child>,
    worker_seq: i64,
    autogen: AutoGen,
    repair: Value,
    proxies_verify: Value,
    proxies_stop: Arc<AtomicBool>,
}

fn runtime() -> Arc<Mutex<Runtime>> {
    static RUNTIME: OnceLock<Arc<Mutex<Runtime>>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            Arc::new(Mutex::new(Runtime {
                captcha: CaptchaPool {
                    ttl_seconds: 75,
                    ..Default::default()
                },
                repair: json!({
                    "running": false, "action": "", "ok": false, "output": "",
                    "error": "", "startedAt": 0, "finishedAt": 0,
                }),
                proxies_verify: json!({
                    "running": false, "total": 0, "done": 0, "verified": 0,
                    "failed": 0, "startedAt": 0, "finishedAt": 0, "error": "",
                }),
                ..Default::default()
            }))
        })
        .clone()
}

// --- device login (zai-auth.ts) ----------------------------------------------

fn zcode_data_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    let expand = |value: &str| -> PathBuf {
        if value == "~" {
            PathBuf::from(&home)
        } else if let Some(rest) = value.strip_prefix("~/") {
            PathBuf::from(&home).join(rest)
        } else {
            PathBuf::from(value)
        }
    };
    if let Ok(override_dir) = std::env::var("ZCODE_HOME") {
        if !override_dir.trim().is_empty() {
            return expand(override_dir.trim());
        }
    }
    if let Ok(base) = std::env::var("ZCODE_DATA_BASE_DIR") {
        if !base.trim().is_empty() {
            return expand(base.trim()).join(".zcode");
        }
    }
    PathBuf::from(home).join(".zcode")
}
fn read_device_mid(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
    let mid = value.get("deviceMid")?.as_str()?;
    if !mid.trim().is_empty() && mid.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some(mid.to_string())
    } else {
        None
    }
}
fn jwt_claims(token: &str) -> Result<Value, String> {
    let clean = token
        .strip_prefix("workos:")
        .or_else(|| token.strip_prefix("WorkOS:"))
        .unwrap_or(token);
    let part = clean
        .split('.')
        .nth(1)
        .ok_or("That is not a Z.ai account copy or a JWT token.")?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part.trim_end_matches('='))
        .map_err(|_| "The token's payload is not readable.".to_string())?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| "The token's payload is not readable.".to_string())?;
    if value.is_object() {
        Ok(value)
    } else {
        Err("The token's payload is not readable.".into())
    }
}
fn is_uuid(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

async fn import_bundle(
    state: &AppState,
    bundle: Value,
    source: &str,
) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let base = base_of(&settings);
    let client = zai_client(state, &settings, &base)?;
    let imported =
        zai::parse_import(&Value::String(bundle.to_string()), now_ms()).map_err(|m| err(400, m))?;
    let device_mid = {
        let from_import = s(&imported, "deviceMid");
        if from_import.is_empty() {
            new_uuid()
        } else {
            from_import
        }
    };
    let mut imported = imported;
    imported["deviceMid"] = json!(device_mid);
    let balance = zai::fetch_balance(
        &client,
        &settings,
        &base,
        &s(&imported, "token"),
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

fn login_status() -> Value {
    let rt = runtime();
    let guard = rt.lock().unwrap();
    match &guard.login {
        None => json!({ "state": "idle" }),
        Some(session) => session.public(),
    }
}

async fn start_device_login(state: &AppState) -> GResult {
    {
        let rt = runtime();
        let guard = rt.lock().unwrap();
        if let Some(session) = &guard.login {
            if ["starting", "awaiting_user", "registering"].contains(&session.state.as_str()) {
                return Ok(json_response(200, session.public()));
            }
        }
    }
    let settings = state.settings_snapshot();
    let base = base_of(&settings);
    let client = zai_client(state, &settings, &base)?;
    let poll_token = random_hex(32);
    let device_mid =
        read_device_mid(&zcode_data_dir().join("v2/telemetry-state.json")).unwrap_or_else(new_uuid);
    let mut session = LoginSession {
        state: "starting".into(),
        verification_url: String::new(),
        email: String::new(),
        error: String::new(),
        expires_at: now_ms() + 300_000,
        interval_sec: 2,
        poll_token: poll_token.clone(),
        flow_id: String::new(),
        device_mid: device_mid.clone(),
        cancelled: false,
    };
    let init = async {
        let mut builder = client.post(format!("{base}/oauth/cli/init"));
        for (k, v) in zai::client_headers(&settings, &poll_token, &device_mid, true, "", false) {
            if k != "x-api-key" {
                builder = builder.header(k, v);
            }
        }
        let resp = builder
            .timeout(std::time::Duration::from_secs(20))
            .body(json!({ "provider": "zai" }).to_string())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let envelope: Value = resp.json().await.unwrap_or(Value::Null);
        if !(200..300).contains(&status) {
            return Err(format!("ZCode OAuth init answered HTTP {status}"));
        }
        let data = envelope.get("data").cloned().unwrap_or(json!({}));
        if envelope.get("code").and_then(Value::as_i64) != Some(0)
            || s(&data, "flow_id").is_empty()
            || s(&data, "authorize_url").is_empty()
        {
            return Err("ZCode did not return a valid login flow.".to_string());
        }
        let authorize = s(&data, "authorize_url");
        let host = authorize
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split(['/', '?', '#', ':']).next())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let base_host = base
            .split("://")
            .nth(1)
            .and_then(|rest| rest.split(['/', '?', '#', ':']).next())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !(authorize.starts_with("https://") || authorize.starts_with("http://"))
            || !["chat.z.ai", "zcode.z.ai", base_host.as_str()].contains(&host.as_str())
        {
            return Err("ZCode returned an unexpected login URL.".to_string());
        }
        Ok::<Value, String>(data)
    }
    .await;
    match init {
        Ok(data) => {
            session.flow_id = s(&data, "flow_id");
            if !s(&data, "poll_token").is_empty() {
                session.poll_token = s(&data, "poll_token");
            }
            session.verification_url = s(&data, "authorize_url");
            let exp = data
                .get("expires_at")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            session.expires_at = if exp > 0.0 {
                if exp < 1e12 {
                    (exp * 1000.0) as i64
                } else {
                    exp as i64
                }
            } else {
                now_ms() + 300_000
            };
            session.interval_sec = data
                .get("poll_interval_sec")
                .and_then(Value::as_i64)
                .unwrap_or(2)
                .clamp(1, 30);
            session.state = "awaiting_user".into();
        }
        Err(message) => {
            session.state = "error".into();
            session.error = redact_error(&settings, &message, 500);
            let public = session.public();
            runtime().lock().unwrap().login = Some(session);
            return Ok(json_response(200, public));
        }
    }
    let public = session.public();
    runtime().lock().unwrap().login = Some(session);
    // Poll in the background, as runDevicePoll does.
    let state_clone = state.clone();
    tokio::spawn(async move {
        device_poll(state_clone).await;
    });
    Ok(json_response(200, public))
}

async fn device_poll(state: AppState) {
    loop {
        let session = {
            let rt = runtime();
            let guard = rt.lock().unwrap();
            match &guard.login {
                Some(session) => session.clone(),
                None => return,
            }
        };
        if session.cancelled || session.state != "awaiting_user" {
            return;
        }
        if now_ms() >= session.expires_at {
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if let Some(current) = &mut guard.login {
                if current.state == "awaiting_user" && !current.cancelled {
                    current.state = "expired".into();
                    current.error = "Login expired; start again.".into();
                    current.poll_token = String::new();
                }
            }
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            session.interval_sec.max(1) as u64
        ))
        .await;
        let settings = state.settings_snapshot();
        let base = base_of(&settings);
        let Ok(client) = zai_client(&state, &settings, &base) else {
            continue;
        };
        let mut builder = client.get(format!(
            "{base}/oauth/cli/poll/{}",
            url_encode(&session.flow_id)
        ));
        for (k, v) in zai::client_headers(
            &settings,
            &session.poll_token,
            &session.device_mid,
            true,
            "",
            false,
        ) {
            if k != "x-api-key" {
                builder = builder.header(k, v);
            }
        }
        let Ok(resp) = builder
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let envelope: Value = resp.json().await.unwrap_or(Value::Null);
        let data = envelope.get("data").cloned().unwrap_or(json!({}));
        if envelope.get("code").and_then(Value::as_i64) != Some(0) {
            set_login_error("ZCode rejected the login poll.");
            return;
        }
        let status = s(&data, "status");
        if status == "ready" && !s(&data, "token").is_empty() {
            {
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                if let Some(current) = &mut guard.login {
                    current.state = "registering".into();
                }
            }
            let token = s(&data, "token");
            let user = data.get("user").cloned().unwrap_or(json!({}));
            let claims = jwt_claims(&token).unwrap_or(json!({}));
            let id = {
                let from_user = s(&user, "user_id");
                if !from_user.is_empty() {
                    from_user
                } else {
                    let from_claims = s(&claims, "user_id");
                    if !from_claims.is_empty() {
                        from_claims
                    } else {
                        s(&claims, "sub")
                    }
                }
            }
            .to_ascii_lowercase();
            if !is_uuid(&id) {
                set_login_error("ZCode login returned no valid account ID.");
                return;
            }
            let mut bundle = json!({
                "format": "autozcoder-account", "version": 1,
                "account_id": id, "email": s(&user, "email"),
                "name": s(&user, "name"), "device_mid": session.device_mid,
                "access_token": token,
                "expires_at_ms": claims.get("exp").and_then(Value::as_i64).unwrap_or(0) * 1000,
            });
            if !s(&data, "refresh_token").is_empty() {
                bundle["refresh_token"] = json!(s(&data, "refresh_token"));
            }
            if !s(&claims, "client_id").is_empty() {
                bundle["client_id"] = json!(s(&claims, "client_id"));
            }
            if !s(&claims, "iss").is_empty() {
                bundle["issuer"] = json!(s(&claims, "iss"));
            }
            match import_bundle(&state, bundle, "oauth").await {
                Ok(_) => {
                    let rt = runtime();
                    let mut guard = rt.lock().unwrap();
                    if let Some(current) = &mut guard.login {
                        current.email = s(&user, "email");
                        current.state = "done".into();
                        current.poll_token = String::new();
                    }
                    state.log_event("info", "zai", "Signed in Z.ai account via ZCode OAuth");
                }
                Err(e) => set_login_error(&e.message),
            }
            return;
        }
        if ["expired", "cancelled", "denied", "error", "failed"].contains(&status.as_str()) {
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if let Some(current) = &mut guard.login {
                current.state = if status == "expired" {
                    "expired".into()
                } else {
                    "error".into()
                };
                current.error = if status == "expired" {
                    "Login expired.".into()
                } else {
                    "Login was not approved.".into()
                };
                current.poll_token = String::new();
            }
            return;
        }
    }
}
fn set_login_error(message: &str) {
    let rt = runtime();
    let mut guard = rt.lock().unwrap();
    if let Some(current) = &mut guard.login {
        current.state = "error".into();
        current.error = message.to_string();
        current.poll_token = String::new();
    }
}
fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

// --- local ZCode import / detection ------------------------------------------

fn decrypt_zcode_credential(value: &Value) -> Result<Value, String> {
    let Some(text) = value.as_str() else {
        return Ok(value.clone());
    };
    let Some(rest) = text.strip_prefix("enc:v1:") else {
        return Ok(value.clone());
    };
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 3 {
        return Err("Invalid ZCode credential format.".into());
    }
    let decode = |part: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part.trim_end_matches('='))
            .map_err(|_| "Cannot decrypt ZCode credentials; use Login with ZCode or set ZCODE_CREDENTIAL_SECRET.".to_string())
    };
    let iv = decode(parts[0])?;
    let tag = decode(parts[1])?;
    let ciphertext = decode(parts[2])?;
    let platform = match std::env::consts::OS {
        "windows" => "win32",
        other => other,
    };
    let secret = std::env::var("ZCODE_CREDENTIAL_SECRET")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            format!(
                "zcode-credential-fallback:{platform}:{}:{}",
                std::env::var("HOME").unwrap_or_default(),
                std::env::var("USER").unwrap_or_default()
            )
        });
    let key = Sha256::digest(secret.as_bytes());
    use aes_gcm::aead::{Aead, KeyInit};
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key)
        .map_err(|_| "Cannot decrypt ZCode credentials.".to_string())?;
    let mut sealed = ciphertext;
    sealed.extend_from_slice(&tag);
    let plain = cipher
        .decrypt(aes_gcm::Nonce::from_slice(&iv), sealed.as_ref())
        .map_err(|_| {
            "Cannot decrypt ZCode credentials; use Login with ZCode or set ZCODE_CREDENTIAL_SECRET."
                .to_string()
        })?;
    Ok(Value::String(String::from_utf8_lossy(&plain).into_owned()))
}

fn read_local_zcode_credentials(cred_path: &Path) -> Result<Vec<Value>, String> {
    let raw = std::fs::read_to_string(cred_path).map_err(|e| e.to_string())?;
    let data: Value =
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let device_mid = cred_path
        .parent()
        .and_then(|dir| read_device_mid(&dir.join("telemetry-state.json")))
        .unwrap_or_else(new_uuid);
    let main_token = decrypt_zcode_credential(
        data.get("zcodejwttoken")
            .or_else(|| data.get("zcodeJWT"))
            .unwrap_or(&Value::Null),
    )?;
    let mut user =
        decrypt_zcode_credential(data.get("oauth:zai:user_info").unwrap_or(&Value::Null))
            .unwrap_or(Value::Null);
    if user.is_null() {
        user = data.get("user").cloned().unwrap_or(json!({}));
    }
    if let Some(text) = user.as_str() {
        user = serde_json::from_str(text).unwrap_or(json!({}));
    }
    let mut current_id = String::new();
    if let Some(token) = main_token.as_str() {
        if token.split('.').count() == 3 {
            if let Ok(claims) = jwt_claims(token) {
                current_id = {
                    let id = s(&claims, "user_id");
                    if id.is_empty() {
                        s(&claims, "sub")
                    } else {
                        id
                    }
                }
                .to_ascii_lowercase();
            }
        }
    }
    let mut candidates: Vec<String> = Vec::new();
    if let Some(token) = main_token.as_str() {
        if !token.is_empty() {
            candidates.push(token.to_string());
        }
    }
    if let Some(obj) = data.as_object() {
        for (key, value) in obj {
            if key.starts_with("account-provider:coding-plan:account:") && key.ends_with(":api-key")
            {
                if let Ok(decoded) = decrypt_zcode_credential(value) {
                    if let Some(token) = decoded.as_str() {
                        if !token.is_empty() {
                            candidates.push(token.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut by_id: Vec<Value> = Vec::new();
    for candidate in candidates {
        if candidate.split('.').count() != 3 {
            continue;
        }
        let Ok(claims) = jwt_claims(&candidate) else {
            continue;
        };
        let id = {
            let id = s(&claims, "user_id");
            if id.is_empty() {
                s(&claims, "sub")
            } else {
                id
            }
        }
        .to_ascii_lowercase();
        if !is_uuid(&id) {
            continue;
        }
        let is_current = id == current_id;
        let mut refresh_token = String::new();
        if is_current {
            for key in ["refreshToken", "refresh_token", "oauth:zai:refresh_token"] {
                if let Some(value) = data.get(key) {
                    if let Ok(decoded) = decrypt_zcode_credential(value) {
                        if let Some(text) = decoded.as_str() {
                            if !text.trim().is_empty() {
                                refresh_token = text.trim().to_string();
                                break;
                            }
                        }
                    }
                }
            }
        }
        let iat = claims.get("iat").and_then(Value::as_i64).unwrap_or(0);
        let mut entry = json!({
            "id": id,
            "email": if is_current { s(&user, "email") } else { String::new() },
            "name": if is_current { s(&user, "name") } else { String::new() },
            "token": candidate,
            "expiresAt": claims.get("exp").and_then(Value::as_i64).unwrap_or(0) * 1000,
            "deviceMid": device_mid,
            "iat": iat,
        });
        if !refresh_token.is_empty() {
            entry["refreshToken"] = json!(refresh_token);
        }
        if !s(&claims, "client_id").is_empty() {
            entry["clientId"] = json!(s(&claims, "client_id"));
        }
        if !s(&claims, "iss").is_empty() {
            entry["issuer"] = json!(s(&claims, "iss"));
        }
        if let Some(existing) = by_id.iter_mut().find(|e| s(e, "id") == id) {
            if iat > existing.get("iat").and_then(Value::as_i64).unwrap_or(0) {
                *existing = entry;
            }
        } else {
            by_id.push(entry);
        }
    }
    Ok(by_id)
}

async fn import_app(state: &AppState, body: &Value) -> GResult {
    let target = {
        let path = s(body, "path");
        if path.is_empty() {
            zcode_data_dir().join("v2/credentials.json")
        } else {
            PathBuf::from(path)
        }
    };
    if !target.exists() {
        return Err(err(
            404,
            "ZCode desktop credentials were not found on this machine. Open ZCode and sign in, or use Login with ZCode.",
        ));
    }
    let found = read_local_zcode_credentials(&target).map_err(|m| err(400, m))?;
    if found.is_empty() {
        return Err(err(
            404,
            "No ZCode coding-plan accounts were found in the local credentials file.",
        ));
    }
    let mut imported = 0;
    let mut updated = 0;
    let mut errors: Vec<String> = Vec::new();
    for item in &found {
        let mut bundle = json!({
            "format": "autozcoder-account", "version": 1,
            "account_id": s(item, "id"), "email": s(item, "email"),
            "name": s(item, "name"), "device_mid": s(item, "deviceMid"),
            "access_token": s(item, "token"),
            "expires_at_ms": item.get("expiresAt").cloned().unwrap_or(json!(0)),
        });
        if !s(item, "refreshToken").is_empty() {
            bundle["refresh_token"] = json!(s(item, "refreshToken"));
        }
        if !s(item, "clientId").is_empty() {
            bundle["client_id"] = json!(s(item, "clientId"));
        }
        if !s(item, "issuer").is_empty() {
            bundle["issuer"] = json!(s(item, "issuer"));
        }
        match import_bundle(state, bundle, "app").await {
            Ok(result) => {
                if result.get("updated").and_then(Value::as_bool) == Some(true) {
                    updated += 1;
                } else {
                    imported += 1;
                }
            }
            Err(e) => errors.push(format!(
                "{}: {}",
                if s(item, "email").is_empty() {
                    s(item, "id")
                } else {
                    s(item, "email")
                },
                e.message
            )),
        }
    }
    if imported == 0 && updated == 0 && !errors.is_empty() {
        return Err(err(
            400,
            format!("Could not import local ZCode accounts: {}", errors[0]),
        ));
    }
    let settings = state.settings_snapshot();
    let mut out = merge(
        json!({
            "imported": imported, "updated": updated, "errors": errors,
            "total": zai::accounts(&settings).len(),
        }),
        zai::public_accounts(&settings, now_ms()),
    );
    out["pool"] = zai::availability(&settings, now_ms());
    Ok(json_response(200, out))
}

fn zcode_status() -> Value {
    let home = zcode_data_dir();
    let cred_path = home.join("v2/credentials.json");
    let global_path = home.join("data/globalState.json");
    let has_creds = cred_path.exists();
    let installed = has_creds || global_path.exists() || home.exists();
    let mut logged_in = false;
    let mut email = String::new();
    let mut account_id = String::new();
    let mut expires_at = 0;
    let mut count = 0;
    let mut error = String::new();
    if has_creds {
        match read_local_zcode_credentials(&cred_path) {
            Ok(list) => {
                count = list.len();
                if let Some(first) = list.first() {
                    logged_in = true;
                    email = s(first, "email");
                    account_id = s(first, "id");
                    expires_at = first.get("expiresAt").and_then(Value::as_i64).unwrap_or(0);
                }
            }
            Err(message) => error = message,
        }
    }
    // Running-process detection (tasklist/pgrep in the original) is
    // not reproduced; report only credential facts.
    json!({
        "installed": installed, "running": false, "loggedIn": logged_in,
        "detected": logged_in, "path": cred_path.to_string_lossy(),
        "count": count, "email": email, "accountId": account_id,
        "expiresAt": expires_at, "error": error,
        "chipKind": if logged_in { "logged_in" } else if installed { "installed" } else { "off" },
        "detail": if logged_in {
            if email.is_empty() { "Signed in".to_string() } else { format!("Signed in ({email})") }
        } else if installed { "ZCode installed".to_string() } else { "ZCode not found".to_string() },
    })
}

// --- captcha pool (zai-captcha.ts via captcha-happy-rs trait) ----------------

const DEFAULT_SCENE: &str = "11xygtvd";
const DEFAULT_REGION: &str = "sgp";
const DEFAULT_PREFIX: &str = "no8xfe";

/// Shared production backend (one Chromium process, reused across
/// solves; the mutex + the solve lease serialise mints).
fn captcha_backend() -> Arc<tokio::sync::Mutex<captcha_happy_rs::ChromiumBackend>> {
    static BACKEND: OnceLock<Arc<tokio::sync::Mutex<captcha_happy_rs::ChromiumBackend>>> =
        OnceLock::new();
    BACKEND
        .get_or_init(|| {
            Arc::new(tokio::sync::Mutex::new(
                captcha_happy_rs::ChromiumBackend::new(),
            ))
        })
        .clone()
}

/// Mint one ticket through the chromiumoxide captcha backend.
/// Not installed => explicit install-action error, never a fake param.
/// `ZAI_CAPTCHA_PARAM` forced param preserved from the original.
async fn mint_ticket(
    scene: Option<&str>,
    region: Option<&str>,
    prefix: Option<&str>,
) -> Result<CaptchaTicket, String> {
    if let Ok(forced) = std::env::var("ZAI_CAPTCHA_PARAM") {
        let forced = forced.trim().to_string();
        if !forced.is_empty() {
            return Ok(CaptchaTicket {
                param: forced,
                region: std::env::var("ZAI_CAPTCHA_REGION")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| DEFAULT_REGION.into()),
                minted_at: now_ms(),
                scene: scene.unwrap_or(DEFAULT_SCENE).to_string(),
            });
        }
    }
    // Fail fast with the install action when Chromium is absent;
    // never launch a system browser silently.
    let chromium = captcha_happy_rs::chromium::chromium_status();
    if !chromium.installed {
        return Err(chromium.not_ready_error());
    }
    let opts = captcha_happy_rs::SolveOptions {
        scene: scene
            .map(str::to_string)
            .or_else(|| std::env::var("ZAI_CAPTCHA_SCENE").ok())
            .unwrap_or_else(|| DEFAULT_SCENE.into()),
        region: region
            .map(str::to_string)
            .or_else(|| std::env::var("ZAI_CAPTCHA_REGION").ok())
            .unwrap_or_else(|| DEFAULT_REGION.into()),
        prefix: prefix
            .map(str::to_string)
            .or_else(|| std::env::var("ZAI_CAPTCHA_PREFIX").ok())
            .unwrap_or_else(|| DEFAULT_PREFIX.into()),
        // Original sidecar mint budget was 45s (execFile timeout);
        // first Chromium launch + SDK load needs more than the
        // happy-dom 20s solve default. CAPTCHA_SOLVE_TIMEOUT_MS
        // still wins when set (solve_traceless reads it when None).
        timeout_ms: if std::env::var_os("CAPTCHA_SOLVE_TIMEOUT_MS").is_some() {
            None
        } else {
            Some(45_000.0)
        },
        ..Default::default()
    };
    let lease = captcha_lease_rs::CaptchaLease::new();
    let guest_errors = captcha_happy_rs::GuestErrorLog::default();
    let backend = captcha_backend();
    let mut backend = backend.lock().await;
    let param =
        captcha_happy_rs::solve_traceless_with_backend(&mut *backend, &lease, &opts, &guest_errors)
            .await
            .map_err(|e| e.to_string())?;
    Ok(CaptchaTicket {
        param,
        region: opts.region.clone(),
        minted_at: now_ms(),
        scene: opts.scene.clone(),
    })
}

async fn take_or_mint(scene: Option<&str>) -> Result<CaptchaTicket, String> {
    {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        guard.captcha.prune();
        if guard.captcha.enabled() {
            if let Some(ticket) = guard.captcha.tickets.pop() {
                if scene.is_none()
                    || ticket.scene.is_empty()
                    || Some(ticket.scene.as_str()) == scene
                {
                    return Ok(ticket);
                }
                guard.captcha.tickets.push(ticket);
            }
        }
    }
    mint_ticket(scene, None, None).await
}

fn captcha_stats() -> Value {
    runtime().lock().unwrap().captcha.stats()
}

async fn captcha_config(body: &Value) -> GResult {
    let size = match body.get("size") {
        Some(value) => Some(bounded(value, 0, 20)?),
        None => None,
    };
    let ttl = match body.get("ttlSeconds") {
        Some(value) => Some(bounded(value, 15, 90)?),
        None => None,
    };
    let should_fill = {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        if let Some(size) = size {
            guard.captcha.size = size;
        }
        if let Some(ttl) = ttl {
            guard.captcha.ttl_seconds = ttl;
        }
        if !guard.captcha.enabled() {
            guard.captcha.running = false;
            guard.captcha.tickets.clear();
            false
        } else {
            guard.captcha.running = true;
            true
        }
    };
    if should_fill {
        tokio::spawn(async move {
            loop {
                let need = {
                    let rt = runtime();
                    let mut guard = rt.lock().unwrap();
                    guard.captcha.prune();
                    if !guard.captcha.running || !guard.captcha.enabled() {
                        return;
                    }
                    guard.captcha.size as usize > guard.captcha.tickets.len()
                };
                if !need {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    continue;
                }
                // Not installed: back off without hammering or counting
                // failures; refill resumes once install completes.
                let chromium = captcha_happy_rs::chromium::chromium_status();
                if !chromium.installed {
                    {
                        let rt = runtime();
                        let mut guard = rt.lock().unwrap();
                        guard.captcha.last_error = chromium.not_ready_error();
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    continue;
                }
                match mint_ticket(None, None, None).await {
                    Ok(ticket) => {
                        let rt = runtime();
                        let mut guard = rt.lock().unwrap();
                        guard.captcha.minted += 1;
                        if (guard.captcha.tickets.len() as i64) < guard.captcha.size {
                            guard.captcha.tickets.push(ticket);
                        }
                    }
                    Err(message) => {
                        {
                            let rt = runtime();
                            let mut guard = rt.lock().unwrap();
                            guard.captcha.failed += 1;
                            guard.captcha.last_error = message;
                        }
                        // Original pool topUp retries after 5s on a
                        // failed mint; the solve itself is the pacing.
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
            }
        });
    }
    Ok(json_response(200, captcha_stats()))
}

// --- claims (zai-claims.ts) ---------------------------------------------------

fn is_start_plan_id(plan_id: &str, include_campaign: bool) -> bool {
    let id = plan_id.trim();
    id.starts_with("zcode-v3-start-plan-")
        && (include_campaign
            || !["zcode-v3-start-plan-1024", "zcode-v3-start-plan-500m"].contains(&id))
}
fn is_campaign_plan_name(name: &str) -> bool {
    let normalized = name
        .trim()
        .to_ascii_uppercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    ["ZCODE GLOBAL BUILD", "ZCODE WEEKEND BUILD"].contains(&normalized.as_str())
}
pub(crate) fn parse_daily_time(raw: &str) -> (i64, i64, String) {
    let parts: Vec<&str> = raw.trim().split(':').collect();
    if parts.len() == 2 {
        if let (Ok(hour), Ok(minute)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>()) {
            if (0..=23).contains(&hour) && (0..=59).contains(&minute) && parts[1].len() == 2 {
                return (hour, minute, format!("{hour:02}:{minute:02}"));
            }
        }
    }
    (19, 2, "19:02".into())
}
fn weekend_window(now: i64, utc_offset_hours: f64) -> Value {
    let offset_ms = (utc_offset_hours * 3_600_000.0) as i64;
    let shifted = now + offset_ms;
    let days = shifted.div_euclid(86_400_000);
    // 1970-01-01 was Thursday (getUTCDay 4).
    let dow = (days + 4).rem_euclid(7);
    let days_since_sat = (dow - 6 + 7) % 7;
    let start_local = (days - days_since_sat) * 86_400_000;
    let end_local = start_local + 2 * 86_400_000;
    let active = shifted >= start_local && shifted < end_local;
    let next_local = if start_local > shifted {
        start_local
    } else {
        start_local + 7 * 86_400_000
    };
    json!({
        "active": active, "startsAt": start_local - offset_ms,
        "endsAt": end_local - offset_ms, "nextStartsAt": next_local - offset_ms,
        "utcOffsetHours": utc_offset_hours,
    })
}
fn claim_schedule(settings: &Value) -> Value {
    let mut cfg = zai_sub(settings, "claimSchedule");
    if cfg.get("enabled").is_none() {
        cfg["enabled"] = json!(false);
    }
    if s(&cfg, "dailyTime").is_empty() {
        cfg["dailyTime"] = json!("19:02");
    }
    if cfg.get("utcOffsetHours").and_then(Value::as_f64).is_none() {
        cfg["utcOffsetHours"] = json!(8.0);
    }
    cfg
}
fn per_account_device_mid(account: &Value) -> String {
    let mid = s(account, "deviceMid");
    if !mid.is_empty() {
        return mid;
    }
    let seed = {
        let email = s(account, "email");
        if !email.is_empty() {
            email
        } else {
            let id = s(account, "id");
            if !id.is_empty() {
                id
            } else {
                s(account, "token")
            }
        }
    };
    let hash = crate::vault::to_hex(&Sha256::digest(format!("zcode-device:{seed}").as_bytes()));
    format!(
        "{}-{}-5{}-a{}-{}",
        &hash[0..8],
        &hash[8..12],
        &hash[13..16],
        &hash[17..20],
        &hash[20..32]
    )
}
fn claim_platform() -> String {
    format!(
        "{}-x64",
        match std::env::consts::OS {
            "windows" => "win32",
            other => other,
        }
    )
}

struct ClaimCtx {
    client: RouteClient,
    settings: Value,
    base: String,
}
impl ClaimCtx {
    async fn get_json(
        &self,
        url: &str,
        token: &str,
        mid: &str,
    ) -> Result<(u16, Value), GatewayError> {
        let mut builder = self.client.get(url.to_string());
        for (k, v) in zai::client_headers(&self.settings, token, mid, true, "", false) {
            builder = builder.header(k, v);
        }
        let resp = builder
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| err(502, e.to_string()))?;
        let status = resp.status().as_u16();
        let value: Value = resp.json().await.unwrap_or(Value::Null);
        Ok((status, value))
    }
    async fn balance(
        &self,
        token: &str,
        mid: &str,
    ) -> Result<(Value, Vec<String>, Vec<String>), GatewayError> {
        let url = format!(
            "{}/zcode-plan/billing/balance?app_version={}",
            self.base,
            zai::APP_VERSION
        );
        let (status, envelope) = self.get_json(&url, token, mid).await?;
        if !(200..300).contains(&status) {
            return Err(err(status, format!("Balance HTTP {status}")));
        }
        let data = envelope.get("data").cloned().unwrap_or(Value::Null);
        if envelope.get("code").and_then(Value::as_i64) != Some(0) || !data.is_object() {
            return Err(err(
                502,
                format!(
                    "Balance business failure (code={})",
                    envelope.get("code").and_then(Value::as_i64).unwrap_or(-1)
                ),
            ));
        }
        let plans = data
            .get("plans")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let active_ids: Vec<String> = plans
            .iter()
            .filter(|p| s(p, "status") == "active" && !s(p, "plan_id").is_empty())
            .map(|p| s(p, "plan_id"))
            .collect();
        let mut entitled = active_ids.clone();
        for plan in &plans {
            if let Some(entitlements) = plan.get("entitlements").and_then(Value::as_array) {
                for entry in entitlements {
                    let id = {
                        let id = s(entry, "plan_id");
                        if id.is_empty() {
                            s(plan, "plan_id")
                        } else {
                            id
                        }
                    };
                    if !id.is_empty() && !entitled.contains(&id) {
                        entitled.push(id);
                    }
                }
            }
        }
        Ok((zai::parse_balance(&data, now_ms()), active_ids, entitled))
    }
}

fn commit_claim_balance(state: &AppState, account_id: &str, balance: &Value) {
    let balance = balance.clone();
    let account_id = account_id.to_string();
    let _ = state.update_settings(|settings| {
        let z = zai::ensure_zai(settings);
        if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
            if let Some(account) = list.iter_mut().find(|a| s(a, "id") == account_id) {
                zai::commit_balance(account, &balance, now_ms());
            }
        }
        Ok(())
    });
}

/// resolveZcodeJwtForClaim: workos/direct ZCode JWTs pass through;
/// chat tokens are exchanged via the CLI OAuth flow.
async fn resolve_claim_jwt(
    ctx: &ClaimCtx,
    account: &Value,
    mid: &str,
) -> Result<String, GatewayError> {
    let token = s(account, "token");
    if token.to_ascii_lowercase().starts_with("workos:") {
        return Ok(token);
    }
    if let Ok(claims) = jwt_claims(&token) {
        let issuer = s(&claims, "iss").to_ascii_lowercase();
        if issuer.contains("zcode") || issuer.contains("workos") {
            return Ok(token);
        }
    }
    if ctx.balance(&token, mid).await.is_ok() {
        return Ok(token);
    }
    exchange_chat_jwt(ctx, account, mid).await
}

async fn exchange_chat_jwt(
    ctx: &ClaimCtx,
    account: &Value,
    mid: &str,
) -> Result<String, GatewayError> {
    let base = &ctx.base;
    let mut poll_token = random_hex(32);
    let init_headers = |token: &str| {
        zai::client_headers(&ctx.settings, token, mid, false, "", false)
            .into_iter()
            .filter(|(k, _)| k != "x-api-key")
            .collect::<Vec<_>>()
    };
    let mut builder = ctx.client.post(format!("{base}/oauth/cli/init"));
    for (k, v) in init_headers(&poll_token) {
        builder = builder.header(k, v);
    }
    let resp = builder
        .timeout(std::time::Duration::from_secs(25))
        .body(json!({ "provider": "zai" }).to_string())
        .send()
        .await
        .map_err(|e| err(502, e.to_string()))?;
    let status = resp.status().as_u16();
    let envelope: Value = resp.json().await.unwrap_or(Value::Null);
    let data = envelope.get("data").cloned().unwrap_or(json!({}));
    if !(200..300).contains(&status)
        || envelope.get("code").and_then(Value::as_i64) != Some(0)
        || s(&data, "flow_id").is_empty()
    {
        let message = {
            let msg = s(&envelope, "msg");
            if msg.is_empty() {
                format!("OAuth CLI init failed (HTTP {status})")
            } else {
                msg
            }
        };
        return Err(err(if status == 401 { 401 } else { 502 }, message));
    }
    let flow_id = s(&data, "flow_id");
    if !s(&data, "poll_token").is_empty() {
        poll_token = s(&data, "poll_token");
    }
    let authorize_url = s(&data, "authorize_url");
    let query_param_of = |name: &str| -> String {
        authorize_url
            .split('?')
            .nth(1)
            .and_then(|query| {
                query.split('&').find_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    if k == name {
                        Some(crate::gateway::percent_decode(v))
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_default()
    };
    let state_param = query_param_of("state");
    let interval_ms = (data
        .get("poll_interval_sec")
        .and_then(Value::as_i64)
        .unwrap_or(2)
        .clamp(1, 30))
        * 1000;
    let redirect_uri = {
        let from_query = query_param_of("redirect_uri");
        if !from_query.is_empty() {
            from_query
        } else {
            format!(
                "{}/app/oauth/login?redirect={}&app_version={}",
                base.strip_suffix("/api/v1").unwrap_or(base),
                url_encode("zcode://oauth/callback"),
                zai::APP_VERSION
            )
        }
    };
    let chat_base = std::env::var("POLYGATE_ZAI_CHAT_BASE")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://chat.z.ai".into());
    let mut web_token = {
        let chat = s(account, "chatToken");
        if chat.is_empty() {
            s(account, "token")
        } else {
            chat
        }
    };
    let authorize = |web_token: String| {
        let ctx_client = ctx.client.clone();
        let chat_base = chat_base.clone();
        let client_id = {
            let from_query = query_param_of("client_id");
            if from_query.is_empty() {
                "client_P8X5CMWmlaRO9gyO-KSqtg".to_string()
            } else {
                from_query
            }
        };
        let response_type = {
            let from_query = query_param_of("response_type");
            if from_query.is_empty() {
                "code".to_string()
            } else {
                from_query
            }
        };
        let body = format!(
            "client_id={}&redirect_uri={}&state={}&response_type={}&action=approve",
            url_encode(&client_id),
            url_encode(&redirect_uri),
            url_encode(&state_param),
            url_encode(&response_type)
        );
        async move {
            let resp = ctx_client
                .post(format!("{chat_base}/api/oauth/authorize"))
                .header("authorization", format!("Bearer {web_token}"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-region", "overseas")
                .header("origin", "https://chat.z.ai")
                .header("x-webui-csrf", "1")
                .header("user-agent", "Mozilla/5.0")
                .timeout(std::time::Duration::from_secs(25))
                .body(body)
                .send()
                .await
                .map_err(|e| err(502, e.to_string()))?;
            let status = resp.status().as_u16();
            let value: Value = resp.json().await.unwrap_or(Value::Null);
            Ok::<(u16, Value), GatewayError>((status, value))
        }
    };
    let code_of = |value: &Value| -> Option<String> {
        let redirect = s(value, "redirect_url");
        let start = redirect.find("code=code-")? + 5;
        let code: String = redirect[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if code.starts_with("code-") {
            Some(code)
        } else {
            None
        }
    };
    let (mut auth_status, mut auth_json) = authorize(web_token.clone()).await?;
    let mut code = code_of(&auth_json);
    if code.is_none() && !s(account, "refreshCookie").is_empty() {
        let resp = ctx
            .client
            .post(format!("{chat_base}/api/v1/auths/refresh"))
            .header("authorization", format!("Bearer {web_token}"))
            .header(
                "cookie",
                format!("__Secure-owui_refresh={}", s(account, "refreshCookie")),
            )
            .header("x-webui-csrf", "1")
            .header("content-type", "application/json")
            .header("origin", "https://chat.z.ai")
            .header("user-agent", "Mozilla/5.0")
            .timeout(std::time::Duration::from_secs(30))
            .body("{}")
            .send()
            .await;
        if let Ok(resp) = resp {
            let fresh: Value = resp.json().await.unwrap_or(Value::Null);
            let fresh_token = fresh
                .pointer("/data/token")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if fresh_token.split('.').count() == 3 {
                web_token = fresh_token;
                let (status, value) = authorize(web_token.clone()).await?;
                auth_status = status;
                auth_json = value;
                code = code_of(&auth_json);
            }
        }
    }
    let Some(code) = code else {
        let message = {
            let msg = s(&auth_json, "msg");
            if msg.is_empty() {
                format!(
                    "OAuth consent failed (HTTP {auth_status}) — account may require ZCode desktop login"
                )
            } else {
                msg
            }
        };
        return Err(err(
            if auth_status == 401 || auth_status == 403 {
                401
            } else {
                502
            },
            message,
        ));
    };
    let mut builder = ctx.client.get(format!(
        "{base}/oauth/cli/callback/zai?code={}&state={}",
        url_encode(&code),
        url_encode(&state_param)
    ));
    for (k, v) in init_headers(&poll_token) {
        builder = builder.header(k, v);
    }
    let _ = builder
        .timeout(std::time::Duration::from_secs(25))
        .send()
        .await;
    for attempt in 0..15 {
        let mut builder = ctx
            .client
            .get(format!("{base}/oauth/cli/poll/{}", url_encode(&flow_id)));
        for (k, v) in init_headers(&poll_token) {
            builder = builder.header(k, v);
        }
        if let Ok(resp) = builder
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
        {
            let envelope: Value = resp.json().await.unwrap_or(Value::Null);
            let data = envelope.get("data").cloned().unwrap_or(json!({}));
            if s(&data, "status") == "ready" && !s(&data, "token").is_empty() {
                return Ok(s(&data, "token"));
            }
            if ["expired", "denied", "cancelled"].contains(&s(&data, "status").as_str()) {
                return Err(err(400, format!("OAuth CLI flow {}", s(&data, "status"))));
            }
        }
        if attempt < 14 {
            tokio::time::sleep(std::time::Duration::from_millis(interval_ms as u64)).await;
        }
    }
    Err(err(504, "OAuth CLI poll timed out waiting for ZCode token"))
}

fn walk_plan_ids(node: &Value, out: &mut Vec<Value>, seen: &mut Vec<String>) {
    match node {
        Value::Array(items) => {
            for item in items {
                walk_plan_ids(item, out, seen);
            }
        }
        Value::Object(map) => {
            let plan_id = map
                .get("plan_id")
                .or_else(|| map.get("planId"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            if plan_id.starts_with("zcode-") && !seen.iter().any(|id| id == plan_id) {
                seen.push(plan_id.to_string());
                let name = {
                    let name = s(node, "name");
                    if name.is_empty() {
                        let show = s(node, "show_name");
                        if show.is_empty() {
                            plan_id.to_string()
                        } else {
                            show
                        }
                    } else {
                        name
                    }
                };
                out.push(json!({ "planId": plan_id, "name": name, "source": "billing" }));
            }
            for value in map.values() {
                walk_plan_ids(value, out, seen);
            }
        }
        _ => {}
    }
}

async fn claim_for_account(
    state: &AppState,
    account_id: &str,
    opts: &Value,
) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let account = zai::accounts(&settings)
        .into_iter()
        .find(|a| s(a, "id") == account_id || s(a, "email") == account_id)
        .ok_or_else(|| err(404, "Z.ai account not found"))?;
    let force_direct = opts.get("forceDirect").and_then(Value::as_bool) == Some(true);
    let dry_run = opts.get("dryRun").and_then(Value::as_bool) == Some(true);
    let daily_only = opts.get("dailyOnly").and_then(Value::as_bool) == Some(true);
    let plan_id = s(opts, "planId").trim().to_string();
    let base = base_of(&settings);
    let (client, route_name) = if force_direct {
        (direct_client(), "Direct".to_string())
    } else {
        let provider = provider_of(&settings);
        let route = route_for_provider(state, &settings, &provider)?;
        let name = {
            let name = s(&route, "name");
            if name.is_empty() {
                s(&route, "id")
            } else {
                name
            }
        };
        (
            RouteClient::planned(&route, "zai", &base).map_err(|e| match e {
                crate::providers::UpstreamError::Unsupported(m) => err(501, m),
                crate::providers::UpstreamError::Gateway(status, ty, m) => err_typed(status, ty, m),
                crate::providers::UpstreamError::Transport(m) => {
                    err_typed(502, "upstream_error", m)
                }
            })?,
            name,
        )
    };
    let ctx = ClaimCtx {
        client,
        settings: settings.clone(),
        base: base.clone(),
    };
    let mid = per_account_device_mid(&account);
    let plans_of = |account: &Value| -> Vec<String> {
        account
            .get("plans")
            .and_then(Value::as_array)
            .map(|plans| {
                plans
                    .iter()
                    .map(|p| s(p, "name"))
                    .filter(|n| !n.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let jwt = match resolve_claim_jwt(&ctx, &account, &mid).await {
        Ok(jwt) => jwt,
        Err(e) => {
            return Ok(json!({
                "accountId": s(&account, "id"), "email": zai::label(&account),
                "ok": false, "claimed": false, "alreadyClaimed": false,
                "needsCaptcha": false, "routeProblem": e.status != 401,
                "plans": plans_of(&account), "granted": [], "offers": [],
                "route": route_name,
                "error": redact_error(&settings, &e.message, 500),
            }))
        }
    };
    let initial = ctx.balance(&jwt, &mid).await.ok();
    if let Some((balance, _, _)) = &initial {
        commit_claim_balance(state, &s(&account, "id"), balance);
    }
    let initial_names = initial
        .as_ref()
        .map(|(_, active, _)| active.clone())
        .unwrap_or_default();
    let entitled: Vec<String> = initial
        .as_ref()
        .map(|(_, _, entitled)| entitled.clone())
        .unwrap_or_default();
    let already_starter = initial_names.iter().any(|id| is_start_plan_id(id, false));
    // reportAppActivity (best-effort telemetry).
    for element in ["app_launch", "app_daily_active"] {
        let mut builder = ctx.client.post(format!("{base}/event/report"));
        for (k, v) in zai::client_headers(&settings, &jwt, &mid, true, "", false) {
            builder = builder.header(k, v);
        }
        let _ = builder
            .timeout(std::time::Duration::from_secs(15))
            .body(
                json!({
                    "client_timezone": "UTC", "client_language": "en-US",
                    "event_text": "", "user_id": jwt_claims(&jwt).map(|c| {
                        let id = s(&c, "user_id");
                        if id.is_empty() { s(&c, "sub") } else { id }
                    }).unwrap_or_default(),
                    "screen_resolution": "1920x1080",
                    "app_version": zai::APP_VERSION,
                    "device_os_category": if std::env::consts::OS == "windows" { "windows" } else { "linux" },
                    "device_os_version": if std::env::consts::OS == "windows" { "Windows 11 Pro" } else { "Linux" },
                    "device_mid": mid, "mac_id": "",
                    "marketing_params": "{\"utm_source\":\"z.ai\"}",
                    "event_id": new_uuid(), "element_name": element,
                    "event_region": "app", "event_type": "view",
                    "event_extra_detail": {},
                })
                .to_string(),
            )
            .send()
            .await;
    }
    let mut offers: Vec<Value> = Vec::new();
    let mut errors: Vec<GatewayError> = Vec::new();
    if !already_starter {
        let url = format!(
            "{base}/zcode-plan/billing/preview?app_version={}&platform={}",
            zai::APP_VERSION,
            url_encode(&claim_platform())
        );
        match ctx.get_json(&url, &jwt, &mid).await {
            Ok((status, envelope)) => {
                if !(200..300).contains(&status) {
                    errors.push(err(status, format!("Billing preview HTTP {status}")));
                } else if !matches!(
                    envelope.get("code").and_then(Value::as_i64),
                    Some(0) | Some(200)
                ) {
                    errors.push(err(
                        502,
                        format!(
                            "Billing preview failed (code={})",
                            envelope.get("code").and_then(Value::as_i64).unwrap_or(-1)
                        ),
                    ));
                } else if envelope.get("data").map(Value::is_object).unwrap_or(false) {
                    let mut seen = Vec::new();
                    walk_plan_ids(&envelope, &mut offers, &mut seen);
                }
            }
            Err(e) => errors.push(e),
        }
    }
    {
        let url = format!("{base}/marketing/touch?seq=0");
        match ctx.get_json(&url, &jwt, &mid).await {
            Ok((status, envelope)) => {
                if !(200..300).contains(&status) {
                    errors.push(err(status, format!("Marketing feed HTTP {status}")));
                } else if !matches!(
                    envelope.get("code").and_then(Value::as_i64),
                    Some(0) | Some(200)
                ) {
                    errors.push(err(
                        502,
                        format!(
                            "Marketing feed failed (code={})",
                            envelope.get("code").and_then(Value::as_i64).unwrap_or(-1)
                        ),
                    ));
                } else if let Some(deliveries) = envelope
                    .pointer("/data/deliveries")
                    .and_then(Value::as_array)
                {
                    for delivery in deliveries {
                        let campaign_id = s(delivery, "campaign_id");
                        for slot in ["banner", "popup"] {
                            let Some(content) = delivery.get(slot) else {
                                continue;
                            };
                            let buttons = content
                                .get("buttons")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            for button in &buttons {
                                let action = button.get("action").cloned().unwrap_or(json!({}));
                                if s(&action, "type") != "claim_zcode_plan" {
                                    continue;
                                }
                                let pid = action
                                    .pointer("/args/plan_id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string();
                                if pid.is_empty() || offers.iter().any(|o| s(o, "planId") == pid) {
                                    continue;
                                }
                                let mut name = pid.clone();
                                for key in ["background", "hero"] {
                                    let zplan = content
                                        .pointer(&format!("/{key}/args/zcode_plan"))
                                        .cloned()
                                        .unwrap_or(json!({}));
                                    if s(&zplan, "plan_id") == pid && !s(&zplan, "name").is_empty()
                                    {
                                        name = s(&zplan, "name");
                                        break;
                                    }
                                }
                                let mut offer = json!({
                                    "planId": pid, "name": name, "source": "marketing",
                                });
                                if !campaign_id.is_empty() {
                                    offer["campaignId"] = json!(campaign_id);
                                }
                                offers.push(offer);
                            }
                        }
                    }
                } else {
                    errors.push(err(502, "Marketing response has no deliveries"));
                }
            }
            Err(e) => errors.push(e),
        }
    }
    let mut candidates: Vec<Value> = if daily_only {
        offers
            .iter()
            .filter(|o| is_campaign_plan_name(&s(o, "name")))
            .cloned()
            .collect()
    } else {
        offers.clone()
    };
    if !plan_id.is_empty() && !candidates.iter().any(|c| s(c, "planId") == plan_id) {
        candidates.insert(
            0,
            json!({ "planId": plan_id, "name": plan_id, "source": "billing" }),
        );
    }
    candidates.retain(|c| s(c, "planId") == plan_id || !entitled.contains(&s(c, "planId")));
    if offers.is_empty() && !errors.is_empty() && candidates.is_empty() {
        let first = &errors[0];
        return Ok(json!({
            "accountId": s(&account, "id"), "email": zai::label(&account),
            "ok": already_starter, "claimed": already_starter,
            "alreadyClaimed": already_starter, "needsCaptcha": false,
            "routeProblem": true, "plans": entitled, "granted": [],
            "offers": offers, "route": route_name,
            "error": redact_error(&settings, &first.message, 500),
        }));
    }
    if dry_run || candidates.is_empty() {
        let mut out = json!({
            "accountId": s(&account, "id"), "email": zai::label(&account),
            "ok": already_starter, "claimed": already_starter,
            "alreadyClaimed": already_starter, "needsCaptcha": false,
            "routeProblem": false, "plans": entitled, "granted": [],
            "offers": offers, "route": route_name,
        });
        if candidates.is_empty() {
            out["error"] = json!(if already_starter {
                ""
            } else {
                "No claimable plan in billing preview or marketing feed"
            });
        }
        return Ok(out);
    }
    // Captcha config (scene/region/prefix) then ticket per attempt.
    let captcha_cfg = fetch_captcha_config(&ctx).await;
    let mut granted: Vec<String> = Vec::new();
    let mut terminal_codes: Vec<i64> = Vec::new();
    let mut needs_captcha = false;
    let mut last_code: i64 = -1;
    let mut last_msg = String::new();
    let mut route_error: Option<(i64, String)> = None;
    for candidate in &candidates {
        if needs_captcha {
            break;
        }
        let candidate_id = s(candidate, "planId");
        for attempt in 0..2 {
            let ticket = take_or_mint(Some(&captcha_cfg.0)).await.ok();
            let (code, msg) =
                post_claim_plan(&ctx, &jwt, &mid, &candidate_id, ticket.as_ref()).await;
            last_code = code;
            last_msg = format!("{candidate_id}: {code} {msg}").trim().to_string();
            if is_route_code(code, &msg) {
                route_error = Some((code, last_msg.clone()));
            }
            if code == 0 || code == 1003 || msg.to_ascii_lowercase().contains("already") {
                granted.push(candidate_id.clone());
                break;
            }
            if code == 3007 {
                needs_captcha = true;
                break;
            }
            if code == 1001 || code == 1005 {
                break;
            }
            if attempt == 0 {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
        }
        terminal_codes.push(last_code);
    }
    let final_balance = ctx.balance(&jwt, &mid).await;
    let (merged_names, final_entitled, balance_error) = match &final_balance {
        Ok((balance, active, entitled)) => {
            commit_claim_balance(state, &s(&account, "id"), balance);
            (active.clone(), entitled.clone(), None)
        }
        Err(e) => (Vec::new(), Vec::new(), Some(e.message.clone())),
    };
    let active_starter = merged_names.iter().any(|id| is_start_plan_id(id, false));
    let active_campaign = merged_names
        .iter()
        .any(|id| ["zcode-v3-start-plan-1024", "zcode-v3-start-plan-500m"].contains(&id.as_str()));
    let claimed = active_starter
        || active_campaign
        || (!granted.is_empty() && final_entitled.iter().any(|id| is_start_plan_id(id, true)));
    let unavailable = balance_error.is_none()
        && route_error.is_none()
        && !terminal_codes.is_empty()
        && terminal_codes.len() == candidates.len()
        && terminal_codes.iter().all(|c| *c == 1005);
    let mut out = json!({
        "accountId": s(&account, "id"), "email": zai::label(&account),
        "ok": claimed, "claimed": claimed,
        "alreadyClaimed": active_starter && granted.is_empty(),
        "needsCaptcha": needs_captcha, "routeProblem": !claimed && !needs_captcha && !unavailable
            && (route_error.is_some() || is_route_code(last_code, &last_msg)),
        "plans": merged_names, "granted": granted, "offers": offers,
        "route": route_name,
    });
    if unavailable {
        out["unavailable"] = json!(true);
    }
    if !claimed {
        out["code"] = json!(route_error
            .as_ref()
            .map(|(code, _)| *code)
            .unwrap_or(last_code));
        out["error"] = json!(if needs_captcha {
            "The claim endpoint asked for an Aliyun captcha ticket (3007) — ensure captcha-mint or Chromium fallback is available.".to_string()
        } else if unavailable {
            "Server answered 1005 (quota/limit reached) for every offered plan.".to_string()
        } else if let Some(message) = balance_error {
            message
        } else if last_code == 1003 {
            "Already claimed, but not present in balance/entitlements yet; re-check after effective_at".to_string()
        } else {
            last_msg
        });
    }
    Ok(out)
}
fn is_route_code(code: i64, msg: &str) -> bool {
    if [-1, 405, 3012].contains(&code) {
        return true;
    }
    let lower = msg.to_ascii_lowercase();
    ["waf", "blocked", "rate", "timeout"]
        .iter()
        .any(|needle| lower.contains(needle))
}
async fn fetch_captcha_config(ctx: &ClaimCtx) -> (String, String, String) {
    let url = format!(
        "{}/client/configs?app_version={}&platform={}",
        ctx.base,
        zai::APP_VERSION,
        url_encode(&claim_platform())
    );
    if let Ok(resp) = ctx
        .client
        .get(url)
        .header("accept-encoding", "identity")
        .timeout(std::time::Duration::from_secs(15))
        .send()
        .await
    {
        if resp.status().is_success() {
            let envelope: Value = resp.json().await.unwrap_or(Value::Null);
            let cfg = envelope
                .pointer("/data/configs/captcha")
                .cloned()
                .unwrap_or(json!({}));
            if !s(&cfg, "sceneId").is_empty() && !s(&cfg, "prefix").is_empty() {
                return (
                    s(&cfg, "sceneId"),
                    {
                        let region = s(&cfg, "region");
                        if region.is_empty() {
                            DEFAULT_REGION.into()
                        } else {
                            region
                        }
                    },
                    s(&cfg, "prefix"),
                );
            }
        }
    }
    (
        DEFAULT_SCENE.into(),
        DEFAULT_REGION.into(),
        DEFAULT_PREFIX.into(),
    )
}
async fn post_claim_plan(
    ctx: &ClaimCtx,
    jwt: &str,
    mid: &str,
    plan_id: &str,
    ticket: Option<&CaptchaTicket>,
) -> (i64, String) {
    let mut builder = ctx
        .client
        .post(format!("{}/zcode-plan/billing/claim", ctx.base));
    for (k, v) in zai::client_headers(&ctx.settings, jwt, mid, true, "", false) {
        builder = builder.header(k, v);
    }
    builder = builder
        .header("x-platform", claim_platform())
        .header("accept", "*/*");
    if let Some(ticket) = ticket {
        if !ticket.param.is_empty() {
            builder = builder.header("x-aliyun-captcha-verify-param", &ticket.param);
            if !ticket.region.is_empty() {
                builder = builder.header("x-aliyun-captcha-verify-region", &ticket.region);
            }
        }
    }
    match builder
        .timeout(std::time::Duration::from_secs(25))
        .body(json!({ "plan_id": plan_id }).to_string())
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                return (-1, format!("claim HTTP {status}"));
            }
            let envelope: Value = resp.json().await.unwrap_or(Value::Null);
            match envelope.get("code").and_then(Value::as_i64) {
                Some(code) => (code, s(&envelope, "msg")),
                None => (-1, "malformed claim envelope".into()),
            }
        }
        Err(e) => (-1, e.to_string()),
    }
}

fn claims_status(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    let schedule = claim_schedule(&settings);
    let offset = schedule
        .get("utcOffsetHours")
        .and_then(Value::as_f64)
        .unwrap_or(8.0);
    json!({
        "batch": runtime().lock().unwrap().claims.public(),
        "schedule": schedule,
        "weekend": weekend_window(now_ms(), offset),
        "captcha": captcha_stats(),
    })
}

async fn start_claim_batch(state: &AppState, opts: Value) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let include_claimed = opts.get("includeAlreadyClaimed").and_then(Value::as_bool) == Some(true);
    let accounts: Vec<Value> = zai::accounts(&settings)
        .into_iter()
        .filter(|a| {
            a.get("enabled").and_then(Value::as_bool) != Some(false)
                && (include_claimed || a.get("hasPlan").and_then(Value::as_bool) != Some(true))
        })
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        if guard.claims.running {
            return Err(err(409, "Batch claim is already running"));
        }
        guard.claim_stop = stop.clone();
        guard.claims = ClaimBatch {
            running: true,
            total: accounts.len() as i64,
            started_at: now_ms(),
            ..Default::default()
        };
    }
    state.log_event(
        "info",
        "zai-claims",
        &format!("Batch claim started for {} account(s)", accounts.len()),
    );
    let state_clone = state.clone();
    tokio::spawn(async move {
        for (index, account) in accounts.iter().enumerate() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            {
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                guard.claims.current_email = zai::label(account);
            }
            let result = claim_for_account(&state_clone, &s(account, "id"), &opts).await;
            {
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                match result {
                    Ok(res) => {
                        guard.claims.done += 1;
                        if res.get("alreadyClaimed").and_then(Value::as_bool) == Some(true) {
                            guard.claims.already_claimed += 1;
                        } else if res.get("claimed").and_then(Value::as_bool) == Some(true) {
                            guard.claims.succeeded += 1;
                        } else {
                            guard.claims.failed += 1;
                            if res.get("needsCaptcha").and_then(Value::as_bool) == Some(true) {
                                guard.claims.needs_captcha += 1;
                            }
                            if !s(&res, "error").is_empty() {
                                guard.claims.last_error = s(&res, "error");
                            }
                        }
                        guard.claims.results.push(res);
                    }
                    Err(e) => {
                        guard.claims.done += 1;
                        guard.claims.failed += 1;
                        guard.claims.last_error = e.message.clone();
                        guard.claims.results.push(json!({
                            "accountId": s(account, "id"), "email": zai::label(account),
                            "ok": false, "claimed": false, "alreadyClaimed": false,
                            "needsCaptcha": false, "routeProblem": true,
                            "plans": [], "granted": [], "offers": [],
                            "error": e.message,
                        }));
                    }
                }
            }
            if index + 1 < accounts.len() && !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            }
        }
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        guard.claims.running = false;
        guard.claims.finished_at = now_ms();
        guard.claims.current_email = String::new();
        let (succeeded, already, failed) = (
            guard.claims.succeeded,
            guard.claims.already_claimed,
            guard.claims.failed,
        );
        drop(guard);
        state_clone.log_event(
            if failed > 0 && succeeded == 0 {
                "warn"
            } else {
                "info"
            },
            "zai-claims",
            &format!(
                "Batch claim finished: {succeeded} claimed, {already} already held, {failed} failed"
            ),
        );
        if succeeded > 0 {
            state_clone.notify(
                "Z.ai batch claim completed",
                &format!("{succeeded} account(s) received new plans."),
                "success",
            );
        }
    });
    Ok(runtime().lock().unwrap().claims.public())
}

/// Claim-scheduler support (zai-claims.ts `tickClaimScheduler`,
/// driven from crate::background).
pub(crate) fn claim_batch_running() -> bool {
    runtime().lock().unwrap().claims.running
}

pub(crate) fn claim_schedule_config(state: &AppState) -> Value {
    claim_schedule(&state.settings_snapshot())
}

pub(crate) fn save_claim_schedule(state: &AppState, cfg: Value) -> Result<(), GatewayError> {
    set_zai_sub(state, "claimSchedule", cfg)
}

/// `localDateParts()`: date/hour/minute at a fixed UTC offset.
pub(crate) fn local_date_parts(now_ms: i64, utc_offset_hours: f64) -> (String, i64, i64) {
    let shifted = now_ms + (utc_offset_hours * 3_600_000.0) as i64;
    let iso = crate::gateway::iso_now(shifted);
    (
        iso[..10].to_string(),
        iso[11..13].parse().unwrap_or(0),
        iso[14..16].parse().unwrap_or(0),
    )
}

/// Start a claim batch and wait for it to finish (the original
/// scheduler awaits `startClaimAll`). A start refusal (already
/// running) is the batch-level error the scheduler retries later.
pub(crate) async fn run_claim_batch(state: &AppState, opts: Value) -> Result<Value, GatewayError> {
    let started = start_claim_batch(state, opts).await?;
    let started_at = started
        .get("startedAt")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    loop {
        {
            let rt = runtime();
            let guard = rt.lock().unwrap();
            if !guard.claims.running && guard.claims.started_at == started_at {
                return Ok(guard.claims.public());
            }
            if guard.claims.started_at != started_at && !guard.claims.running {
                return Ok(guard.claims.public());
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

// --- mail (zai-mail.ts) --------------------------------------------------------

const MAIL_WORKER_JS: &str = include_str!("../resources/mail-worker.js");

/// Mail scope (zai-mail.ts `MailScope`): Z.ai and QwenWork keep
/// isolated Cloudflare mail settings (`settings.zai.mail` vs
/// `settings.qwenwork.mail`), worker names, KV namespaces and
/// revision counters. The TS original threads the scope through
/// AsyncLocalStorage (`withMailScope`); Rust passes it explicitly —
/// coordinator/qwen admin routes call the `*_scoped` entry points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailScope {
    Zai,
    Qwenwork,
}
impl MailScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            MailScope::Zai => "zai",
            MailScope::Qwenwork => "qwenwork",
        }
    }
    pub fn default_worker_name(&self) -> &'static str {
        match self {
            MailScope::Zai => "zai-mail",
            MailScope::Qwenwork => "qwen-mail",
        }
    }
    /// KV namespace title used at deploy time.
    pub fn kv_title(&self) -> &'static str {
        match self {
            MailScope::Zai => "MAIL",
            MailScope::Qwenwork => "QWEN_MAIL",
        }
    }
    fn index(&self) -> usize {
        match self {
            MailScope::Zai => 0,
            MailScope::Qwenwork => 1,
        }
    }
}

static MAIL_REVISIONS: [std::sync::atomic::AtomicU64; 2] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];
pub fn mail_revision(scope: MailScope) -> u64 {
    MAIL_REVISIONS[scope.index()].load(std::sync::atomic::Ordering::SeqCst)
}
pub fn bump_mail_revision(scope: MailScope) -> u64 {
    MAIL_REVISIONS[scope.index()].fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
}

/// `mailState(scope)` with defaults filled (read-only snapshot; the
/// original also creates the pool object on first use — the scoped
/// writers below do that when saving).
pub fn mail_cfg_scoped(settings: &Value, scope: MailScope) -> Value {
    let mut cfg = match scope {
        MailScope::Zai => zai_sub(settings, "mail"),
        MailScope::Qwenwork => settings
            .pointer("/qwenwork/mail")
            .cloned()
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({})),
    };
    let defaults = json!({
        "cfAuthMode": "token", "workerName": scope.default_worker_name(),
        "domains": [], "rotateDomains": true, "blockedDomains": [],
    });
    if let (Some(map), Some(def)) = (cfg.as_object_mut(), defaults.as_object()) {
        for (k, v) in def {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if map
            .get("workerName")
            .and_then(Value::as_str)
            .map(|name| name.is_empty())
            .unwrap_or(true)
        {
            map.insert("workerName".into(), json!(scope.default_worker_name()));
        }
    }
    cfg
}

fn set_mail_sub(state: &AppState, scope: MailScope, value: Value) -> Result<(), GatewayError> {
    match scope {
        MailScope::Zai => set_zai_sub(state, "mail", value),
        MailScope::Qwenwork => state.update_settings(|settings| {
            if !settings
                .get("qwenwork")
                .map(Value::is_object)
                .unwrap_or(false)
            {
                settings["qwenwork"] = json!({ "accounts": [], "strategy": "failover" });
            }
            settings["qwenwork"]["mail"] = value;
            Ok(())
        }),
    }
}

fn mail_cfg(settings: &Value) -> Value {
    mail_cfg_scoped(settings, MailScope::Zai)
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
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return false;
    }
    let tld = labels.last().unwrap();
    tld.len() >= 2 && tld.chars().any(|c| c.is_ascii_alphabetic())
}
fn fingerprint(parts: &[Value]) -> String {
    let text = serde_json::to_string(&Value::Array(parts.to_vec())).unwrap_or_default();
    crate::vault::to_hex(&Sha256::digest(text.as_bytes()))
}
fn delivery_fingerprint(cfg: &Value, domain: &Value) -> String {
    fingerprint(&[
        json!(normalize_domain(&s(domain, "domain"))),
        json!(domain.get("enabled").and_then(Value::as_bool) != Some(false)),
        json!(s(domain, "zoneId")),
        json!(s(domain, "catchAllTag")),
        json!(s(domain, "routingStatus")),
        json!(s(cfg, "workerName")),
        json!(s(cfg, "cfAccountId")),
        json!(s(cfg, "cfAuthMode")),
        json!(s(cfg, "cfEmail")),
        json!(s(cfg, "cfApiToken")),
        json!(s(cfg, "cfGlobalKey")),
        json!(s(cfg, "inboxUrl")),
        json!(s(cfg, "inboxSecret")),
    ])
}
fn route_fingerprint(
    domain: &str,
    zone_id: &str,
    account_id: &str,
    worker_name: &str,
    existing: &Value,
) -> String {
    fingerprint(&[
        json!(domain),
        json!(zone_id),
        json!(account_id),
        json!(worker_name),
        existing.clone(),
    ])
}
fn mail_usable_domains(cfg: &Value) -> Vec<String> {
    let blocked: Vec<String> = cfg
        .get("blockedDomains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(normalize_domain)
                .collect()
        })
        .unwrap_or_default();
    let mut domains: Vec<String> = cfg
        .get("domains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|d| {
                    d.get("enabled").and_then(Value::as_bool) != Some(false)
                        && (s(d, "routingStatus") == "routed"
                            || d.get("delivery")
                                .map(|delivery| {
                                    delivery.get("verified").and_then(Value::as_bool) == Some(true)
                                        && s(delivery, "fingerprint")
                                            == delivery_fingerprint(cfg, d)
                                })
                                .unwrap_or(false))
                })
                .map(|d| normalize_domain(&s(d, "domain")))
                .filter(|d| valid_domain(d) && !blocked.contains(d))
                .collect()
        })
        .unwrap_or_default();
    domains.sort();
    domains.dedup();
    let active = normalize_domain(&s(cfg, "activeDomain"));
    if cfg.get("rotateDomains").and_then(Value::as_bool) == Some(false) {
        return if !active.is_empty() && domains.contains(&active) {
            vec![active]
        } else {
            Vec::new()
        };
    }
    if !active.is_empty() {
        if let Some(pos) = domains.iter().position(|d| d == &active) {
            let entry = domains.remove(pos);
            domains.insert(0, entry);
        }
    }
    domains
}
fn mail_ready(cfg: &Value) -> bool {
    !s(cfg, "inboxUrl").is_empty()
        && !s(cfg, "inboxSecret").is_empty()
        && cfg.get("inboxOk").and_then(Value::as_bool) == Some(true)
        && !mail_usable_domains(cfg).is_empty()
}
pub fn mail_public_scoped(cfg: &Value, scope: MailScope) -> Value {
    let mut out = mail_public(cfg);
    if s(cfg, "workerName").is_empty() {
        out["workerName"] = json!(scope.default_worker_name());
    }
    out
}
fn mail_public(cfg: &Value) -> Value {
    let domains: Vec<Value> = cfg
        .get("domains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|d| {
                    let mut out = json!({
                        "domain": normalize_domain(&s(d, "domain")),
                        "enabled": d.get("enabled").and_then(Value::as_bool) != Some(false),
                        "routingStatus": s(d, "routingStatus"),
                        "zoneId": s(d, "zoneId"),
                        "catchAllTag": s(d, "catchAllTag"),
                        "lastCheckedAt": d.get("lastCheckedAt").and_then(Value::as_i64).unwrap_or(0),
                    });
                    if let Some(delivery) = d.get("delivery") {
                        if s(delivery, "fingerprint") == delivery_fingerprint(cfg, d) {
                            out["delivery"] = delivery.clone();
                        }
                    }
                    out
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "cfAuthMode": s(cfg, "cfAuthMode"),
        "cfApiToken": if s(cfg, "cfApiToken").is_empty() { "" } else { MASK },
        "cfApiTokenSet": !s(cfg, "cfApiToken").is_empty(),
        "cfEmail": s(cfg, "cfEmail"),
        "cfGlobalKey": if s(cfg, "cfGlobalKey").is_empty() { "" } else { MASK },
        "cfGlobalKeySet": !s(cfg, "cfGlobalKey").is_empty(),
        "cfAccountId": s(cfg, "cfAccountId"),
        "workerName": s(cfg, "workerName"),
        "workerUrl": s(cfg, "workerUrl"),
        "inboxUrl": s(cfg, "inboxUrl"),
        "inboxSecret": if s(cfg, "inboxSecret").is_empty() { "" } else { MASK },
        "inboxSecretSet": !s(cfg, "inboxSecret").is_empty(),
        "inboxOk": cfg.get("inboxOk").and_then(Value::as_bool) == Some(true),
        "domains": domains,
        "rotateDomains": cfg.get("rotateDomains").and_then(Value::as_bool) != Some(false),
        "activeDomain": normalize_domain(&s(cfg, "activeDomain")),
        "blockedDomains": cfg.get("blockedDomains").cloned().unwrap_or(json!([])),
        "usableDomains": mail_usable_domains(cfg),
        "ready": mail_ready(cfg),
    })
}
fn normalize_inbox_url(raw: &str) -> Result<String, GatewayError> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|_| err(400, "inboxUrl must be a valid http(s) URL"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/" | "/inbox" | "/inbox/")
    {
        return Err(err(
            400,
            "inboxUrl must be a plain http(s) origin or /inbox URL without query",
        ));
    }
    Ok(format!("{}/inbox", parsed.origin().ascii_serialization()))
}
fn mail_update(state: &AppState, body: &Value) -> Result<Value, GatewayError> {
    mail_update_scoped(state, body, MailScope::Zai)
}
pub fn mail_update_scoped(
    state: &AppState,
    body: &Value,
    scope: MailScope,
) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let mut cfg = mail_cfg_scoped(&settings, scope);
    let apply = |cfg: &mut Value, key: &str, body: &Value| {
        if let Some(value) = body.get(key) {
            cfg[key] = value.clone();
        }
    };
    if let Some(mode) = body.get("cfAuthMode").and_then(Value::as_str) {
        if !matches!(mode, "token" | "global") {
            return Err(err(400, "cfAuthMode must be token or global"));
        }
        cfg["cfAuthMode"] = json!(mode);
    }
    for key in ["cfApiToken", "cfGlobalKey", "inboxSecret"] {
        if let Some(value) = body.get(key).and_then(Value::as_str) {
            let value = value.trim();
            if value != MASK {
                cfg[key] = json!(value);
            }
        }
    }
    if let Some(email) = body.get("cfEmail").and_then(Value::as_str) {
        cfg["cfEmail"] = json!(email.trim().to_ascii_lowercase());
    }
    if let Some(account) = body.get("cfAccountId").and_then(Value::as_str) {
        let account = account.trim().to_ascii_lowercase();
        if !account.is_empty()
            && !(account.len() == 32 && account.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(err(400, "cfAccountId must be a 32-character hex id"));
        }
        cfg["cfAccountId"] = json!(account);
    }
    if let Some(name) = body.get("workerName").and_then(Value::as_str) {
        let sanitized: String = name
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
        cfg["workerName"] = json!(if sanitized.is_empty() {
            scope.default_worker_name().to_string()
        } else {
            sanitized
        });
    }
    apply(&mut cfg, "workerUrl", body);
    let mut inbox_changed = false;
    if let Some(url) = body.get("inboxUrl").and_then(Value::as_str) {
        let normalized = if url.trim().is_empty() {
            String::new()
        } else {
            normalize_inbox_url(url)?
        };
        if normalized != s(&cfg, "inboxUrl") {
            inbox_changed = true;
        }
        cfg["inboxUrl"] = json!(normalized);
    }
    if body
        .get("inboxSecret")
        .and_then(Value::as_str)
        .map(|v| v.trim() != MASK)
        .unwrap_or(false)
    {
        inbox_changed = true;
    }
    if inbox_changed {
        cfg["inboxOk"] = json!(false);
    }
    if let Some(rotate) = body.get("rotateDomains").and_then(Value::as_bool) {
        cfg["rotateDomains"] = json!(rotate);
    }
    if let Some(domains) = body.get("domains") {
        let prior: Vec<Value> = cfg
            .get("domains")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut seen: Vec<String> = Vec::new();
        let mut next: Vec<Value> = Vec::new();
        for entry in domains.as_array().cloned().unwrap_or_default() {
            let raw_domain = if entry.is_string() {
                entry.as_str().unwrap_or_default().to_string()
            } else {
                s(&entry, "domain")
            };
            let domain = normalize_domain(&raw_domain);
            if domain.is_empty() || seen.contains(&domain) {
                continue;
            }
            if !valid_domain(&domain) {
                return Err(err(400, format!("Invalid domain: {domain}")));
            }
            seen.push(domain.clone());
            let old = prior
                .iter()
                .find(|d| normalize_domain(&s(d, "domain")) == domain)
                .cloned()
                .unwrap_or(json!({}));
            let mut merged = json!({
                "domain": domain,
                "enabled": entry.get("enabled").and_then(Value::as_bool)
                    .unwrap_or_else(|| old.get("enabled").and_then(Value::as_bool) != Some(false)),
                "routingStatus": if !s(&entry, "routingStatus").is_empty() {
                    s(&entry, "routingStatus")
                } else {
                    s(&old, "routingStatus")
                },
                "zoneId": if !s(&entry, "zoneId").is_empty() {
                    s(&entry, "zoneId")
                } else {
                    s(&old, "zoneId")
                },
                "catchAllTag": if !s(&entry, "catchAllTag").is_empty() {
                    s(&entry, "catchAllTag")
                } else {
                    s(&old, "catchAllTag")
                },
                "lastCheckedAt": old.get("lastCheckedAt").cloned().unwrap_or(json!(0)),
            });
            if let Some(delivery) = old.get("delivery") {
                if s(delivery, "fingerprint") == delivery_fingerprint(&cfg, &merged) {
                    merged["delivery"] = delivery.clone();
                }
            }
            next.push(merged);
        }
        cfg["domains"] = json!(next);
    }
    if let Some(blocked) = body.get("blockedDomains").and_then(Value::as_array) {
        cfg["blockedDomains"] = json!(blocked
            .iter()
            .filter_map(Value::as_str)
            .map(normalize_domain)
            .filter(|d| valid_domain(d))
            .collect::<Vec<_>>());
    }
    if let Some(active) = body.get("activeDomain").and_then(Value::as_str) {
        cfg["activeDomain"] = json!(normalize_domain(active));
    }
    let domain_names: Vec<String> = cfg
        .get("domains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|d| d.get("enabled").and_then(Value::as_bool) != Some(false))
                .map(|d| normalize_domain(&s(d, "domain")))
                .collect()
        })
        .unwrap_or_default();
    if !domain_names.contains(&normalize_domain(&s(&cfg, "activeDomain"))) {
        cfg["activeDomain"] = json!(domain_names.first().cloned().unwrap_or_default());
    }
    set_mail_sub(state, scope, cfg.clone())?;
    bump_mail_revision(scope);
    Ok(json!({ "ok": true, "mail": mail_public_scoped(&cfg, scope) }))
}
fn mail_block(state: &AppState, domain: &str, block: bool) -> Result<Value, GatewayError> {
    mail_block_scoped(state, domain, block, MailScope::Zai)
}
pub fn mail_block_scoped(
    state: &AppState,
    domain: &str,
    block: bool,
    scope: MailScope,
) -> Result<Value, GatewayError> {
    let domain = normalize_domain(domain);
    if !valid_domain(&domain) {
        return Err(err(400, format!("Invalid domain: {domain}")));
    }
    let settings = state.settings_snapshot();
    let mut cfg = mail_cfg_scoped(&settings, scope);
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
        if !blocked.contains(&domain) {
            blocked.push(domain.clone());
        }
    } else {
        blocked.retain(|d| d != &domain);
    }
    cfg["blockedDomains"] = json!(blocked);
    set_mail_sub(state, scope, cfg.clone())?;
    if scope != MailScope::Zai {
        // The blocked-domain ledger belongs to the Z.ai generator only.
        return Ok(json!({ "ok": true, "mail": mail_public_scoped(&cfg, scope) }));
    }
    // Ledger mirror for the Python generator (blocked_domains.txt).
    let ledger = state
        .config
        .state_dir
        .join("zai-generator")
        .join("blocked_domains.txt");
    if let Some(parent) = ledger.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(
        &ledger,
        blocked.iter().map(|d| format!("{d}\n")).collect::<String>(),
    );
    Ok(json!({ "ok": true, "mail": mail_public(&cfg) }))
}

// Cloudflare API (direct fetch in the original; mock seam POLYGATE_CF_API_BASE).
fn cf_base() -> String {
    std::env::var("POLYGATE_CF_API_BASE")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "https://api.cloudflare.com/client/v4".into())
}
fn scrub_secrets(cfg: &Value, text: &str) -> String {
    let mut out = text.to_string();
    for key in ["cfApiToken", "cfGlobalKey", "inboxSecret"] {
        let secret = s(cfg, key);
        if secret.len() >= 4 {
            out = out.replace(&secret, MASK);
        }
    }
    out
}
async fn cf_request(
    cfg: &Value,
    method: &str,
    path: &str,
    body: Option<&Value>,
    form: Option<Vec<(String, String, String)>>,
) -> Result<Value, GatewayError> {
    let url = format!("{}{}", cf_base(), path);
    let client = direct_client();
    let mut builder = client.request(method, &url);
    if s(cfg, "cfAuthMode") == "global" {
        if s(cfg, "cfEmail").is_empty() || s(cfg, "cfGlobalKey").is_empty() {
            return Err(err(
                400,
                "Cloudflare global auth needs cfEmail and cfGlobalKey",
            ));
        }
        builder = builder
            .header("x-auth-email", s(cfg, "cfEmail"))
            .header("x-auth-key", s(cfg, "cfGlobalKey"));
    } else {
        if s(cfg, "cfApiToken").is_empty() {
            return Err(err(400, "Cloudflare API token is not configured"));
        }
        builder = builder.header("authorization", format!("Bearer {}", s(cfg, "cfApiToken")));
    }
    if let Some(parts) = form {
        let boundary = format!("polygate{}", random_hex(16));
        let mut payload = Vec::new();
        for (name, filename, content) in parts {
            payload.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            if filename.is_empty() {
                payload.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
            } else {
                payload.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: application/javascript+module\r\n\r\n"
                    )
                    .as_bytes(),
                );
            }
            payload.extend_from_slice(content.as_bytes());
            payload.extend_from_slice(b"\r\n");
        }
        payload.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        builder = builder
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(payload);
    } else if let Some(body) = body {
        builder = builder
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    let resp = builder
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| err(502, scrub_secrets(cfg, &e.to_string())))?;
    let status = resp.status().as_u16();
    let envelope: Value = resp.json().await.unwrap_or(Value::Null);
    if !(200..300).contains(&status)
        || envelope.get("success").and_then(Value::as_bool) != Some(true)
    {
        let mut messages: Vec<String> = envelope
            .get("errors")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|e| {
                        let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
                        format!("[{code}] {}", s(e, "message"))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if messages.is_empty() {
            messages.push(format!("Cloudflare HTTP {status}"));
        }
        let joined = scrub_secrets(cfg, &messages.join("; "));
        if status == 401 || status == 403 {
            return Err(err(
                400,
                format!(
                    "{joined} — check the API token permissions (Workers Scripts Edit, Workers KV Storage Edit, Zone Read, DNS Edit, Email Routing Rules Edit)"
                ),
            ));
        }
        return Err(err(502, joined));
    }
    Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
}
async fn cf_list(cfg: &Value, path: &str) -> Result<Vec<Value>, GatewayError> {
    let mut out: Vec<Value> = Vec::new();
    for page in 1..=50 {
        let sep = if path.contains('?') { '&' } else { '?' };
        let result = cf_request(
            cfg,
            "GET",
            &format!("{path}{sep}per_page=100&page={page}"),
            None,
            None,
        )
        .await?;
        let items = result.as_array().cloned().unwrap_or_default();
        let count = items.len();
        out.extend(items);
        if count < 100 {
            break;
        }
    }
    Ok(out)
}
async fn cf_resolve_account(cfg: &Value) -> Result<String, GatewayError> {
    if !s(cfg, "cfAccountId").is_empty() {
        return Ok(s(cfg, "cfAccountId"));
    }
    let accounts = cf_list(cfg, "/accounts").await?;
    let first = accounts.first().cloned().unwrap_or(json!({}));
    let id = s(&first, "id");
    if id.is_empty() {
        return Err(err(
            400,
            "No Cloudflare account visible to these credentials",
        ));
    }
    Ok(id)
}
async fn cf_find_zone(cfg: &Value, domain: &str) -> Result<Option<Value>, GatewayError> {
    let mut labels: Vec<&str> = domain.split('.').collect();
    while labels.len() >= 2 {
        let candidate = labels.join(".");
        let zones = cf_list(cfg, &format!("/zones?name={}", url_encode(&candidate))).await?;
        if let Some(zone) = zones
            .into_iter()
            .find(|z| normalize_domain(&s(z, "name")) == candidate)
        {
            return Ok(Some(zone));
        }
        labels.remove(0);
    }
    Ok(None)
}
fn catch_all_is_worker(rule: &Value, worker_name: &str) -> bool {
    rule.get("enabled").and_then(Value::as_bool) == Some(true)
        && rule
            .get("matchers")
            .and_then(Value::as_array)
            .map(|matchers| matchers.len() == 1 && s(&matchers[0], "type") == "all")
            .unwrap_or(false)
        && rule
            .get("actions")
            .and_then(Value::as_array)
            .map(|actions| {
                actions.len() == 1
                    && s(&actions[0], "type") == "worker"
                    && actions[0]
                        .get("value")
                        .and_then(Value::as_array)
                        .map(|value| {
                            value.len() == 1 && value[0].as_str().unwrap_or_default() == worker_name
                        })
                        .unwrap_or(false)
            })
            .unwrap_or(false)
}
fn catch_all_disposable(rule: &Value) -> bool {
    if rule.is_null() || rule.get("enabled").and_then(Value::as_bool) != Some(true) {
        return true;
    }
    let actions = rule
        .get("actions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    actions.iter().all(|a| s(a, "type") == "drop")
}

/// `domainDeliveryStatus()` for a mail scope (zai-mail.ts
/// withMailScope): Cloudflare zone/catch-all/MX verification,
/// proof persisted under the scope's settings when unchanged.
pub async fn mail_delivery_check_scoped(
    state: &AppState,
    domain: &str,
    scope: MailScope,
) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let cfg = mail_cfg_scoped(&settings, scope);
    let domain = normalize_domain(domain);
    if !valid_domain(&domain) {
        return Err(err(400, format!("Invalid domain: {domain}")));
    }
    let entry = cfg
        .get("domains")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|d| normalize_domain(&s(d, "domain")) == domain)
                .cloned()
        })
        .ok_or_else(|| err(404, "Domain is not configured"))?;
    let mut problems: Vec<String> = Vec::new();
    let mut zone_id = s(&entry, "zoneId");
    let mut tag = s(&entry, "catchAllTag");
    let zone = cf_find_zone(&cfg, &domain).await?;
    let mut catch_all_ok = false;
    let mut mx_ok = false;
    match &zone {
        None => problems.push("No Cloudflare zone found for this domain".into()),
        Some(zone) => {
            if normalize_domain(&s(zone, "name")) != domain {
                problems.push(format!(
                    "Domain is not a zone apex (zone is {})",
                    s(zone, "name")
                ));
            }
            if s(zone, "status") != "active" {
                problems.push(format!("Zone status is {}", s(zone, "status")));
            }
            let zone_account = zone
                .pointer("/account/id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !s(&cfg, "cfAccountId").is_empty() && zone_account != s(&cfg, "cfAccountId") {
                problems.push("Zone belongs to a different Cloudflare account".into());
            }
            zone_id = s(zone, "id");
            let rule = cf_request(
                &cfg,
                "GET",
                &format!("/zones/{zone_id}/email/routing/rules/catch_all"),
                None,
                None,
            )
            .await?;
            tag = s(&rule, "tag");
            catch_all_ok = catch_all_is_worker(&rule, &s(&cfg, "workerName"));
            if !catch_all_ok {
                problems
                    .push("Catch-all rule does not route exclusively to the mail worker".into());
            }
            let records = cf_list(&cfg, &format!("/zones/{zone_id}/dns_records?type=MX")).await?;
            let hosts: Vec<String> = records
                .iter()
                .map(|r| s(r, "content").trim_end_matches('.').to_ascii_lowercase())
                .collect();
            let expected = [
                "route1.mx.cloudflare.net",
                "route2.mx.cloudflare.net",
                "route3.mx.cloudflare.net",
            ];
            mx_ok = expected.iter().all(|h| hosts.contains(&h.to_string()))
                && hosts.iter().all(|h| expected.contains(&h.as_str()));
            if !mx_ok {
                problems.push("MX records are not exactly the Cloudflare Email Routing set".into());
            }
        }
    }
    let verified = problems.is_empty() && catch_all_ok && mx_ok;
    let delivery = json!({
        "ok": verified, "verified": verified, "checkedAt": now_ms(),
        "problems": problems, "catchAllOk": catch_all_ok, "mxOk": mx_ok,
    });
    // Persist when the config did not change under us.
    let current_settings = state.settings_snapshot();
    let current_cfg = mail_cfg_scoped(&current_settings, scope);
    let mut saved = false;
    if delivery_fingerprint(&current_cfg, &entry) == delivery_fingerprint(&cfg, &entry) {
        let mut next = current_cfg.clone();
        let cfg_snapshot = next.clone();
        if let Some(list) = next.get_mut("domains").and_then(Value::as_array_mut) {
            for item in list.iter_mut() {
                if normalize_domain(&s(item, "domain")) == domain {
                    item["zoneId"] = json!(zone_id);
                    item["catchAllTag"] = json!(tag);
                    item["lastCheckedAt"] = json!(now_ms());
                    if verified {
                        item["routingStatus"] = json!("routed");
                    }
                    let fp = delivery_fingerprint(&cfg_snapshot, item);
                    let mut with_delivery = delivery.clone();
                    with_delivery["fingerprint"] = json!(fp);
                    item["delivery"] = with_delivery;
                    item["deliveryFingerprint"] = json!(fp);
                }
            }
        }
        set_mail_sub(state, scope, next)?;
        bump_mail_revision(scope);
        saved = true;
    }
    let settings = state.settings_snapshot();
    Ok(json!({
        "ok": verified, "domain": domain, "delivery": delivery, "saved": saved,
        "mail": mail_public(&mail_cfg_scoped(&settings, scope)),
    }))
}

async fn mail_probe_inbox(cfg: &Value) -> Result<(bool, i64, String), GatewayError> {
    let inbox_url = s(cfg, "inboxUrl");
    let secret = s(cfg, "inboxSecret");
    if inbox_url.is_empty() || secret.is_empty() {
        return Err(err(400, "Inbox URL/secret are not configured"));
    }
    let mut last_error = String::new();
    for attempt in 0..4 {
        let url = format!("{inbox_url}?k={}", url_encode(&secret));
        match direct_client()
            .get(&url)
            .timeout(std::time::Duration::from_secs(20))
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if status == 200 {
                    let value: Value = resp.json().await.unwrap_or(Value::Null);
                    if value.is_array() {
                        return Ok((
                            true,
                            value.as_array().map(|a| a.len()).unwrap_or(0) as i64,
                            String::new(),
                        ));
                    }
                    last_error = "Inbox did not return a JSON array".into();
                } else {
                    last_error = match status {
                        404 => "Inbox returned 404 — worker route missing".into(),
                        401 => "Inbox returned 401 — secret mismatch".into(),
                        503 => "Inbox returned 503 — KV binding missing".into(),
                        _ => format!("Inbox HTTP {status}"),
                    };
                    if status == 401 {
                        break;
                    }
                }
            }
            Err(e) => last_error = scrub_secrets(cfg, &e.to_string()),
        }
        if attempt < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        }
    }
    Ok((false, 0, last_error))
}
/// `fetchInboxMessages(to, kind)`: worker inbox rows; a single
/// object answer is wrapped, an error object means none yet.
pub async fn fetch_inbox_messages(
    cfg: &Value,
    to_address: Option<&str>,
    kind: Option<&str>,
) -> Result<Vec<Value>, GatewayError> {
    let inbox_url = s(cfg, "inboxUrl");
    let secret = s(cfg, "inboxSecret");
    if inbox_url.is_empty() || secret.is_empty() {
        return Err(err(400, "Worker inbox URL or secret is not configured"));
    }
    let mut url = format!("{inbox_url}?k={}", url_encode(&secret));
    if let Some(to) = to_address {
        url.push_str(&format!("&to={}", url_encode(to)));
        if let Some(kind) = kind {
            url.push_str(&format!("&kind={}", url_encode(kind)));
        }
    }
    let resp = direct_client()
        .get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| err(502, scrub_secrets(cfg, &e.to_string())))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(err(
            if status == 401 { 401 } else { 502 },
            format!("Worker inbox answered HTTP {status}"),
        ));
    }
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if let Some(rows) = body.as_array() {
        return Ok(rows.clone());
    }
    if body.is_object()
        && body.get("error").is_none()
        && body.get("to").map(Value::is_string).unwrap_or(false)
    {
        return Ok(vec![body]);
    }
    Ok(Vec::new())
}

async fn poll_inbox(
    cfg: &Value,
    email: &str,
    kind: &str,
    timeout_ms: u64,
    interval_ms: u64,
    since_ms: i64,
) -> Option<Value> {
    let target = email.trim().to_ascii_lowercase();
    let deadline = now_ms() + timeout_ms as i64;
    while now_ms() < deadline {
        if let Ok(messages) = fetch_inbox_messages(cfg, Some(&target), Some(kind)).await {
            let found = messages.into_iter().find(|m| {
                s(m, "to").to_ascii_lowercase() == target
                    && (since_ms == 0
                        || m.get("ts").and_then(Value::as_i64).unwrap_or(0) >= since_ms - 5_000)
                    && if kind == "code" {
                        let code = s(m, "code");
                        (4..=8).contains(&code.len()) && code.chars().all(|c| c.is_ascii_digit())
                    } else {
                        !s(m, "link").is_empty()
                    }
            });
            if found.is_some() {
                return found;
            }
        }
        let remaining = deadline - now_ms();
        if remaining <= 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(
            interval_ms.min(remaining as u64),
        ))
        .await;
    }
    None
}

/// `pollVerificationLink()` / `pollVerificationCode()` for a scope's
/// configured inbox (QwenWork signups mail a numeric code).
pub async fn poll_verification(
    settings: &Value,
    scope: MailScope,
    email: &str,
    kind: &str,
    timeout_ms: u64,
    since_ms: i64,
) -> Option<Value> {
    let cfg = mail_cfg_scoped(settings, scope);
    poll_inbox(&cfg, email, kind, timeout_ms, 2_500, since_ms).await
}

pub async fn mail_test_scoped(state: &AppState, scope: MailScope) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let cfg = mail_cfg_scoped(&settings, scope);
    let (ok, count, error) = mail_probe_inbox(&cfg).await?;
    let current_settings = state.settings_snapshot();
    let current_cfg = mail_cfg_scoped(&current_settings, scope);
    if s(&current_cfg, "inboxUrl") == s(&cfg, "inboxUrl")
        && s(&current_cfg, "inboxSecret") == s(&cfg, "inboxSecret")
    {
        let mut next = current_cfg;
        next["inboxOk"] = json!(ok);
        set_mail_sub(state, scope, next)?;
    }
    let settings = state.settings_snapshot();
    Ok(json!({
        "ok": ok, "count": count, "error": error,
        "mail": mail_public(&mail_cfg_scoped(&settings, scope)),
    }))
}

/// `mailPreflight()` for a mail scope.
pub async fn mail_preflight_scoped(
    state: &AppState,
    scope: MailScope,
) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let cfg = mail_cfg_scoped(&settings, scope);
    let mut checks: Vec<Value> = Vec::new();
    let mut blocking = false;
    let mut add = |id: &str, label: &str, ok: bool, detail: String, is_blocking: bool| {
        if !ok && is_blocking {
            blocking = true;
        }
        // Frontend (and original TS) consume name/title/status; keep
        // id/label/ok/blocking for compatibility. A non-blocking
        // failure is a warning, never a generation gate.
        checks.push(json!({
            "id": id, "label": label, "ok": ok, "detail": detail, "blocking": is_blocking,
            "name": id, "title": label,
            "status": if ok { "ok" } else if is_blocking { "fail" } else { "warn" },
        }));
    };
    let domains: Vec<String> = cfg
        .get("domains")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|d| normalize_domain(&s(d, "domain")))
                .collect()
        })
        .unwrap_or_default();
    add(
        "domains",
        "Domains configured",
        !domains.is_empty(),
        if domains.is_empty() {
            "Add at least one domain".into()
        } else {
            format!("{} domain(s)", domains.len())
        },
        true,
    );
    let blocked: Vec<String> = cfg
        .get("blockedDomains")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).map(normalize_domain).collect())
        .unwrap_or_default();
    let risky: Vec<&String> = domains
        .iter()
        .filter(|d| d.ends_with(".ir") || blocked.contains(d))
        .collect();
    add(
        "domain-risk",
        "Domain risk",
        risky.is_empty(),
        if risky.is_empty() {
            "No .ir or previously blocked domains".into()
        } else {
            format!("{} domain(s) may be refused (.ir or previously blocked)", risky.len())
        },
        false,
    );
    let mut accounts: Vec<Value> = Vec::new();
    let mut account_id = s(&cfg, "cfAccountId");
    match cf_list(&cfg, "/accounts").await {
        Ok(list) => {
            accounts = list
                .iter()
                .map(|a| json!({ "id": s(a, "id"), "name": s(a, "name") }))
                .collect();
            if account_id.is_empty() {
                account_id = list.first().map(|a| s(a, "id")).unwrap_or_default();
            }
            add(
                "cloudflare-auth",
                "Cloudflare credentials",
                !list.is_empty(),
                format!("{} account(s) visible", list.len()),
                true,
            );
        }
        Err(e) => add(
            "cloudflare-auth",
            "Cloudflare credentials",
            false,
            e.message,
            true,
        ),
    }
    if !account_id.is_empty() {
        match cf_request(
            &cfg,
            "GET",
            &format!("/accounts/{account_id}/workers/subdomain"),
            None,
            None,
        )
        .await
        {
            Ok(result) => add(
                "workers-subdomain",
                "Workers subdomain",
                !s(&result, "subdomain").is_empty(),
                s(&result, "subdomain"),
                true,
            ),
            Err(e) => add(
                "workers-subdomain",
                "Workers subdomain",
                false,
                e.message,
                true,
            ),
        }
    }
    for domain in &domains {
        match cf_find_zone(&cfg, domain).await {
            Ok(Some(zone)) => add(
                &format!("zone-{domain}"),
                &format!("Zone {domain}"),
                normalize_domain(&s(&zone, "name")) == *domain && s(&zone, "status") == "active",
                format!("{} ({})", s(&zone, "name"), s(&zone, "status")),
                true,
            ),
            Ok(None) => add(
                &format!("zone-{domain}"),
                &format!("Zone {domain}"),
                false,
                "No Cloudflare zone found".into(),
                true,
            ),
            Err(e) => add(
                &format!("zone-{domain}"),
                &format!("Zone {domain}"),
                false,
                e.message,
                true,
            ),
        }
    }
    if !s(&cfg, "inboxUrl").is_empty() && !s(&cfg, "inboxSecret").is_empty() {
        match mail_probe_inbox(&cfg).await {
            Ok((ok, count, error)) => add(
                "inbox",
                "Inbox reachable",
                ok,
                if ok {
                    format!("{count} message(s)")
                } else {
                    error
                },
                false,
            ),
            Err(e) => add("inbox", "Inbox reachable", false, e.message, false),
        }
    } else {
        add(
            "inbox",
            "Inbox reachable",
            false,
            "Inbox not deployed yet".into(),
            false,
        );
    }
    Ok(json!({
        "ok": !blocking, "blocking": blocking, "checks": checks,
        "accounts": accounts, "accountId": account_id,
        "ready": mail_ready(&cfg),
         "caveat": match scope {
            MailScope::Zai => "Not a failure: preflight cannot prove Z.ai will accept mail for these domains — only a signup attempt proves that. If the checks above pass and the domain shows Ready/routed, proceed to signup and wait for the verification mail.",
            MailScope::Qwenwork => {
                "Not a failure: preflight cannot prove QwenWork will accept mail for these domains — only a signup attempt proves that. If the checks above pass and the domain shows Ready/routed, proceed to signup and wait for the verification mail."
            }
        },
    }))
}

/// `deployMailWorker()` for a mail scope: KV namespace title is
/// scoped (MAIL / QWEN_MAIL); the worker binding stays `MAIL`.
pub async fn mail_deploy_scoped(state: &AppState, scope: MailScope) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let cfg = mail_cfg_scoped(&settings, scope);
    let account_id = cf_resolve_account(&cfg).await?;
    let subdomain_result = cf_request(
        &cfg,
        "GET",
        &format!("/accounts/{account_id}/workers/subdomain"),
        None,
        None,
    )
    .await?;
    let subdomain = s(&subdomain_result, "subdomain");
    if subdomain.is_empty() {
        return Err(err(400, "Cloudflare account has no workers.dev subdomain"));
    }
    let namespaces = cf_list(
        &cfg,
        &format!("/accounts/{account_id}/storage/kv/namespaces"),
    )
    .await?;
    let kv_id = match namespaces
        .iter()
        .find(|ns| s(ns, "title") == scope.kv_title())
    {
        Some(ns) => s(ns, "id"),
        None => {
            let created = cf_request(
                &cfg,
                "POST",
                &format!("/accounts/{account_id}/storage/kv/namespaces"),
                Some(&json!({ "title": scope.kv_title() })),
                None,
            )
            .await?;
            s(&created, "id")
        }
    };
    if kv_id.is_empty() {
        return Err(err(
            502,
            format!("Could not resolve {} KV namespace", scope.kv_title()),
        ));
    }
    let secret = {
        let existing = s(&cfg, "inboxSecret");
        if existing.is_empty() {
            random_hex(32)
        } else {
            existing
        }
    };
    let worker_name = s(&cfg, "workerName");
    let metadata = json!({
        "main_module": "index.js",
        "compatibility_date": "2024-11-01",
        "bindings": [
            { "type": "kv_namespace", "name": "MAIL", "namespace_id": kv_id },
            { "type": "secret_text", "name": "INBOX_SECRET", "text": secret },
        ],
    });
    cf_request(
        &cfg,
        "PUT",
        &format!("/accounts/{account_id}/workers/scripts/{worker_name}"),
        None,
        Some(vec![
            ("metadata".into(), String::new(), metadata.to_string()),
            ("index.js".into(), "index.js".into(), MAIL_WORKER_JS.into()),
        ]),
    )
    .await?;
    cf_request(
        &cfg,
        "POST",
        &format!("/accounts/{account_id}/workers/scripts/{worker_name}/subdomain"),
        Some(&json!({ "enabled": true })),
        None,
    )
    .await?;
    // Custom-domain/self-hosted workers can override the origin;
    // also the offline-test seam (mock inbox instead of workers.dev).
    let worker_url = std::env::var("POLYGATE_MAIL_WORKER_ORIGIN")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| format!("https://{worker_name}.{subdomain}.workers.dev"));
    let inbox_url = format!("{worker_url}/inbox");
    let mut next = cfg.clone();
    next["cfAccountId"] = json!(account_id);
    next["workerUrl"] = json!(worker_url);
    next["inboxUrl"] = json!(inbox_url);
    next["inboxSecret"] = json!(secret);
    next["inboxOk"] = json!(false);
    set_mail_sub(state, scope, next.clone())?;
    let probe = mail_probe_inbox(&next).await;
    let (probe_ok, probe_count, probe_error) = match probe {
        Ok((ok, count, error)) => (ok, count, error),
        Err(e) => (false, 0, e.message),
    };
    if probe_ok {
        let mut saved = next.clone();
        saved["inboxOk"] = json!(true);
        set_mail_sub(state, scope, saved)?;
    }
    bump_mail_revision(scope);
    let settings = state.settings_snapshot();
    Ok(json!({
        "ok": probe_ok, "workerName": worker_name, "workerUrl": worker_url,
        "inboxUrl": inbox_url, "kvId": kv_id, "accountId": account_id,
        "probe": { "ok": probe_ok, "count": probe_count, "error": probe_error },
        "mail": mail_public(&mail_cfg_scoped(&settings, scope)),
    }))
}

/// `routeMailDomain()` for a mail scope.
pub async fn mail_route_scoped(
    state: &AppState,
    body: &Value,
    scope: MailScope,
) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let cfg = mail_cfg_scoped(&settings, scope);
    let domain = normalize_domain(&s(body, "domain"));
    if !valid_domain(&domain) {
        return Err(err(400, format!("Invalid domain: {domain}")));
    }
    let zone = cf_find_zone(&cfg, &domain)
        .await?
        .ok_or_else(|| err(404, "No Cloudflare zone found for this domain"))?;
    if normalize_domain(&s(&zone, "name")) != domain {
        return Err(err(400, "Domain is not a zone apex"));
    }
    if s(&zone, "status") != "active" {
        return Err(err(400, format!("Zone status is {}", s(&zone, "status"))));
    }
    let account_id = cf_resolve_account(&cfg).await?;
    let zone_account = zone
        .pointer("/account/id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !zone_account.is_empty() && zone_account != account_id {
        return Err(err(400, "Zone belongs to a different Cloudflare account"));
    }
    let zone_id = s(&zone, "id");
    let worker_name = s(&cfg, "workerName");
    let existing = cf_request(
        &cfg,
        "GET",
        &format!("/zones/{zone_id}/email/routing/rules/catch_all"),
        None,
        None,
    )
    .await
    .unwrap_or(Value::Null);
    let expected = json!({
        "enabled": true,
        "matchers": [{ "type": "all" }],
        "actions": [{ "type": "worker", "value": [worker_name] }],
    });
    if !catch_all_is_worker(&existing, &worker_name) && !catch_all_disposable(&existing) {
        let fingerprint =
            route_fingerprint(&domain, &zone_id, &account_id, &worker_name, &existing);
        if s(body, "confirmFingerprint") != fingerprint {
            return Ok(json!({
                "ok": false, "needsConfirmation": true, "domain": domain,
                "fingerprint": fingerprint, "existing": existing, "expected": expected,
                "mail": mail_public_scoped(&cfg, scope),
            }));
        }
    }
    // Enable routing (DNS records) then PUT catch-all if needed.
    let _ = cf_request(
        &cfg,
        "POST",
        &format!("/zones/{zone_id}/email/routing/dns"),
        Some(&json!({})),
        None,
    )
    .await;
    let _ = cf_request(
        &cfg,
        "POST",
        &format!("/zones/{zone_id}/email/routing/enable"),
        Some(&json!({})),
        None,
    )
    .await;
    if !catch_all_is_worker(&existing, &worker_name) {
        cf_request(
            &cfg,
            "PUT",
            &format!("/zones/{zone_id}/email/routing/rules/catch_all"),
            Some(&expected),
            None,
        )
        .await?;
    }
    let readback = cf_request(
        &cfg,
        "GET",
        &format!("/zones/{zone_id}/email/routing/rules/catch_all"),
        None,
        None,
    )
    .await?;
    if !catch_all_is_worker(&readback, &worker_name) {
        return Err(err(502, "Catch-all rule did not verify after update"));
    }
    let mut next = cfg.clone();
    let mut found = false;
    if let Some(list) = next.get_mut("domains").and_then(Value::as_array_mut) {
        for item in list.iter_mut() {
            if normalize_domain(&s(item, "domain")) == domain {
                found = true;
                item["routingStatus"] = json!("routed");
                item["zoneId"] = json!(zone_id);
                item["catchAllTag"] = json!(s(&readback, "tag"));
                item["lastCheckedAt"] = json!(now_ms());
            }
        }
        if !found {
            list.push(json!({
                "domain": domain, "enabled": true, "routingStatus": "routed",
                "zoneId": zone_id, "catchAllTag": s(&readback, "tag"),
                "lastCheckedAt": now_ms(),
            }));
        }
    }
    if s(&next, "activeDomain").is_empty() {
        next["activeDomain"] = json!(domain);
    }
    set_mail_sub(state, scope, next)?;
    bump_mail_revision(scope);
    let settings = state.settings_snapshot();
    Ok(json!({
        "ok": true, "domain": domain, "zoneId": zone_id, "workerName": worker_name,
        "routingStatus": "routed", "mail": mail_public(&mail_cfg_scoped(&settings, scope)),
    }))
}

// --- generator + autogen (zai-generator.ts / zai-autogen.ts) -------------------

fn generator_cfg(settings: &Value) -> Value {
    let mut cfg = zai_sub(settings, "generator");
    if !cfg.get("options").map(Value::is_object).unwrap_or(false) {
        cfg["options"] = json!({});
    }
    let options = cfg["options"].as_object_mut().unwrap();
    let defaults = json!({
        "browsers": 1, "captcha": "ai", "aiJudge": "auto",
        "ipSources": ["direct"], "vpnMode": "spread", "vpnPick": "",
        "proxyTypes": "socks", "countryFilter": "", "pinnedProxy": "",
        "browserDisplay": "auto", "retries": 5, "claimStart": false,
    });
    for (k, v) in defaults.as_object().unwrap() {
        options.entry(k.clone()).or_insert_with(|| v.clone());
    }
    if !cfg.get("aiJudge").map(Value::is_object).unwrap_or(false) {
        cfg["aiJudge"] = json!({ "url": "", "model": "GLM-5.3-Flash", "apiKey": "" });
    }
    cfg
}
fn generator_public(settings: &Value) -> Value {
    let cfg = generator_cfg(settings);
    json!({
        // Legacy compat shim: accepted in settings, ignored.
        // Native Rust generator needs no checkout or Python.
        "zcodeautoDir": "",
        "pythonExe": "",
        "native": true,
        "engine": "rust-manual",
        "options": cfg.get("options").cloned().unwrap_or(json!({})),
        "aiJudge": {
            "url": s(cfg.get("aiJudge").unwrap_or(&Value::Null), "url"),
            "model": s(cfg.get("aiJudge").unwrap_or(&Value::Null), "model"),
            "apiKey": if s(cfg.get("aiJudge").unwrap_or(&Value::Null), "apiKey").is_empty() { "" } else { MASK },
            "apiKeySet": !s(cfg.get("aiJudge").unwrap_or(&Value::Null), "apiKey").is_empty(),
        },
    })
}
fn generator_update(state: &AppState, body: &Value) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let mut cfg = generator_cfg(&settings);
    // zcodeautoDir/pythonExe are legacy no-op shims (native Rust
    // generator); clear any stored values so Doctor/UI never
    // point at a Python checkout again.
    cfg["zcodeautoDir"] = json!("");
    cfg["pythonExe"] = json!("");
    if let Some(options) = body.get("options") {
        let mut next = cfg["options"].clone();
        if let Some(browsers) = options.get("browsers").and_then(Value::as_i64) {
            next["browsers"] = json!(browsers.clamp(1, 8));
        }
        if let Some(captcha) = options.get("captcha").and_then(Value::as_str) {
            if !matches!(
                captcha,
                "auto" | "ai" | "classic" | "mint" | "manual" | "cards"
            ) {
                return Err(err(400, "captcha mode is not supported"));
            }
            next["captcha"] = json!(captcha);
        }
        if let Some(judge) = options.get("aiJudge").and_then(Value::as_str) {
            if !matches!(judge, "auto" | "ai" | "classic") {
                return Err(err(400, "aiJudge mode is not supported"));
            }
            next["aiJudge"] = json!(judge);
        }
        if let Some(sources) = options.get("ipSources").and_then(Value::as_array) {
            let allowed = ["pool", "direct", "pin", "psiphon", "surfshark"];
            let mut picked: Vec<String> = Vec::new();
            for source in sources.iter().filter_map(Value::as_str) {
                if !allowed.contains(&source) {
                    return Err(err(400, format!("Unknown IP source: {source}")));
                }
                if !picked.iter().any(|p| p == source) {
                    picked.push(source.into());
                }
            }
            next["ipSources"] = json!(picked);
        }
        if let Some(mode) = options.get("vpnMode").and_then(Value::as_str) {
            if !matches!(mode, "spread" | "single") {
                return Err(err(400, "vpnMode must be spread or single"));
            }
            next["vpnMode"] = json!(mode);
        }
        for key in ["vpnPick", "countryFilter", "pinnedProxy", "browserDisplay"] {
            if let Some(value) = options.get(key).and_then(Value::as_str) {
                next[key] = json!(value.trim().chars().take(512).collect::<String>());
            }
        }
        if let Some(types) = options.get("proxyTypes").and_then(Value::as_str) {
            if !matches!(types, "all" | "socks" | "socks5" | "socks4" | "http") {
                return Err(err(400, "proxyTypes is not supported"));
            }
            next["proxyTypes"] = json!(types);
        }
        if let Some(retries) = options.get("retries").and_then(Value::as_i64) {
            next["retries"] = json!(retries.clamp(0, 10));
        }
        if let Some(claim) = options.get("claimStart").and_then(Value::as_bool) {
            next["claimStart"] = json!(claim);
        }
        cfg["options"] = next;
    }
    if let Some(judge) = body.get("aiJudge") {
        let mut next = cfg["aiJudge"].clone();
        if let Some(url) = judge.get("url").and_then(Value::as_str) {
            next["url"] = json!(url.trim());
        }
        if let Some(model) = judge.get("model").and_then(Value::as_str) {
            next["model"] = json!(model.trim());
        }
        if let Some(key) = judge.get("apiKey").and_then(Value::as_str) {
            if key.trim() != MASK {
                next["apiKey"] = json!(key.trim());
            }
        }
        cfg["aiJudge"] = next;
    }
    set_zai_sub(state, "generator", cfg)?;
    let settings = state.settings_snapshot();
    Ok(json!({ "ok": true, "settings": generator_public(&settings) }))
}
fn generator_dir(state: &AppState, _settings: &Value) -> Option<std::path::PathBuf> {
    // Native generator output/state dir (import-results compat).
    // No scripts are looked up anywhere: zcodeautoDir and
    // POLYGATE_ZAI_GENERATOR_DIR are ignored legacy shims.
    Some(state.config.state_dir.join("zai-generator"))
}
fn native_signup_email(domain: &str) -> String {
    format!("polygate-{}@{}", random_hex(6), domain.trim().to_ascii_lowercase())
}
fn native_signup_password() -> String {
    format!("Aa1!{}-{}", random_hex(8), random_hex(8))
}
/// Extract a Z.ai verification link or code from inbox rows.
/// Pure + unit-tested; never fabricates either.
fn extract_verification(messages: &[Value]) -> Option<String> {
    for msg in messages {
        let text = msg.to_string().replace("\\/", "/").replace("&amp;", "&");
        for token in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\')) {
            let token = token.trim_matches(|c| matches!(c, ',' | ';' | ')' | ']' | '}'));
            if (token.starts_with("https://") || token.starts_with("http://"))
                && (token.contains("verify") || token.contains("verification"))
            {
                return Some(token.to_string());
            }
        }
        // Worker may return {"link": "..."} directly.
        if let Some(link) = msg.get("link").and_then(Value::as_str) {
            if link.starts_with("http") {
                return Some(link.to_string());
            }
        }
        let lower = text.to_ascii_lowercase();
        if lower.contains("verification") || lower.contains("verify") {
            let digits: Vec<&str> = text
                .split(|c: char| !c.is_ascii_digit())
                .filter(|d| d.len() == 6)
                .collect();
            if let Some(code) = digits.first() {
                return Some(format!("verification code {code}"));
            }
        }
    }
    None
}
fn worker_log(id: &str, log_path: &Path, line: &str) {
    let redacted = redact_worker_line(line);
    {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        if let Some(worker) = guard.workers.iter_mut().find(|w| w.id == id) {
            if worker.logs.len() >= 500 {
                worker.logs.remove(0);
            }
            worker.logs.push(redacted.clone());
        }
    }
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let _ = writeln!(file, "{redacted}");
    }
}
fn worker_finish(id: &str, status: &str, category: &str, exit_code: i64) {
    let rt = runtime();
    let mut guard = rt.lock().unwrap();
    if let Some(worker) = guard.workers.iter_mut().find(|w| w.id == id) {
        if worker.status == "running" {
            worker.status = status.into();
            worker.category = category.into();
            worker.finished_at = now_ms();
            worker.exit_code = Some(exit_code);
        }
    }
    drop(guard);
    clear_worker_captcha_cards(id);
}
fn worker_public(worker: &Worker) -> Value {
    let logs: Vec<String> = worker.logs.iter().rev().take(80).rev().cloned().collect();
    json!({
        "id": worker.id, "kind": worker.kind, "status": worker.status,
        "startedAt": worker.started_at, "finishedAt": worker.finished_at,
        "exitCode": worker.exit_code, "ipSource": worker.ip_source,
        "exitLabel": worker.exit_label, "proxyUsed": worker.proxy_used,
        "imported": worker.imported, "category": worker.category,
        "accountId": worker.account_id, "logs": logs,
        "email": worker.email, "starter": worker.starter,
        "startPlan": worker.start_plan, "globalBuild": worker.global_build,
        "giveaway500": worker.giveaway500,
        "giveaway500Unavailable": worker.giveaway500_unavailable,
        "hasPassword": !worker.password.is_empty(),
        "hasLog": !worker.log_path.is_empty(),
    })
}
fn workers_public() -> Vec<Value> {
    runtime()
        .lock()
        .unwrap()
        .workers
        .iter()
        .map(worker_public)
        .collect()
}
fn redact_worker_line(line: &str) -> String {
    let mut out = line.to_string();
    // JWT-looking tokens and bearer-ish secrets never reach logs.
    for token in line.split_whitespace() {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3 && parts[0].starts_with("eyJ") && token.len() > 40 {
            out = out.replace(token, MASK);
        }
    }
    out.chars().take(2000).collect()
}

fn spawn_worker(state: &AppState, kind: &str, ip_source: &str) -> Result<String, GatewayError> {
    // Native Rust generator worker (manual signup assist).
    // No Python/main.py, no captcha solving, no proxy rotation:
    // prepare address+password, user signs up in own browser and
    // solves any captcha themselves, worker polls inbox worker.
    let settings = state.settings_snapshot();
    let mail = mail_cfg(&settings);
    if !mail_ready(&mail) {
        return Err(err(
            400,
            "Mail is not ready — deploy the inbox worker and route a domain first",
        ));
    }
    let domains = mail_usable_domains(&mail);
    if domains.is_empty() {
        return Err(err(400, "No usable mail domain"));
    }
    let cfg = generator_cfg(&settings);
    let options = cfg.get("options").cloned().unwrap_or(json!({}));
    let timeout_secs: u64 = std::env::var("POLYGATE_GENERATOR_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            options
                .get("timeoutSeconds")
                .and_then(Value::as_i64)
                .unwrap_or(900)
                .clamp(30, 3600) as u64
        });
    let (id, log_path, email, _password) = {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        guard.worker_seq += 1;
        let seq = guard.worker_seq;
        let id = format!("w{seq}");
        let domain = &domains[((seq - 1) as usize) % domains.len()];
        let email = native_signup_email(domain);
        let password = native_signup_password();
        let log_dir = state
            .config
            .state_dir
            .join("zai-generator")
            .join("logs")
            .join("workers");
        let _ = std::fs::create_dir_all(&log_dir);
        let log_path = log_dir.join(format!("{id}.log"));
        guard.workers.push(Worker {
            id: id.clone(),
            kind: kind.into(),
            status: "running".into(),
            started_at: now_ms(),
            ip_source: ip_source.into(),
            email: email.clone(),
            password: password.clone(),
            log_path: log_path.to_string_lossy().to_string(),
            ..Default::default()
        });
        (id, log_path, email, password)
    };
    if s(&options, "captcha") == "cards" {
        register_captcha_worker(
            &id,
            kind,
            ip_source,
            if ip_source == "direct" { "direct" } else { "" },
        );
    }
    let output_dir = state.config.state_dir.join("zai-generator").join("results");
    let _ = std::fs::create_dir_all(&output_dir);
    let mail_clone = mail.clone();
    let id_clone = id.clone();
    tokio::spawn(async move {
        worker_log(&id_clone, &log_path, "Native Rust generator worker (no Python)");
        worker_log(
            &id_clone,
            &log_path,
            &format!("Signup email: {email}"),
        );
        worker_log(
            &id_clone,
            &log_path,
            "Open https://chat.z.ai/auth in your browser, sign up with this email, \
             use Copy password for the password, and solve any captcha yourself.",
        );
        worker_log(
            &id_clone,
            &log_path,
            &format!("Waiting up to {timeout_secs}s for verification mail…"),
        );
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        loop {
            {
                let rt = runtime();
                let guard = rt.lock().unwrap();
                let running = guard
                    .workers
                    .iter()
                    .any(|w| w.id == id_clone && w.status == "running");
                if !running {
                    return;
                }
            }
            match fetch_inbox_messages(&mail_clone, Some(&email), None).await {
                Ok(messages) => {
                    if let Some(found) = extract_verification(&messages) {
                        worker_log(
                            &id_clone,
                            &log_path,
                            &format!("Verification received: {found}"),
                        );
                        worker_log(
                            &id_clone,
                            &log_path,
                            "Open the link / enter the code, finish signup, then import the account \
                             (Login with ZCode or paste token).",
                        );
                        let _ = std::fs::write(
                            output_dir.join(format!("manual-{id_clone}.json")),
                            json!({
                                "email": email, "category": "verification-ready",
                                "finishedAt": now_ms(),
                            })
                            .to_string(),
                        );
                        worker_finish(&id_clone, "finished", "verification-ready", 0);
                        return;
                    }
                }
                Err(e) => {
                    worker_log(
                        &id_clone,
                        &log_path,
                        &format!("Inbox poll error (retrying): {}", e.message),
                    );
                }
            }
            if tokio::time::Instant::now() >= deadline {
                worker_log(
                    &id_clone,
                    &log_path,
                    "No verification mail arrived before timeout. Check signup was submitted \
                     and the domain routing, then start again.",
                );
                worker_finish(&id_clone, "failed", "manual-timeout", 1);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        }
    });
    Ok(id)
}

async fn generator_start(state: &AppState, body: &Value) -> Result<Value, GatewayError> {
    {
        let rt = runtime();
        let guard = rt.lock().unwrap();
        if matches!(
            guard.autogen.status.as_str(),
            "preparing" | "running" | "paused" | "stopping"
        ) {
            return Err(err(409, "Finish or stop Auto Generate first"));
        }
    }
    let settings = state.settings_snapshot();
    let cfg = generator_cfg(&settings);
    let options = cfg.get("options").cloned().unwrap_or(json!({}));
    let count = body
        .get("count")
        .and_then(Value::as_i64)
        .unwrap_or_else(|| options.get("browsers").and_then(Value::as_i64).unwrap_or(1))
        .clamp(1, 8);
    let sources: Vec<String> = options
        .get("ipSources")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .filter(|list: &Vec<String>| !list.is_empty())
        .unwrap_or_else(|| vec!["direct".into()]);
    let mut started: Vec<String> = Vec::new();
    let mut first_error: Option<GatewayError> = None;
    for index in 0..count {
        let source = &sources[(index as usize) % sources.len()];
        match spawn_worker(state, "manual", source) {
            Ok(id) => started.push(id),
            Err(e) => {
                first_error = Some(e);
                break;
            }
        }
    }
    if started.is_empty() {
        return Err(first_error.unwrap_or_else(|| err(400, "Could not start generator")));
    }
    let mut out = json!({ "ok": true, "started": started, "workers": workers_public() });
    if let Some(e) = first_error {
        out["error"] = json!(e.message);
    }
    Ok(out)
}
fn generator_stop(state: &AppState, body: &Value) -> Value {
    let id = s(body, "id");
    let rt = runtime();
    let mut guard = rt.lock().unwrap();
    let mut stopped: Vec<String> = Vec::new();
    let ids: Vec<String> = guard
        .workers
        .iter()
        .filter(|w| w.status == "running" && (id.is_empty() || w.id == id))
        .map(|w| w.id.clone())
        .collect();
    for worker_id in ids {
        if let Some(mut child) = guard.worker_children.remove(&worker_id) {
            let _ = child.start_kill();
        }
        if let Some(worker) = guard.workers.iter_mut().find(|w| w.id == worker_id) {
            worker.status = "stopped".into();
            worker.finished_at = now_ms();
            stopped.push(worker_id);
        }
    }
    if id.is_empty()
        && matches!(
            guard.autogen.status.as_str(),
            "preparing" | "running" | "paused"
        )
    {
        guard.autogen.status = "stopping".into();
        guard.autogen.reason = "Stopped from generator".into();
    }
    drop(guard);
    for worker_id in &stopped {
        clear_worker_captcha_cards(worker_id);
    }
    let _ = state;
    json!({ "ok": true, "stopped": stopped, "workers": workers_public() })
}

fn autogen_saved_config(settings: &Value) -> Value {
    let cfg = generator_cfg(settings);
    let mut saved = cfg.get("autoGenerate").cloned().unwrap_or(json!({}));
    let defaults = json!({
        "mode": "goal", "target": 20, "attemptLimit": 100, "concurrency": 1,
        "cooldownSeconds": 60, "ipSource": "direct", "ipSources": [],
        "ipMode": "spread", "ipPick": "", "captcha": "ai",
        "timeoutSeconds": 900, "failureLimit": 5, "browserDisplay": "background",
    });
    if let (Some(map), Some(def)) = (saved.as_object_mut(), defaults.as_object()) {
        for (k, v) in def {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    saved
}
fn validate_autogen(body: &Value, base: &Value) -> Result<Value, GatewayError> {
    let known = [
        "mode",
        "target",
        "attemptLimit",
        "concurrency",
        "cooldownSeconds",
        "ipSource",
        "ipSources",
        "ipMode",
        "ipPick",
        "captcha",
        "timeoutSeconds",
        "failureLimit",
        "browserDisplay",
    ];
    if let Some(map) = body.as_object() {
        for key in map.keys() {
            if !known.contains(&key.as_str()) {
                return Err(err(400, format!("Unknown autogen field: {key}")));
            }
        }
    }
    let mut cfg = base.clone();
    let int_field = |cfg: &mut Value, key: &str, min: i64, max: i64| -> Result<(), GatewayError> {
        if let Some(value) = body.get(key) {
            let number = value
                .as_i64()
                .filter(|_n| value.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false))
                .ok_or_else(|| err(400, format!("{key} must be an integer")))?;
            if !(min..=max).contains(&number) {
                return Err(err(400, format!("{key} must be between {min} and {max}")));
            }
            cfg[key] = json!(number);
        }
        Ok(())
    };
    int_field(&mut cfg, "target", 1, 1000)?;
    int_field(&mut cfg, "attemptLimit", 1, 10000)?;
    int_field(&mut cfg, "concurrency", 1, 100)?;
    int_field(&mut cfg, "cooldownSeconds", 0, 3600)?;
    int_field(&mut cfg, "timeoutSeconds", 60, 3600)?;
    int_field(&mut cfg, "failureLimit", 1, 100)?;
    let enum_field = |cfg: &mut Value, key: &str, allowed: &[&str]| -> Result<(), GatewayError> {
        if let Some(value) = body.get(key).and_then(Value::as_str) {
            if !allowed.contains(&value) {
                return Err(err(400, format!("{key} is not supported")));
            }
            cfg[key] = json!(value);
        }
        Ok(())
    };
    enum_field(&mut cfg, "mode", &["goal", "attempts"])?;
    enum_field(
        &mut cfg,
        "ipSource",
        &["pool", "direct", "pin", "psiphon", "surfshark"],
    )?;
    enum_field(&mut cfg, "ipMode", &["spread", "single"])?;
    enum_field(
        &mut cfg,
        "captcha",
        &["auto", "ai", "classic", "mint", "cards"],
    )?;
    enum_field(&mut cfg, "browserDisplay", &["background", "desktop"])?;
    if let Some(pick) = body.get("ipPick").and_then(Value::as_str) {
        if pick.len() > 64 {
            return Err(err(400, "ipPick is too long"));
        }
        cfg["ipPick"] = json!(pick);
    }
    if let Some(sources) = body.get("ipSources").and_then(Value::as_array) {
        if sources.len() > 5 {
            return Err(err(400, "ipSources accepts at most 5 entries"));
        }
        let allowed = ["pool", "direct", "pin", "psiphon", "surfshark"];
        let mut picked: Vec<String> = Vec::new();
        for source in sources.iter().filter_map(Value::as_str) {
            if !allowed.contains(&source) {
                return Err(err(400, format!("Unknown IP source: {source}")));
            }
            if !picked.iter().any(|p| p == source) {
                picked.push(source.into());
            }
        }
        cfg["ipSources"] = json!(picked);
    }
    if s(&cfg, "mode") == "goal"
        && cfg.get("attemptLimit").and_then(Value::as_i64).unwrap_or(0)
            < cfg.get("target").and_then(Value::as_i64).unwrap_or(0)
    {
        return Err(err(
            400,
            "attemptLimit must be at least target in goal mode",
        ));
    }
    Ok(cfg)
}
fn autogen_status(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    json!({
        "status": runtime().lock().unwrap().autogen.snapshot(),
        "savedConfig": autogen_saved_config(&settings),
    })
}
fn autogen_event(guard: &mut Runtime, kind: &str, message: &str) {
    guard.autogen.push_event(kind, message);
}
async fn autogen_start(state: &AppState, body: &Value) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let config = validate_autogen(body, &autogen_saved_config(&settings))?;
    // Preflight: same prerequisites as manual workers; fail explicitly.
    let mail = mail_cfg(&settings);
    if !mail_ready(&mail) {
        return Err(err(
            400,
            "Mail is not ready — deploy the inbox worker and route a domain first",
        ));
    }
    // Native Rust generator: no scripts/Python preflight.
    let run_id = new_uuid();
    {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        if matches!(
            guard.autogen.status.as_str(),
            "preparing" | "running" | "paused" | "stopping"
        ) {
            return Err(err(409, "Auto Generate is already running"));
        }
        guard.autogen = AutoGen {
            status: "running".into(),
            run_id: run_id.clone(),
            config: config.clone(),
            counts: autogen_zero_counts(),
            categories: json!({}),
            started_at: now_ms(),
            ..Default::default()
        };
        autogen_event(&mut guard, "started", "Auto Generate started");
    }
    // Persist the validated config as saved.
    let mut gen = generator_cfg(&settings);
    gen["autoGenerate"] = config.clone();
    set_zai_sub(state, "generator", gen)?;
    let state_clone = state.clone();
    tokio::spawn(async move {
        autogen_drive(state_clone, run_id).await;
    });
    Ok(autogen_status(state))
}
async fn autogen_drive(state: AppState, run_id: String) {
    loop {
        let (status, config, counts) = {
            let rt = runtime();
            let guard = rt.lock().unwrap();
            if guard.autogen.run_id != run_id {
                return;
            }
            (
                guard.autogen.status.clone(),
                guard.autogen.config.clone(),
                guard.autogen.counts.clone(),
            )
        };
        if status == "paused" {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            continue;
        }
        if status == "stopping" {
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if guard.autogen.run_id == run_id {
                guard.autogen.status = "stopped".into();
                guard.autogen.finished_at = now_ms();
                autogen_event(&mut guard, "stopped", "Auto Generate stopped");
            }
            return;
        }
        if status != "running" {
            return;
        }
        let target = config.get("target").and_then(Value::as_i64).unwrap_or(20);
        let attempt_limit = config
            .get("attemptLimit")
            .and_then(Value::as_i64)
            .unwrap_or(100);
        let concurrency = config
            .get("concurrency")
            .and_then(Value::as_i64)
            .unwrap_or(1)
            .clamp(1, 100);
        let failure_limit = config
            .get("failureLimit")
            .and_then(Value::as_i64)
            .unwrap_or(5);
        let attempts = counts.get("attempts").and_then(Value::as_i64).unwrap_or(0);
        let qualified = counts.get("qualified").and_then(Value::as_i64).unwrap_or(0);
        let consecutive = counts
            .get("consecutiveFailures")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let goal_reached = s(&config, "mode") == "goal" && qualified >= target;
        if goal_reached || attempts >= attempt_limit || consecutive >= failure_limit {
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if guard.autogen.run_id == run_id {
                guard.autogen.status = "finished".into();
                guard.autogen.reason = if goal_reached {
                    "Target reached".into()
                } else if consecutive >= failure_limit {
                    "Failure limit reached".into()
                } else {
                    "Attempt limit reached".into()
                };
                guard.autogen.finished_at = now_ms();
                autogen_event(&mut guard, "finished", "Auto Generate finished");
            }
            return;
        }
        let active = {
            let rt = runtime();
            let guard = rt.lock().unwrap();
            guard
                .workers
                .iter()
                .filter(|w| w.kind == "autogen" && w.status == "running")
                .count() as i64
        };
        if active >= concurrency {
            // Reap finished autogen workers into counts.
            reap_autogen_workers(&run_id);
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            continue;
        }
        reap_autogen_workers(&run_id);
        let source = {
            let sources: Vec<String> = config
                .get("ipSources")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .filter(|list: &Vec<String>| !list.is_empty())
                .unwrap_or_else(|| vec![s(&config, "ipSource")]);
            sources[(attempts as usize) % sources.len()].clone()
        };
        match spawn_worker(&state, "autogen", &source) {
            Ok(id) => {
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                if guard.autogen.run_id != run_id {
                    return;
                }
                let attempts = guard
                    .autogen
                    .counts
                    .get("attempts")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1;
                guard.autogen.counts["attempts"] = json!(attempts);
                guard.autogen.active.push(id);
                autogen_event(&mut guard, "attempt", "Worker started");
            }
            Err(e) => {
                let cooldown = {
                    let rt = runtime();
                    let mut guard = rt.lock().unwrap();
                    if guard.autogen.run_id != run_id {
                        return;
                    }
                    let failed = guard
                        .autogen
                        .counts
                        .get("failed")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + 1;
                    guard.autogen.counts["failed"] = json!(failed);
                    let consecutive = guard
                        .autogen
                        .counts
                        .get("consecutiveFailures")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + 1;
                    guard.autogen.counts["consecutiveFailures"] = json!(consecutive);
                    let completed = guard
                        .autogen
                        .counts
                        .get("completedAttempts")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + 1;
                    guard.autogen.counts["completedAttempts"] = json!(completed);
                    autogen_event(&mut guard, "error", &e.message);
                    config
                        .get("cooldownSeconds")
                        .and_then(Value::as_i64)
                        .unwrap_or(60)
                        .min(5)
                };
                tokio::time::sleep(std::time::Duration::from_secs(cooldown.max(0) as u64)).await;
            }
        }
    }
}
fn reap_autogen_workers(run_id: &str) {
    let rt = runtime();
    let mut guard = rt.lock().unwrap();
    if guard.autogen.run_id != run_id {
        return;
    }
    let active = guard.autogen.active.clone();
    let mut still: Vec<String> = Vec::new();
    for id in active {
        let worker = guard.workers.iter().find(|w| w.id == id).cloned();
        match worker {
            Some(worker) if worker.status == "running" => still.push(id),
            Some(worker) => {
                let completed = guard
                    .autogen
                    .counts
                    .get("completedAttempts")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1;
                guard.autogen.counts["completedAttempts"] = json!(completed);
                if worker.imported > 0 {
                    let qualified = guard
                        .autogen
                        .counts
                        .get("qualified")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + worker.imported;
                    guard.autogen.counts["qualified"] = json!(qualified);
                    guard.autogen.counts["consecutiveFailures"] = json!(0);
                } else {
                    let failed = guard
                        .autogen
                        .counts
                        .get("failed")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + 1;
                    guard.autogen.counts["failed"] = json!(failed);
                    let consecutive = guard
                        .autogen
                        .counts
                        .get("consecutiveFailures")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + 1;
                    guard.autogen.counts["consecutiveFailures"] = json!(consecutive);
                }
                if !worker.category.is_empty() {
                    let count = guard
                        .autogen
                        .categories
                        .get(&worker.category)
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        + 1;
                    guard.autogen.categories[&worker.category] = json!(count);
                }
            }
            None => {}
        }
    }
    guard.autogen.active = still;
}

async fn import_results(state: &AppState) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let mut dirs = vec![
        state.config.state_dir.join("zai-generator").join("results"),
        state.config.state_dir.join("zai-generator"),
    ];
    if let Some(dir) = generator_dir(state, &settings) {
        dirs.push(dir.join("results"));
        dirs.push(dir);
    }
    import_results_in_dirs(state, dirs).await
}

/// Boot-time generated-account recovery (main.ts
/// `importGeneratedResultFiles`): only the state generator output
/// dir, as in the original — not the generator checkout the manual
/// endpoint also scans.
pub(crate) async fn import_generated_at_boot(state: &AppState) -> Result<Value, GatewayError> {
    let dir = state.config.state_dir.join("zai-generator");
    let _ = std::fs::create_dir_all(dir.join("results"));
    import_results_in_dirs(state, vec![dir.join("results"), dir]).await
}

async fn import_results_in_dirs(
    state: &AppState,
    dirs: Vec<std::path::PathBuf>,
) -> Result<Value, GatewayError> {
    let mut imported = 0i64;
    let mut updated = 0i64;
    let mut emails: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !path.is_file()
                || !name.ends_with(".txt")
                || !(name.starts_with("startplan")
                    || name.starts_with("starter")
                    || name.starts_with("accounts500m"))
            {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                // Rows are email/password/token-ish; only import when a
                // JWT-looking token is present — never fabricate accounts.
                let token = line
                    .split([' ', '\t', ',', ';', '|'])
                    .find(|part| part.split('.').count() == 3 && part.starts_with("eyJ"))
                    .unwrap_or_default();
                if token.is_empty() {
                    continue;
                }
                let email = line
                    .split([' ', '\t', ',', ';', '|'])
                    .find(|part| part.contains('@'))
                    .unwrap_or_default();
                let bundle = json!({
                    "format": "autozcoder-account", "version": 1,
                    "email": email,
                    "device_mid": read_device_mid(&zcode_data_dir().join("v2/telemetry-state.json"))
                        .unwrap_or_else(new_uuid),
                    "access_token": token,
                });
                match import_bundle(state, bundle, "generator").await {
                    Ok(out) => {
                        if out.get("created").and_then(Value::as_bool) == Some(true) {
                            imported += 1;
                        } else {
                            updated += 1;
                        }
                        if !email.is_empty() {
                            emails.push(email.to_string());
                        }
                    }
                    Err(e) => errors.push(e.message),
                }
            }
        }
    }
    let settings = state.settings_snapshot();
    Ok(json!({
        "ok": true, "imported": imported, "updated": updated,
        "emails": emails, "errors": errors,
        "accounts": zai::public_accounts(&settings, now_ms()),
        "pool": zai::availability(&settings, now_ms()),
    }))
}

// --- doctor (zai-doctor.ts) -----------------------------------------------------

/// Doctor sidecar lookup (2026-12-25): mirror actual discovery
/// (warp_aether/psiphon-rs/tor) instead of only beside-exe/state,
/// which false-failed deb/AppImage installs (exe in usr/bin,
/// resources in usr/lib/Polygate) and macOS .app bundles
/// (Contents/MacOS vs Contents/Resources). Search order:
/// beside exe, POLYGATE_RESOURCE_DIR/POLYGATE_APP_DIR (passed in),
/// exe/../lib/Polygate, exe/../Resources, state dir.
fn doctor_sidecar(
    rel: &str,
    exe_dir: &std::path::Path,
    state_dir: &std::path::Path,
    env_dirs: &[std::path::PathBuf],
) -> Option<std::path::PathBuf> {
    let mut candidates = vec![exe_dir.join(rel)];
    candidates.extend(env_dirs.iter().map(|d| d.join(rel)));
    if let Some(parent) = exe_dir.parent() {
        candidates.push(parent.join("lib").join("Polygate").join(rel));
        candidates.push(parent.join("Resources").join(rel));
    }
    candidates.push(state_dir.join(rel));
    candidates.into_iter().find(|p| p.exists())
}

fn doctor_report(state: &AppState) -> Value {
    // Rust-port doctor: checks shipped Rust components only.
    // Generator is native Rust; no Python/Node check ever.
    let settings = state.settings_snapshot();
    let gen_dir = generator_dir(state, &settings);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    let env_dirs: Vec<std::path::PathBuf> = ["POLYGATE_RESOURCE_DIR", "POLYGATE_APP_DIR"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
        .collect();
    let sidecar = |rel: &str| -> Option<std::path::PathBuf> {
        doctor_sidecar(rel, &exe_dir, &state.config.state_dir, &env_dirs)
    };
    let mut checks: Vec<Value> = Vec::new();
    let mut add = |id: &str, label: &str, ok: bool, optional: bool, detail: String, fix: &str| {
        checks.push(json!({
            "id": id, "label": label, "ok": ok, "optional": optional,
            "detail": detail, "fixHint": fix,
        }));
    };
    add(
        "rust-backend",
        "Rust gateway",
        true,
        false,
        format!(
            "backend-rs {} on {} (no Python/Node runtime required)",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS
        ),
        "",
    );
    let vault = state.config.state_dir.join("settings.vault");
    let activity = state.config.state_dir.join("activity.sqlite");
    add(
        "state-files",
        "State files",
        vault.is_file() && activity.is_file(),
        false,
        format!(
            "settings.vault {}, activity.sqlite {} in {}",
            if vault.is_file() {
                "present"
            } else {
                "missing"
            },
            if activity.is_file() {
                "present"
            } else {
                "missing"
            },
            state.config.state_dir.display()
        ),
        "Restart Polygate; state files are created on first boot",
    );
    {
        let chromium = captcha_happy_rs::chromium::chromium_status();
        add(
            "captcha-mint",
            "Captcha Chromium (chromiumoxide)",
            chromium.installed,
            true,
            format!(
                "chromiumoxide backend, Chrome-for-Testing {} state={}",
                chromium.version,
                chromium.state.as_str()
            ),
            "Use Install Chromium below (pinned runtime download, hash-verified)",
        );
    }
    let psiphon = sidecar("psiphon");
    add(
        "psiphon-sidecar",
        "Psiphon sidecar",
        psiphon.is_some(),
        true,
        psiphon
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "not found beside the executable, in the app/resource folder, or in the state folder".into()),
        "Reinstall or re-extract the full package (psiphon/ folder included)",
    );
    let aether = sidecar("aether");
    add(
        "aether-sidecar",
        "WARP helper (Aether)",
        aether.is_some(),
        true,
        aether
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "not found beside the executable, in the app/resource folder, or in the state folder".into()),
        "Reinstall or re-extract the full package (aether/ folder included)",
    );
    {
        // Alternate Psiphon backend (2026-12-22): Aether
        // --psiphon-only + pt core, hash-pinned in psiphon-rs.
        let plat = if cfg!(windows) {
            "windows-x86_64"
        } else if cfg!(target_arch = "aarch64") {
            "linux-arm64"
        } else {
            "linux-x86_64"
        };
        let exe = if cfg!(windows) { ".exe" } else { "" };
        let pt = sidecar(&format!("aether/{plat}/pt/psiphon-tunnel-core{exe}"));
        let backend = settings
            .pointer("/psiphon/backend")
            .and_then(|v| v.as_str())
            .unwrap_or("official")
            .to_string();
        add(
            "psiphon-aether-backend",
            "Psiphon alternate backend (Aether)",
            pt.is_some(),
            true,
            format!(
                "selected backend={backend}; pt/psiphon-tunnel-core {} (official client stays default/fallback; Linux arm64 Psiphon runs through this backend)",
                pt.as_ref()
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|| "not found beside the executable, in the app/resource folder, or in the state folder".into())
            ),
            "Reinstall or re-extract the full package (aether/<platform>/pt/ included)",
        );
    }
    {
        // Tor exit prototype (2026-12-22, opt-in both modes):
        // aether binary + pt/lyrebird pins, selected mode.
        let (ok, detail) = crate::tor::doctor_info(&settings);
        add(
            "tor-exit",
            "Tor exit (Aether, opt-in)",
            ok,
            true,
            detail,
            "Reinstall or re-extract the full package (aether/<platform>/pt/lyrebird included)",
        );
    }
    {
        // OpenCode agent engine (all desktop platforms since
        // 2026-12-27): the bundled program for this platform
        // (`agent/<ver>/opencode[.exe]` + manifest, found beside the
        // exe, in `../lib/Polygate` for deb/AppImage, in
        // `../Resources` for the macOS bundle, or in the Tauri
        // resource dir) or a verified runtime install under the
        // state folder (`agent/engine/<ver>/`). Presence of the
        // folder alone is not enough: the program file for this
        // platform and its manifest must both be there.
        let pkg = opencode_rs::install::current_package();
        let ver = opencode_rs::config::ENGINE_VERSION;
        let found = pkg.and_then(|pkg| {
            let rel = format!("agent/{ver}/{}", pkg.exe_name);
            let bundled = sidecar(&rel).filter(|exe| {
                exe.parent()
                    .map(|dir| dir.join("manifest.json").is_file())
                    .unwrap_or(false)
            });
            bundled.or_else(|| {
                let user = state
                    .config
                    .state_dir
                    .join("agent")
                    .join("engine")
                    .join(ver)
                    .join(pkg.exe_name);
                (user.is_file()
                    && user
                        .parent()
                        .map(|dir| dir.join("manifest.json").is_file())
                        .unwrap_or(false))
                .then_some(user)
            })
        });
        let detail = match (&pkg, &found) {
            (Some(pkg), Some(exe)) => format!(
                "{} {ver} ({}) at {}",
                pkg.name,
                pkg.exe_name,
                exe.display()
            ),
            (Some(pkg), None) => format!(
                "{} {ver} not found beside the executable, in the app/resource folder (lib/Polygate or Resources), or installed in the state folder; it downloads verified on first Agent use in the desktop app",
                pkg.name
            ),
            (None, _) => format!(
                "no pinned OpenCode {ver} package for {} on {}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
        };
        add(
            "opencode-sidecar",
            "OpenCode agent engine",
            found.is_some(),
            true,
            detail,
            "Reinstall or re-extract the full package (agent/ folder included), or open Agent in the desktop app to download it",
        );
    }
    add(
        "surfshark-wireguard",
        "Surfshark WireGuard (native)",
        true,
        false,
        "built into backend-rs (boringtun + smoltcp netstack); no WireGuard/wireproxy executable is bundled or needed".into(),
        "",
    );
    add(
        "mail-worker",
        "Mail worker template",
        !MAIL_WORKER_JS.is_empty(),
        false,
        "embedded in backend-rs".into(),
        "",
    );
    add(
        "mcp-builtin",
        "MCP built-in tools",
        true,
        false,
        "native Rust (rmcp); external MCP servers are user-configured".into(),
        "",
    );
    let proxy_set = [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|k| {
        std::env::var(k)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    });
    add(
        "env-proxy",
        "Environment proxy",
        true,
        true,
        if proxy_set {
            "proxy environment variable set; direct routes honour it".into()
        } else {
            "none set; direct routes dial directly".into()
        },
        "",
    );
    if std::env::consts::OS == "windows" {
        add(
            "webview2",
            "WebView2 runtime",
            true,
            true,
            "required by the desktop shell; preinstalled on current Windows 10/11".into(),
            "Install Microsoft Edge WebView2 Evergreen runtime",
        );
    }
    add(
        "native-generator",
        "Z.ai generator (native Rust)",
        true,
        true,
        "manual signup assist in-process; no Python/scripts required".into(),
        "",
    );
    let ok = checks.iter().all(|c| {
        c.get("ok").and_then(Value::as_bool) == Some(true)
            || c.get("optional").and_then(Value::as_bool) == Some(true)
    });
    json!({
        "ok": ok,
        "platform": std::env::consts::OS,
        "canRunLocal": true,
        "pythonExe": "",
        "genenvDir": "",
        "generatorDir": gen_dir.map(|d| d.to_string_lossy().to_string()).unwrap_or_default(),
        "requirementsPath": "",
        "mailWorkerPath": "embedded:resources/mail-worker.js",
        "mintScriptPath": "",
        "displayMode": if std::env::consts::OS == "windows" || std::env::var("DISPLAY").map(|v| !v.is_empty()).unwrap_or(false) { "desktop" } else { "headless" },
        "checks": checks,
        "checkedAt": now_ms(),
    })
}
fn doctor_repair_status() -> Value {
    runtime().lock().unwrap().repair.clone()
}
fn doctor_repair_start(state: &AppState, action: &str) -> Result<Value, GatewayError> {
    if !matches!(action, "venv" | "deps" | "chromium" | "all") {
        return Err(err(400, "action must be venv, deps, chromium or all"));
    }
    {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        if guard.repair.get("running").and_then(Value::as_bool) == Some(true) {
            return Err(err(409, "Doctor repair is already running"));
        }
        guard.repair = json!({
            "running": true, "action": action, "ok": Value::Null,
            "output": "", "error": "", "startedAt": now_ms(), "finishedAt": 0,
        });
    }
    let state_clone = state.clone();
    let action = action.to_string();
    tokio::spawn(async move {
        let result = tokio::task::spawn_blocking(move || doctor_repair_run(&state_clone, &action))
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        guard.repair["running"] = json!(false);
        guard.repair["finishedAt"] = json!(now_ms());
        match result {
            Ok(output) => {
                guard.repair["ok"] = json!(true);
                guard.repair["output"] = json!(output.chars().take(8000).collect::<String>());
            }
            Err(message) => {
                guard.repair["ok"] = json!(false);
                guard.repair["error"] = json!(message);
            }
        }
    });
    Ok(doctor_repair_status())
}
fn doctor_repair_run(_state: &AppState, action: &str) -> Result<String, String> {
    // Repair: only installable component is pinned captcha
    // Chromium. Generator is native; venv/deps are legacy no-ops.
    match action {
        "chromium" | "all" => {
            let status = captcha_happy_rs::chromium::start_install()?;
            Ok(format!(
                "captcha Chromium install: state={} version={}",
                status.state.as_str(),
                status.version
            ))
        }
        "venv" | "deps" => Ok(
            "Native Rust generator: no Python environment to repair".into(),
        ),
        _ => Err("action must be chromium or all".into()),
    }
}

// --- client-sync (client-sync.ts) ------------------------------------------------

fn kilo_config_path(body: &Value) -> std::path::PathBuf {
    let custom = s(body, "path");
    if !custom.is_empty() {
        return PathBuf::from(custom);
    }
    if let Ok(path) = std::env::var("POLYGATE_KILO_CONFIG") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let jsonc = PathBuf::from(format!("{home}/.config/kilo/kilo.jsonc"));
    if jsonc.is_file() {
        jsonc
    } else {
        PathBuf::from(format!("{home}/.config/kilo/kilo.json"))
    }
}
fn strip_jsonc(text: &str) -> String {
    let mut out = String::new();
    let bytes: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
        } else if c == '/' && bytes.get(i + 1) == Some(&'/') {
            while i < bytes.len() && bytes[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && bytes.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == '*' && bytes[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(c);
            i += 1;
        }
    }
    // Trailing commas.
    let mut cleaned = String::new();
    let chars: Vec<char> = out.chars().collect();
    let mut in_string = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            cleaned.push(c);
            if c == '\\' && i + 1 < chars.len() {
                cleaned.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            cleaned.push(c);
        } else if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                // skip trailing comma
            } else {
                cleaned.push(c);
            }
        } else {
            cleaned.push(c);
        }
        i += 1;
    }
    cleaned
}
fn should_flag_model(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    if lower == "glm-5.3" {
        return false;
    }
    ![
        "embed",
        "rerank",
        "tts",
        "whisper",
        "speech",
        "audio",
        "moderation",
        "guard",
        "dall-e",
        "imagen",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}
fn glm_variants(id: &str) -> Option<Value> {
    let lower = id.to_ascii_lowercase();
    if lower.contains("glm-5.4") || lower.contains("glm-5.3-flash") {
        Some(json!({
            "low": { "reasoning_effort": "low" },
            "high": { "reasoning_effort": "high" },
            "max": { "reasoning_effort": "max" },
        }))
    } else {
        None
    }
}
fn gateway_provider(provider: &Value) -> bool {
    let base = provider
        .pointer("/options/baseURL")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Ok(url) = reqwest::Url::parse(base) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return true;
    }
    if let Ok(allowed) = std::env::var("POLYGATE_ALLOWED_HOSTS") {
        if allowed
            .split(',')
            .any(|h| h.trim().eq_ignore_ascii_case(&host))
        {
            return true;
        }
    }
    false
}
fn client_sync_status(path: &Path) -> Value {
    let mut out = json!({
        "found": false, "path": path.to_string_lossy(),
        "gatewayProviders": [], "modelsTotal": 0, "modelsFlagged": 0,
        "modelsMissingFlag": [], "needsSync": false, "error": "",
    });
    let Ok(text) = std::fs::read_to_string(path) else {
        return out;
    };
    out["found"] = json!(true);
    let parsed: Value = match serde_json::from_str(&strip_jsonc(&text)) {
        Ok(value) => value,
        Err(e) => {
            out["error"] = json!(e.to_string());
            return out;
        }
    };
    let mut providers: Vec<String> = Vec::new();
    let mut total = 0i64;
    let mut flagged = 0i64;
    let mut missing: Vec<String> = Vec::new();
    if let Some(map) = parsed.get("provider").and_then(Value::as_object) {
        for (name, provider) in map {
            if !gateway_provider(provider) {
                continue;
            }
            providers.push(name.clone());
            if let Some(models) = provider.get("models").and_then(Value::as_object) {
                for (id, model) in models {
                    total += 1;
                    let has_flag = model.get("reasoning").and_then(Value::as_bool) == Some(true)
                        || model.get("variants").map(Value::is_object).unwrap_or(false);
                    if has_flag {
                        flagged += 1;
                    } else if should_flag_model(id) {
                        missing.push(id.clone());
                    }
                }
            }
        }
    }
    out["gatewayProviders"] = json!(providers);
    out["modelsTotal"] = json!(total);
    out["modelsFlagged"] = json!(flagged);
    out["needsSync"] = json!(!missing.is_empty());
    out["modelsMissingFlag"] = json!(missing);
    out
}
fn client_sync_run(path: &Path, dry_run: bool) -> Result<Value, GatewayError> {
    let text = std::fs::read_to_string(path).map_err(|_| err(404, "Kilo config not found"))?;
    let parsed: Value = serde_json::from_str(&strip_jsonc(&text))
        .map_err(|e| err(400, format!("Kilo config is not valid JSONC: {e}")))?;
    let mut models: Vec<String> = Vec::new();
    let mut next = parsed.clone();
    if let Some(map) = next.get_mut("provider").and_then(Value::as_object_mut) {
        for (_name, provider) in map.iter_mut() {
            if !gateway_provider(provider) {
                continue;
            }
            if let Some(model_map) = provider.get_mut("models").and_then(Value::as_object_mut) {
                for (id, model) in model_map.iter_mut() {
                    if !should_flag_model(id) {
                        continue;
                    }
                    models.push(id.clone());
                    if model.get("reasoning").and_then(Value::as_bool) != Some(true) {
                        model["reasoning"] = json!(true);
                    }
                    if let Some(variants) = glm_variants(id) {
                        if !model.get("variants").map(Value::is_object).unwrap_or(false) {
                            model["variants"] = variants;
                        }
                    }
                }
            }
        }
    }
    models.sort();
    models.dedup();
    if dry_run {
        return Ok(json!({
            "ok": true, "changed": 0, "models": models, "backup": "",
            "path": path.to_string_lossy(), "error": "",
        }));
    }
    let rendered = serde_json::to_string_pretty(&next).unwrap_or_default();
    // Validate round-trip before touching the file.
    let _: Value = serde_json::from_str(&rendered)
        .map_err(|e| err(500, format!("Sync produced invalid JSON: {e}")))?;
    let backup = format!("{}.bak-{}", path.to_string_lossy(), now_ms());
    std::fs::copy(path, &backup).map_err(|e| err(500, e.to_string()))?;
    let temp = format!("{}.tmp-{}", path.to_string_lossy(), random_hex(6));
    std::fs::write(&temp, format!("{rendered}\n")).map_err(|e| err(500, e.to_string()))?;
    std::fs::rename(&temp, path).map_err(|e| err(500, e.to_string()))?;
    Ok(json!({
        "ok": true, "changed": models.len(), "models": models,
        "backup": backup, "path": path.to_string_lossy(), "error": "",
    }))
}

// --- proxies (zai-proxies.ts) ------------------------------------------------------

fn proxy_filter_cfg(settings: &Value) -> Value {
    let mut cfg = zai_sub(settings, "proxyFilter");
    let defaults = json!({
        "zaiVerify": true, "usedProxies": [], "badProxies": [],
        "deadCache": {}, "countries": {}, "sourceYield": {},
        "autoRecheckMinutes": 30, "preset": "balanced",
    });
    if let (Some(map), Some(def)) = (cfg.as_object_mut(), defaults.as_object()) {
        for (k, v) in def {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    cfg
}
fn proxy_pool_entries(state: &AppState) -> Vec<Value> {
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
}
fn proxies_status(state: &AppState) -> Value {
    let settings = state.settings_snapshot();
    let cfg = proxy_filter_cfg(&settings);
    let used: Vec<String> = cfg
        .get("usedProxies")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let bad: Vec<String> = cfg
        .get("badProxies")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let dead = cfg
        .get("deadCache")
        .and_then(Value::as_object)
        .map(|map| map.len())
        .unwrap_or(0);
    let countries: std::collections::HashSet<String> = cfg
        .get("countries")
        .and_then(Value::as_object)
        .map(|map| {
            map.values()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let verified = proxy_pool_entries(state)
        .iter()
        .filter(|entry| {
            let url = s(entry, "url");
            !url.is_empty()
                && entry.get("last_ok").and_then(Value::as_i64).unwrap_or(0) > 0
                && entry.get("fails").and_then(Value::as_i64).unwrap_or(0) < 3
                && !used.contains(&url)
                && !bad.contains(&url)
        })
        .count();
    json!({
        "config": cfg,
        "verifyJob": runtime().lock().unwrap().proxies_verify.clone(),
        "verifiedCount": verified,
        "usedCount": used.len(),
        "badCount": bad.len(),
        "deadCount": dead,
        "countryCount": countries.len(),
    })
}
fn proxies_verify_start(state: &AppState, body: &Value) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let mut cfg = proxy_filter_cfg(&settings);
    if let Some(preset) = body.get("preset").and_then(Value::as_str) {
        if !matches!(preset, "balanced" | "thorough" | "fast") {
            return Err(err(400, "preset must be balanced, thorough or fast"));
        }
        cfg["preset"] = json!(preset);
        set_zai_sub(state, "proxyFilter", cfg)?;
    }
    let action = {
        let action = s(body, "action");
        if action.is_empty() {
            "verify".to_string()
        } else {
            action
        }
    };
    if !matches!(action.as_str(), "all" | "verify" | "recheck" | "countries") {
        return Err(err(400, "action must be all, verify, recheck or countries"));
    }
    let bound = |key: &str, min: i64, max: i64| -> Result<(), GatewayError> {
        if let Some(value) = body.get(key).and_then(Value::as_i64) {
            if !(min..=max).contains(&value) {
                return Err(err(400, format!("{key} must be between {min} and {max}")));
            }
        }
        Ok(())
    };
    bound("concurrency", 1, 1000)?;
    bound("timeoutMs", 2000, 30000)?;
    bound("limit", 1, 150000)?;
    let entries = proxy_pool_entries(state);
    if entries.is_empty() {
        return Err(err(
            400,
            "No proxy pool found (zai-generator/pool.json) — nothing to verify; run the generator pool fetch first",
        ));
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        if guard.proxies_verify.get("running").and_then(Value::as_bool) == Some(true) {
            return Err(err(409, "Proxy verification is already running"));
        }
        guard.proxies_stop = stop.clone();
        guard.proxies_verify = json!({
            "running": true, "total": entries.len(), "done": 0,
            "verified": 0, "failed": 0, "startedAt": now_ms(),
            "finishedAt": 0, "error": "",
        });
    }
    let timeout_ms = body
        .get("timeoutMs")
        .and_then(Value::as_i64)
        .unwrap_or(8000)
        .clamp(2000, 30000) as u64;
    let base = base_of(&settings);
    let state_clone = state.clone();
    tokio::spawn(async move {
        let mut verified: Vec<String> = Vec::new();
        for entry in entries {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let url = s(&entry, "url");
            let ok = if url.is_empty() {
                false
            } else {
                probe_proxy(&url, &base, timeout_ms).await
            };
            {
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                let done = guard
                    .proxies_verify
                    .get("done")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1;
                guard.proxies_verify["done"] = json!(done);
                let key = if ok { "verified" } else { "failed" };
                let count = guard
                    .proxies_verify
                    .get(key)
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1;
                guard.proxies_verify[key] = json!(count);
            }
            if ok {
                verified.push(url);
            }
        }
        // Persist verified outcomes into pool.json last_ok/fails.
        let dir = state_clone.config.state_dir.join("zai-generator");
        let pool_path = dir.join("pool.json");
        if let Ok(text) = std::fs::read_to_string(&pool_path) {
            if let Ok(mut value) = serde_json::from_str::<Value>(&text) {
                if let Some(list) = value.as_array_mut() {
                    for entry in list.iter_mut() {
                        if verified.contains(&s(entry, "url")) {
                            entry["last_ok"] = json!(now_ms() / 1000);
                            entry["fails"] = json!(0);
                        }
                    }
                }
                let _ = std::fs::write(
                    &pool_path,
                    serde_json::to_string_pretty(&value).unwrap_or_default(),
                );
            }
        }
        let rt = runtime();
        let mut guard = rt.lock().unwrap();
        guard.proxies_verify["running"] = json!(false);
        guard.proxies_verify["finishedAt"] = json!(now_ms());
    });
    Ok(proxies_status(state))
}
async fn probe_proxy(proxy_url: &str, target: &str, timeout_ms: u64) -> bool {
    let Ok(proxy) = reqwest::Proxy::all(proxy_url) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .build()
    else {
        return false;
    };
    match client.get(target).send().await {
        Ok(resp) => resp.status().as_u16() < 500,
        Err(_) => false,
    }
}
fn proxies_mutate(state: &AppState, body: &Value, op: &str) -> Result<Value, GatewayError> {
    let settings = state.settings_snapshot();
    let mut cfg = proxy_filter_cfg(&settings);
    match op {
        "clear" => {
            let what = {
                let what = s(body, "what");
                if what.is_empty() {
                    "all".to_string()
                } else {
                    what
                }
            };
            if !matches!(what.as_str(), "used" | "bad" | "dead" | "all") {
                return Err(err(400, "what must be used, bad, dead or all"));
            }
            if matches!(what.as_str(), "used" | "all") {
                cfg["usedProxies"] = json!([]);
            }
            if matches!(what.as_str(), "bad" | "all") {
                cfg["badProxies"] = json!([]);
            }
            if matches!(what.as_str(), "dead" | "all") {
                cfg["deadCache"] = json!({});
            }
        }
        "mark" => {
            let url = s(body, "url").trim().to_string();
            let outcome = s(body, "outcome");
            if url.is_empty() {
                return Err(err(400, "url is required"));
            }
            if !matches!(outcome.as_str(), "used" | "bad" | "dead") {
                return Err(err(400, "outcome must be used, bad or dead"));
            }
            let list_key = match outcome.as_str() {
                "used" => Some("usedProxies"),
                "bad" => Some("badProxies"),
                _ => None,
            };
            if let Some(key) = list_key {
                let mut list: Vec<String> = cfg
                    .get(key)
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if !list.contains(&url) {
                    list.push(url.clone());
                }
                cfg[key] = json!(list);
            } else {
                cfg["deadCache"][&url] = json!(now_ms());
            }
            // Ledger mirrors.
            let dir = state.config.state_dir.join("zai-generator");
            let _ = std::fs::create_dir_all(&dir);
            let ledger = match outcome.as_str() {
                "used" => Some(dir.join("proxies_used.txt")),
                "bad" => Some(dir.join("proxies_bad.txt")),
                _ => None,
            };
            if let Some(path) = ledger {
                use std::io::Write;
                if let Ok(mut file) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                {
                    let _ = writeln!(file, "{url}");
                }
            }
        }
        _ => return Err(err(404, "Unknown proxies operation")),
    }
    set_zai_sub(state, "proxyFilter", cfg)?;
    Ok(proxies_status(state))
}

// --- captcha cards (zai-captcha-cards.ts) -------------------------------------
//
// In-app slider-puzzle cards: a generator worker (captcha mode
// "cards") publishes bg/piece images, the dashboard lists them and
// submits a drag distance / refresh / abandon, and the worker
// long-polls `/wait`. This is a human-solve hub, not a solver: no
// ticket is minted here; traceless mint is the separate
// chromiumoxide backend above.

const CARD_MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const CARD_STALE_MS: i64 = 10 * 60 * 1000;

#[derive(Clone)]
struct CardWorkerMeta {
    kind: String,
    ip_source: String,
    proxy_used: String,
}

struct CaptchaCard {
    id: String,
    worker_id: String,
    kind: String,
    ip_source: String,
    proxy_used: String,
    email: String,
    attempt: i64,
    status: String,
    created_at: i64,
    updated_at: i64,
    geometry: [f64; 7], // bg w/h, puzzle w/h, left, top, maxDistance
    bg: (Vec<u8>, String),
    piece: (Vec<u8>, String),
    pending_action: Option<Value>,
    waiters: Vec<tokio::sync::oneshot::Sender<Value>>,
}

#[derive(Default)]
struct CaptchaCards {
    workers: HashMap<String, CardWorkerMeta>,
    cards: Vec<CaptchaCard>,
}

fn captcha_cards() -> Arc<Mutex<CaptchaCards>> {
    static CARDS: OnceLock<Arc<Mutex<CaptchaCards>>> = OnceLock::new();
    CARDS
        .get_or_init(|| Arc::new(Mutex::new(CaptchaCards::default())))
        .clone()
}

/// JS number -> JSON: integral values stay integers (320, not 320.0).
fn card_num(value: f64) -> Value {
    if value.fract() == 0.0 && value.abs() < 9_007_199_254_740_992.0 {
        json!(value as i64)
    } else {
        json!(value)
    }
}

fn card_dispatch(card: &mut CaptchaCard, action: Value) {
    if card.waiters.is_empty() {
        card.pending_action = Some(action);
        return;
    }
    let waiters = std::mem::take(&mut card.waiters);
    card.pending_action = None;
    // A waiter whose poll was aborted (future dropped) must not
    // swallow the action: if nobody received it, keep it pending
    // for the next poll, as the original's abort cleanup does.
    let mut delivered = false;
    for waiter in waiters {
        if waiter.send(action.clone()).is_ok() {
            delivered = true;
        }
    }
    if !delivered {
        card.pending_action = Some(action);
    }
}

fn prune_stale_cards(hub: &mut CaptchaCards, now: i64) {
    let mut index = 0;
    while index < hub.cards.len() {
        if now - hub.cards[index].updated_at > CARD_STALE_MS {
            let mut card = hub.cards.remove(index);
            card_dispatch(&mut card, json!({ "action": "abandon" }));
        } else {
            index += 1;
        }
    }
}

fn card_public(card: &CaptchaCard) -> Value {
    let g = &card.geometry;
    json!({
        "id": card.id,
        "workerId": card.worker_id,
        "kind": card.kind,
        "ipSource": card.ip_source,
        "proxyUsed": card.proxy_used,
        "email": card.email,
        "attempt": card.attempt,
        "status": card.status,
        "createdAt": card.created_at,
        "updatedAt": card.updated_at,
        "geometry": {
            "bgCssWidth": card_num(g[0]),
            "bgCssHeight": card_num(g[1]),
            "puzzleCssWidth": card_num(g[2]),
            "puzzleCssHeight": card_num(g[3]),
            "puzzleLeftCss": card_num(g[4]),
            "puzzleTopCss": card_num(g[5]),
            "maxDistance": card_num(g[6]),
        },
    })
}

/// Records worker route/source metadata so published cards inherit it.
fn register_captcha_worker(worker_id: &str, kind: &str, ip_source: &str, proxy_used: &str) {
    let id = worker_id.trim();
    if id.is_empty() {
        return;
    }
    captcha_cards().lock().unwrap().workers.insert(
        id.to_string(),
        CardWorkerMeta {
            kind: if kind == "autogen" {
                "autogen".into()
            } else {
                "manual".into()
            },
            ip_source: if ip_source.is_empty() {
                "direct".into()
            } else {
                ip_source.to_string()
            },
            proxy_used: proxy_used.to_string(),
        },
    );
}

/// Cleans up metadata and active cards of a stopped/finished worker.
fn clear_worker_captcha_cards(worker_id: &str) {
    let id = worker_id.trim();
    if id.is_empty() {
        return;
    }
    let hub = captcha_cards();
    let mut guard = hub.lock().unwrap();
    guard.workers.remove(id);
    let mut index = 0;
    while index < guard.cards.len() {
        if guard.cards[index].worker_id == id {
            let mut card = guard.cards.remove(index);
            card_dispatch(&mut card, json!({ "action": "abandon" }));
        } else {
            index += 1;
        }
    }
}

fn decode_card_image(raw: Option<&Value>, label: &str) -> Result<(Vec<u8>, String), GatewayError> {
    let value = match raw {
        Some(Value::String(text)) => text.trim().to_string(),
        _ => String::new(),
    };
    // /^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/i
    let invalid = || err(400, format!("Invalid {label} image data URL"));
    let rest = value
        .get(..11)
        .filter(|p| p.eq_ignore_ascii_case("data:image/"))
        .map(|_| &value[11..])
        .ok_or_else(invalid)?;
    let (subtype, payload) = rest.split_once(';').ok_or_else(invalid)?;
    let subtype = subtype.to_lowercase();
    if !matches!(subtype.as_str(), "png" | "jpeg" | "jpg" | "webp") {
        return Err(invalid());
    }
    let payload = payload
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("base64,"))
        .map(|_| &payload[7..])
        .ok_or_else(invalid)?;
    if payload.is_empty()
        || !payload
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    {
        return Err(invalid());
    }
    let mut padded = payload.to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&padded)
        .map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > CARD_MAX_IMAGE_BYTES {
        return Err(err(400, format!("{label} image size out of bounds")));
    }
    let mime = if subtype == "jpg" {
        "image/jpeg".to_string()
    } else {
        format!("image/{subtype}")
    };
    Ok((bytes, mime))
}

fn js_number(value: Option<&Value>) -> f64 {
    match value {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(text)) => text.trim().parse().unwrap_or(f64::NAN),
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Null) => 0.0,
        _ => f64::NAN,
    }
}

fn publish_captcha_card(body: &Value) -> Result<Value, GatewayError> {
    let hub = captcha_cards();
    let mut guard = hub.lock().unwrap();
    prune_stale_cards(&mut guard, now_ms());
    let worker_id = match body.get("workerId") {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    if worker_id.is_empty() {
        return Err(err(400, "workerId is required"));
    }
    let bg = decode_card_image(body.get("bgDataUrl"), "background")?;
    let piece = decode_card_image(body.get("pieceDataUrl"), "piece")?;
    let bg_w = js_number(body.get("bgCssWidth"));
    let bg_h = js_number(body.get("bgCssHeight"));
    let puzzle_w = js_number(body.get("puzzleCssWidth"));
    let puzzle_h = js_number(body.get("puzzleCssHeight"));
    if ![bg_w, bg_h, puzzle_w, puzzle_h]
        .iter()
        .all(|v| v.is_finite() && *v > 0.0)
    {
        return Err(err(400, "Positive CSS dimensions are required"));
    }
    let left = {
        let v = js_number(body.get("puzzleLeftCss"));
        if v == 0.0 || !v.is_finite() {
            0.0
        } else {
            v
        }
    };
    let top = {
        let v = js_number(body.get("puzzleTopCss"));
        if v == 0.0 || !v.is_finite() {
            0.0
        } else {
            v
        }
    };
    let max_distance = (bg_w - puzzle_w - left.max(0.0)).max(1.0);
    // Republishing for the same worker replaces the earlier card.
    let mut index = 0;
    while index < guard.cards.len() {
        if guard.cards[index].worker_id == worker_id {
            let mut old = guard.cards.remove(index);
            card_dispatch(&mut old, json!({ "action": "superseded" }));
        } else {
            index += 1;
        }
    }
    let meta = guard.workers.get(&worker_id).cloned();
    let now = now_ms();
    let id = random_hex(12);
    let attempt_raw = js_number(body.get("attempt"));
    let card = CaptchaCard {
        id: id.clone(),
        worker_id,
        kind: meta
            .as_ref()
            .map(|m| m.kind.clone())
            .unwrap_or_else(|| "manual".into()),
        ip_source: meta
            .as_ref()
            .map(|m| m.ip_source.clone())
            .unwrap_or_else(|| "direct".into()),
        proxy_used: meta.map(|m| m.proxy_used).unwrap_or_default(),
        email: s(body, "email").trim().to_string(),
        attempt: if attempt_raw.is_finite() && attempt_raw >= 1.0 {
            attempt_raw.floor() as i64
        } else {
            1
        },
        status: "waiting".into(),
        created_at: now,
        updated_at: now,
        geometry: [bg_w, bg_h, puzzle_w, puzzle_h, left, top, max_distance],
        bg,
        piece,
        pending_action: None,
        waiters: Vec::new(),
    };
    guard.cards.push(card);
    Ok(json!({ "id": id }))
}

async fn wait_captcha_card(id: &str, timeout_ms: f64) -> Value {
    let receiver = {
        let hub = captcha_cards();
        let mut guard = hub.lock().unwrap();
        let Some(card) = guard.cards.iter_mut().find(|c| c.id == id) else {
            return json!({ "action": "abandon" });
        };
        if let Some(action) = card.pending_action.take() {
            return action;
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        card.waiters.push(sender);
        receiver
    };
    let wait_ms = if timeout_ms.is_finite() && timeout_ms != 0.0 {
        timeout_ms
    } else {
        25_000.0
    }
    .clamp(1000.0, 30_000.0) as u64;
    match tokio::time::timeout(std::time::Duration::from_millis(wait_ms), receiver).await {
        Ok(Ok(action)) => action,
        _ => json!({ "pending": true }),
    }
}

fn list_captcha_cards(kind: Option<&str>) -> Value {
    let hub = captcha_cards();
    let mut guard = hub.lock().unwrap();
    prune_stale_cards(&mut guard, now_ms());
    let mut sorted: Vec<&CaptchaCard> = guard.cards.iter().collect();
    sorted.sort_by_key(|c| c.created_at);
    let (mut manual, mut autogen) = (0i64, 0i64);
    let mut visible = Vec::new();
    for card in sorted {
        if card.kind == "autogen" {
            autogen += 1;
        } else {
            manual += 1;
        }
        if kind.is_none() || kind == Some(card.kind.as_str()) {
            visible.push(card_public(card));
        }
    }
    json!({
        "cards": visible,
        "count": visible.len(),
        "counts": { "manual": manual, "autogen": autogen },
    })
}

fn captcha_card_action(body: &Value, action: &str) -> Result<Value, GatewayError> {
    let id = s(body, "id");
    let hub = captcha_cards();
    let mut guard = hub.lock().unwrap();
    match action {
        "solve" => {
            let card = guard
                .cards
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| err(404, "Captcha card no longer exists"))?;
            let raw = js_number(body.get("distance"));
            if !raw.is_finite() {
                return Err(err(400, "Distance must be a finite number"));
            }
            let clamped = raw.clamp(1.0, card.geometry[6]);
            card.status = "solving".into();
            card.updated_at = now_ms();
            card_dispatch(
                card,
                json!({ "action": "solve", "distance": card_num(clamped) }),
            );
            Ok(json!({ "ok": true, "id": id, "distance": card_num(clamped) }))
        }
        "refresh" => {
            let card = guard
                .cards
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| err(404, "Captcha card no longer exists"))?;
            card.status = "refreshing".into();
            card.updated_at = now_ms();
            card_dispatch(card, json!({ "action": "refresh" }));
            Ok(json!({ "ok": true, "id": id }))
        }
        "abandon" => {
            let index = guard
                .cards
                .iter()
                .position(|c| c.id == id)
                .ok_or_else(|| err(404, "Captcha card no longer exists"))?;
            let mut card = guard.cards.remove(index);
            card_dispatch(&mut card, json!({ "action": "abandon" }));
            Ok(json!({ "ok": true, "id": id }))
        }
        // resolve: worker-side finish; missing card is still ok.
        _ => {
            if let Some(index) = guard.cards.iter().position(|c| c.id == id) {
                let mut card = guard.cards.remove(index);
                card_dispatch(&mut card, json!({ "action": "superseded" }));
            }
            Ok(json!({ "ok": true }))
        }
    }
}

fn captcha_card_image(id: &str, which: &str) -> GResult {
    let (bytes, content_type) = {
        let hub = captcha_cards();
        let guard = hub.lock().unwrap();
        let card = guard
            .cards
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| err(404, "Captcha card no longer exists"))?;
        if which == "bg" {
            card.bg.clone()
        } else {
            card.piece.clone()
        }
    };
    let mut response = axum::response::Response::new(axum::body::Body::from(bytes.clone()));
    let headers = response.headers_mut();
    headers.insert(
        "content-type",
        axum::http::HeaderValue::from_str(&content_type)
            .unwrap_or(axum::http::HeaderValue::from_static("image/png")),
    );
    headers.insert(
        "content-length",
        axum::http::HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
    );
    headers.insert(
        "cache-control",
        axum::http::HeaderValue::from_static("private, max-age=300"),
    );
    Ok(response)
}

// --- dispatch -------------------------------------------------------------------

fn ok(value: Value) -> GResult {
    Ok(json_response(200, value))
}

/// Zai admin dispatch. `None` = not ours (fall through to
/// admin_providers, then the original's 404 for unknown subroutes).
#[allow(clippy::too_many_arguments)]
pub async fn handle(
    state: &AppState,
    method: &axum::http::Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    manager: bool,
) -> Option<GResult> {
    let route = (method.as_str(), path);
    // Per-account claim routes: /admin/zai/accounts/{id}/claim[-start|-check|-daily]
    if method.as_str() == "POST" {
        if let Some(rest) = path.strip_prefix("/admin/zai/accounts/") {
            if let Some((id, sub)) = rest.split_once('/') {
                if matches!(sub, "claim" | "claim-start" | "claim-check" | "claim-daily") {
                    let id = crate::gateway::percent_decode(id);
                    let result = async {
                        let b = body_json(body)?;
                        let settings = state.settings_snapshot();
                        let id = known_zai(&settings, &json!(id))?;
                        let mut opts = b.clone();
                        if sub == "claim-check" {
                            opts["dryRun"] = json!(true);
                        }
                        if sub == "claim-daily" {
                            opts["dailyOnly"] = json!(true);
                        }
                        let result = claim_for_account(state, &id, &opts).await?;
                        let settings = state.settings_snapshot();
                        let mut out = merge(result, zai::public_accounts(&settings, now_ms()));
                        out["pool"] = zai::availability(&settings, now_ms());
                        ok(out)
                    }
                    .await;
                    return Some(result);
                }
            }
        }
    }
    // Captcha-card images: /admin/zai/captcha-cards/{id}/img/(bg|piece)
    if method.as_str() == "GET" {
        if let Some(rest) = path.strip_prefix("/admin/zai/captcha-cards/") {
            if let Some((id, which)) = rest.split_once("/img/") {
                if (12..=64).contains(&id.len())
                    && id.chars().all(|c| c.is_ascii_hexdigit())
                    && matches!(which, "bg" | "piece")
                {
                    return Some(captcha_card_image(id, which));
                }
            }
        }
    }
    let result: GResult = match route {
        ("GET", "/admin/zai/zcode-status") => ok(zcode_status()),
        ("GET", "/admin/zai/login/status") => ok(login_status()),
        ("POST", "/admin/zai/login/start") => match body_json(body) {
            Ok(_) => start_device_login(state).await,
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/login/cancel") => {
            let _ = body_json(body);
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if let Some(session) = &mut guard.login {
                session.cancelled = true;
                if matches!(session.state.as_str(), "starting" | "awaiting_user") {
                    session.state = "idle".into();
                    session.poll_token.clear();
                    session.verification_url.clear();
                }
            }
            drop(guard);
            ok(login_status())
        }
        ("POST", "/admin/zai/import-app") => {
            if !state.can_manage_local(manager) {
                Err(err(
                    403,
                    "Importing local ZCode credentials requires desktop or local manager access",
                ))
            } else {
                match body_json(body) {
                    Ok(b) => import_app(state, &b).await,
                    Err(e) => Err(e),
                }
            }
        }
        ("GET", "/admin/zai/captcha/status") => ok(captcha_stats()),
        ("POST", "/admin/zai/captcha/config") => match body_json(body) {
            Ok(b) => captcha_config(&b).await,
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/captcha/mint") => match body_json(body) {
            Ok(b) => {
                let scene = b.get("scene").and_then(Value::as_str);
                let region = b.get("region").and_then(Value::as_str);
                let prefix = b.get("prefix").and_then(Value::as_str);
                match mint_ticket(scene, region, prefix).await {
                    Ok(ticket) => ok(json!({
                        "ok": true, "region": ticket.region,
                        "length": ticket.param.len(), "mintedAt": ticket.minted_at,
                    })),
                    // Explicit failure (not installed / solve failed):
                    // message names the install action when relevant.
                    Err(message) => Err(err(
                        501,
                        format!("Could not mint captcha ticket cleanly: {message}"),
                    )),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/captcha/install") => {
            let _ = body_json(body);
            if !local_direct(state, headers, manager) {
                Err(err(
                    403,
                    "Installing the captcha Chromium requires desktop or local manager access",
                ))
            } else {
                match captcha_happy_rs::chromium::start_install() {
                    // 202: download runs async; poll captcha/status.
                    Ok(_) => Ok(json_response(202, captcha_stats())),
                    Err(message) => Err(err(501, message)),
                }
            }
        }
        ("POST", "/admin/zai/captcha/install/cancel") => {
            let _ = body_json(body);
            if !local_direct(state, headers, manager) {
                Err(err(
                    403,
                    "Cancelling the captcha Chromium install requires desktop or local manager access",
                ))
            } else {
                let cancelled = captcha_happy_rs::chromium::cancel_install();
                let mut stats = captcha_stats();
                stats["installCancelled"] = json!(cancelled);
                ok(stats)
            }
        }
        ("GET", "/admin/zai/claims/status") => ok(claims_status(state)),
        ("POST", "/admin/zai/claims/start") => match body_json(body) {
            Ok(b) => match start_claim_batch(state, b).await {
                Ok(batch) => ok(batch),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/claims/stop") => {
            let _ = body_json(body);
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            guard.claim_stop.store(true, Ordering::Relaxed);
            guard.claims.stop_requested = true;
            ok(guard.claims.public())
        }
        ("POST", "/admin/zai/claims/schedule") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                let mut cfg = claim_schedule(&settings);
                if let Some(enabled) = b.get("enabled").and_then(Value::as_bool) {
                    cfg["enabled"] = json!(enabled);
                }
                if let Some(daily) = b.get("dailyTime").and_then(Value::as_str) {
                    cfg["dailyTime"] = json!(parse_daily_time(daily).2);
                }
                if let Some(offset) = b.get("utcOffsetHours").and_then(Value::as_f64) {
                    if (-12.0..=14.0).contains(&offset) {
                        cfg["utcOffsetHours"] = json!(offset);
                    }
                }
                match set_zai_sub(state, "claimSchedule", cfg) {
                    Ok(()) => {
                        if b.get("runNow").and_then(Value::as_bool) == Some(true) {
                            let _ = start_claim_batch(state, json!({})).await;
                        }
                        let settings = state.settings_snapshot();
                        ok(json!({
                            "ok": true,
                            "schedule": claim_schedule(&settings),
                            "batch": runtime().lock().unwrap().claims.public(),
                        }))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/claim") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match known_zai(&settings, b.get("id").unwrap_or(&Value::Null)) {
                    Ok(id) => match claim_for_account(state, &id, &b).await {
                        Ok(result) => {
                            let settings = state.settings_snapshot();
                            let mut out = merge(result, zai::public_accounts(&settings, now_ms()));
                            out["pool"] = zai::availability(&settings, now_ms());
                            ok(out)
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/mail") => {
            let settings = state.settings_snapshot();
            ok(mail_public(&mail_cfg(&settings)))
        }
        ("POST", "/admin/zai/mail") => match body_json(body) {
            Ok(b) => match mail_update(state, &b) {
                Ok(out) => ok(out["mail"].clone()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/mail/delivery") => match body_json(body) {
            Ok(b) => {
                match mail_delivery_check_scoped(state, &s(&b, "domain"), MailScope::Zai).await {
                    Ok(out) => ok(out),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/mail/preflight") => match body_json(body) {
            Ok(_) => match mail_preflight_scoped(state, MailScope::Zai).await {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/mail/deploy") => match body_json(body) {
            Ok(_) => match mail_deploy_scoped(state, MailScope::Zai).await {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/mail/route") => match body_json(body) {
            Ok(b) => match mail_route_scoped(state, &b, MailScope::Zai).await {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/mail/test") => match body_json(body) {
            Ok(_) => match mail_test_scoped(state, MailScope::Zai).await {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/mail/blocked/clear") => {
            let _ = body_json(body);
            let settings = state.settings_snapshot();
            let mut cfg = mail_cfg(&settings);
            cfg["blockedDomains"] = json!([]);
            match set_zai_sub(state, "mail", cfg.clone()) {
                Ok(()) => ok(mail_public(&cfg)),
                Err(e) => Err(e),
            }
        }
        ("POST", "/admin/zai/mail/block") => match body_json(body) {
            Ok(b) => match mail_block(state, &s(&b, "domain"), true) {
                Ok(out) => ok(out["mail"].clone()),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/generator") => {
            let settings = state.settings_snapshot();
            let mail = mail_cfg(&settings);
            ok(json!({
                "settings": generator_public(&settings),
                "workers": workers_public(),
                "platform": std::env::consts::OS,
                "mailReady": mail_ready(&mail),
                "usableDomains": mail_usable_domains(&mail),
                "autogen": runtime().lock().unwrap().autogen.snapshot(),
            }))
        }
        ("POST", "/admin/zai/generator/settings") => match body_json(body) {
            Ok(b) => match generator_update(state, &b) {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/generator/start") => match body_json(body) {
            Ok(b) => {
                // Per-start overrides persist into options, as launch
                // options do in the original.
                let mut overrides = json!({});
                for key in [
                    "ipSources",
                    "proxyTypes",
                    "countryFilter",
                    "pinnedProxy",
                    "vpnMode",
                    "vpnPick",
                    "captcha",
                    "browserDisplay",
                    "claimStart",
                ] {
                    if let Some(value) = b.get(key) {
                        overrides[key] = value.clone();
                    }
                }
                if overrides
                    .as_object()
                    .map(|m| !m.is_empty())
                    .unwrap_or(false)
                {
                    let _ = generator_update(state, &json!({ "options": overrides }));
                }
                match generator_start(state, &b).await {
                    Ok(out) => ok(out),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/generator/stop") => match body_json(body) {
            Ok(b) => ok(generator_stop(state, &b)),
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/generator/workers/remove") => match body_json(body) {
            Ok(b) => {
                let id = s(&b, "id");
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                let before = guard.workers.len();
                guard
                    .workers
                    .retain(|w| w.id != id || w.status == "running");
                let removed = before - guard.workers.len();
                drop(guard);
                ok(json!({ "ok": true, "removed": removed, "workers": workers_public() }))
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/generator/workers/clear") => match body_json(body) {
            Ok(b) => {
                let kind = s(&b, "kind");
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                let before = guard.workers.len();
                guard
                    .workers
                    .retain(|w| w.status == "running" || (!kind.is_empty() && w.kind != kind));
                let removed = before - guard.workers.len();
                drop(guard);
                ok(json!({ "ok": true, "removed": removed, "workers": workers_public() }))
            }
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/generator/logs") => {
            let id = query_param(query, "id").unwrap_or_default();
            let rt = runtime();
            let guard = rt.lock().unwrap();
            let logs = guard
                .workers
                .iter()
                .find(|w| w.id == id)
                .map(|w| w.logs.clone())
                .unwrap_or_default();
            ok(json!({ "id": id, "logs": logs }))
        }
        (
            "POST",
            "/admin/zai/generator/workers/password"
            | "/admin/zai/generator/workers/log"
            | "/admin/zai/generator/workers/open-log",
        ) => {
            let action = path.rsplit('/').next().unwrap_or_default();
            if action != "log" && !local_direct(state, headers, manager) {
                Err(err(
                    403,
                    "This action is available on the gateway computer only",
                ))
            } else {
                match body_json(body) {
                    Ok(b) => worker_details(state, &b, action),
                    Err(e) => Err(e),
                }
            }
        }
        ("POST", "/admin/zai/generator/import-results") => match body_json(body) {
            Ok(_) => match import_results(state).await {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/autogen") => ok(autogen_status(state)),
        ("POST", "/admin/zai/autogen/config") => match body_json(body) {
            Ok(b) => {
                let settings = state.settings_snapshot();
                match validate_autogen(&b, &autogen_saved_config(&settings)) {
                    Ok(config) => {
                        let mut gen = generator_cfg(&settings);
                        gen["autoGenerate"] = config.clone();
                        match set_zai_sub(state, "generator", gen) {
                            Ok(()) => ok(json!({
                                "ok": true, "savedConfig": config,
                                "status": runtime().lock().unwrap().autogen.snapshot(),
                            })),
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/autogen/start") => match body_json(body) {
            Ok(b) => match autogen_start(state, &b).await {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/autogen/pause") => {
            let _ = body_json(body);
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if guard.autogen.status == "running" {
                guard.autogen.status = "paused".into();
                autogen_event(&mut guard, "paused", "Auto Generate paused");
            }
            ok(guard.autogen.snapshot())
        }
        ("POST", "/admin/zai/autogen/resume") => {
            let _ = body_json(body);
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if guard.autogen.status == "paused" {
                guard.autogen.status = "running".into();
                autogen_event(&mut guard, "resumed", "Auto Generate resumed");
            }
            ok(guard.autogen.snapshot())
        }
        ("POST", "/admin/zai/autogen/stop") => {
            let _ = body_json(body);
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if matches!(
                guard.autogen.status.as_str(),
                "preparing" | "running" | "paused"
            ) {
                guard.autogen.status = "stopping".into();
                guard.autogen.reason = "Stopped by user".into();
                autogen_event(&mut guard, "stopping", "Auto Generate stopping");
            }
            ok(guard.autogen.snapshot())
        }
        ("POST", "/admin/zai/autogen/reset") => {
            let _ = body_json(body);
            let rt = runtime();
            let mut guard = rt.lock().unwrap();
            if !matches!(
                guard.autogen.status.as_str(),
                "preparing" | "running" | "paused" | "stopping"
            ) {
                guard.autogen = AutoGen::default();
            }
            ok(guard.autogen.snapshot())
        }
        ("GET", "/admin/zai/doctor") => {
            let state_clone = state.clone();
            match tokio::task::spawn_blocking(move || doctor_report(&state_clone)).await {
                Ok(report) => ok(report),
                Err(e) => Err(err(500, e.to_string())),
            }
        }
        ("GET", "/admin/zai/doctor/repair") => ok(doctor_repair_status()),
        ("POST", "/admin/zai/doctor/repair") => match body_json(body) {
            Ok(b) => {
                let action = {
                    let action = s(&b, "action");
                    if matches!(action.as_str(), "venv" | "deps" | "chromium" | "all") {
                        action
                    } else {
                        "all".to_string()
                    }
                };
                match doctor_repair_start(state, &action) {
                    Ok(out) => ok(out),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/client-sync") => ok(client_sync_status(&kilo_config_path(&json!({})))),
        ("POST", "/admin/zai/client-sync") => match body_json(body) {
            Ok(b) => {
                let custom = s(&b, "path").trim().to_string();
                if !custom.is_empty() && !state.can_manage_local(manager) {
                    Err(err(
                        403,
                        "Syncing a custom client config path requires desktop or local manager access",
                    ))
                } else {
                    let dry = b.get("dryRun").and_then(Value::as_bool) == Some(true);
                    match client_sync_run(&kilo_config_path(&b), dry) {
                        Ok(out) => ok(out),
                        Err(e) => Err(e),
                    }
                }
            }
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/proxies") => ok(proxies_status(state)),
        ("POST", "/admin/zai/proxies/verify") => match body_json(body) {
            Ok(b) => match proxies_verify_start(state, &b) {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/proxies/stop") => {
            let _ = body_json(body);
            {
                let rt = runtime();
                let mut guard = rt.lock().unwrap();
                guard.proxies_stop.store(true, Ordering::Relaxed);
                guard.proxies_verify["running"] = json!(false);
                guard.proxies_verify["finishedAt"] = json!(now_ms());
            }
            ok(proxies_status(state))
        }
        ("POST", "/admin/zai/proxies/clear") => match body_json(body) {
            Ok(mut b) => {
                if b.get("what").is_none() {
                    if let Some(which) = b.get("which").cloned() {
                        b["what"] = which;
                    }
                }
                match proxies_mutate(state, &b, "clear") {
                    Ok(out) => ok(out),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/proxies/mark") => match body_json(body) {
            Ok(b) => match proxies_mutate(state, &b, "mark") {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/captcha-cards") => {
            let kind = match query_param(query, "kind").as_deref() {
                Some(kind @ ("manual" | "autogen")) => Some(kind.to_string()),
                _ => None,
            };
            ok(list_captcha_cards(kind.as_deref()))
        }
        ("POST", "/admin/zai/captcha-cards/solve") => match body_json(body) {
            Ok(b) => match captcha_card_action(&b, "solve") {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/captcha-cards/refresh") => match body_json(body) {
            Ok(b) => match captcha_card_action(&b, "refresh") {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/captcha-cards/abandon") => match body_json(body) {
            Ok(b) => match captcha_card_action(&b, "abandon") {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/zai/captcha-cards/publish") => match read_json(body, 4 * 1024 * 1024) {
            Ok(b) => match publish_captcha_card(&b) {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("GET", "/admin/zai/captcha-cards/wait") => {
            let id = query_param(query, "id")
                .unwrap_or_default()
                .trim()
                .to_string();
            if id.is_empty() {
                Err(err(400, "id is required"))
            } else {
                let timeout_ms = query_param(query, "timeoutMs")
                    .and_then(|v| v.parse::<f64>().ok())
                    .unwrap_or(25_000.0);
                ok(wait_captcha_card(&id, timeout_ms).await)
            }
        }
        ("POST", "/admin/zai/captcha-cards/resolve") => match body_json(body) {
            Ok(b) => match captcha_card_action(&b, "resolve") {
                Ok(out) => ok(out),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        _ => return None,
    };
    Some(result)
}

fn worker_details(state: &AppState, body: &Value, action: &str) -> GResult {
    // Original getWorkerDetails (zai-generator.ts), incl. open-log:
    // Windows opens via Python os.startfile; every other platform
    // gets the original's 400 (the UI only shows the button on
    // win32 and offers Copy log elsewhere). The Windows branch is
    // cfg-gated and untestable on this Linux VM — live Windows test
    // mandatory; it never fakes {opened:true}.
    let id = s(body, "id");
    let started_at = body.get("startedAt").and_then(Value::as_i64);
    let worker = {
        let rt = runtime();
        let guard = rt.lock().unwrap();
        guard.workers.iter().find(|w| w.id == id).cloned()
    }
    .filter(|w| started_at == Some(w.started_at))
    .ok_or_else(|| err(404, "Worker is no longer available"))?;
    if matches!(worker.status.as_str(), "running" | "stopped") {
        return Err(err(409, "Wait for the worker to finish"));
    }
    if action == "password" {
        if worker.password.is_empty() {
            return Err(err(404, "No signup password was saved for this worker"));
        }
        return ok(json!({ "password": worker.password }));
    }
    let log_dir = state
        .config
        .state_dir
        .join("zai-generator")
        .join("logs")
        .join("workers");
    let path = PathBuf::from(&worker.log_path);
    let confined = path.parent() == Some(log_dir.as_path())
        && path
            .extension()
            .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("log"))
        && path.is_file();
    if !confined {
        return Err(err(404, "Worker log file is unavailable"));
    }
    match action {
        "open-log" => {
            #[cfg(not(windows))]
            {
                Err(err(
                    400,
                    "Opening the file directly requires Windows. Use Copy log instead.",
                ))
            }
            #[cfg(windows)]
            {
                let opened = {
                    let mut cmd = std::process::Command::new("cmd");
                    cmd.args(["/C", "start", "", &path.to_string_lossy()]);
                    crate::hide_console_std(&mut cmd);
                    cmd.status().is_ok_and(|status| status.success())
                };
                if opened {
                    ok(json!({ "opened": true }))
                } else {
                    Err(err(409, "Could not access the worker log file"))
                }
            }
        }
        "log" => {
            let text = std::fs::read_to_string(&path)
                .map_err(|_| err(409, "Could not access the worker log file"))?;
            let redacted = text
                .lines()
                .map(redact_worker_line)
                .collect::<Vec<_>>()
                .join("\n");
            ok(json!({ "log": redacted }))
        }
        _ => Err(err(404, "Unknown worker action")),
    }
}

#[cfg(test)]
mod native_generator_tests {
    use super::extract_verification;
    use serde_json::json;
    #[test]
    fn extracts_link_and_code_never_fabricates() {
        assert_eq!(
            extract_verification(&[json!({"body":"go https://chat.z.ai/verify_email?t=abc now"})]).as_deref(),
            Some("https://chat.z.ai/verify_email?t=abc")
        );
        assert_eq!(
            extract_verification(&[json!({"link":"https://example.com/verify"})]).as_deref(),
            Some("https://example.com/verify")
        );
        assert_eq!(
            extract_verification(&[json!({"body":"Your verification code is 483920"})]).as_deref(),
            Some("verification code 483920")
        );
        assert_eq!(extract_verification(&[json!({"body":"hello 123456"})]), None);
        assert_eq!(extract_verification(&[]), None);
    }
}
#[cfg(test)]
mod doctor_sidecar_tests {
    use super::doctor_sidecar;
    use std::path::PathBuf;

    fn fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "polygate-doctor-sidecar-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn finds_deb_layout_lib_polygate() {
        // deb/AppImage: exe usr/bin, resources usr/lib/Polygate.
        let root = fixture("deb");
        let exe_dir = root.join("usr/bin");
        let res = root.join("usr/lib/Polygate/psiphon");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&res).unwrap();
        let state = root.join("state");
        assert_eq!(doctor_sidecar("psiphon", &exe_dir, &state, &[]), Some(res));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn finds_mac_bundle_agent_in_resources() {
        // macOS .app: exe Contents/MacOS, resources
        // Contents/Resources/agent/2.7.0/opencode (+ manifest).
        let root = fixture("mac-agent");
        let exe_dir = root.join("Polygate.app/Contents/MacOS");
        let agent = root.join("Polygate.app/Contents/Resources/agent/2.7.0");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&agent).unwrap();
        std::fs::write(agent.join("opencode"), b"fake").unwrap();
        std::fs::write(agent.join("manifest.json"), b"{}").unwrap();
        let state = root.join("state");
        assert_eq!(
            doctor_sidecar("agent/2.7.0/opencode", &exe_dir, &state, &[]),
            Some(agent.join("opencode"))
        );
        // The Windows program name must not satisfy a unix check.
        assert_eq!(
            doctor_sidecar("agent/2.7.0/opencode.exe", &exe_dir, &state, &[]),
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn finds_env_resource_dir_and_prefers_beside_exe() {
        let root = fixture("env");
        let exe_dir = root.join("bin");
        let env_dir = root.join("resources");
        std::fs::create_dir_all(env_dir.join("aether")).unwrap();
        std::fs::create_dir_all(&exe_dir).unwrap();
        let state = root.join("state");
        assert_eq!(
            doctor_sidecar("aether", &exe_dir, &state, &[env_dir.clone()]),
            Some(env_dir.join("aether"))
        );
        std::fs::create_dir_all(exe_dir.join("aether")).unwrap();
        assert_eq!(
            doctor_sidecar("aether", &exe_dir, &state, &[env_dir]),
            Some(exe_dir.join("aether"))
        );
        assert_eq!(doctor_sidecar("nope", &exe_dir, &state, &[]), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
