//! Remaining DeepAI admin surfaces (original `backend/deepai-auth.ts`
//! and `backend/deepai-proxies.ts`, dispatched from the deepai block of
//! `backend/admin.ts`): OAuth desktop login, local credential
//! import/app-status, and Fix Routing clean-proxy management.
//! Account CRUD/probe/usage/settings live in `admin_providers.rs`;
//! this module is dispatched first so login status/cancel report the
//! real runtime state instead of the old idle stub. Unknown
//! `/admin/deepai/*` subroutes answer the original's 404
//! `Endpoint not found` (the deepai block catches the whole prefix),
//! never a 501.
//!
//! Honesty boundaries:
//! - OAuth exchange rides the deepai provider's resolved exit plan
//!   (`RouteClient::planned` — WARP/Psiphon fail closed, never a
//!   silent direct dial), like `deepaiFetch`/`routeForProvider`.
//! - The loopback callback listener is a real 127.0.0.1 HTTP server
//!   for the life of one login session (10 min TTL), exactly as the
//!   original; state is compared in constant time and the PKCE
//!   verifier / authorization code / API key never appear in any
//!   public shape (status carries the public account only).
//! - Fix Routing probes candidates through each candidate proxy
//!   itself (reqwest over the transport exit plan: HTTP proxy,
//!   SOCKS4/4a/5 bridge) instead of the original's raw tunnel+TLS
//!   socket; classification, job shape, stored-clean file and the
//!   managed `deepai-proxy-pool` route sync are the original's.
//!   Inference through that route picks one stored clean proxy per
//!   request (`engines::resolve_plan`); the original's 4-try WAF
//!   retry/report loop inside transport is not reproduced — health
//!   cooldowns here are driven by routing probes/retests.

use crate::engines::{fetch_proxy_list, Candidate};
use crate::gateway::{
    json_response, now_ms, read_json, route_for_provider, AppState, GResult, GatewayError,
};
use crate::providers::RouteClient;
use crate::providers_deepai as deepai;
use crate::settings::{random_hex, redact_error};
use axum::body::Bytes;
use axum::http::{HeaderMap, Method};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    deepai::s(v, field)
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
    deepai::provider_of(settings)
        .unwrap_or_else(|| json!({ "id": "deepai", "kind": "deepai", "baseUrl": "" }))
}
/// Exit-plan client for deepai upstream calls. Unsupported exits
/// (WARP/Psiphon data planes) fail closed as 501.
fn deepai_client(
    state: &AppState,
    settings: &Value,
    target: &str,
) -> Result<RouteClient, GatewayError> {
    let provider = provider_of(settings);
    let route = route_for_provider(state, settings, &provider)?;
    RouteClient::planned(&route, "deepai", target).map_err(|e| match e {
        crate::providers::UpstreamError::Unsupported(m) => err(501, m),
        crate::providers::UpstreamError::Gateway(status, ty, m) => err_typed(status, ty, m),
        crate::providers::UpstreamError::Transport(m) => err_typed(502, "upstream_error", m),
    })
}
fn state_payload(state: &AppState) -> Value {
    deepai::state_payload(&state.settings_snapshot(), now_ms())
}

// --- OAuth login (deepai-auth.ts) --------------------------------------------

const LOGIN_TTL_MS: i64 = 10 * 60_000;
const CREDENTIAL_FILE: &str = "deepai-account.bin";

fn base64_url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}
/// generatePkce(): 32 CSPRNG bytes, S256 challenge.
pub fn generate_pkce() -> (String, String) {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("CSPRNG failure");
    let verifier = base64_url(&raw);
    let challenge = base64_url(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}
fn safe_equal(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}
/// deepaiOAuthOrigin(): the alt origin still signs in on the main one.
pub fn oauth_origin(settings: &Value) -> String {
    let provider = provider_of(settings);
    let origin = deepai::origin(settings, Some(&provider));
    let lower = origin.to_ascii_lowercase();
    if lower == crate::settings::DEEPAI_BASE || lower == "https://api2.deepai.org" {
        crate::settings::DEEPAI_BASE.to_string()
    } else {
        origin
    }
}
pub fn build_sign_in_url(settings: &Value, state: &str, port: u16, challenge: &str) -> String {
    let mut url = format!("{}/deepai_code/desktop_auth/?", oauth_origin(settings));
    if !challenge.is_empty() {
        url.push_str(&format!(
            "code_challenge={challenge}&code_challenge_method=S256&"
        ));
    }
    url.push_str(&format!("port={port}&state={state}"));
    url
}

struct LoginInner {
    status: String, // pending|succeeded|failed|cancelled|expired
    account: Option<Value>,
    error: String,
    consumed: bool,
    exchanging: bool,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}
struct LoginSession {
    id: String,
    state: String,
    verifier: String,
    auth_url: String,
    redirect_uri: String,
    port: u16,
    callback_listening: bool,
    expires_at: i64,
    inner: Mutex<LoginInner>,
}
impl LoginSession {
    fn stop_server(&self) {
        if let Some(tx) = self.inner.lock().unwrap().shutdown.take() {
            let _ = tx.send(());
        }
    }
    fn check_expiry(&self) {
        let expired = {
            let mut inner = self.inner.lock().unwrap();
            if inner.status == "pending" && now_ms() > self.expires_at {
                inner.status = "expired".into();
                inner.error =
                    "DeepAI sign-in session expired (10 minutes). Start a new sign-in.".into();
                true
            } else {
                false
            }
        };
        if expired {
            self.stop_server();
        }
    }
    fn status_value(&self) -> Value {
        self.check_expiry();
        let inner = self.inner.lock().unwrap();
        let mut out = json!({
            "id": self.id,
            "running": inner.status == "pending",
            "status": inner.status,
            "authUrl": self.auth_url,
            "redirectUri": self.redirect_uri,
            "port": self.port,
            "callbackListening": self.callback_listening,
            "expiresAt": self.expires_at,
        });
        if let Some(account) = &inner.account {
            out["account"] = account.clone();
        }
        if !inner.error.is_empty() {
            out["error"] = json!(inner.error);
        }
        out
    }
}

static ACTIVE_LOGIN: OnceLock<Mutex<Option<Arc<LoginSession>>>> = OnceLock::new();
static LOGIN_GEN: AtomicU64 = AtomicU64::new(0);
fn active_login() -> Option<Arc<LoginSession>> {
    ACTIVE_LOGIN
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap()
        .clone()
}
pub fn login_status() -> Value {
    match active_login() {
        Some(session) => session.status_value(),
        None => json!({ "id": "", "running": false, "status": "idle" }),
    }
}
pub fn cancel_login() -> Value {
    if let Some(session) = active_login() {
        session.inner.lock().unwrap().status = "cancelled".into();
        session.stop_server();
    }
    login_status()
}

async fn start_login(state: &AppState) -> Value {
    let my_gen = LOGIN_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(old) = active_login() {
        old.inner.lock().unwrap().status = "cancelled".into();
        old.stop_server();
    }
    let settings = state.settings_snapshot();
    let (verifier, challenge) = generate_pkce();
    let login_state = random_hex(32);
    let created = now_ms();
    // Loopback callback listener, as the original: ephemeral port,
    // random fallback port + manual callback when bind fails.
    let (port, callback_listening, listener) =
        match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(listener) => {
                let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                (port, port != 0, Some(listener))
            }
            Err(_) => {
                let raw = u16::from_str_radix(&random_hex(2), 16).unwrap_or(0);
                (45000 + (raw % 10000), false, None)
            }
        };
    let session = Arc::new(LoginSession {
        id: random_hex(12),
        state: login_state.clone(),
        verifier,
        auth_url: build_sign_in_url(&settings, &login_state, port, &challenge),
        redirect_uri: format!("http://127.0.0.1:{port}/auth-callback"),
        port,
        callback_listening,
        expires_at: created + LOGIN_TTL_MS,
        inner: Mutex::new(LoginInner {
            status: "pending".into(),
            account: None,
            error: String::new(),
            consumed: false,
            exchanging: false,
            shutdown: None,
        }),
    });
    if let Some(listener) = listener {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        session.inner.lock().unwrap().shutdown = Some(tx);
        let session = session.clone();
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((socket, _)) => {
                                let session = session.clone();
                                let state = state.clone();
                                tokio::spawn(async move {
                                    handle_callback_conn(socket, session, state).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }
    if LOGIN_GEN.load(Ordering::SeqCst) != my_gen {
        session.stop_server();
        return login_status();
    }
    *ACTIVE_LOGIN
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some(session.clone());
    session.status_value()
}

async fn handle_callback_conn(
    mut socket: tokio::net::TcpStream,
    session: Arc<LoginSession>,
    state: AppState,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), socket.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16_384 {
                    break;
                }
            }
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let request_line = head.lines().next().unwrap_or_default().to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let respond = |status: u16, content_type: &str, body: &str| {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Bad Gateway",
        };
        format!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncache-control: no-store\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    if method != "GET" || path != "/auth-callback" {
        let _ = socket
            .write_all(respond(404, "text/plain; charset=utf-8", "Not found").as_bytes())
            .await;
        return;
    }
    let param = |name: &str| -> String {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| percent_decode(v))
            .unwrap_or_default()
    };
    let code = param("code");
    let cb_state = param("state");
    if code.is_empty()
        || code.len() > 4096
        || cb_state.is_empty()
        || !safe_equal(&cb_state, &session.state)
    {
        let _ = socket
            .write_all(
                respond(
                    400,
                    "text/plain; charset=utf-8",
                    "Invalid DeepAI sign-in callback.",
                )
                .as_bytes(),
            )
            .await;
        return;
    }
    session.check_expiry();
    let accepted = {
        let mut inner = session.inner.lock().unwrap();
        if inner.status == "pending" && !inner.consumed && !inner.exchanging {
            inner.exchanging = true;
            true
        } else {
            false
        }
    };
    if !accepted {
        let _ = socket
            .write_all(
                respond(
                    409,
                    "text/plain; charset=utf-8",
                    "This sign-in link was already used or cancelled.",
                )
                .as_bytes(),
            )
            .await;
        return;
    }
    let outcome = redeem_code(&state, &session, &code).await;
    let reply = match outcome {
        Ok(true) => respond(
            200,
            "text/html; charset=utf-8",
            "<!doctype html><html><body><h2>Signed in to DeepAI Code</h2><p>You can close this tab and return to Polygate.</p></body></html>",
        ),
        Ok(false) => respond(
            409,
            "text/plain; charset=utf-8",
            "DeepAI sign-in was cancelled.",
        ),
        Err(_) => respond(
            502,
            "text/plain; charset=utf-8",
            "DeepAI sign-in exchange failed. Return to Polygate and try again.",
        ),
    };
    let _ = socket.write_all(reply.as_bytes()).await;
    let _ = socket.shutdown().await;
    session.stop_server();
}

fn percent_decode(text: &str) -> String {
    crate::transport::percent_decode(&text.replace('+', " "))
}

fn exchange_backoff_base_ms() -> u64 {
    std::env::var("POLYGATE_DEEPAI_EXCHANGE_BACKOFF_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(500)
}

/// exchangeDeepaiCode(): v2 endpoint with PKCE verifier, falling back
/// to the v1 endpoint on 404; retryable statuses/transport errors
/// retry twice with backoff (recoverable flows only).
async fn exchange_code(
    state: &AppState,
    code: &str,
    verifier: &str,
) -> Result<(String, String, bool), GatewayError> {
    let clean = code.trim();
    if clean.is_empty() {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "Authorization code is required",
        ));
    }
    let settings = state.settings_snapshot();
    let provider = provider_of(&settings);
    let payload = if verifier.is_empty() {
        json!({ "code": clean })
    } else {
        json!({ "code": clean, "code_verifier": verifier })
    };
    let target = deepai::model_url(&settings, Some(&provider), "/desktop_auth/exchange/v2/");
    let client = deepai_client(state, &settings, &target)?;
    let mut recoverable = !verifier.is_empty();
    let mut attempt = 0u64;
    let (status, resp_body) = loop {
        let path = if recoverable {
            "/desktop_auth/exchange/v2/"
        } else {
            "/desktop_auth/exchange/"
        };
        let url = deepai::model_url(&settings, Some(&provider), path);
        let request = client
            .post(url)
            .header("content-type", "application/json")
            .body(payload.to_string());
        let outcome = tokio::time::timeout(Duration::from_secs(25), async {
            let resp = request.send().await.map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Ok::<(u16, String), String>((status, body))
        })
        .await;
        let (status, body) = match outcome {
            Ok(Ok(pair)) => pair,
            Ok(Err(message)) => {
                if recoverable && attempt < 2 {
                    let wait = (exchange_backoff_base_ms() * (attempt + 1)).min(2000);
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    attempt += 1;
                    continue;
                }
                return Err(err_typed(
                    502,
                    "upstream_error",
                    format!(
                        "DeepAI login exchange failed: {}",
                        redact_error(&settings, &message, 200)
                    ),
                ));
            }
            Err(_elapsed) => {
                if recoverable && attempt < 2 {
                    let wait = (exchange_backoff_base_ms() * (attempt + 1)).min(2000);
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    attempt += 1;
                    continue;
                }
                return Err(err_typed(
                    502,
                    "upstream_error",
                    "DeepAI login exchange failed: timed out after 25s",
                ));
            }
        };
        // deepaiFetch(): a redirect is the login page, i.e. auth failed.
        let (status, body) = if (300..400).contains(&status) {
            (
                401,
                json!({ "error": { "type": "auth_required", "code": "auth_required",
                    "message": format!("upstream redirected the request to the login page (API key invalid or expired, status={status})") } })
                .to_string(),
            )
        } else {
            (status, body)
        };
        if recoverable && attempt == 0 && status == 404 {
            recoverable = false;
            attempt += 1;
            continue;
        }
        if recoverable && attempt < 2 && matches!(status, 409 | 500 | 502 | 503 | 504) {
            let wait = (exchange_backoff_base_ms() * (attempt + 1)).min(2000);
            tokio::time::sleep(Duration::from_millis(wait)).await;
            attempt += 1;
            continue;
        }
        break (status, body);
    };
    if !(200..300).contains(&status) {
        let collapsed = resp_body.split_whitespace().collect::<Vec<_>>().join(" ");
        return Err(err_typed(
            if (400..500).contains(&status) {
                status
            } else {
                502
            },
            "oauth_exchange_failed",
            format!(
                "DeepAI login exchange failed (HTTP {status}): {}",
                redact_error(&settings, &collapsed, 200)
            ),
        ));
    }
    let parsed: Value = serde_json::from_str(&resp_body).map_err(|_| {
        err_typed(
            502,
            "oauth_exchange_failed",
            "Failed to parse DeepAI login exchange response",
        )
    })?;
    let api_key = parsed
        .get("api_key")
        .or_else(|| parsed.get("apiKey"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if api_key.is_empty() || api_key.chars().any(char::is_whitespace) {
        return Err(err_typed(
            502,
            "oauth_exchange_failed",
            "DeepAI login exchange response did not contain a valid API key",
        ));
    }
    let username = parsed
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    let is_pro = parsed
        .get("is_pro")
        .or_else(|| parsed.get("isPro"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((api_key, username, is_pro))
}

/// redeemCodeForSession(): exchange + enroll; the session carries
/// only the public account shape afterwards.
async fn redeem_code(
    state: &AppState,
    session: &Arc<LoginSession>,
    code: &str,
) -> Result<bool, GatewayError> {
    let outcome: Result<bool, GatewayError> = async {
        let (api_key, username, is_pro) = exchange_code(state, code, &session.verifier).await?;
        if session.inner.lock().unwrap().status == "cancelled" {
            return Ok(false);
        }
        let enrolled = state.update_settings(|settings| {
            deepai::enroll_account(
                settings,
                &api_key,
                if username.is_empty() {
                    None
                } else {
                    Some(username.as_str())
                },
                None,
                Some(is_pro),
                "oauth",
                now_ms(),
            )
            .map_err(|(status, message)| err(status, message))
        })?;
        let mut inner = session.inner.lock().unwrap();
        inner.account = enrolled.get("account").cloned();
        inner.status = "succeeded".into();
        inner.consumed = true;
        Ok(true)
    }
    .await;
    {
        let mut inner = session.inner.lock().unwrap();
        inner.exchanging = false;
        if let Err(e) = &outcome {
            if inner.status != "cancelled" {
                inner.status = "failed".into();
                inner.error = redact_error(&state.settings_snapshot(), &e.message, 300);
            }
        }
    }
    outcome
}

async fn submit_callback(state: &AppState, body: &Value) -> Result<Value, GatewayError> {
    let Some(session) = active_login() else {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "No active DeepAI sign-in session. Start sign-in first.",
        ));
    };
    session.check_expiry();
    {
        let inner = session.inner.lock().unwrap();
        if inner.status != "pending" {
            let message = if inner.error.is_empty() {
                format!("DeepAI sign-in session is already {}", inner.status)
            } else {
                inner.error.clone()
            };
            return Err(err_typed(409, "conflict", message));
        }
        if inner.consumed || inner.exchanging {
            return Err(err_typed(
                409,
                "conflict",
                "This sign-in link was already used or is currently completing",
            ));
        }
    }
    let mut code = body
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    let mut cb_state = body
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    let url_text = body
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if !url_text.is_empty() {
        let parsed = reqwest::Url::parse(&url_text).map_err(|_| {
            err_typed(
                400,
                "invalid_request_error",
                "Enter the full callback URL returned by the browser",
            )
        })?;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" if !v.is_empty() => code = v.into_owned(),
                "state" if !v.is_empty() => cb_state = v.into_owned(),
                _ => {}
            }
        }
    }
    if code.is_empty() || code.len() > 4096 {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "Callback is missing the authorization code",
        ));
    }
    if !cb_state.is_empty() && !safe_equal(&cb_state, &session.state) {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "Callback state mismatch — start a fresh sign-in session",
        ));
    }
    if cb_state.is_empty() && !url_text.is_empty() {
        return Err(err_typed(
            400,
            "invalid_request_error",
            "Callback URL is missing state parameter",
        ));
    }
    session.inner.lock().unwrap().exchanging = true;
    let outcome = redeem_code(state, &session, &code).await;
    session.stop_server();
    outcome?;
    Ok(session.status_value())
}

// --- local credential import (deepai-auth.ts) ---------------------------------

fn desktop_base_dirs(explicit: Option<&str>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(path) = explicit.map(str::trim).filter(|p| !p.is_empty()) {
        dirs.push(PathBuf::from(path));
    }
    for name in ["T3CODE_HOME", "DEEPAI_CODE_HOME"] {
        if let Ok(value) = std::env::var(name) {
            if !value.trim().is_empty() {
                dirs.push(PathBuf::from(value.trim()));
            }
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default();
    if !home.is_empty() {
        dirs.push(Path::new(&home).join(".deepai-code"));
    }
    let mut seen = HashSet::new();
    dirs.retain(|d| seen.insert(d.clone()));
    dirs
}
pub fn candidate_cred_paths(explicit: Option<&str>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if let Some(path) = explicit.map(str::trim).filter(|p| !p.is_empty()) {
        let path = PathBuf::from(path);
        if path.is_file() {
            out.push(path);
        }
    }
    for base in desktop_base_dirs(explicit) {
        out.push(base.join(CREDENTIAL_FILE));
        out.push(base.join("userdata").join("secrets").join(CREDENTIAL_FILE));
        out.push(base.join("secrets").join(CREDENTIAL_FILE));
        out.push(base.join("dev").join("secrets").join(CREDENTIAL_FILE));
    }
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert(p.clone()));
    out
}
fn parse_cred_file(path: &Path) -> Result<(String, String, bool), GatewayError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        err(
            400,
            format!(
                "Could not read DeepAI credentials at {}: {e}",
                path.display()
            ),
        )
    })?;
    let parsed: Value = serde_json::from_str(&raw).map_err(|_| {
        err(
            400,
            format!("Credentials file {} is not valid JSON", path.display()),
        )
    })?;
    let api_key = parsed
        .get("apiKey")
        .or_else(|| parsed.get("api_key"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if api_key.is_empty() || api_key.chars().any(char::is_whitespace) {
        return Err(err(
            400,
            format!(
                "Credentials file {} does not contain an API key",
                path.display()
            ),
        ));
    }
    let username = parsed
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    let is_pro = parsed
        .get("isPro")
        .or_else(|| parsed.get("is_pro"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((api_key, username, is_pro))
}
/// detectLocalDeepai(): presence + public fields only, never the key.
pub fn detect_local(explicit: Option<&str>) -> Value {
    let mut last_path: Option<PathBuf> = None;
    let mut last_error: Option<String> = None;
    for file in candidate_cred_paths(explicit) {
        if !file.is_file() {
            continue;
        }
        match parse_cred_file(&file) {
            Ok((_, username, is_pro)) => {
                let mut out = json!({
                    "found": true,
                    "path": file.to_string_lossy(),
                    "isPro": is_pro,
                });
                if !username.is_empty() {
                    out["username"] = json!(username);
                }
                return out;
            }
            Err(e) => {
                last_path = Some(file);
                last_error = Some(e.message);
            }
        }
    }
    match (last_path, last_error) {
        (Some(path), Some(error)) => json!({
            "found": false, "path": path.to_string_lossy(), "error": error,
        }),
        _ => json!({ "found": false }),
    }
}
fn import_local(state: &AppState, explicit: Option<&str>) -> Result<Value, GatewayError> {
    let mut last_err: Option<GatewayError> = None;
    for file in candidate_cred_paths(explicit) {
        if !file.is_file() {
            continue;
        }
        let attempt = (|| -> Result<Value, GatewayError> {
            let (api_key, username, is_pro) = parse_cred_file(&file)?;
            let enrolled = state.update_settings(|settings| {
                deepai::enroll_account(
                    settings,
                    &api_key,
                    if username.is_empty() {
                        None
                    } else {
                        Some(username.as_str())
                    },
                    None,
                    Some(is_pro),
                    "app",
                    now_ms(),
                )
                .map_err(|(status, message)| err(status, message))
            })?;
            Ok(merge(enrolled, json!({ "path": file.to_string_lossy() })))
        })();
        match attempt {
            Ok(value) => return Ok(value),
            Err(e) => last_err = Some(e),
        }
    }
    match last_err {
        Some(e) => Err(e),
        None => Err(err(
            404,
            format!(
                "No DeepAI Code desktop credentials ({CREDENTIAL_FILE}) found on this computer"
            ),
        )),
    }
}

// --- Fix Routing (deepai-proxies.ts) ------------------------------------------

pub const DEEPAI_CLEAN_ROUTE_ID: &str = "deepai-proxy-pool";
const MAX_SAVED_CLEAN: usize = 500;
const DEFAULT_TARGET_CLEAN: usize = 25;
const DEFAULT_MAX_CANDIDATES: usize = 10_000;
const DEFAULT_CONCURRENCY: usize = 300;
const DEFAULT_PROBE_TIMEOUT_MS: u64 = 3_500;
const DEFAULT_CHAT_VERIFY_LIMIT: usize = 10;
const DEFAULT_CHAT_TIMEOUT_MS: u64 = 25_000;
const DOWNLOAD_CONCURRENCY: usize = 6;
const COOLDOWN_STEPS_MS: [i64; 3] = [2 * 60_000, 5 * 60_000, 15 * 60_000];

/// DEEPAI_PROXY_SOURCES (proxy-sources.ts), verbatim.
pub const DEEPAI_PROXY_SOURCES: &[(&str, &str)] = &[
    ("http", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt"),
    ("https", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/https.txt"),
    ("socks5", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"),
    ("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    ("https", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt"),
    ("socks5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt"),
    ("https", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt"),
    ("socks5", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt"),
    ("http", "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/http_proxies.txt"),
    ("http", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt"),
    ("https", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt"),
    ("socks5", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt"),
];

#[derive(Debug, Clone, PartialEq)]
pub struct CleanProxy {
    pub url: String,
    pub proxy: String,
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub latency_ms: i64,
    pub checked_at: i64,
    pub source: Option<String>,
    pub chat_ok: Option<bool>,
    pub chat_latency_ms: Option<i64>,
    pub chat_model: Option<String>,
    pub chat_checked_at: Option<i64>,
    pub chat_error: Option<String>,
}
impl CleanProxy {
    fn candidate(&self) -> Candidate {
        Candidate {
            url: self.url.clone(),
            proxy: self.proxy.clone(),
            proto: self.proto.clone(),
            host: self.host.clone(),
            port: self.port,
        }
    }
    fn stored_json(&self) -> Value {
        let mut out = json!({
            "url": self.url, "proxy": self.proxy, "proto": self.proto,
            "host": self.host, "port": self.port,
            "latencyMs": self.latency_ms, "latency_ms": self.latency_ms,
            "checkedAt": self.checked_at,
        });
        if let Some(v) = &self.source {
            out["source"] = json!(v);
        }
        if let Some(v) = self.chat_ok {
            out["chatOk"] = json!(v);
        }
        if let Some(v) = self.chat_latency_ms {
            out["chatLatencyMs"] = json!(v);
        }
        if let Some(v) = &self.chat_model {
            out["chatModel"] = json!(v);
        }
        if let Some(v) = self.chat_checked_at {
            out["chatCheckedAt"] = json!(v);
        }
        if let Some(v) = &self.chat_error {
            out["chatError"] = json!(v);
        }
        out
    }
    fn public_json(&self) -> Value {
        let mut out = json!({
            "url": self.url, "proto": self.proto,
            "latencyMs": self.latency_ms, "checkedAt": self.checked_at,
        });
        if let Some(v) = self.chat_ok {
            out["chatOk"] = json!(v);
        }
        if let Some(v) = self.chat_latency_ms {
            out["chatLatencyMs"] = json!(v);
        }
        if let Some(v) = &self.chat_model {
            out["chatModel"] = json!(v);
        }
        if let Some(v) = self.chat_checked_at {
            out["chatCheckedAt"] = json!(v);
        }
        if let Some(v) = &self.chat_error {
            out["chatError"] = json!(v);
        }
        out
    }
}

fn sort_clean(list: &mut Vec<CleanProxy>) {
    list.sort_by(|a, b| {
        let rank = |p: &CleanProxy| {
            (
                if p.chat_ok == Some(true) { 0 } else { 1 },
                if p.chat_ok == Some(true) {
                    p.chat_latency_ms.filter(|v| *v > 0).unwrap_or(p.latency_ms)
                } else {
                    p.latency_ms
                },
            )
        };
        rank(a).cmp(&rank(b))
    });
    list.truncate(MAX_SAVED_CLEAN);
}
fn normalize_stored(raw: &Value) -> Option<CleanProxy> {
    let url = s(raw, "url");
    let proxy = s(raw, "proxy");
    let proto = s(raw, "proto");
    let host = s(raw, "host");
    let port = raw.get("port").and_then(Value::as_u64).unwrap_or(0);
    if url.is_empty()
        || proxy.is_empty()
        || !matches!(proto.as_str(), "http" | "socks4" | "socks4a" | "socks5")
        || host.is_empty()
        || port == 0
        || port > 65535
    {
        return None;
    }
    let latency = raw
        .get("latencyMs")
        .or_else(|| raw.get("latency_ms"))
        .and_then(Value::as_f64)?;
    if !latency.is_finite() || latency < 0.0 {
        return None;
    }
    let positive = |field: &str| raw.get(field).and_then(Value::as_i64).filter(|v| *v > 0);
    Some(CleanProxy {
        url,
        proxy,
        proto,
        host,
        port: port as u16,
        latency_ms: (latency.round() as i64).max(1),
        checked_at: raw
            .get("checkedAt")
            .and_then(Value::as_i64)
            .filter(|v| *v != 0)
            .unwrap_or_else(now_ms),
        source: raw
            .get("source")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        chat_ok: raw.get("chatOk").and_then(Value::as_bool),
        chat_latency_ms: positive("chatLatencyMs"),
        chat_model: raw
            .get("chatModel")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        chat_checked_at: positive("chatCheckedAt"),
        chat_error: raw
            .get("chatError")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .map(str::to_string),
    })
}
fn clean_file(state_dir: &Path) -> PathBuf {
    state_dir.join("proxies").join("deepai_clean_proxies.json")
}
fn load_clean(state_dir: &Path) -> Vec<CleanProxy> {
    let Ok(text) = std::fs::read_to_string(clean_file(state_dir)) else {
        return Vec::new();
    };
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(&text) else {
        return Vec::new();
    };
    let mut out: Vec<CleanProxy> = list.iter().filter_map(normalize_stored).collect();
    sort_clean(&mut out);
    out
}
fn save_clean(state_dir: &Path, stored: &[CleanProxy]) {
    // A file-write failure must not crash routing scans (original).
    let file = clean_file(state_dir);
    if let Some(dir) = file.parent() {
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
    }
    let list: Vec<Value> = stored.iter().map(CleanProxy::stored_json).collect();
    let text = serde_json::to_string_pretty(&list).unwrap_or_default();
    let tmp = file.with_extension(format!("json.tmp-{}", random_hex(4)));
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, &file);
    }
}

#[derive(Clone)]
struct RoutingJob {
    running: bool,
    phase: String,
    sources_total: usize,
    sources_done: usize,
    candidates_total: usize,
    tested: usize,
    clean: usize,
    chat_verified: usize,
    non_proxy_errors: usize,
    dirty: usize,
    message: String,
    error: Option<String>,
    started_at: i64,
    finished_at: i64,
}
impl Default for RoutingJob {
    fn default() -> Self {
        RoutingJob {
            running: false,
            phase: "idle".into(),
            sources_total: DEEPAI_PROXY_SOURCES.len(),
            sources_done: 0,
            candidates_total: 0,
            tested: 0,
            clean: 0,
            chat_verified: 0,
            non_proxy_errors: 0,
            dirty: 0,
            message: String::new(),
            error: None,
            started_at: 0,
            finished_at: 0,
        }
    }
}

#[derive(Default)]
struct RoutingState {
    loaded_dir: Option<PathBuf>,
    stored: Vec<CleanProxy>,
    health: HashMap<String, (usize, i64)>, // url -> (fails, cooldown_until)
    job: RoutingJob,
    run: Option<Arc<AtomicBool>>, // stopped flag of the active run
    gen: u64,
}
static ROUTING: OnceLock<Mutex<RoutingState>> = OnceLock::new();
fn routing() -> &'static Mutex<RoutingState> {
    ROUTING.get_or_init(|| Mutex::new(RoutingState::default()))
}
/// Load stored clean proxies for `state_dir` (once per directory,
/// like the original's module-level load; a running job pins its
/// directory until it settles).
fn ensure_loaded(state_dir: &Path) {
    let mut guard = routing().lock().unwrap();
    if guard.loaded_dir.as_deref() == Some(state_dir) {
        return;
    }
    if guard.run.is_some() {
        return;
    }
    guard.stored = load_clean(state_dir);
    guard.health.clear();
    guard.job = RoutingJob::default();
    guard.loaded_dir = Some(state_dir.to_path_buf());
    guard.gen += 1;
}
pub fn stored_clean(state_dir: &Path) -> Vec<CleanProxy> {
    ensure_loaded(state_dir);
    routing().lock().unwrap().stored.clone()
}
/// pickDeepaiCleanProxy(): first not-cooling entry, else the one
/// whose cooldown ends soonest.
pub fn pick_clean_proxy(state_dir: Option<&Path>, skip: &HashSet<String>) -> Option<CleanProxy> {
    if let Some(dir) = state_dir {
        ensure_loaded(dir);
    }
    let guard = routing().lock().unwrap();
    let now = now_ms();
    let candidates: Vec<&CleanProxy> = guard
        .stored
        .iter()
        .filter(|p| !skip.contains(&p.url))
        .collect();
    if let Some(fresh) = candidates.iter().find(|p| {
        guard
            .health
            .get(&p.url)
            .map(|(_, until)| *until <= now)
            .unwrap_or(true)
    }) {
        return Some((*fresh).clone());
    }
    candidates
        .into_iter()
        .min_by_key(|p| {
            guard
                .health
                .get(&p.url)
                .map(|(_, until)| *until)
                .unwrap_or(0)
        })
        .cloned()
}
/// reportDeepaiCleanProxy(): clean clears health (+latency),
/// non-proxy error resets fails, dirty cools down 2m/5m/15m.
pub fn report_clean_proxy(url: &str, outcome: &str, latency_ms: Option<i64>) {
    let mut guard = routing().lock().unwrap();
    match outcome {
        "non_proxy_error" => {
            if guard.health.contains_key(url) {
                guard.health.insert(url.to_string(), (0, 0));
            }
        }
        "clean" => {
            guard.health.remove(url);
            if let Some(latency) = latency_ms.filter(|v| *v > 0) {
                if let Some(entry) = guard.stored.iter_mut().find(|p| p.url == url) {
                    entry.latency_ms = latency.max(1);
                    entry.checked_at = now_ms();
                }
            }
        }
        _ => {
            let fails = guard.health.get(url).map(|(f, _)| *f).unwrap_or(0) + 1;
            let wait = COOLDOWN_STEPS_MS[(fails - 1).min(COOLDOWN_STEPS_MS.len() - 1)];
            guard
                .health
                .insert(url.to_string(), (fails, now_ms() + wait));
        }
    }
}
pub fn clean_summary(state_dir: &Path) -> Value {
    ensure_loaded(state_dir);
    let guard = routing().lock().unwrap();
    let now = now_ms();
    let healthy = guard
        .stored
        .iter()
        .filter(|p| {
            guard
                .health
                .get(&p.url)
                .map(|(_, until)| *until <= now)
                .unwrap_or(true)
        })
        .count();
    let mut out = json!({ "count": guard.stored.len(), "healthy": healthy });
    if let Some(first) = guard.stored.first() {
        out["fastestMs"] = json!(first.latency_ms);
    }
    out
}

fn route_attached(settings: &Value) -> bool {
    let provider = provider_of(settings);
    let ids = provider
        .pointer("/routes/ids")
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|v| v.as_str() == Some(DEEPAI_CLEAN_ROUTE_ID)))
        .unwrap_or(false);
    let paused = provider
        .pointer("/routes/paused")
        .and_then(Value::as_array)
        .map(|a| a.iter().any(|v| v.as_str() == Some(DEEPAI_CLEAN_ROUTE_ID)))
        .unwrap_or(false);
    ids && !paused
}
/// syncDeepaiCleanRoute(): upsert the managed route from the stored
/// list and optionally attach it first in the provider's routes.
fn sync_clean_route(settings: &mut Value, stored: &[CleanProxy], attach: bool) -> bool {
    let count = stored.len();
    let pool_urls: Vec<Value> = stored.iter().map(|p| json!(p.url)).collect();
    let status = if count > 0 {
        format!(
            "{count} clean DeepAI {}",
            if count == 1 { "proxy" } else { "proxies" }
        )
    } else {
        "No clean DeepAI proxy yet".to_string()
    };
    if !settings.is_object() {
        *settings = json!({});
    }
    let root = settings.as_object_mut().unwrap();
    let routes = root
        .entry("routes".to_string())
        .or_insert_with(|| json!([]));
    if !routes.is_array() {
        *routes = json!([]);
    }
    let routes = routes.as_array_mut().unwrap();
    let existing = routes
        .iter_mut()
        .find(|r| s(r, "id") == DEEPAI_CLEAN_ROUTE_ID);
    match existing {
        None => {
            if count == 0 && !attach {
                return route_attached(settings);
            }
            let mut route = json!({
                "id": DEEPAI_CLEAN_ROUTE_ID, "name": "DeepAI Clean Proxies",
                "kind": "proxy", "url": "", "enabled": count > 0,
                "managed": true, "only": "deepai", "models": [],
                "poolUrls": pool_urls, "poolCount": count, "status": status,
            });
            if let Some(first) = stored.first() {
                route["latency"] = json!(first.latency_ms);
            }
            routes.push(route);
        }
        Some(route) => {
            route["name"] = json!("DeepAI Clean Proxies");
            route["kind"] = json!("proxy");
            route["managed"] = json!(true);
            route["only"] = json!("deepai");
            route["poolUrls"] = Value::Array(pool_urls);
            route["poolCount"] = json!(count);
            route["enabled"] = json!(count > 0);
            route["status"] = json!(status);
            if let Some(first) = stored.first() {
                route["latency"] = json!(first.latency_ms);
            } else if let Some(map) = route.as_object_mut() {
                map.remove("latency");
            }
            if count > 0 {
                route["cooldownUntil"] = json!(0);
            }
        }
    }
    if attach && count > 0 {
        if let Some(provider) = settings
            .get_mut("providers")
            .and_then(Value::as_array_mut)
            .and_then(|list| {
                list.iter_mut()
                    .find(|p| s(p, "id") == "deepai" || s(p, "kind") == "deepai")
            })
        {
            let mut ids: Vec<Value> = vec![json!(DEEPAI_CLEAN_ROUTE_ID)];
            if let Some(existing) = provider.pointer("/routes/ids").and_then(Value::as_array) {
                for id in existing {
                    if id.as_str() != Some(DEEPAI_CLEAN_ROUTE_ID) {
                        ids.push(id.clone());
                    }
                }
            }
            let paused: Vec<Value> = provider
                .pointer("/routes/paused")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|v| v.as_str() != Some(DEEPAI_CLEAN_ROUTE_ID))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let mut routes_obj = provider
                .get("routes")
                .cloned()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            routes_obj["ids"] = Value::Array(ids);
            if paused.is_empty() {
                if let Some(map) = routes_obj.as_object_mut() {
                    map.remove("paused");
                }
            } else {
                routes_obj["paused"] = Value::Array(paused);
            }
            provider["routes"] = routes_obj;
        }
    }
    route_attached(settings)
}
fn clear_clean_route(settings: &mut Value) {
    if let Some(route) = settings
        .get_mut("routes")
        .and_then(Value::as_array_mut)
        .and_then(|routes| {
            routes
                .iter_mut()
                .find(|r| s(r, "id") == DEEPAI_CLEAN_ROUTE_ID)
        })
    {
        route["enabled"] = json!(false);
        route["poolUrls"] = json!([]);
        route["poolCount"] = json!(0);
        route["status"] = json!("No clean DeepAI proxy yet");
        if let Some(map) = route.as_object_mut() {
            map.remove("latency");
        }
    }
    if let Some(provider) = settings
        .get_mut("providers")
        .and_then(Value::as_array_mut)
        .and_then(|list| {
            list.iter_mut()
                .find(|p| s(p, "id") == "deepai" || s(p, "kind") == "deepai")
        })
    {
        let ids: Vec<Value> = provider
            .pointer("/routes/ids")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|v| v.as_str() != Some(DEEPAI_CLEAN_ROUTE_ID))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if ids.is_empty() {
            if let Some(map) = provider.as_object_mut() {
                map.remove("routes");
            }
        } else {
            let paused: Vec<Value> = provider
                .pointer("/routes/paused")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|v| v.as_str() != Some(DEEPAI_CLEAN_ROUTE_ID))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let mut routes_obj = provider
                .get("routes")
                .cloned()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            routes_obj["ids"] = Value::Array(ids);
            if paused.is_empty() {
                if let Some(map) = routes_obj.as_object_mut() {
                    map.remove("paused");
                }
            } else {
                routes_obj["paused"] = Value::Array(paused);
            }
            provider["routes"] = routes_obj;
        }
    }
}

fn routing_status(state: &AppState) -> Value {
    ensure_loaded(&state.config.state_dir);
    let settings = state.settings_snapshot();
    let guard = routing().lock().unwrap();
    let job = &guard.job;
    let chat_verified = if job.running {
        job.chat_verified
    } else {
        guard
            .stored
            .iter()
            .filter(|p| p.chat_ok == Some(true))
            .count()
    };
    let mut out = json!({
        "running": job.running, "phase": job.phase,
        "sourcesTotal": job.sources_total, "sourcesDone": job.sources_done,
        "candidatesTotal": job.candidates_total, "tested": job.tested,
        "clean": job.clean, "chatVerified": chat_verified,
        "nonProxyErrors": job.non_proxy_errors, "dirty": job.dirty,
        "message": job.message, "startedAt": job.started_at,
        "finishedAt": job.finished_at,
        "routeAttached": route_attached(&settings),
        "cleanCount": guard.stored.len(),
        "proxies": guard.stored.iter().take(50)
            .map(CleanProxy::public_json).collect::<Vec<_>>(),
    });
    if let Some(error) = &job.error {
        out["error"] = json!(error);
    }
    out
}

pub fn looks_like_html(body: &str, content_type: &str) -> bool {
    if content_type.to_ascii_lowercase().contains("text/html") {
        return true;
    }
    let head: String = body
        .trim_start()
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.contains("<title>403 forbidden</title>")
        || head.contains("cf-error-details")
}
/// classifyDeepaiCleanRouteResponse().
pub fn classify_clean_response(
    status: u16,
    body: &str,
    content_type: &str,
) -> (&'static str, Option<String>) {
    if matches!(status, 400 | 404 | 429) && !looks_like_html(body, content_type) {
        return ("non_proxy_error", Some(format!("HTTP {status}")));
    }
    if !(200..300).contains(&status) {
        return (
            "dirty",
            Some(if looks_like_html(body, content_type) {
                format!("WAF/HTML HTTP {status}")
            } else {
                format!("HTTP {status}")
            }),
        );
    }
    if body.trim().is_empty() || looks_like_html(body, content_type) {
        return ("dirty", Some("empty_or_html".into()));
    }
    let Ok(parsed) = serde_json::from_str::<Value>(body) else {
        return ("dirty", Some("invalid_json".into()));
    };
    if !parsed.is_object() {
        return ("dirty", Some("invalid_json".into()));
    }
    let code = parsed
        .pointer("/error/code")
        .or_else(|| parsed.get("code"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if code == "check_in_refused" {
        return ("dirty", Some("check_in_refused".into()));
    }
    if parsed.get("ok").and_then(Value::as_bool) == Some(true)
        || parsed.get("enabled").is_some()
        || parsed
            .get("check_in")
            .map(Value::is_object)
            .unwrap_or(false)
    {
        return ("clean", None);
    }
    ("dirty", Some("unexpected_payload".into()))
}

fn scan_accounts(settings: &Value) -> Vec<Value> {
    let enabled: Vec<Value> = deepai::accounts(settings)
        .into_iter()
        .filter(|a| {
            a.get("enabled").and_then(Value::as_bool) == Some(true)
                && !s(a, "apiKey").trim().is_empty()
        })
        .collect();
    let mut out: Vec<Value> = Vec::new();
    for want in ["ok", "other", "blocked"] {
        for account in &enabled {
            let status = s(account, "status");
            let bucket = if status == "ok" {
                "ok"
            } else if status == "blocked" {
                "blocked"
            } else {
                "other"
            };
            if bucket == want {
                out.push(account.clone());
            }
        }
    }
    out
}

fn proxy_client(proxy_url: &str) -> Result<reqwest::Client, String> {
    let plan = crate::transport::proxy_plan(proxy_url).map_err(|e| e.to_string())?;
    crate::transport::client_for_plan(&plan).map_err(|e| e.to_string())
}
fn deepai_headers(
    settings: &Value,
    account: &Value,
    include_check_in: bool,
) -> Vec<(String, String)> {
    deepai::headers(settings, account, None, "", "", include_check_in)
        .into_iter()
        .filter(|(k, _)| k != "content-type" && k != "accept")
        .chain([("accept".to_string(), "application/json".to_string())])
        .collect()
}

/// probeDeepaiProxy(): GET the check-in endpoint through the
/// candidate proxy and classify the answer.
async fn probe_proxy(
    candidate: &Candidate,
    settings: &Value,
    account: &Value,
    target_url: &str,
    timeout: Duration,
) -> (&'static str, i64, Option<u16>, Option<String>) {
    let started = std::time::Instant::now();
    let latency = |started: std::time::Instant| (started.elapsed().as_millis() as i64).max(1);
    let client = match proxy_client(&candidate.proxy) {
        Ok(client) => client,
        Err(message) => {
            return (
                "dirty",
                latency(started),
                None,
                Some(redact_error(settings, &message, 120)),
            )
        }
    };
    let mut request = client.get(target_url);
    for (k, v) in deepai_headers(settings, account, true) {
        request = request.header(k, v);
    }
    let outcome = tokio::time::timeout(timeout, async {
        let resp = request.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = resp.text().await.unwrap_or_default();
        Ok::<(u16, String, String), String>((status, content_type, body))
    })
    .await;
    match outcome {
        Err(_elapsed) => ("dirty", latency(started), None, Some("timeout".into())),
        Ok(Err(message)) => (
            "dirty",
            latency(started),
            None,
            Some(redact_error(settings, &message, 120)),
        ),
        Ok(Ok((status, content_type, body))) => {
            if body.is_empty() && status == 0 {
                return (
                    "dirty",
                    latency(started),
                    None,
                    Some("empty_response".into()),
                );
            }
            let (outcome, reason) = classify_clean_response(status, &body, &content_type);
            (outcome, latency(started), Some(status), reason)
        }
    }
}

#[derive(Clone)]
struct ChatProbe {
    ok: bool,
    status: u16,
    latency_ms: i64,
    model: String,
    proxy: String,
    reply: Option<String>,
    error: Option<String>,
    is_proxy_failure: bool,
}
impl ChatProbe {
    fn to_json(&self) -> Value {
        let mut out = json!({
            "ok": self.ok, "status": self.status,
            "latencyMs": self.latency_ms, "model": self.model,
            "proxy": self.proxy,
        });
        if let Some(reply) = &self.reply {
            out["reply"] = json!(reply);
        }
        if let Some(error) = &self.error {
            out["error"] = json!(error);
        }
        if self.is_proxy_failure {
            out["isProxyFailure"] = json!(true);
        }
        out
    }
}
/// probeDeepaiProxyChat(): one real chat completion through the proxy.
async fn probe_proxy_chat(
    proxy_url: &str,
    settings: &Value,
    account: &Value,
    model: &str,
    origin: &str,
    timeout: Duration,
) -> ChatProbe {
    let model = {
        let trimmed = model.trim();
        if trimmed.is_empty() {
            "glm-5.3-flash"
        } else {
            trimmed
        }
    }
    .to_string();
    let started = std::time::Instant::now();
    let latency = |started: std::time::Instant| (started.elapsed().as_millis() as i64).max(1);
    let fail = |status: u16, error: String, is_proxy_failure: bool| ChatProbe {
        ok: false,
        status,
        latency_ms: latency(started),
        model: model.clone(),
        proxy: proxy_url.to_string(),
        reply: None,
        error: Some(error),
        is_proxy_failure,
    };
    let client = match proxy_client(proxy_url) {
        Ok(client) => client,
        Err(message) => return fail(0, redact_error(settings, &message, 160), true),
    };
    let mut request = client
        .post(format!(
            "{}/deepai_code/chat/completions",
            origin.trim_end_matches('/')
        ))
        .header("content-type", "application/json")
        .body(
            json!({
                "model": model,
                "messages": [
                    { "role": "system", "content": "Be brief." },
                    { "role": "user", "content": "Reply with OK." },
                ],
                "max_tokens": 24, "stream": false,
            })
            .to_string(),
        );
    for (k, v) in deepai_headers(settings, account, false) {
        if k != "content-type" {
            request = request.header(k, v);
        }
    }
    let outcome = tokio::time::timeout(timeout.max(Duration::from_millis(500)), async {
        let resp = request.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = resp.text().await.unwrap_or_default();
        Ok::<(u16, String, String), String>((status, content_type, body))
    })
    .await;
    let (status, content_type, body) = match outcome {
        Err(_elapsed) => return fail(0, "timeout".into(), true),
        Ok(Err(message)) => return fail(0, redact_error(settings, &message, 160), true),
        Ok(Ok(pair)) => pair,
    };
    if (300..400).contains(&status) {
        return fail(status, format!("Redirected (HTTP {status})"), false);
    }
    if looks_like_html(&body, &content_type) {
        return fail(status, format!("WAF / HTML response (HTTP {status})"), true);
    }
    let parsed: Option<Value> = serde_json::from_str(&body).ok();
    if (200..300).contains(&status) {
        if let Some(choices) = parsed
            .as_ref()
            .and_then(|p| p.get("choices"))
            .and_then(Value::as_array)
            .filter(|c| !c.is_empty())
        {
            let message = choices[0].get("message").cloned().unwrap_or(json!({}));
            let reply = s(&message, "content");
            let reply = if reply.trim().is_empty() {
                s(&message, "reasoning_content")
            } else {
                reply
            };
            return ChatProbe {
                ok: true,
                status,
                latency_ms: latency(started),
                model,
                proxy: proxy_url.to_string(),
                reply: {
                    let trimmed = reply.trim().to_string();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    }
                },
                error: None,
                is_proxy_failure: false,
            };
        }
    }
    let message = parsed
        .as_ref()
        .and_then(|p| {
            p.pointer("/error/message")
                .or_else(|| p.get("detail"))
                .or_else(|| p.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| {
            let collapsed = body.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.is_empty() {
                format!("HTTP {status}")
            } else {
                collapsed.chars().take(180).collect()
            }
        });
    let proxy_fail = status >= 502
        && parsed
            .as_ref()
            .and_then(|p| p.pointer("/error/message"))
            .is_none();
    fail(status, message, proxy_fail)
}

struct FixOptions {
    candidates: Option<Vec<Candidate>>,
    merge_final: bool,
    chat_model: Option<String>,
    target_clean: usize,
    concurrency: usize,
    timeout: Duration,
    skip_chat_test: bool,
    target_url: Option<String>,
}
impl Default for FixOptions {
    fn default() -> Self {
        FixOptions {
            candidates: None,
            merge_final: false,
            chat_model: None,
            target_clean: DEFAULT_TARGET_CLEAN,
            concurrency: DEFAULT_CONCURRENCY,
            timeout: Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
            skip_chat_test: false,
            target_url: None,
        }
    }
}

fn job_update(gen: u64, token: &Arc<AtomicBool>, f: impl FnOnce(&mut RoutingJob)) -> bool {
    let mut guard = routing().lock().unwrap();
    let current = guard.gen == gen
        && guard
            .run
            .as_ref()
            .map(|run| Arc::ptr_eq(run, token))
            .unwrap_or(false);
    if current {
        f(&mut guard.job);
    }
    current
}
fn is_current(gen: u64, token: &Arc<AtomicBool>) -> bool {
    let guard = routing().lock().unwrap();
    guard.gen == gen
        && guard
            .run
            .as_ref()
            .map(|run| Arc::ptr_eq(run, token))
            .unwrap_or(false)
}
fn shuffle<T>(list: &mut [T]) {
    for i in (1..list.len()).rev() {
        let raw = u32::from_str_radix(&random_hex(4), 16).unwrap_or(0) as usize;
        list.swap(i, raw % (i + 1));
    }
}
fn pool_candidates() -> Vec<Candidate> {
    crate::engines::engines()
        .lock()
        .unwrap()
        .pool
        .entries()
        .into_iter()
        .map(|e| Candidate {
            url: e.url,
            proxy: e.proxy,
            proto: e.proto,
            host: e.host,
            port: e.port,
        })
        .collect()
}
/// Merge `found` into stored, persist the file, sync the route.
fn persist_found(state: &AppState, found: &[CleanProxy], attach: bool) {
    if found.is_empty() {
        return;
    }
    let stored = {
        let mut guard = routing().lock().unwrap();
        let mut merged: HashMap<String, CleanProxy> = guard
            .stored
            .iter()
            .map(|p| (p.url.clone(), p.clone()))
            .collect();
        for entry in found {
            merged.insert(entry.url.clone(), entry.clone());
        }
        guard.stored = merged.into_values().collect();
        sort_clean(&mut guard.stored);
        guard.stored.clone()
    };
    save_clean(&state.config.state_dir, &stored);
    let _ = state.update_settings(|settings| {
        sync_clean_route(settings, &stored, attach);
        Ok(())
    });
}

async fn run_fix(state: AppState, token: Arc<AtomicBool>, gen: u64, opts: FixOptions) {
    let stopped = || token.load(Ordering::SeqCst);
    let finish_error = |state: &AppState, gen: u64, token: &Arc<AtomicBool>, message: String| {
        job_update(gen, token, |job| {
            job.running = false;
            job.phase = "error".into();
            job.finished_at = now_ms();
            job.error = Some(message.clone());
            job.message = message;
        });
        let _ = state;
    };
    let settings = state.settings_snapshot();
    let accounts = scan_accounts(&settings);
    let Some(account) = accounts.first().cloned() else {
        finish_error(
            &state,
            gen,
            &token,
            "Add or enable at least one DeepAI account before running Fix Routing.".into(),
        );
        clear_run(&token);
        return;
    };
    let provider = provider_of(&settings);
    let origin = deepai::origin(&settings, Some(&provider));
    let target_url = opts
        .target_url
        .clone()
        .unwrap_or_else(|| format!("{origin}/deepai_code/theos"));

    // Candidate acquisition: explicit/pool list, or download the
    // curated sources (prior clean + pool first, rest shuffled).
    let candidates: Vec<Candidate> = match &opts.candidates {
        Some(list) => list.iter().take(DEFAULT_MAX_CANDIDATES).cloned().collect(),
        None => {
            let downloaded: Arc<Mutex<HashMap<String, Candidate>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let queue: Arc<Mutex<VecDeque<(&str, &str)>>> =
                Arc::new(Mutex::new(DEEPAI_PROXY_SOURCES.iter().copied().collect()));
            let mut workers = Vec::new();
            for _ in 0..DOWNLOAD_CONCURRENCY.min(DEEPAI_PROXY_SOURCES.len()) {
                let queue = queue.clone();
                let downloaded = downloaded.clone();
                let token = token.clone();
                let state = state.clone();
                workers.push(tokio::spawn(async move {
                    loop {
                        if token.load(Ordering::SeqCst) || !is_current(gen, &token) {
                            return;
                        }
                        let next = queue.lock().unwrap().pop_front();
                        let Some((hint, url)) = next else { return };
                        let (found, _) = fetch_proxy_list(url, hint).await;
                        {
                            let mut map = downloaded.lock().unwrap();
                            for candidate in found {
                                map.entry(candidate.url.clone()).or_insert(candidate);
                            }
                        }
                        let unique = downloaded.lock().unwrap().len();
                        job_update(gen, &token, |job| {
                            job.sources_done += 1;
                            job.message = format!(
                                "Downloaded {} of {} sources ({unique} unique proxies)…",
                                job.sources_done, job.sources_total
                            );
                        });
                        let _ = &state;
                    }
                }));
            }
            for worker in workers {
                let _ = worker.await;
            }
            if !is_current(gen, &token) {
                clear_run(&token);
                return;
            }
            let mut downloaded = downloaded.lock().unwrap().clone();
            let mut prior: Vec<Candidate> = Vec::new();
            let mut seen_prior = HashSet::new();
            for entry in stored_clean(&state.config.state_dir)
                .iter()
                .map(CleanProxy::candidate)
                .chain(pool_candidates())
            {
                if !seen_prior.insert(entry.url.clone()) {
                    continue;
                }
                prior.push(downloaded.remove(&entry.url).unwrap_or(entry));
            }
            let mut remaining: Vec<Candidate> = downloaded.into_values().collect();
            shuffle(&mut remaining);
            prior
                .into_iter()
                .chain(remaining)
                .take(DEFAULT_MAX_CANDIDATES)
                .collect()
        }
    };
    if !is_current(gen, &token) {
        clear_run(&token);
        return;
    }
    if stopped() {
        job_update(gen, &token, |job| {
            job.running = false;
            job.phase = "stopped".into();
            job.finished_at = now_ms();
            job.message = "Stopped before proxy verification started.".into();
        });
        clear_run(&token);
        return;
    }
    if candidates.is_empty() {
        finish_error(
            &state,
            gen,
            &token,
            "No proxy addresses could be downloaded from the configured sources.".into(),
        );
        clear_run(&token);
        return;
    }
    job_update(gen, &token, |job| {
        job.phase = "check".into();
        job.candidates_total = candidates.len();
        job.message = format!(
            "Checking {} proxies for clean DeepAI check-in (target {})…",
            candidates.len(),
            opts.target_clean
        );
    });

    // Check phase: bounded worker pool over the candidate queue.
    let queue: Arc<Mutex<VecDeque<Candidate>>> =
        Arc::new(Mutex::new(candidates.iter().cloned().collect()));
    let found: Arc<Mutex<Vec<CleanProxy>>> = Arc::new(Mutex::new(Vec::new()));
    let mut workers = Vec::new();
    for _ in 0..opts.concurrency.max(1).min(candidates.len()) {
        let queue = queue.clone();
        let found = found.clone();
        let token = token.clone();
        let state = state.clone();
        let settings = settings.clone();
        let account = account.clone();
        let target_url = target_url.clone();
        let (target_clean, timeout) = (opts.target_clean, opts.timeout);
        workers.push(tokio::spawn(async move {
            loop {
                if token.load(Ordering::SeqCst) || !is_current(gen, &token) {
                    return;
                }
                if found.lock().unwrap().len() >= target_clean {
                    return;
                }
                let next = queue.lock().unwrap().pop_front();
                let Some(candidate) = next else { return };
                let (outcome, latency, _, _) =
                    probe_proxy(&candidate, &settings, &account, &target_url, timeout).await;
                if !is_current(gen, &token) {
                    return;
                }
                let mut persist: Option<Vec<CleanProxy>> = None;
                job_update(gen, &token, |job| {
                    job.tested += 1;
                    match outcome {
                        "clean" => {
                            let mut list = found.lock().unwrap();
                            if !list.iter().any(|p| p.url == candidate.url) {
                                list.push(CleanProxy {
                                    url: candidate.url.clone(),
                                    proxy: candidate.proxy.clone(),
                                    proto: candidate.proto.clone(),
                                    host: candidate.host.clone(),
                                    port: candidate.port,
                                    latency_ms: latency,
                                    checked_at: now_ms(),
                                    source: None,
                                    chat_ok: None,
                                    chat_latency_ms: None,
                                    chat_model: None,
                                    chat_checked_at: None,
                                    chat_error: None,
                                });
                                job.clean = list.len();
                                if list.len() == 1 || list.len().is_multiple_of(5) {
                                    persist = Some(list.clone());
                                }
                            }
                        }
                        "non_proxy_error" => job.non_proxy_errors += 1,
                        _ => job.dirty += 1,
                    }
                    if found.lock().unwrap().len() < target_clean && !token.load(Ordering::SeqCst) {
                        job.message = format!(
                            "Checked {} / {} · {} clean ({} non-proxy)…",
                            job.tested,
                            job.candidates_total,
                            found.lock().unwrap().len(),
                            job.non_proxy_errors
                        );
                    }
                });
                if outcome == "clean" {
                    routing().lock().unwrap().health.remove(&candidate.url);
                }
                if let Some(list) = persist {
                    if is_current(gen, &token) {
                        persist_found(&state, &list, true);
                    }
                }
            }
        }));
    }
    for worker in workers {
        let _ = worker.await;
    }
    if !is_current(gen, &token) {
        clear_run(&token);
        return;
    }

    // Chat verification of the fastest clean proxies.
    let mut proxy_failed: HashSet<String> = HashSet::new();
    let mut chat_passed = 0usize;
    let found_snapshot = found.lock().unwrap().clone();
    if !found_snapshot.is_empty() && !opts.skip_chat_test && !stopped() {
        let mut sorted = found_snapshot.clone();
        sort_clean(&mut sorted);
        let to_test: Vec<CleanProxy> = sorted.into_iter().take(DEFAULT_CHAT_VERIFY_LIMIT).collect();
        job_update(gen, &token, |job| {
            job.message = format!(
                "Verifying real chat completion through {} clean DeepAI {}…",
                to_test.len(),
                if to_test.len() == 1 {
                    "proxy"
                } else {
                    "proxies"
                }
            );
        });
        let chat_origin = opts
            .target_url
            .as_deref()
            .and_then(|url| reqwest::Url::parse(url).ok())
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_else(|| origin.clone());
        let queue: Arc<Mutex<VecDeque<CleanProxy>>> =
            Arc::new(Mutex::new(to_test.into_iter().collect()));
        let results: Arc<Mutex<Vec<(String, ChatProbe)>>> = Arc::new(Mutex::new(Vec::new()));
        let worker_count = accounts.len().clamp(1, 3).min(queue.lock().unwrap().len());
        let mut workers = Vec::new();
        for index in 0..worker_count {
            let queue = queue.clone();
            let results = results.clone();
            let token = token.clone();
            let settings = settings.clone();
            let account = accounts
                .get(index)
                .cloned()
                .unwrap_or_else(|| account.clone());
            let chat_origin = chat_origin.clone();
            let chat_model = opts
                .chat_model
                .clone()
                .unwrap_or_else(|| "glm-5.3-flash".into());
            workers.push(tokio::spawn(async move {
                loop {
                    if token.load(Ordering::SeqCst) || !is_current(gen, &token) {
                        return;
                    }
                    let next = queue.lock().unwrap().pop_front();
                    let Some(entry) = next else { return };
                    let result = probe_proxy_chat(
                        &entry.proxy,
                        &settings,
                        &account,
                        &chat_model,
                        &chat_origin,
                        Duration::from_millis(DEFAULT_CHAT_TIMEOUT_MS),
                    )
                    .await;
                    if !is_current(gen, &token) {
                        return;
                    }
                    results.lock().unwrap().push((entry.url.clone(), result));
                }
            }));
        }
        for worker in workers {
            let _ = worker.await;
        }
        if !is_current(gen, &token) {
            clear_run(&token);
            return;
        }
        let mut list = found.lock().unwrap();
        for (url, result) in results.lock().unwrap().iter() {
            if let Some(entry) = list.iter_mut().find(|p| &p.url == url) {
                entry.chat_ok = Some(result.ok);
                entry.chat_latency_ms = Some(result.latency_ms);
                entry.chat_model = Some(result.model.clone());
                entry.chat_checked_at = Some(now_ms());
                if result.ok {
                    entry.chat_error = None;
                    chat_passed += 1;
                } else {
                    entry.chat_error = Some(
                        result
                            .error
                            .clone()
                            .unwrap_or_else(|| format!("HTTP {}", result.status)),
                    );
                    if result.is_proxy_failure {
                        proxy_failed.insert(url.clone());
                    }
                }
            }
            if result.ok {
                routing().lock().unwrap().health.remove(url);
            } else if result.is_proxy_failure {
                report_clean_proxy(url, "dirty", None);
            }
        }
        let passed = chat_passed;
        job_update(gen, &token, |job| job.chat_verified = passed);
    }

    let found_list = found.lock().unwrap().clone();
    let saved_list: Vec<CleanProxy> = if chat_passed > 0 && !proxy_failed.is_empty() {
        found_list
            .into_iter()
            .filter(|p| !proxy_failed.contains(&p.url))
            .collect()
    } else {
        found_list
    };
    if !is_current(gen, &token) {
        clear_run(&token);
        return;
    }
    if !saved_list.is_empty() {
        if stopped() || opts.merge_final {
            persist_found(&state, &saved_list, true);
        } else {
            let mut stored = saved_list.clone();
            sort_clean(&mut stored);
            {
                let mut guard = routing().lock().unwrap();
                guard.stored = stored.clone();
            }
            save_clean(&state.config.state_dir, &stored);
            let _ = state.update_settings(|settings| {
                sync_clean_route(settings, &stored, true);
                Ok(())
            });
        }
    }
    let stored = stored_clean(&state.config.state_dir);
    let verified = stored.iter().filter(|p| p.chat_ok == Some(true)).count();
    let was_stopped = stopped();
    job_update(gen, &token, |job| {
        job.running = false;
        job.phase = if was_stopped { "stopped" } else { "done" }.into();
        job.clean = stored.len();
        job.finished_at = now_ms();
        job.message = if !saved_list.is_empty() {
            format!(
                "{}Found {} clean DeepAI {}{} ({} checked) and attached DeepAI Clean Proxies.",
                if was_stopped { "Stopped. " } else { "" },
                saved_list.len(),
                if saved_list.len() == 1 {
                    "proxy"
                } else {
                    "proxies"
                },
                if verified > 0 {
                    format!(" ({verified} chat-verified)")
                } else {
                    String::new()
                },
                job.tested
            )
        } else {
            format!(
                "{}No clean DeepAI proxy responded from {} checked candidates.",
                if was_stopped { "Stopped. " } else { "" },
                job.tested
            )
        };
    });
    clear_run(&token);
}
fn clear_run(token: &Arc<AtomicBool>) {
    let mut guard = routing().lock().unwrap();
    if guard
        .run
        .as_ref()
        .map(|run| Arc::ptr_eq(run, token))
        .unwrap_or(false)
    {
        guard.run = None;
    }
}

/// startDeepaiFixRouting(): validate, claim the job, spawn the scan.
fn start_fix(state: &AppState, opts: FixOptions) -> Result<Value, GatewayError> {
    ensure_loaded(&state.config.state_dir);
    {
        let running = {
            let guard = routing().lock().unwrap();
            guard.job.running || guard.run.is_some()
        };
        if running {
            return Ok(routing_status(state));
        }
    }
    let settings = state.settings_snapshot();
    if scan_accounts(&settings).is_empty() {
        return Err(err(
            400,
            "Add or enable at least one DeepAI account before running Fix Routing.",
        ));
    }
    let initial = opts.candidates.as_ref().map(|list| list.len()).unwrap_or(0);
    let token = Arc::new(AtomicBool::new(false));
    let gen = {
        let mut guard = routing().lock().unwrap();
        if guard.job.running || guard.run.is_some() {
            drop(guard);
            return Ok(routing_status(state));
        }
        guard.run = Some(token.clone());
        guard.job = RoutingJob {
            running: true,
            phase: if opts.candidates.is_some() {
                "check".into()
            } else {
                "download".into()
            },
            sources_total: if opts.candidates.is_some() {
                0
            } else {
                DEEPAI_PROXY_SOURCES.len()
            },
            candidates_total: initial,
            message: match &opts.candidates {
                Some(list) => format!("Testing {} candidate proxies against DeepAI…", list.len()),
                None => format!(
                    "Downloading {} curated DeepAI proxy lists…",
                    DEEPAI_PROXY_SOURCES.len()
                ),
            },
            started_at: now_ms(),
            ..RoutingJob::default()
        };
        guard.gen
    };
    let status = routing_status(state);
    let state = state.clone();
    tokio::spawn(async move {
        run_fix(state, token, gen, opts).await;
    });
    Ok(status)
}
fn start_fix_admin(
    state: &AppState,
    from_pool: bool,
    chat_model: Option<String>,
) -> Result<Value, GatewayError> {
    ensure_loaded(&state.config.state_dir);
    {
        let running = {
            let guard = routing().lock().unwrap();
            guard.job.running || guard.run.is_some()
        };
        if running {
            return Ok(routing_status(state));
        }
    }
    let settings = state.settings_snapshot();
    if scan_accounts(&settings).is_empty() {
        return Err(err(
            400,
            "Add or enable at least one DeepAI account before running Fix Routing.",
        ));
    }
    if !from_pool {
        return start_fix(
            state,
            FixOptions {
                chat_model,
                ..FixOptions::default()
            },
        );
    }
    let mut seen = HashSet::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    for candidate in stored_clean(&state.config.state_dir)
        .iter()
        .map(CleanProxy::candidate)
        .chain(pool_candidates())
    {
        if seen.insert(candidate.url.clone()) {
            candidates.push(candidate);
        }
    }
    if candidates.is_empty() {
        return Err(err(
            400,
            "No alive proxies in the shared pool yet. Run \"Find alive proxies\" first.",
        ));
    }
    let count = candidates.len();
    let value = start_fix(
        state,
        FixOptions {
            candidates: Some(candidates),
            chat_model,
            ..FixOptions::default()
        },
    )?;
    // The pool wording differs from the explicit-candidate wording.
    let mut guard = routing().lock().unwrap();
    if guard.job.running {
        guard.job.message = format!(
            "Checking {count} alive pool {} against DeepAI…",
            if count == 1 { "proxy" } else { "proxies" }
        );
    }
    drop(guard);
    let _ = value;
    Ok(routing_status(state))
}
/// Test seam (offline mocks): scan explicit candidates through the
/// same job machinery the admin route uses.
pub fn start_fix_with_candidates(
    state: &AppState,
    candidates: Vec<Candidate>,
    chat_model: Option<String>,
    target_url: Option<String>,
) -> Result<Value, GatewayError> {
    start_fix(
        state,
        FixOptions {
            candidates: Some(candidates),
            merge_final: true,
            chat_model,
            target_url,
            concurrency: 8,
            timeout: Duration::from_secs(5),
            ..FixOptions::default()
        },
    )
}
fn stop_fix(state: &AppState) -> Value {
    ensure_loaded(&state.config.state_dir);
    if let Some(run) = routing().lock().unwrap().run.clone() {
        run.store(true, Ordering::SeqCst);
    }
    routing_status(state)
}
fn clear_fix(state: &AppState) -> Result<Value, GatewayError> {
    ensure_loaded(&state.config.state_dir);
    {
        let mut guard = routing().lock().unwrap();
        if let Some(run) = &guard.run {
            run.store(true, Ordering::SeqCst);
        }
        guard.run = None;
        guard.gen += 1;
        guard.stored.clear();
        guard.health.clear();
        guard.job = RoutingJob {
            message: "Cleared DeepAI clean proxy routing and restored default routing.".into(),
            ..RoutingJob::default()
        };
    }
    let file = clean_file(&state.config.state_dir);
    if file.exists() {
        let _ = std::fs::remove_file(&file);
    }
    state.update_settings(|settings| {
        clear_clean_route(settings);
        Ok(())
    })?;
    Ok(routing_status(state))
}
fn remove_clean(state: &AppState, raw_url: &str) -> Result<Value, GatewayError> {
    ensure_loaded(&state.config.state_dir);
    let target = raw_url.trim().to_string();
    let stored = {
        let mut guard = routing().lock().unwrap();
        guard
            .stored
            .retain(|p| p.url != target && p.proxy != target);
        guard.health.remove(&target);
        guard.stored.clone()
    };
    save_clean(&state.config.state_dir, &stored);
    state.update_settings(|settings| {
        sync_clean_route(settings, &stored, false);
        Ok(())
    })?;
    if stored.is_empty() {
        return clear_fix(state);
    }
    {
        let mut guard = routing().lock().unwrap();
        guard.job.clean = stored.len();
        guard.job.chat_verified = stored.iter().filter(|p| p.chat_ok == Some(true)).count();
        guard.job.message = format!(
            "Removed {target}. {} clean DeepAI {} remaining.",
            stored.len(),
            if stored.len() == 1 {
                "proxy"
            } else {
                "proxies"
            }
        );
    }
    Ok(routing_status(state))
}

/// retestDeepaiCleanProxies(): chat-probe every stored proxy inline.
async fn retest_clean(
    state: &AppState,
    model: Option<String>,
    prune_dead: bool,
) -> Result<Value, GatewayError> {
    ensure_loaded(&state.config.state_dir);
    {
        let guard = routing().lock().unwrap();
        if guard.job.running || guard.run.is_some() {
            return Err(err(
                409,
                "A DeepAI proxy scan is currently running. Wait for it to finish or stop it first.",
            ));
        }
    }
    let settings = state.settings_snapshot();
    let accounts = scan_accounts(&settings);
    if accounts.is_empty() {
        return Err(err(
            400,
            "Add or enable at least one DeepAI account before re-testing DeepAI proxies.",
        ));
    }
    let snapshot = stored_clean(&state.config.state_dir);
    if snapshot.is_empty() {
        return Err(err(
            400,
            "No saved DeepAI proxies to re-test. Run Fix Routing first.",
        ));
    }
    let model = model.unwrap_or_else(|| "glm-5.3-flash".into());
    let token = Arc::new(AtomicBool::new(false));
    let gen = {
        let mut guard = routing().lock().unwrap();
        guard.run = Some(token.clone());
        guard.job.running = true;
        guard.job.phase = "check".into();
        guard.job.error = None;
        guard.job.message = format!("Re-testing {} DeepAI proxies…", snapshot.len());
        guard.gen
    };
    let provider = provider_of(&settings);
    let origin = deepai::origin(&settings, Some(&provider));
    let queue: Arc<Mutex<VecDeque<(usize, CleanProxy)>>> =
        Arc::new(Mutex::new(snapshot.iter().cloned().enumerate().collect()));
    let outcomes: Arc<Mutex<HashMap<usize, Option<CleanProxy>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let passed = Arc::new(AtomicU64::new(0));
    let worker_count = accounts.len().clamp(1, 3).min(snapshot.len());
    let mut workers = Vec::new();
    for index in 0..worker_count {
        let queue = queue.clone();
        let outcomes = outcomes.clone();
        let passed = passed.clone();
        let token = token.clone();
        let settings = settings.clone();
        let account = accounts
            .get(index)
            .cloned()
            .unwrap_or_else(|| accounts[0].clone());
        let origin = origin.clone();
        let model = model.clone();
        workers.push(tokio::spawn(async move {
            loop {
                if token.load(Ordering::SeqCst) || !is_current(gen, &token) {
                    return;
                }
                let next = queue.lock().unwrap().pop_front();
                let Some((idx, mut entry)) = next else { return };
                let result = probe_proxy_chat(
                    &entry.proxy,
                    &settings,
                    &account,
                    &model,
                    &origin,
                    Duration::from_millis(DEFAULT_CHAT_TIMEOUT_MS),
                )
                .await;
                if !is_current(gen, &token) {
                    return;
                }
                entry.chat_ok = Some(result.ok);
                entry.chat_latency_ms = Some(result.latency_ms);
                entry.chat_model = Some(result.model.clone());
                entry.chat_checked_at = Some(now_ms());
                let keep = if result.ok {
                    entry.chat_error = None;
                    routing().lock().unwrap().health.remove(&entry.url);
                    passed.fetch_add(1, Ordering::SeqCst);
                    Some(entry)
                } else {
                    entry.chat_error = Some(
                        result
                            .error
                            .clone()
                            .unwrap_or_else(|| format!("HTTP {}", result.status)),
                    );
                    if result.is_proxy_failure {
                        report_clean_proxy(&entry.url, "dirty", None);
                    }
                    if !prune_dead || !result.is_proxy_failure {
                        Some(entry)
                    } else {
                        None
                    }
                };
                outcomes.lock().unwrap().insert(idx, keep);
            }
        }));
    }
    for worker in workers {
        let _ = worker.await;
    }
    if !is_current(gen, &token) {
        clear_run(&token);
        return Ok(routing_status(state));
    }
    let outcomes = outcomes.lock().unwrap().clone();
    let mut keep: Vec<CleanProxy> = Vec::new();
    let (mut tested, mut pruned) = (0usize, 0usize);
    for (idx, entry) in snapshot.iter().enumerate() {
        match outcomes.get(&idx) {
            None => keep.push(entry.clone()),
            Some(None) => {
                tested += 1;
                pruned += 1;
            }
            Some(Some(updated)) => {
                tested += 1;
                keep.push(updated.clone());
            }
        }
    }
    sort_clean(&mut keep);
    {
        let mut guard = routing().lock().unwrap();
        guard.stored = keep.clone();
    }
    save_clean(&state.config.state_dir, &keep);
    state.update_settings(|settings| {
        sync_clean_route(settings, &keep, !keep.is_empty());
        Ok(())
    })?;
    let stopped = token.load(Ordering::SeqCst);
    let passed = passed.load(Ordering::SeqCst) as usize;
    job_update(gen, &token, |job| {
        job.running = false;
        job.phase = if stopped { "stopped" } else { "done" }.into();
        job.clean = keep.len();
        job.chat_verified = keep.iter().filter(|p| p.chat_ok == Some(true)).count();
        job.finished_at = now_ms();
        job.message = if stopped {
            format!(
                "Stopped re-test after {tested} of {} DeepAI {} ({passed} answered {model}{}).",
                snapshot.len(),
                if snapshot.len() == 1 {
                    "proxy"
                } else {
                    "proxies"
                },
                if pruned > 0 {
                    format!(", {pruned} dead removed")
                } else {
                    String::new()
                }
            )
        } else {
            format!(
                "Re-tested {} DeepAI {}: {passed} answered {model}{}.",
                snapshot.len(),
                if snapshot.len() == 1 {
                    "proxy"
                } else {
                    "proxies"
                },
                if snapshot.len() > keep.len() {
                    format!(" ({} dead removed)", snapshot.len() - keep.len())
                } else {
                    String::new()
                }
            )
        };
    });
    clear_run(&token);
    Ok(routing_status(state))
}

/// testDeepaiProxyModel(): chat through an explicit proxy or the
/// first healthy stored ones.
async fn test_proxy_model(
    state: &AppState,
    model: Option<String>,
    proxy_url: Option<String>,
) -> Result<Value, GatewayError> {
    ensure_loaded(&state.config.state_dir);
    let settings = state.settings_snapshot();
    let accounts = scan_accounts(&settings);
    let Some(account) = accounts.first().cloned() else {
        return Err(err(
            400,
            "Add or enable at least one DeepAI account before testing a model through DeepAI proxies.",
        ));
    };
    let model = model.unwrap_or_else(|| "deepseek-v4.1-flash".into());
    let candidates: Vec<String> = match proxy_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
    {
        Some(url) => vec![url],
        None => {
            let mut tried = HashSet::new();
            let mut out = Vec::new();
            for _ in 0..3 {
                let Some(pick) = pick_clean_proxy(Some(&state.config.state_dir), &tried) else {
                    break;
                };
                tried.insert(pick.url.clone());
                out.push(pick.proxy.clone());
            }
            out
        }
    };
    if candidates.is_empty() {
        return Err(err(
            400,
            "No saved DeepAI clean proxies found. Run Fix Routing first.",
        ));
    }
    let provider = provider_of(&settings);
    let origin = deepai::origin(&settings, Some(&provider));
    let mut last: Option<ChatProbe> = None;
    for proxy_url in &candidates {
        let result = probe_proxy_chat(
            proxy_url,
            &settings,
            &account,
            &model,
            &origin,
            Duration::from_millis(DEFAULT_CHAT_TIMEOUT_MS),
        )
        .await;
        let entry_url = {
            let mut guard = routing().lock().unwrap();
            let entry = guard
                .stored
                .iter_mut()
                .find(|p| &p.url == proxy_url || &p.proxy == proxy_url);
            match entry {
                Some(entry) => {
                    entry.chat_ok = Some(result.ok);
                    entry.chat_latency_ms = Some(result.latency_ms);
                    entry.chat_model = Some(result.model.clone());
                    entry.chat_checked_at = Some(now_ms());
                    entry.chat_error = if result.ok {
                        None
                    } else {
                        Some(
                            result
                                .error
                                .clone()
                                .unwrap_or_else(|| format!("HTTP {}", result.status)),
                        )
                    };
                    Some(entry.url.clone())
                }
                None => None,
            }
        };
        let report_url = entry_url.unwrap_or_else(|| proxy_url.clone());
        if result.ok {
            report_clean_proxy(&report_url, "clean", Some(result.latency_ms));
            let stored = {
                let mut guard = routing().lock().unwrap();
                sort_clean(&mut guard.stored);
                guard.stored.clone()
            };
            save_clean(&state.config.state_dir, &stored);
            state.update_settings(|settings| {
                sync_clean_route(settings, &stored, false);
                Ok(())
            })?;
            return Ok(result.to_json());
        }
        if result.is_proxy_failure {
            report_clean_proxy(&report_url, "dirty", None);
        }
        last = Some(result);
    }
    let stored = {
        let mut guard = routing().lock().unwrap();
        sort_clean(&mut guard.stored);
        guard.stored.clone()
    };
    save_clean(&state.config.state_dir, &stored);
    Ok(last.expect("at least one candidate").to_json())
}

// --- dispatch ------------------------------------------------------------------

/// Admin dispatch for the remaining deepai routes. `None` only when
/// the path is outside `/admin/deepai*`; unknown deepai subroutes
/// answer the original block's 404.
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
    if path != "/admin/deepai" && !path.starts_with("/admin/deepai/") {
        return None;
    }
    let route = (method.as_str(), path);
    let result: GResult = match route {
        ("GET", "/admin/deepai/app-status") => Ok(json_response(200, detect_local(None))),
        ("GET", "/admin/deepai/login/status") => Ok(json_response(200, login_status())),
        ("POST", "/admin/deepai/login/start") => match body_json(body) {
            Ok(_) => Ok(json_response(200, start_login(state).await)),
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/login/cancel") => match body_json(body) {
            Ok(_) => Ok(json_response(200, cancel_login())),
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/login/callback") => match body_json(body) {
            Ok(b) => match submit_callback(state, &b).await {
                Ok(status) => Ok(json_response(200, merge(status, state_payload(state)))),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/import-app") => {
            if !local_direct(state, headers, manager) {
                Err(err(
                    403,
                    "Importing local DeepAI desktop credentials requires desktop or local manager access",
                ))
            } else {
                match body_json(body) {
                    Ok(b) => {
                        let path = b
                            .get("path")
                            .and_then(Value::as_str)
                            .filter(|p| !p.is_empty());
                        match import_local(state, path) {
                            Ok(r) => Ok(json_response(200, merge(r, state_payload(state)))),
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
        ("GET", "/admin/deepai/routing") => Ok(json_response(200, routing_status(state))),
        ("POST", "/admin/deepai/routing/fix") => match body_json(body) {
            Ok(b) => {
                let from_pool = b.get("fromPool").and_then(Value::as_bool) == Some(true);
                let chat_model = b
                    .get("chatModel")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string);
                match start_fix_admin(state, from_pool, chat_model) {
                    Ok(value) => Ok(json_response(200, value)),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/routing/stop") => match body_json(body) {
            Ok(_) => Ok(json_response(200, stop_fix(state))),
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/routing/clear") => match body_json(body) {
            Ok(_) => match clear_fix(state) {
                Ok(value) => Ok(json_response(200, value)),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/routing/retest") => match body_json(body) {
            Ok(b) => {
                let model = b
                    .get("model")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string);
                let prune_dead = b.get("pruneDead").and_then(Value::as_bool) != Some(false);
                match retest_clean(state, model, prune_dead).await {
                    Ok(value) => Ok(json_response(200, value)),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/routing/test") => match body_json(body) {
            Ok(b) => {
                let model = b
                    .get("model")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .map(str::to_string);
                let proxy_url = b
                    .get("proxyUrl")
                    .and_then(Value::as_str)
                    .filter(|u| !u.is_empty())
                    .map(str::to_string);
                match test_proxy_model(state, model, proxy_url).await {
                    Ok(value) => Ok(json_response(200, value)),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        },
        ("POST", "/admin/deepai/routing/remove") => match body_json(body) {
            Ok(b) => {
                let url = b.get("url").and_then(Value::as_str).unwrap_or_default();
                if url.trim().is_empty() {
                    Err(err(400, "Proxy URL is required"))
                } else {
                    match remove_clean(state, url.trim()) {
                        Ok(value) => Ok(json_response(200, value)),
                        Err(e) => Err(e),
                    }
                }
            }
            Err(e) => Err(e),
        },
        // Account CRUD etc. are admin_providers.rs, dispatched after
        // this module; only claim the routes implemented above.
        ("GET", "/admin/deepai")
        | ("GET", "/admin/deepai/availability")
        | ("POST", "/admin/deepai/add")
        | ("POST", "/admin/deepai/account")
        | ("POST", "/admin/deepai/remove")
        | ("POST", "/admin/deepai/probe")
        | ("POST", "/admin/deepai/probe-all")
        | ("POST", "/admin/deepai/usage")
        | ("POST", "/admin/deepai/detect-lane")
        | ("POST", "/admin/deepai/settings") => return None,
        _ => Err(err(404, "Endpoint not found")),
    };
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_s256_of_verifier() {
        let (verifier, challenge) = generate_pkce();
        assert_eq!(verifier.len(), 43);
        assert_eq!(challenge, base64_url(&Sha256::digest(verifier.as_bytes())));
        assert!(!challenge.contains(['+', '/', '=']));
    }

    #[test]
    fn classify_clean_response_shapes() {
        assert_eq!(
            classify_clean_response(200, r#"{"enabled":true}"#, "application/json").0,
            "clean"
        );
        assert_eq!(
            classify_clean_response(429, r#"{"error":{"code":"x"}}"#, "application/json").0,
            "non_proxy_error"
        );
        assert_eq!(
            classify_clean_response(403, "<html>blocked</html>", "text/html").0,
            "dirty"
        );
        assert_eq!(
            classify_clean_response(
                200,
                r#"{"error":{"code":"check_in_refused"}}"#,
                "application/json"
            )
            .1
            .as_deref(),
            Some("check_in_refused")
        );
        assert_eq!(
            classify_clean_response(200, "not json", "application/json")
                .1
                .as_deref(),
            Some("invalid_json")
        );
    }

    #[test]
    fn stored_proxy_normalization_rejects_junk() {
        assert!(normalize_stored(&json!({
            "url": "http://1.2.3.4:8080", "proxy": "http://1.2.3.4:8080",
            "proto": "http", "host": "1.2.3.4", "port": 8080,
            "latency_ms": 12.6, "checkedAt": 5,
        }))
        .map(|p| p.latency_ms)
        .is_some_and(|latency| latency == 13));
        assert!(normalize_stored(&json!({
            "url": "x", "proxy": "x", "proto": "gopher",
            "host": "h", "port": 1, "latencyMs": 1,
        }))
        .is_none());
    }
}
