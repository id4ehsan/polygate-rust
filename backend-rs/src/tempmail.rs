//! Disposable-mail providers for QwenWork signup (original
//! `backend/temptf.ts` + `backend/tempmail-lol.ts`): temp.tf
//! (no key; outlook/hotmail/gmail/high.edu.pl aliases) and
//! TempMail.lol API v3 (saved API key; inbox create/fetch/delete,
//! usage, scoped-key handling). Both extract 6-digit codes and
//! verification links from HTML or plain mail.
//!
//! Transport seam: [`MailHttp`] — production is a
//! [`crate::providers::RouteClient`] (direct client first, one
//! retry through the worker's reserved exit route on 429, exactly
//! like the original's `networkFetch` retry); tests inject a mock.
//! Base-URL env seams (`POLYGATE_TEMPTF_BASE`,
//! `POLYGATE_TEMPMAIL_LOL_BASE`) mirror the existing
//! `POLYGATE_CF_API_BASE` mock seam. Secrets are scrubbed from
//! every error message; the TempMail.lol key is only ever sent to
//! api.tempmail.lol (or the env-seam base in tests).

use crate::gateway::GatewayError;
use crate::providers::{BoxFuture, RouteClient};
use serde_json::{json, Value};
use std::time::Duration;

pub const TEMPTF_BASE_URL: &str = "https://temp.tf/api";
pub const TEMPMAIL_LOL_BASE_URL: &str = "https://api.tempmail.lol/v3";
pub const TEMPTF_PROVIDERS: [&str; 4] = ["outlook", "hotmail", "gmail", "high.edu.pl"];
const TEMPTF_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

fn temptf_base() -> String {
    std::env::var("POLYGATE_TEMPTF_BASE")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| TEMPTF_BASE_URL.into())
}
fn tempmail_lol_base() -> String {
    std::env::var("POLYGATE_TEMPMAIL_LOL_BASE")
        .ok()
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| TEMPMAIL_LOL_BASE_URL.into())
}

fn err(status: u16, message: impl Into<String>) -> GatewayError {
    GatewayError::new(status, message)
}

/// One buffered HTTP exchange for the mail providers.
pub struct MailRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub timeout_ms: u64,
}
pub struct MailResponse {
    pub status: u16,
    pub retry_after: Option<String>,
    pub text: String,
}

/// Injectable mail transport (mock in tests, RouteClient in prod).
pub trait MailHttp: Send + Sync {
    fn send<'a>(&'a self, req: MailRequest) -> BoxFuture<'a, Result<MailResponse, GatewayError>>;
}

impl MailHttp for RouteClient {
    fn send<'a>(&'a self, req: MailRequest) -> BoxFuture<'a, Result<MailResponse, GatewayError>> {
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
                .map_err(|e| err(502, format!("mail request failed: {e}")))?;
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = resp.text().await.unwrap_or_default();
            Ok(MailResponse {
                status,
                retry_after,
                text,
            })
        })
    }
}

// --- settings ---------------------------------------------------------------

pub fn default_temptf_settings() -> Value {
    json!({ "providers": ["outlook", "hotmail", "gmail"], "dot": true, "plus": true })
}

/// `normalizeTempTfSettings()`: allowlisted providers, deduped,
/// defaults when empty; dot/plus default true.
pub fn normalize_temptf_settings(raw: Option<&Value>) -> Value {
    let mut providers: Vec<String> = Vec::new();
    if let Some(list) = raw
        .and_then(|r| r.get("providers"))
        .and_then(Value::as_array)
    {
        for p in list.iter().filter_map(Value::as_str) {
            if TEMPTF_PROVIDERS.contains(&p) && !providers.iter().any(|x| x == p) {
                providers.push(p.to_string());
            }
        }
    }
    if providers.is_empty() {
        providers = ["outlook", "hotmail", "gmail"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    }
    let flag = |key: &str| {
        raw.and_then(|r| r.get(key))
            .map(|v| !matches!(v, Value::Null | Value::Bool(false)))
            .unwrap_or(true)
    };
    json!({ "providers": providers, "dot": flag("dot"), "plus": flag("plus") })
}

pub fn default_tempmail_lol_settings() -> Value {
    json!({ "apiKey": "", "domain": "", "community": false })
}

/// `normalizeTempMailLolSettings()`: a blank/masked key keeps the
/// existing one (the dashboard only ever sees the mask); domain and
/// community fall back to existing when absent.
pub fn normalize_tempmail_lol_settings(raw: Option<&Value>, existing: Option<&Value>) -> Value {
    let input = raw
        .and_then(|r| r.get("apiKey"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let existing_key = existing
        .and_then(|e| e.get("apiKey"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let api_key = if input.is_empty() || input == crate::settings::MASK {
        existing_key
    } else {
        input
    };
    let domain = match raw.and_then(|r| r.get("domain")) {
        Some(v) => v.as_str().unwrap_or("").trim().to_string(),
        None => existing
            .and_then(|e| e.get("domain"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
    };
    let community = match raw.and_then(|r| r.get("community")) {
        Some(v) => !matches!(v, Value::Null | Value::Bool(false)),
        None => existing
            .and_then(|e| e.get("community"))
            .map(|v| !matches!(v, Value::Null | Value::Bool(false)))
            .unwrap_or(false),
    };
    json!({ "apiKey": api_key, "domain": domain, "community": community })
}

/// Public view: key masked, `apiKeySet` says whether one is saved.
pub fn public_tempmail_lol_settings(raw: Option<&Value>) -> Value {
    let cfg = normalize_tempmail_lol_settings(raw, None);
    let set = !cfg["apiKey"].as_str().unwrap_or("").is_empty();
    json!({
        "apiKey": if set { crate::settings::MASK } else { "" },
        "apiKeySet": set,
        "domain": cfg["domain"],
        "community": cfg["community"],
    })
}

/// Inbox prefix sanitizer (`a-z0-9_-`, max 32, no edge separators).
pub fn sanitize_tempmail_lol_prefix(raw: &str) -> String {
    let lowered: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    lowered
        .trim_matches(|c| c == '-' || c == '_')
        .chars()
        .take(32)
        .collect()
}

fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.len() < 4 {
        text.to_string()
    } else {
        text.replace(secret, "[redacted]")
    }
}

// --- temp.tf ----------------------------------------------------------------

fn temptf_query(cfg: &Value) -> String {
    let providers = cfg["providers"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    format!(
        "dot={}&plus={}&providers={}",
        if cfg["dot"].as_bool() == Some(true) {
            1
        } else {
            0
        },
        if cfg["plus"].as_bool() == Some(true) {
            1
        } else {
            0
        },
        percent_encode(&providers)
    )
}

pub fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

async fn temptf_request(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    method: &'static str,
    path: &str,
    body: Option<Value>,
    timeout_ms: u64,
) -> Result<Value, GatewayError> {
    let build = || MailRequest {
        method,
        url: format!("{}{}", temptf_base(), path),
        headers: {
            let mut h = vec![
                ("user-agent".into(), TEMPTF_UA.into()),
                ("origin".into(), "https://temp.tf".into()),
                ("referer".into(), "https://temp.tf/".into()),
                ("accept".into(), "application/json".into()),
            ];
            if body.is_some() {
                h.push(("content-type".into(), "application/json".into()));
            }
            h
        },
        body: body.as_ref().map(|b| b.to_string()),
        timeout_ms,
    };
    let mut resp = http.send(build()).await.map_err(|e| {
        if e.status == 502 {
            err(502, format!("temp.tf request failed: {}", e.message))
        } else {
            e
        }
    })?;
    // Retry once through the worker's exit route on 429 so
    // concurrent workers don't exhaust one IP's 60 req/min limit.
    if resp.status == 429 {
        if let Some(route) = route_http {
            resp = route.send(build()).await?;
        }
    }
    if resp.status == 429 {
        return Err(err(
            429,
            match &resp.retry_after {
                Some(after) => format!("temp.tf rate limit exceeded (Retry-After: {after}s)."),
                None => "temp.tf rate limit exceeded (60 req/min per IP).".into(),
            },
        ));
    }
    if !(200..300).contains(&resp.status) {
        let detail = serde_json::from_str::<Value>(&resp.text)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| resp.text.chars().take(200).collect());
        return Err(err(
            if resp.status >= 500 { 502 } else { resp.status },
            format!(
                "temp.tf HTTP {}{}",
                resp.status,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            ),
        ));
    }
    serde_json::from_str(&resp.text).map_err(|_| {
        err(
            502,
            "temp.tf returned non-JSON response (service may be unavailable or rate-limited).",
        )
    })
}

pub async fn temptf_stats(
    http: &dyn MailHttp,
    settings: Option<&Value>,
) -> Result<Value, GatewayError> {
    let cfg = normalize_temptf_settings(settings);
    let raw = temptf_request(
        http,
        None,
        "GET",
        &format!("/stats?{}", temptf_query(&cfg)),
        None,
        12_000,
    )
    .await?;
    Ok(json!({
        "totalFormatted": raw.get("totalFormatted").and_then(Value::as_str).unwrap_or(""),
        "totalReceived": raw.get("totalReceived").and_then(Value::as_f64).unwrap_or(0.0),
        "accounts": raw.get("accounts").filter(|a| a.is_object()).cloned().unwrap_or(json!({})),
        "raw": raw,
    }))
}

pub async fn temptf_new_email(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    settings: Option<&Value>,
) -> Result<String, GatewayError> {
    let cfg = normalize_temptf_settings(settings);
    let data = temptf_request(
        http,
        route_http,
        "GET",
        &format!("/account?{}", temptf_query(&cfg)),
        None,
        15_000,
    )
    .await?;
    let email = data
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if email.is_empty() || !email.contains('@') {
        return Err(err(502, "temp.tf did not return a valid email address."));
    }
    Ok(email)
}

/// Snapshot/long-poll a temp.tf inbox: `{data, totalReceived}`.
pub async fn temptf_check_inbox(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    email: &str,
    wait: bool,
    timeout_ms: u64,
) -> Result<Value, GatewayError> {
    let res = temptf_request(
        http,
        route_http,
        "POST",
        "/check",
        Some(json!({ "email": email, "wait": wait })),
        timeout_ms,
    )
    .await?;
    Ok(json!({
        "data": res.get("data").and_then(Value::as_array).cloned().unwrap_or_default(),
        "totalReceived": res.get("totalReceived").filter(|v| v.is_number()).cloned().unwrap_or(Value::Null),
    }))
}

// --- TempMail.lol v3 --------------------------------------------------------

struct LolResult {
    data: Value,
    insufficient_scope: bool,
}

#[allow(clippy::too_many_arguments)]
async fn tempmail_lol_request(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    method: &'static str,
    path: &str,
    api_key: &str,
    body: Option<Value>,
    timeout_ms: u64,
    allow_insufficient_scope: bool,
) -> Result<LolResult, GatewayError> {
    let build = || MailRequest {
        method,
        url: format!("{}{}", tempmail_lol_base(), path),
        headers: {
            let mut h = vec![("accept".into(), "application/json".into())];
            if !api_key.is_empty() {
                h.push(("authorization".into(), format!("Bearer {api_key}")));
            }
            if body.is_some() {
                h.push(("content-type".into(), "application/json".into()));
            }
            h
        },
        body: body.as_ref().map(|b| b.to_string()),
        timeout_ms,
    };
    let mut resp = http.send(build()).await?;
    if resp.status == 429 {
        if let Some(route) = route_http {
            resp = route.send(build()).await?;
        }
    }
    if resp.status == 429 {
        return Err(err(
            429,
            match &resp.retry_after {
                Some(after) => {
                    format!("TempMail.lol rate limit exceeded (Retry-After: {after}s).")
                }
                None => "TempMail.lol rate limit exceeded.".into(),
            },
        ));
    }
    if !(200..300).contains(&resp.status) {
        let parsed: Option<Value> = serde_json::from_str(&resp.text).ok();
        let code = parsed
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let message = parsed
            .as_ref()
            .and_then(|v| {
                v.pointer("/error/message")
                    .and_then(Value::as_str)
                    .or_else(|| v.get("error").and_then(Value::as_str))
            })
            .map(str::to_string)
            .unwrap_or_else(|| resp.text.clone());
        let message = scrub_secret(&message.chars().take(240).collect::<String>(), api_key);
        if allow_insufficient_scope && resp.status == 403 && code == "insufficient_scope" {
            return Ok(LolResult {
                data: json!({}),
                insufficient_scope: true,
            });
        }
        return Err(err(
            if resp.status >= 500 { 502 } else { resp.status },
            format!(
                "TempMail.lol HTTP {}{}",
                resp.status,
                if message.is_empty() {
                    String::new()
                } else {
                    format!(": {message}")
                }
            ),
        ));
    }
    if resp.status == 204 || resp.text.is_empty() {
        return Ok(LolResult {
            data: json!({}),
            insufficient_scope: false,
        });
    }
    let data = serde_json::from_str(&resp.text)
        .map_err(|_| err(502, "Invalid JSON response from TempMail.lol."))?;
    Ok(LolResult {
        data,
        insufficient_scope: false,
    })
}

/// `GET /v3/usage`; scoped keys without `usage:read` degrade to a
/// `scopedOnly` shape instead of failing.
pub async fn tempmail_lol_usage(http: &dyn MailHttp, api_key: &str) -> Result<Value, GatewayError> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err(err(400, "Save a TempMail.lol API key first."));
    }
    let res = tempmail_lol_request(http, None, "GET", "/usage", key, None, 12_000, true).await?;
    if res.insufficient_scope {
        return Ok(json!({
            "tier": "scoped-key", "limit": 0, "used": 0, "remaining": 0,
            "inboxesActive": 0, "scopedOnly": true,
        }));
    }
    let quota = res
        .data
        .get("inbox_creation")
        .filter(|q| q.is_object())
        .cloned()
        .unwrap_or(json!({}));
    let num = |v: &Value, k: &str| v.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    Ok(json!({
        "tier": res.data.get("tier").and_then(Value::as_str).unwrap_or("free"),
        "limit": num(&quota, "limit"),
        "used": num(&quota, "used"),
        "remaining": num(&quota, "remaining"),
        "inboxesActive": num(&res.data, "inboxes_active"),
        "scopedOnly": false,
    }))
}

/// `POST /v3/inboxes` -> `{address, token, expiresAt}`. The token
/// is a secret: keep it in worker state only, never in job output.
pub async fn tempmail_lol_create_inbox(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    settings: &Value,
    prefix: Option<&str>,
) -> Result<Value, GatewayError> {
    let cfg = normalize_tempmail_lol_settings(Some(settings), None);
    let key = cfg["apiKey"].as_str().unwrap_or("");
    if key.is_empty() {
        return Err(err(
            409,
            "Configure your TempMail.lol API key in QwenWork → Email setup first.",
        ));
    }
    let mut body = json!({});
    if let Some(prefix) = prefix
        .map(sanitize_tempmail_lol_prefix)
        .filter(|p| !p.is_empty())
    {
        body["prefix"] = json!(prefix);
    }
    if let Some(domain) = cfg["domain"].as_str().filter(|d| !d.is_empty()) {
        body["domain"] = json!(domain);
    }
    if cfg["community"].as_bool() == Some(true) {
        body["community"] = json!(true);
    }
    let res = tempmail_lol_request(
        http,
        route_http,
        "POST",
        "/inboxes",
        key,
        Some(body),
        15_000,
        false,
    )
    .await?;
    let address = res
        .data
        .get("address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let token = res
        .data
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if address.is_empty() || !address.contains('@') || token.is_empty() {
        return Err(err(
            502,
            "TempMail.lol did not return an inbox address and token.",
        ));
    }
    Ok(json!({
        "address": address,
        "token": token,
        "expiresAt": res.data.get("expires_at").and_then(Value::as_f64).unwrap_or(0.0),
    }))
}

/// `GET /v3/inboxes/:token/emails`. NOTE: the v3 API consumes
/// returned messages on read — callers must cache a hit before
/// trying to apply it (the generator does).
pub async fn tempmail_lol_fetch_emails(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    token: &str,
    since_ms: i64,
    limit: u32,
    api_key: &str,
) -> Result<Value, GatewayError> {
    let mut path = format!("/inboxes/{}/emails?", percent_encode(token));
    if since_ms > 0 {
        path.push_str(&format!("since={since_ms}&"));
    }
    path.push_str(&format!("limit={limit}"));
    let res =
        tempmail_lol_request(http, route_http, "GET", &path, api_key, None, 12_000, false).await?;
    Ok(json!({
        "emails": res.data.get("emails").and_then(Value::as_array).cloned().unwrap_or_default(),
        "expired": res.data.get("expired").and_then(Value::as_bool) == Some(true),
    }))
}

/// Best-effort inbox deletion when signup ends/cancels.
pub async fn tempmail_lol_delete_inbox(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    token: &str,
    api_key: &str,
) {
    if token.is_empty() {
        return;
    }
    let _ = tempmail_lol_request(
        http,
        route_http,
        "DELETE",
        &format!("/inboxes/{}", percent_encode(token)),
        api_key,
        None,
        8_000,
        false,
    )
    .await;
}

// --- code/link extraction (shared shapes) -----------------------------------

fn decode_entities(s: &str) -> String {
    let mut out = s
        .replace("&amp;", "&")
        .replace("&AMP;", "&")
        .replace("&nbsp;", " ")
        .replace("&NBSP;", " ");
    // &#123; / &#x1f600;
    while let Some(start) = out.find("&#") {
        let Some(end_rel) = out[start..].find(';') else {
            break;
        };
        let end = start + end_rel;
        let body = &out[start + 2..end];
        let code = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            body.parse::<u32>().ok()
        };
        let replacement = code
            .and_then(char::from_u32)
            .map(|c| c.to_string())
            .unwrap_or_default();
        out.replace_range(start..=end, &replacement);
    }
    out
}

fn strip_html(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with("<!--") {
            match raw[i..].find("-->") {
                Some(end) => {
                    i += end + 3;
                    out.push(' ');
                    continue;
                }
                None => break,
            }
        }
        if raw[i..].starts_with('<') {
            // Drop style/script bodies whole.
            let mut skipped = false;
            for tag in ["style", "script"] {
                if lower[i..].starts_with(&format!("<{tag}")) {
                    let close = format!("</{tag}>");
                    if let Some(end) = lower[i..].find(&close) {
                        i += end + close.len();
                        out.push(' ');
                        skipped = true;
                    }
                    break;
                }
            }
            if skipped {
                continue;
            }
            match raw[i..].find('>') {
                Some(end) => {
                    i += end + 1;
                    out.push(' ');
                    continue;
                }
                None => break,
            }
        }
        let ch_len = raw[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&raw[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Plain text of a temp.tf message (subject + stripped body).
pub fn temptf_plain_text(msg: &Value) -> String {
    let raw = msg.get("body").and_then(Value::as_str).unwrap_or("");
    let content_type = msg
        .get("bodyContentType")
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_html = content_type.to_ascii_lowercase().contains("html")
        || (raw.contains('<') && raw.contains('>'));
    let stripped = if is_html {
        strip_html(raw)
    } else {
        raw.to_string()
    };
    collapse_ws(&decode_entities(&format!(
        "{} {}",
        msg.get("subject").and_then(Value::as_str).unwrap_or(""),
        stripped
    )))
}

/// Plain text of a TempMail.lol message (subject + body + html).
pub fn tempmail_lol_plain_text(msg: &Value) -> String {
    let body = msg.get("body").and_then(Value::as_str).unwrap_or("").trim();
    let html = msg.get("html").and_then(Value::as_str).unwrap_or("");
    let stripped = if html.is_empty() {
        String::new()
    } else {
        strip_html(html)
    };
    collapse_ws(&decode_entities(&format!(
        "{} {} {}",
        msg.get("subject").and_then(Value::as_str).unwrap_or(""),
        body,
        stripped
    )))
}

/// 6-digit code: hinted (code/otp/verification/… within 80 chars)
/// first, then the first standalone 6-digit run not preceded by
/// `#`/digit. Mirrors the worker regexes.
pub fn extract_code_from_text(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    for hint in [
        "code",
        "otp",
        "verification",
        "verify",
        "passcode",
        "pin",
        "验证码",
    ] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(hint) {
            let at = from + rel + hint.len();
            let window_end = (at + 80).min(text.len());
            // Stay on char boundaries.
            let mut end = window_end;
            while end > at && !text.is_char_boundary(end) {
                end -= 1;
            }
            if let Some(code) = first_code(&text[at..end], text, at) {
                return Some(code);
            }
            from = at;
        }
    }
    first_code(text, text, 0)
}

fn first_code(window: &str, whole: &str, offset: usize) -> Option<String> {
    let bytes = window.as_bytes();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if bytes[i..i + 6].iter().all(|b| b.is_ascii_digit()) {
            let before_ok = if offset + i == 0 {
                true
            } else {
                let prev = whole.as_bytes()[offset + i - 1];
                prev != b'#' && !prev.is_ascii_digit()
            };
            let after_ok = i + 6 >= bytes.len() || !bytes[i + 6].is_ascii_digit();
            if before_ok && after_ok {
                return Some(window[i..i + 6].to_string());
            }
        }
        i += 1;
    }
    None
}

pub fn extract_temptf_code(msg: &Value) -> Option<String> {
    extract_code_from_text(&temptf_plain_text(msg))
}
pub fn extract_tempmail_lol_code(msg: &Value) -> Option<String> {
    extract_code_from_text(&tempmail_lol_plain_text(msg))
}

/// Verification URL: `verify-email`/`verify_email` links first,
/// then any verify/confirm/activat/token= link.
pub fn extract_link_from_text(raw: &str) -> Option<String> {
    let clean = decode_entities(raw);
    let lower = clean.to_ascii_lowercase();
    let mut candidates: Vec<(usize, String)> = Vec::new();
    let mut from = 0;
    while let Some(rel) = lower[from..].find("http") {
        let at = from + rel;
        if lower[at..].starts_with("http://") || lower[at..].starts_with("https://") {
            let end = clean[at..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
                .map(|e| at + e)
                .unwrap_or(clean.len());
            let url = clean[at..end]
                .trim_end_matches([')', ']', '.', ',', ';', '"', '\''])
                .to_string();
            candidates.push((at, url));
            from = end;
        } else {
            from = at + 4;
        }
    }
    let pick = |pred: &dyn Fn(&str) -> bool| {
        candidates
            .iter()
            .find(|(_, url)| pred(&url.to_ascii_lowercase()))
            .map(|(_, url)| url.clone())
    };
    pick(&|u| u.contains("verify-email") || u.contains("verify_email")).or_else(|| {
        pick(&|u| {
            u.contains("verify")
                || u.contains("confirm")
                || u.contains("activat")
                || u.contains("token=")
        })
    })
}

pub fn extract_temptf_link(msg: &Value) -> Option<String> {
    extract_link_from_text(msg.get("body").and_then(Value::as_str).unwrap_or(""))
}
pub fn extract_tempmail_lol_link(msg: &Value) -> Option<String> {
    extract_link_from_text(&format!(
        "{} {}",
        msg.get("html").and_then(Value::as_str).unwrap_or(""),
        msg.get("body").and_then(Value::as_str).unwrap_or("")
    ))
}

fn hit_value(code: Option<String>, link: Option<String>, msg: &Value) -> Value {
    let mut out = json!({});
    if let Some(code) = code {
        out["code"] = json!(code);
    }
    if let Some(link) = link {
        out["link"] = json!(link);
    }
    if let Some(from) = msg
        .get("from")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out["from"] = json!(from);
    }
    if let Some(subject) = msg
        .get("subject")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out["subject"] = json!(subject);
    }
    out
}

/// Poll temp.tf once for the newest code/link (stale mail older
/// than `since_ms - 60s` ignored).
pub async fn poll_temptf_verification(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    email: &str,
    since_ms: i64,
) -> Result<Option<Value>, GatewayError> {
    let inbox = temptf_check_inbox(http, route_http, email, false, 10_000).await?;
    let mut messages = inbox["data"].as_array().cloned().unwrap_or_default();
    if messages.is_empty() {
        return Ok(None);
    }
    let min_ts = if since_ms > 0 { since_ms - 60_000 } else { 0 };
    messages.sort_by_key(|m| {
        std::cmp::Reverse(parse_date_ms(
            m.get("date").and_then(Value::as_str).unwrap_or(""),
        ))
    });
    for msg in &messages {
        let ts = parse_date_ms(msg.get("date").and_then(Value::as_str).unwrap_or(""));
        if min_ts > 0 && ts > 0 && ts < min_ts {
            continue;
        }
        let code = extract_temptf_code(msg);
        let link = extract_temptf_link(msg);
        if code.is_some() || link.is_some() {
            return Ok(Some(hit_value(code, link, msg)));
        }
    }
    Ok(None)
}

/// Poll a TempMail.lol inbox once; an expired empty inbox is a
/// 410 (the generator treats that as fatal, not "keep waiting").
pub async fn poll_tempmail_lol_verification(
    http: &dyn MailHttp,
    route_http: Option<&dyn MailHttp>,
    token: &str,
    since_ms: i64,
    api_key: &str,
) -> Result<Option<Value>, GatewayError> {
    let min_ts = if since_ms > 0 {
        (since_ms - 60_000).max(0)
    } else {
        0
    };
    let res = tempmail_lol_fetch_emails(http, route_http, token, min_ts, 20, api_key).await?;
    let mut emails = res["emails"].as_array().cloned().unwrap_or_default();
    if emails.is_empty() {
        if res["expired"].as_bool() == Some(true) {
            return Err(err(
                410,
                "TempMail.lol inbox expired before verification email arrived.",
            ));
        }
        return Ok(None);
    }
    emails.sort_by_key(|m| {
        std::cmp::Reverse(m.get("date").and_then(Value::as_f64).unwrap_or(0.0) as i64)
    });
    for msg in &emails {
        let code = extract_tempmail_lol_code(msg);
        let link = extract_tempmail_lol_link(msg);
        if code.is_some() || link.is_some() {
            return Ok(Some(hit_value(code, link, msg)));
        }
    }
    Ok(None)
}

/// Minimal ISO-8601/RFC-2822-ish date parse to epoch ms (0 when
/// unparseable, matching `Date.parse(...) || 0` fallbacks).
pub fn parse_date_ms(raw: &str) -> i64 {
    let raw = raw.trim();
    if raw.is_empty() {
        return 0;
    }
    if let Ok(n) = raw.parse::<i64>() {
        return if n < 1_000_000_000_000 { n * 1000 } else { n };
    }
    // YYYY-MM-DD[T ]HH:MM:SS(.fff)?(Z|±HH:MM)?
    let bytes = raw.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> { raw.get(from..from + len)?.parse().ok() };
    if bytes.len() >= 19 && bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-') {
        let (Some(y), Some(mo), Some(d)) = (num(0, 4), num(5, 2), num(8, 2)) else {
            return 0;
        };
        let (Some(h), Some(mi), Some(s)) = (num(11, 2), num(14, 2), num(17, 2)) else {
            return 0;
        };
        let mut ms = 0i64;
        let mut idx = 19;
        if bytes.get(idx) == Some(&b'.') {
            let mut frac = String::new();
            idx += 1;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() && frac.len() < 3 {
                frac.push(bytes[idx] as char);
                idx += 1;
            }
            while frac.len() < 3 {
                frac.push('0');
            }
            ms = frac.parse().unwrap_or(0);
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
        }
        let mut offset_min = 0i64;
        match bytes.get(idx) {
            Some(b'Z') | Some(b'z') | None => {}
            Some(sign @ (b'+' | b'-')) => {
                let oh = num(idx + 1, 2).unwrap_or(0);
                let om = num(idx + 4, 2).unwrap_or(0);
                offset_min = (oh * 60 + om) * if *sign == b'-' { -1 } else { 1 };
            }
            _ => {}
        }
        let days = days_from_civil(y, mo, d);
        return (((days * 24 + h) * 60 + mi - offset_min) * 60 + s) * 1000 + ms;
    }
    0
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockMail {
        replies: Mutex<Vec<MailResponse>>,
        seen: Mutex<Vec<String>>,
    }
    impl MockMail {
        fn new(replies: Vec<(u16, &str)>) -> Self {
            MockMail {
                replies: Mutex::new(
                    replies
                        .into_iter()
                        .map(|(status, text)| MailResponse {
                            status,
                            retry_after: None,
                            text: text.to_string(),
                        })
                        .collect(),
                ),
                seen: Mutex::new(Vec::new()),
            }
        }
    }
    impl MailHttp for MockMail {
        fn send<'a>(
            &'a self,
            req: MailRequest,
        ) -> BoxFuture<'a, Result<MailResponse, GatewayError>> {
            Box::pin(async move {
                self.seen
                    .lock()
                    .unwrap()
                    .push(format!("{} {}", req.method, req.url));
                let mut replies = self.replies.lock().unwrap();
                if replies.len() > 1 {
                    Ok(replies.remove(0))
                } else {
                    let r = &replies[0];
                    Ok(MailResponse {
                        status: r.status,
                        retry_after: r.retry_after.clone(),
                        text: r.text.clone(),
                    })
                }
            })
        }
    }

    #[test]
    fn settings_normalization() {
        let cfg = normalize_temptf_settings(Some(
            &json!({ "providers": ["gmail", "bogus", "gmail"], "dot": false }),
        ));
        assert_eq!(
            cfg,
            json!({ "providers": ["gmail"], "dot": false, "plus": true })
        );
        assert_eq!(normalize_temptf_settings(None), default_temptf_settings());
        let saved = normalize_tempmail_lol_settings(
            Some(&json!({ "domain": "custom.example", "community": true })),
            Some(
                &json!({ "apiKey": "tempmail.20260101.secret", "domain": "", "community": false }),
            ),
        );
        assert_eq!(saved["apiKey"], "tempmail.20260101.secret");
        let public = public_tempmail_lol_settings(Some(&saved));
        assert_eq!(public["apiKeySet"], true);
        assert_ne!(public["apiKey"], "tempmail.20260101.secret");
        assert_eq!(sanitize_tempmail_lol_prefix("John.Doe+99"), "john-doe-99");
    }

    #[tokio::test]
    async fn temptf_email_stats_and_429_retry() {
        let http = MockMail::new(vec![(200, r#"{"email":"a.b1@outlook.com"}"#)]);
        let email = temptf_new_email(&http, None, None).await.unwrap();
        assert_eq!(email, "a.b1@outlook.com");
        assert!(http.seen.lock().unwrap()[0].contains("providers=outlook%2Chotmail%2Cgmail"));

        let limited = MockMail::new(vec![(429, "{}")]);
        let route = MockMail::new(vec![(200, r#"{"email":"x@gmail.com"}"#)]);
        assert_eq!(
            temptf_new_email(&limited, Some(&route), None)
                .await
                .unwrap(),
            "x@gmail.com"
        );
        let err = temptf_new_email(&limited, None, None).await.unwrap_err();
        assert_eq!(err.status, 429);
    }

    #[tokio::test]
    async fn tempmail_lol_usage_scoped_and_inbox() {
        let scoped = MockMail::new(vec![(
            403,
            r#"{"error":{"code":"insufficient_scope","message":"no"}}"#,
        )]);
        let usage = tempmail_lol_usage(&scoped, "k").await.unwrap();
        assert_eq!(usage["scopedOnly"], true);

        let http = MockMail::new(vec![(
            200,
            r#"{"address":"pg@tempmail.lol","token":"tok-1","expires_at":123}"#,
        )]);
        let inbox = tempmail_lol_create_inbox(
            &http,
            None,
            &json!({ "apiKey": "key-1", "domain": "", "community": false }),
            Some("pg-test"),
        )
        .await
        .unwrap();
        assert_eq!(inbox["address"], "pg@tempmail.lol");

        let echo = MockMail::new(vec![(
            401,
            r#"{"error":{"code":"invalid_key","message":"Bad key key-1-secret"}}"#,
        )]);
        let err =
            tempmail_lol_create_inbox(&echo, None, &json!({ "apiKey": "key-1-secret" }), None)
                .await
                .unwrap_err();
        assert!(!err.message.contains("key-1-secret"), "{}", err.message);
    }

    #[test]
    fn extraction_html_and_plain() {
        let msg = json!({
            "subject": "Verify",
            "body": "<style>.x{}</style><p>Your verification code is <b>483920</b></p><a href=\"https://qwenwork.ai/verify-email?t=abc\">Verify</a>",
            "bodyContentType": "text/html",
        });
        assert_eq!(extract_temptf_code(&msg).as_deref(), Some("483920"));
        assert_eq!(
            extract_temptf_link(&msg).as_deref(),
            Some("https://qwenwork.ai/verify-email?t=abc")
        );
        // Order/reference numbers are not codes when a hinted code exists.
        let msg2 = json!({ "subject": "Order #123456", "body": "code: 998877" });
        assert_eq!(extract_tempmail_lol_code(&msg2).as_deref(), Some("998877"));
        assert_eq!(parse_date_ms("2026-01-02T03:04:05Z"), 1767323045000);
    }
}
