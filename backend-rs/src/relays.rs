//! One-click relay deployment (original `backend/relay-deploy.ts` +
//! the `/admin/relays/{inspect,deploy,update,remove}` handlers in
//! `backend/admin.ts`, wired in [`crate::admin`]).
//!
//! The four edge relay templates are embedded byte-identical from
//! `original/relays/` under `resources/relays/` (no header added: the
//! deployed code must be exactly the original's). The platform API
//! token is used for the one call only: it is never written to
//! settings (unless the user explicitly asks to remember it, handled
//! in admin.rs), logs, errors (redacted via [`reason`]) or the saved
//! route. The relay's own access token is generated here, stored as a
//! secret on the platform, and returned once to be saved in the route.
//!
//! Platform HTTP goes through the injectable [`PlatformHttp`] trait;
//! production uses reqwest. Tests use a recording fake (unit tests
//! below, mirroring `original/tests/relay-deploy.test.ts`) or a local
//! mock server via the `POLYGATE_RELAY_MOCK_BASE` origin-rewrite seam
//! (same pattern as admin_zai's `POLYGATE_CF_API_BASE`). Poll/verify
//! waits default to the original `__timing` values and can be
//! shortened with `POLYGATE_RELAY_POLL_MS` / `POLYGATE_RELAY_VERIFY_MS`.
//!
//! Honesty boundaries: no live platform deploy has been run from this
//! port — a real deploy/inspect/update/remove against each platform
//! account is a mandatory live test before cutover. Request
//! cancellation cleanup (the original removes a half-made relay when
//! the dashboard request is cancelled mid-deploy/verify) is not
//! plumbed: the Rust admin surface has no request-cancel signal, so a
//! dropped handler future can leave a just-created relay on the
//! platform. Error-path cleanup (Netlify site, Cloudflare Worker after
//! a confirmed upload, Deno app) is ported exactly. Failures never
//! fake success: verification failure reports `reachable: false`.

use crate::gateway::{now_ms, GatewayError};
use crate::settings::random_hex;
use async_trait::async_trait;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

pub const VERCEL_TEMPLATE: &str = include_str!("../resources/relays/vercel-bun/api/relay.js");
pub const NETLIFY_TEMPLATE: &str = include_str!("../resources/relays/netlify-relay.js");
pub const CLOUDFLARE_TEMPLATE: &str = include_str!("../resources/relays/cloudflare-worker.js");
pub const DENO_TEMPLATE: &str = include_str!("../resources/relays/deno-relay.js");

pub const PLATFORMS: [&str; 4] = ["vercel", "netlify", "cloudflare", "deno"];

#[derive(Clone, Debug, Default)]
pub struct DeployUpdate {
    pub access: String,
    pub site_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct DeployInput {
    pub platform: String,
    pub token: String,
    pub name: Option<String>,
    pub region: Option<String>,
    pub team_id: Option<String>,
    /// Vercel only: "bun" (default) or "node".
    pub runtime: Option<String>,
    /// Cloudflare account ID / Deno organization domain or slug.
    pub account_id: Option<String>,
    pub update: Option<DeployUpdate>,
}

#[derive(Clone, Debug)]
pub struct DeployResult {
    pub platform: String,
    pub name: String,
    pub url: String,
    pub access_token: String,
    pub buffered: bool,
    pub runtime: String,
    pub region: Option<String>,
    pub only: Option<String>,
    pub site_id: Option<String>,
    pub account: Option<String>,
    pub reachable: bool,
    pub status: u16,
    pub detail: String,
}

struct Made {
    name: String,
    url: String,
    buffered: bool,
    runtime: String,
    region: Option<String>,
    only: Option<String>,
    site_id: Option<String>,
    account: Option<String>,
}

// --- injectable platform HTTP -------------------------------------------------

#[derive(Clone, Debug)]
pub struct PlatformRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct PlatformResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl PlatformResponse {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

#[async_trait]
pub trait PlatformHttp: Send + Sync {
    /// Transport failures are `Err(message)`; HTTP error statuses are
    /// a normal response (the caller classifies them, as in the
    /// original's `api()` / raw-fetch existence checks).
    async fn send(&self, request: PlatformRequest) -> Result<PlatformResponse, String>;
}

/// Production client: reqwest, redirects followed (fetch default).
/// `POLYGATE_RELAY_MOCK_BASE` rewrites every request origin to a
/// local mock (test seam only, path/query preserved).
pub struct ReqwestPlatformHttp;

#[async_trait]
impl PlatformHttp for ReqwestPlatformHttp {
    async fn send(&self, request: PlatformRequest) -> Result<PlatformResponse, String> {
        let url = match std::env::var("POLYGATE_RELAY_MOCK_BASE") {
            Ok(base) if !base.trim().is_empty() => rewrite_origin(&request.url, base.trim()),
            _ => request.url.clone(),
        };
        let client = crate::transport::apply_env_proxies(
            reqwest::Client::builder()
                .no_proxy()
                .timeout(request.timeout),
        )
        .build()
        .map_err(|e| e.to_string())?;
        let method =
            reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|e| e.to_string())?;
        let mut builder = client.request(method, &url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        let response = builder.send().await.map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let body = response.bytes().await.map_err(|e| e.to_string())?;
        Ok(PlatformResponse {
            status,
            headers,
            body: body.to_vec(),
        })
    }
}

fn rewrite_origin(url: &str, base: &str) -> String {
    let base = base.trim_end_matches('/');
    match url.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => format!("{base}{}", &rest[i..]),
            None => format!("{base}/"),
        },
        None => url.to_string(),
    }
}

// --- helpers (relay-deploy.ts) ------------------------------------------------

fn fail(message: impl Into<String>, status: u16) -> GatewayError {
    GatewayError::typed(status, "deploy_failed", message)
}

fn slug(value: Option<&str>, fallback: &str) -> String {
    // String(value || '').toLowerCase().replace(/[^a-z0-9-]+/g, '-')
    //   .replace(/^-+|-+$/g, '').slice(0, 40)
    let mut out = String::new();
    let mut in_invalid_run = false;
    for ch in value.unwrap_or_default().to_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
            out.push(ch);
            in_invalid_run = false;
        } else if !in_invalid_run {
            out.push('-');
            in_invalid_run = true;
        }
    }
    let trimmed: String = out.trim_matches('-').chars().take(40).collect();
    if trimmed.is_empty() {
        format!("{fallback}-{}", random_hex(2))
    } else {
        trimmed
    }
}

fn valid_platform_name(name: &str) -> bool {
    // /^[a-z0-9][a-z0-9-]{0,62}$/
    !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// An update must reach the project/site/Worker that exists: its name
/// is used as it is, never shortened or replaced by a generated one.
fn named(input: &DeployInput, fallback: &str) -> Result<String, GatewayError> {
    if input.update.is_none() {
        return Ok(slug(input.name.as_deref(), fallback));
    }
    let name = input.name.clone().unwrap_or_default();
    if !valid_platform_name(&name) {
        return Err(GatewayError::new(
            400,
            "This relay has no usable platform name, so it cannot be updated. Deploy a new one instead.",
        ));
    }
    Ok(name)
}

fn access_token() -> String {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).expect("CSPRNG failure");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// What a platform said went wrong, without echoing a secret back.
fn reason(data: Option<&Value>, text: &str, secrets: &[&str]) -> String {
    let found = data
        .and_then(|d| d.pointer("/errors/0/message"))
        .and_then(Value::as_str)
        .or_else(|| {
            data.and_then(|d| d.pointer("/error/message"))
                .and_then(Value::as_str)
        })
        .or_else(|| data.and_then(|d| d.get("error")).and_then(Value::as_str))
        .or_else(|| data.and_then(|d| d.get("message")).and_then(Value::as_str))
        .or_else(|| {
            data.and_then(|d| d.pointer("/errors/0"))
                .and_then(Value::as_str)
        })
        .unwrap_or(text);
    let mut out = found.to_string();
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        out = out.replace(secret, "***");
    }
    let mut collapsed = String::new();
    let mut in_space = false;
    for ch in out.chars() {
        if ch.is_whitespace() {
            if !in_space {
                collapsed.push(' ');
            }
            in_space = true;
        } else {
            collapsed.push(ch);
            in_space = false;
        }
    }
    collapsed.chars().take(300).collect()
}

fn encode_uri_component(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// JS `String(value || '')` for platform JSON fields.
fn js_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn bearer(token: &str) -> (String, String) {
    ("authorization".into(), format!("Bearer {token}"))
}
fn json_headers(token: &str) -> Vec<(String, String)> {
    vec![
        bearer(token),
        ("content-type".into(), "application/json".into()),
    ]
}

// --- store-only zip + hashes (Netlify function upload) ------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// A store-only zip, enough for one function file (`__zip`).
pub fn zip_store(files: &[(&str, &str)]) -> Vec<u8> {
    let mut parts: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    let mut offset = 0u32;
    for (name, content) in files {
        let name = name.as_bytes();
        let data = content.as_bytes();
        let crc = crc32(data);
        let mut local = [0u8; 30];
        local[0..4].copy_from_slice(&0x0403_4b50u32.to_le_bytes());
        local[4..6].copy_from_slice(&20u16.to_le_bytes());
        local[6..8].copy_from_slice(&0x0800u16.to_le_bytes());
        local[12..14].copy_from_slice(&0x21u16.to_le_bytes());
        local[14..18].copy_from_slice(&crc.to_le_bytes());
        local[18..22].copy_from_slice(&(data.len() as u32).to_le_bytes());
        local[22..26].copy_from_slice(&(data.len() as u32).to_le_bytes());
        local[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
        let mut dir = [0u8; 46];
        dir[0..4].copy_from_slice(&0x0201_4b50u32.to_le_bytes());
        dir[4..6].copy_from_slice(&20u16.to_le_bytes());
        dir[6..8].copy_from_slice(&20u16.to_le_bytes());
        dir[8..10].copy_from_slice(&0x0800u16.to_le_bytes());
        dir[14..16].copy_from_slice(&0x21u16.to_le_bytes());
        dir[16..20].copy_from_slice(&crc.to_le_bytes());
        dir[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        dir[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
        dir[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
        dir[42..46].copy_from_slice(&offset.to_le_bytes());
        parts.extend_from_slice(&local);
        parts.extend_from_slice(name);
        parts.extend_from_slice(data);
        central.extend_from_slice(&dir);
        central.extend_from_slice(name);
        offset += 30 + name.len() as u32 + data.len() as u32;
    }
    let mut end = [0u8; 22];
    end[0..4].copy_from_slice(&0x0605_4b50u32.to_le_bytes());
    end[8..10].copy_from_slice(&(files.len() as u16).to_le_bytes());
    end[10..12].copy_from_slice(&(files.len() as u16).to_le_bytes());
    end[12..16].copy_from_slice(&(central.len() as u32).to_le_bytes());
    end[16..20].copy_from_slice(&offset.to_le_bytes());
    parts.extend_from_slice(&central);
    parts.extend_from_slice(&end);
    parts
}

fn sha1_hex(data: &[u8]) -> String {
    // Compact SHA-1 (Netlify file digest); no sha1 crate in the tree.
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// --- deployer -----------------------------------------------------------------

pub struct RelayDeployer {
    http: Arc<dyn PlatformHttp>,
    poll: Duration,
    verify: Duration,
}

impl RelayDeployer {
    pub fn new(http: Arc<dyn PlatformHttp>) -> Self {
        let ms = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map(Duration::from_millis)
                .unwrap_or_else(|| Duration::from_millis(default))
        };
        RelayDeployer {
            http,
            poll: ms("POLYGATE_RELAY_POLL_MS", 2000),
            verify: ms("POLYGATE_RELAY_VERIFY_MS", 2500),
        }
    }

    pub fn production() -> Self {
        RelayDeployer::new(Arc::new(ReqwestPlatformHttp))
    }

    async fn send(
        &self,
        method: &str,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        timeout_secs: u64,
    ) -> Result<PlatformResponse, String> {
        self.http
            .send(PlatformRequest {
                method: method.into(),
                url,
                headers,
                body,
                timeout: Duration::from_secs(timeout_secs),
            })
            .await
    }

    #[allow(clippy::too_many_arguments)]
    /// The original `api()`: JSON in/out, platform refusal classified
    /// (401/403 -> 400 "check the token", otherwise 502), secrets
    /// redacted from the reason.
    async fn api(
        &self,
        label: &str,
        method: &str,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        secrets: &[&str],
        ok_statuses: &[u16],
    ) -> Result<Value, GatewayError> {
        let response = self
            .send(method, url, headers, body, 90)
            .await
            .map_err(|e| {
                fail(
                    format!(
                        "{label} could not be reached: {}",
                        reason(None, &e, secrets)
                    ),
                    502,
                )
            })?;
        let text = response.text();
        let data = response.json();
        if !response.ok() && !ok_statuses.contains(&response.status) {
            let status = response.status;
            return Err(fail(
                format!(
                    "{label} refused the request (HTTP {status}{}): {}",
                    if status == 401 || status == 403 {
                        ", check the token and its permissions"
                    } else {
                        ""
                    },
                    reason(data.as_ref(), &text, secrets)
                ),
                if status == 401 || status == 403 {
                    400
                } else {
                    502
                },
            ));
        }
        Ok(data.unwrap_or_else(|| json!({})))
    }

    /// Raw existence check for a new relay: a name already in use is
    /// refused and nothing is changed; an inconclusive check never
    /// authorizes a deployment.
    async fn assert_name_free(
        &self,
        label: &str,
        url: String,
        token: &str,
        secrets: &[&str],
        taken_message: String,
    ) -> Result<(), GatewayError> {
        let response = self
            .send("GET", url, vec![bearer(token)], None, 30)
            .await
            .map_err(|e| {
                fail(
                    format!(
                        "{label} could not be reached: {}",
                        reason(None, &e, secrets)
                    ),
                    502,
                )
            })?;
        if response.ok() {
            return Err(fail(taken_message, 409));
        }
        if response.status != 404 {
            return Err(fail(
                format!(
                    "{label} could not confirm that the {} name is available (HTTP {}). Nothing was deployed.",
                    if label == "Cloudflare" {
                        "Worker"
                    } else if label == "Deno Deploy" {
                        "app"
                    } else {
                        "project"
                    },
                    response.status
                ),
                502,
            ));
        }
        Ok(())
    }

    async fn deploy_vercel(&self, input: &DeployInput, access: &str) -> Result<Made, GatewayError> {
        let region = match input.region.as_deref() {
            Some(r)
                if r.is_ascii()
                    && r.len() == 4
                    && r[..3].chars().all(|c| c.is_ascii_lowercase())
                    && r[3..].chars().all(|c| c.is_ascii_digit()) =>
            {
                r.to_string()
            }
            _ => "fra1".into(),
        };
        let name = named(input, &format!("polygate-relay-{region}"))?;
        let secrets = [input.token.as_str(), access];
        let team = input
            .team_id
            .as_ref()
            .map(|t| format!("&teamId={}", encode_uri_component(t)))
            .unwrap_or_default();
        let team_query = input
            .team_id
            .as_ref()
            .map(|t| format!("?teamId={}", encode_uri_component(t)))
            .unwrap_or_default();
        let node = input.runtime.as_deref() == Some("node");
        let mut config = serde_json::Map::new();
        if !node {
            config.insert("bunVersion".into(), json!("1.x"));
        }
        config.insert("regions".into(), json!([region]));
        config.insert(
            "rewrites".into(),
            json!([{ "source": "/(.*)", "destination": "/api/relay" }]),
        );
        config.insert(
            "functions".into(),
            json!({ "api/relay.js": { "maxDuration": 300 } }),
        );
        let config = Value::Object(config).to_string();
        if input.update.is_none() {
            self.assert_name_free(
                "Vercel",
                format!(
                    "https://api.vercel.com/v9/projects/{}{team_query}",
                    encode_uri_component(&name)
                ),
                &input.token,
                &secrets,
                format!(
                    "A Vercel project named \"{name}\" already exists in this account. Choose another name, or leave the name empty for a generated one."
                ),
            )
            .await?;
        }
        let mut package = serde_json::Map::new();
        package.insert("name".into(), json!(name));
        if node {
            package.insert("type".into(), json!("module"));
        }
        package.insert("private".into(), json!(true));
        let created = self
            .api(
                "Vercel",
                "POST",
                format!(
                    "https://api.vercel.com/v13/deployments?skipAutoDetectionConfirmation=1{team}"
                ),
                json_headers(&input.token),
                Some(
                    json!({
                        "name": name,
                        "target": "production",
                        "regions": [region],
                        "projectSettings": { "framework": null, "serverlessFunctionRegion": region },
                        "env": { "POLYGATE_RELAY_TOKEN": access },
                        "files": [
                            { "file": "api/relay.js", "data": VERCEL_TEMPLATE, "encoding": "utf-8" },
                            { "file": "vercel.json", "data": config, "encoding": "utf-8" },
                            { "file": "package.json", "data": Value::Object(package).to_string(), "encoding": "utf-8" },
                        ],
                    })
                    .to_string()
                    .into_bytes(),
                ),
                &secrets,
                &[],
            )
            .await?;
        let created_id = js_string(created.get("id"));
        let mut deployment = created;
        let until = now_ms() + 120_000;
        while js_string(deployment.get("readyState")) != "READY" && now_ms() < until {
            let state = js_string(deployment.get("readyState"));
            if state == "ERROR" || state == "CANCELED" {
                let message = js_string(deployment.get("errorMessage"));
                return Err(fail(
                    format!(
                        "Vercel could not build the relay ({state}{}).",
                        if message.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", reason(None, &message, &secrets))
                        }
                    ),
                    502,
                ));
            }
            tokio::time::sleep(self.poll).await;
            deployment = self
                .api(
                    "Vercel",
                    "GET",
                    format!(
                        "https://api.vercel.com/v13/deployments/{created_id}?{}",
                        team.strip_prefix('&').unwrap_or_default()
                    ),
                    json_headers(&input.token),
                    None,
                    &secrets,
                    &[],
                )
                .await?;
        }
        if js_string(deployment.get("readyState")) != "READY" {
            return Err(fail(
                "Vercel did not finish the deployment within two minutes. Check the project in the Vercel dashboard.",
                502,
            ));
        }
        let aliases: Vec<String> = deployment
            .get("alias")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let alias = aliases
            .iter()
            .find(|a| a.ends_with(".vercel.app") && !has_deployment_hash(a))
            .cloned()
            .or_else(|| aliases.first().cloned())
            .unwrap_or_else(|| js_string(deployment.get("url")));
        Ok(Made {
            name,
            url: format!("https://{alias}"),
            buffered: false,
            runtime: if node { "node-bun-ciphers" } else { "bun" }.into(),
            region: Some(region),
            only: None,
            site_id: None,
            account: None,
        })
    }

    async fn deploy_netlify(
        &self,
        input: &DeployInput,
        access: &str,
    ) -> Result<Made, GatewayError> {
        let secrets = [input.token.as_str(), access];
        let base = "https://api.netlify.com/api/v1";
        let mut name = named(input, "polygate-relay")?;
        let site = if let Some(update) = &input.update {
            let site = self
                .api(
                    "Netlify",
                    "GET",
                    format!(
                        "{base}/sites/{}",
                        encode_uri_component(
                            update
                                .site_id
                                .as_deref()
                                .unwrap_or(&format!("{name}.netlify.app"))
                        )
                    ),
                    json_headers(&input.token),
                    None,
                    &secrets,
                    &[],
                )
                .await?;
            let site_name = js_string(site.get("name"));
            if !site_name.is_empty() {
                name = site_name;
            }
            site
        } else {
            let mut site = Value::Null;
            for _ in 0..3 {
                if !js_string(site.get("id")).is_empty() {
                    break;
                }
                let response = self
                    .send(
                        "POST",
                        format!("{base}/sites"),
                        json_headers(&input.token),
                        Some(json!({ "name": name }).to_string().into_bytes()),
                        60,
                    )
                    .await
                    .map_err(|e| {
                        fail(
                            format!(
                                "Netlify could not be reached: {}",
                                reason(None, &e, &secrets)
                            ),
                            502,
                        )
                    })?;
                if response.ok() {
                    site = response.json().unwrap_or_else(|| json!({}));
                } else if response.status == 422 {
                    name = format!(
                        "{}-{}",
                        slug(input.name.as_deref(), "polygate-relay"),
                        random_hex(2)
                    );
                } else {
                    let status = response.status;
                    return Err(fail(
                        format!(
                            "Netlify refused the request (HTTP {status}{}): {}",
                            if status == 401 {
                                ", check the token"
                            } else {
                                ""
                            },
                            reason(response.json().as_ref(), &response.text(), &secrets)
                        ),
                        if status == 401 { 400 } else { 502 },
                    ));
                }
            }
            site
        };
        let site_id = js_string(site.get("id"));
        if site_id.is_empty() {
            return Err(fail(
                "Netlify did not accept any site name; try a different one.",
                502,
            ));
        }
        // A new site starts behind Netlify's team login; the relay has
        // its own access token. Anything failing after creation
        // removes the half-made site (an update keeps its site).
        let publish = async {
            if input.update.is_none() {
                self.api(
                    "Netlify",
                    "PATCH",
                    format!("{base}/sites/{site_id}"),
                    json_headers(&input.token),
                    Some(json!({ "sso_login": false }).to_string().into_bytes()),
                    &secrets,
                    &[],
                )
                .await?;
                // The access token must exist before the function is
                // deployed, or it would start without it.
                let account = {
                    let by_id = js_string(site.get("account_id"));
                    if by_id.is_empty() {
                        js_string(site.get("account_slug"))
                    } else {
                        by_id
                    }
                };
                self.api(
                    "Netlify",
                    "POST",
                    format!("{base}/accounts/{account}/env?site_id={site_id}"),
                    json_headers(&input.token),
                    Some(
                        json!([{ "key": "POLYGATE_RELAY_TOKEN", "values": [{ "value": access, "context": "all" }] }])
                            .to_string()
                            .into_bytes(),
                    ),
                    &secrets,
                    &[],
                )
                .await?;
            }
            let html = "<!doctype html><title>Polygate relay</title>";
            let function_zip = zip_store(&[("relay.js", NETLIFY_TEMPLATE)]);
            let deploy = self
                .api(
                    "Netlify",
                    "POST",
                    format!("{base}/sites/{site_id}/deploys"),
                    json_headers(&input.token),
                    Some(
                        json!({
                            "files": { "/index.html": sha1_hex(html.as_bytes()) },
                            "functions": { "relay": sha256_hex(&function_zip) },
                        })
                        .to_string()
                        .into_bytes(),
                    ),
                    &secrets,
                    &[],
                )
                .await?;
            let deploy_id = js_string(deploy.get("id"));
            let octet = vec![
                bearer(&input.token),
                ("content-type".into(), "application/octet-stream".into()),
            ];
            if deploy
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|r| !r.is_empty())
            {
                self.api(
                    "Netlify",
                    "PUT",
                    format!("{base}/deploys/{deploy_id}/files/index.html"),
                    octet.clone(),
                    Some(html.as_bytes().to_vec()),
                    &secrets,
                    &[],
                )
                .await?;
            }
            self.api(
                "Netlify",
                "PUT",
                format!("{base}/deploys/{deploy_id}/functions/relay?runtime=js"),
                octet,
                Some(function_zip),
                &secrets,
                &[],
            )
            .await?;
            let mut current = deploy;
            let until = now_ms() + 120_000;
            while js_string(current.get("state")) != "ready" && now_ms() < until {
                if js_string(current.get("state")) == "error" {
                    let message = js_string(current.get("error_message"));
                    return Err(fail(
                        format!(
                            "Netlify could not publish the relay: {}",
                            reason(
                                None,
                                if message.is_empty() {
                                    "deploy error"
                                } else {
                                    &message
                                },
                                &secrets,
                            )
                        ),
                        502,
                    ));
                }
                tokio::time::sleep(self.poll).await;
                current = self
                    .api(
                        "Netlify",
                        "GET",
                        format!("{base}/deploys/{deploy_id}"),
                        json_headers(&input.token),
                        None,
                        &secrets,
                        &[],
                    )
                    .await?;
            }
            if js_string(current.get("state")) != "ready" {
                return Err(fail(
                    "Netlify did not finish the deployment within two minutes. Check the site in the Netlify dashboard.",
                    502,
                ));
            }
            Ok::<(), GatewayError>(())
        }
        .await;
        if let Err(error) = publish {
            if input.update.is_none() {
                let _ = self
                    .send(
                        "DELETE",
                        format!("{base}/sites/{site_id}"),
                        json_headers(&input.token),
                        None,
                        30,
                    )
                    .await;
            }
            return Err(error);
        }
        let host = {
            let domain = js_string(site.get("default_domain"));
            if !domain.is_empty() {
                domain
            } else {
                let ssl = js_string(site.get("ssl_url"));
                if !ssl.is_empty() {
                    ssl.trim_start_matches("https://").to_string()
                } else {
                    format!("{name}.netlify.app")
                }
            }
        };
        Ok(Made {
            name,
            url: format!("https://{host}/.netlify/functions/relay"),
            buffered: true,
            runtime: "node-bun-ciphers".into(),
            region: None,
            only: None,
            site_id: Some(site_id),
            account: None,
        })
    }

    async fn deploy_cloudflare(
        &self,
        input: &DeployInput,
        access: &str,
    ) -> Result<Made, GatewayError> {
        let account = input
            .account_id
            .clone()
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        if account.len() != 32 || !account.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(GatewayError::new(
                400,
                "Enter the Cloudflare Account ID: 32 letters and digits, shown in the dashboard under Workers & Pages",
            ));
        }
        let secrets = [input.token.as_str(), access];
        let base = format!("https://api.cloudflare.com/client/v4/accounts/{account}");
        let name = named(input, "polygate-relay")?;
        let subdomain = self
            .api(
                "Cloudflare",
                "GET",
                format!("{base}/workers/subdomain"),
                vec![bearer(&input.token)],
                None,
                &secrets,
                &[],
            )
            .await?;
        let subdomain = js_string(subdomain.pointer("/result/subdomain"));
        if subdomain.is_empty() {
            return Err(fail(
                "This Cloudflare account has no workers.dev address yet. Open Workers & Pages in the Cloudflare dashboard once to create it, then deploy again.",
                400,
            ));
        }
        if input.update.is_none() {
            self.assert_name_free(
                "Cloudflare",
                format!("{base}/workers/scripts/{}", encode_uri_component(&name)),
                &input.token,
                &secrets,
                format!(
                    "A Worker named \"{name}\" already exists in this Cloudflare account. Choose another name, or leave the name empty for a generated one."
                ),
            )
            .await?;
        }
        let metadata = json!({
            "main_module": "worker.js",
            "compatibility_date": "2025-01-01",
            "bindings": [{ "type": "secret_text", "name": "RELAY_TOKEN", "text": access }],
        })
        .to_string();
        let boundary = format!("----polygate-relay-{}", random_hex(16));
        let mut form: Vec<u8> = Vec::new();
        form.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{metadata}\r\n"
            )
            .as_bytes(),
        );
        form.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"worker.js\"; filename=\"worker.js\"\r\nContent-Type: application/javascript+module\r\n\r\n"
            )
            .as_bytes(),
        );
        form.extend_from_slice(CLOUDFLARE_TEMPLATE.as_bytes());
        form.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        // A failed upload does not establish ownership: never delete a
        // name after an uncertain write.
        let mut uploaded = false;
        let attempt = async {
            self.api(
                "Cloudflare",
                "PUT",
                format!("{base}/workers/scripts/{}", encode_uri_component(&name)),
                vec![
                    bearer(&input.token),
                    (
                        "content-type".into(),
                        format!("multipart/form-data; boundary={boundary}"),
                    ),
                ],
                Some(form),
                &secrets,
                &[],
            )
            .await?;
            uploaded = true;
            self.api(
                "Cloudflare",
                "POST",
                format!(
                    "{base}/workers/scripts/{}/subdomain",
                    encode_uri_component(&name)
                ),
                json_headers(&input.token),
                Some(json!({ "enabled": true }).to_string().into_bytes()),
                &secrets,
                &[],
            )
            .await?;
            Ok::<(), GatewayError>(())
        }
        .await;
        if let Err(error) = attempt {
            if input.update.is_none() && uploaded {
                let _ = self
                    .send(
                        "DELETE",
                        format!("{base}/workers/scripts/{}", encode_uri_component(&name)),
                        vec![bearer(&input.token)],
                        None,
                        30,
                    )
                    .await;
            }
            return Err(error);
        }
        Ok(Made {
            url: format!("https://{name}.{subdomain}.workers.dev"),
            name,
            buffered: false,
            runtime: "cloudflare-worker".into(),
            region: None,
            only: Some("kilo".into()),
            site_id: None,
            account: Some(account),
        })
    }

    async fn deploy_deno(&self, input: &DeployInput, access: &str) -> Result<Made, GatewayError> {
        let org = normalize_deno_org(input.account_id.as_deref());
        if !valid_platform_name(&org) {
            return Err(GatewayError::new(
                400,
                "Enter your Deno Deploy organization domain or slug (for example, your-org.deno.net)",
            ));
        }
        let secrets = [input.token.as_str(), access];
        let base = "https://api.deno.com/v2";
        let name = named(input, "polygate-relay")?;
        let mut app_id = input
            .update
            .as_ref()
            .and_then(|u| u.site_id.clone())
            .unwrap_or_default();
        if input.update.is_none() {
            self.assert_name_free(
                "Deno Deploy",
                format!("{base}/apps/{}", encode_uri_component(&name)),
                &input.token,
                &secrets,
                format!(
                    "A Deno Deploy app named \"{name}\" already exists. Choose another name, or leave the name empty for a generated one."
                ),
            )
            .await?;
            let created = self
                .api(
                    "Deno Deploy",
                    "POST",
                    format!("{base}/apps"),
                    json_headers(&input.token),
                    Some(
                        json!({
                            "slug": name,
                            "labels": { "custom.kind": "polygate-relay" },
                            "config": { "install": "deno install", "runtime": { "type": "dynamic", "entrypoint": "main.ts" } },
                        })
                        .to_string()
                        .into_bytes(),
                    ),
                    &secrets,
                    &[],
                )
                .await?;
            app_id = js_string(created.get("id"));
            if app_id.is_empty() {
                app_id = name.clone();
            }
        } else if app_id.is_empty() {
            let info = self
                .api(
                    "Deno Deploy",
                    "GET",
                    format!("{base}/apps/{}", encode_uri_component(&name)),
                    vec![bearer(&input.token)],
                    None,
                    &secrets,
                    &[],
                )
                .await?;
            app_id = js_string(info.get("id"));
            if app_id.is_empty() {
                app_id = name.clone();
            }
        }
        let baked = DENO_TEMPLATE.replacen(
            "\"__POLYGATE_RELAY_TOKEN__\"",
            &serde_json::to_string(access).unwrap_or_default(),
            1,
        );
        let attempt = async {
            let revision = self
                .api(
                    "Deno Deploy",
                    "POST",
                    format!("{base}/apps/{}/deploy", encode_uri_component(&app_id)),
                    json_headers(&input.token),
                    Some(
                        json!({ "assets": { "main.ts": { "kind": "file", "content": baked, "encoding": "utf-8" } } })
                            .to_string()
                            .into_bytes(),
                    ),
                    &secrets,
                    &[],
                )
                .await?;
            let revision_id = js_string(revision.get("id"));
            if revision_id.is_empty() {
                return Err(fail("Deno Deploy did not return a revision ID.", 502));
            }
            let mut status = js_string(revision.get("status"));
            if status.is_empty() {
                status = "queued".into();
            }
            let until = now_ms() + 90_000;
            while (status == "queued" || status == "building") && now_ms() < until {
                tokio::time::sleep(self.poll).await;
                let revision = self
                    .api(
                        "Deno Deploy",
                        "GET",
                        format!("{base}/revisions/{}", encode_uri_component(&revision_id)),
                        vec![bearer(&input.token)],
                        None,
                        &secrets,
                        &[],
                    )
                    .await?;
                status = js_string(revision.get("status"));
            }
            if status != "succeeded" {
                return Err(fail(
                    if status == "queued" || status == "building" {
                        "Deno Deploy did not finish building the revision in time.".to_string()
                    } else {
                        format!("Deno Deploy revision finished with status \"{status}\".")
                    },
                    502,
                ));
            }
            Ok::<(), GatewayError>(())
        }
        .await;
        if let Err(error) = attempt {
            if input.update.is_none() && !app_id.is_empty() {
                let _ = self
                    .api(
                        "Deno Deploy",
                        "DELETE",
                        format!("{base}/apps/{}", encode_uri_component(&app_id)),
                        vec![bearer(&input.token)],
                        None,
                        &secrets,
                        &[404],
                    )
                    .await;
            }
            return Err(error);
        }
        Ok(Made {
            url: format!("https://{name}.{org}.deno.net"),
            name,
            buffered: false,
            runtime: "deno-deploy".into(),
            region: None,
            only: Some("kilo".into()),
            site_id: Some(app_id),
            account: Some(org),
        })
    }

    /// Calls the new relay once, with its token, for something that is
    /// not limited (the model catalog).
    pub async fn verify_relay(&self, url: &str, token: &str) -> (bool, u16) {
        let mut status = 0;
        for attempt in 0..8 {
            match self
                .send(
                    "GET",
                    url.to_string(),
                    vec![
                        ("x-relay-key".into(), token.to_string()),
                        ("x-relay-target".into(), "https://opencode.ai".into()),
                        ("x-relay-path".into(), "/inference/v1/models".into()),
                    ],
                    None,
                    15,
                )
                .await
            {
                Ok(response) => {
                    status = response.status;
                    if response.ok() {
                        return (true, status);
                    }
                }
                Err(_) => status = 0,
            }
            if attempt < 7 {
                tokio::time::sleep(self.verify).await;
            }
        }
        (false, status)
    }

    /// A new Worker is not live on every edge at once, so it must
    /// answer its ping several times in a row.
    async fn verify_worker(&self, url: &str, token: &str) -> (bool, u16) {
        let mut status = 0;
        let mut streak = 0;
        for attempt in 0..60 {
            if streak >= 4 {
                break;
            }
            match self
                .send(
                    "GET",
                    url.to_string(),
                    vec![
                        ("x-relay-key".into(), token.to_string()),
                        ("x-relay-control".into(), "ping".into()),
                    ],
                    None,
                    15,
                )
                .await
            {
                Ok(response) => {
                    status = response.status;
                    let is_json = response
                        .header("content-type")
                        .is_some_and(|c| c.contains("json"));
                    streak = if response.ok() && is_json {
                        streak + 1
                    } else {
                        0
                    };
                }
                Err(_) => streak = 0,
            }
            if streak < 4 && attempt < 59 {
                tokio::time::sleep(self.verify).await;
            }
        }
        (streak >= 4, status)
    }

    pub async fn deploy_relay(&self, input: &DeployInput) -> Result<DeployResult, GatewayError> {
        if !PLATFORMS.contains(&input.platform.as_str()) {
            return Err(GatewayError::new(
                400,
                "Choose Vercel, Netlify, Cloudflare or Deno Deploy",
            ));
        }
        let token = input.token.trim().to_string();
        if token.len() < 8 {
            return Err(GatewayError::new(400, "Enter the platform API token"));
        }
        let mut input = input.clone();
        input.token = token;
        let access = input
            .update
            .as_ref()
            .map(|u| u.access.clone())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(access_token);
        let made = match input.platform.as_str() {
            "netlify" => self.deploy_netlify(&input, &access).await?,
            "cloudflare" => self.deploy_cloudflare(&input, &access).await?,
            "deno" => self.deploy_deno(&input, &access).await?,
            _ => self.deploy_vercel(&input, &access).await?,
        };
        let (reachable, status) = if input.platform == "cloudflare" || input.platform == "deno" {
            self.verify_worker(&made.url, &access).await
        } else {
            self.verify_relay(&made.url, &access).await
        };
        let worker_detail = if input.platform == "deno" {
            "The Deno Deploy relay answered its status check through its access token. It forwards to Z.ai, Kilo, and custom providers."
        } else {
            "The Worker answered its status check several times in a row through its access token. It forwards to any public HTTPS host except OpenCode traffic, which Polygate does not send it."
        };
        let detail = if reachable {
            if input.platform == "cloudflare" || input.platform == "deno" {
                worker_detail.to_string()
            } else {
                "The relay answered a catalog request through its access token.".into()
            }
        } else {
            format!(
                "The relay was deployed but did not answer yet (HTTP {}). Give it a minute and use Test.",
                if status == 0 {
                    "no answer".to_string()
                } else {
                    status.to_string()
                }
            )
        };
        Ok(DeployResult {
            platform: input.platform.clone(),
            name: made.name,
            url: made.url,
            access_token: access,
            buffered: made.buffered,
            runtime: made.runtime,
            region: made.region,
            only: made.only,
            site_id: made.site_id,
            account: made.account,
            reachable,
            status,
            detail,
        })
    }

    /// What the Vercel account allows (published plan limits).
    pub async fn inspect_vercel(
        &self,
        raw_token: &str,
        team_id: Option<&str>,
    ) -> Result<Value, GatewayError> {
        let token = raw_token.trim();
        if token.len() < 8 {
            return Err(GatewayError::new(400, "Enter the platform API token"));
        }
        let secrets = [token];
        let teams = self
            .api(
                "Vercel",
                "GET",
                "https://api.vercel.com/v2/teams".into(),
                vec![bearer(token)],
                None,
                &secrets,
                &[],
            )
            .await?;
        let teams: Vec<Value> = teams
            .get("teams")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let team = match team_id {
            Some(wanted) => teams
                .iter()
                .find(|t| js_string(t.get("id")) == wanted || js_string(t.get("slug")) == wanted),
            None => teams.first(),
        };
        let plan = {
            let raw = team
                .and_then(|t| t.pointer("/billing/plan"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_lowercase();
            if raw.is_empty() {
                "unknown".into()
            } else {
                raw
            }
        };
        let scope = team
            .map(|t| js_string(t.get("id")))
            .filter(|id| !id.is_empty())
            .map(|id| format!("&teamId={}", encode_uri_component(&id)))
            .unwrap_or_default();
        let list = self
            .api(
                "Vercel",
                "GET",
                format!("https://api.vercel.com/v9/projects?limit=100{scope}"),
                vec![bearer(token)],
                None,
                &secrets,
                &[],
            )
            .await?;
        let limits = match plan.as_str() {
            "hobby" => {
                Some(json!({ "regionsPerProject": 1, "deploymentsPerDay": 100, "projects": 200 }))
            }
            "pro" => {
                Some(json!({ "regionsPerProject": 5, "deploymentsPerDay": 6000, "projects": null }))
            }
            "enterprise" => Some(
                json!({ "regionsPerProject": 99, "deploymentsPerDay": 24000, "projects": null }),
            ),
            _ => None,
        };
        let mut out = json!({
            "plan": plan,
            "team": team.map(|t| js_string(t.get("slug"))).unwrap_or_default(),
            "teams": teams.len(),
            "projects": list.get("projects").and_then(Value::as_array).map(|p| p.len()).unwrap_or(0),
            "projectsMore": list.pointer("/pagination/next").is_some_and(|v| match v {
                Value::Null | Value::Bool(false) => false,
                Value::Number(n) => n.as_f64() != Some(0.0),
                Value::String(text) => !text.is_empty(),
                _ => true,
            }),
        });
        if let Some(limits) = limits {
            out["limits"] = limits;
        }
        Ok(out)
    }

    /// Removes what deploy made on the platform. Already gone (404)
    /// counts as removed.
    pub async fn remove_from_platform(
        &self,
        platform: &str,
        raw_token: &str,
        name: &str,
        site_id: Option<&str>,
        account_id: Option<&str>,
        team_id: Option<&str>,
    ) -> Result<(), GatewayError> {
        if !PLATFORMS.contains(&platform) {
            return Err(GatewayError::new(
                400,
                "Choose Vercel, Netlify, Cloudflare or Deno Deploy",
            ));
        }
        let token = raw_token.trim();
        if token.len() < 8 {
            return Err(GatewayError::new(400, "Enter the platform API token"));
        }
        if !valid_platform_name(name) {
            return Err(GatewayError::new(
                400,
                "This relay has no usable platform name to remove",
            ));
        }
        let secrets = [token];
        let gone = [404];
        match platform {
            "vercel" => {
                let team = team_id
                    .map(|t| format!("?teamId={}", encode_uri_component(t)))
                    .unwrap_or_default();
                self.api(
                    "Vercel",
                    "DELETE",
                    format!(
                        "https://api.vercel.com/v9/projects/{}{team}",
                        encode_uri_component(name)
                    ),
                    vec![bearer(token)],
                    None,
                    &secrets,
                    &gone,
                )
                .await?;
            }
            "netlify" => {
                self.api(
                    "Netlify",
                    "DELETE",
                    format!(
                        "https://api.netlify.com/api/v1/sites/{}",
                        encode_uri_component(site_id.unwrap_or(&format!("{name}.netlify.app")))
                    ),
                    vec![bearer(token)],
                    None,
                    &secrets,
                    &gone,
                )
                .await?;
            }
            "deno" => {
                self.api(
                    "Deno Deploy",
                    "DELETE",
                    format!(
                        "https://api.deno.com/v2/apps/{}",
                        encode_uri_component(site_id.unwrap_or(name))
                    ),
                    vec![bearer(token)],
                    None,
                    &secrets,
                    &gone,
                )
                .await?;
            }
            _ => {
                let account = account_id.unwrap_or_default().trim().to_lowercase();
                if account.len() != 32 || !account.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(GatewayError::new(
                        400,
                        "Enter the Cloudflare Account ID: 32 letters and digits, shown in the dashboard under Workers & Pages",
                    ));
                }
                self.api(
                    "Cloudflare",
                    "DELETE",
                    format!(
                        "https://api.cloudflare.com/client/v4/accounts/{account}/workers/scripts/{}",
                        encode_uri_component(name)
                    ),
                    vec![bearer(token)],
                    None,
                    &secrets,
                    &gone,
                )
                .await?;
            }
        }
        Ok(())
    }
}

/// /-[a-z0-9]{9}-/ — a deployment-hash alias, not the stable one.
fn has_deployment_hash(alias: &str) -> bool {
    let bytes = alias.as_bytes();
    bytes.windows(11).any(|w| {
        w[0] == b'-'
            && w[10] == b'-'
            && w[1..10]
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

fn normalize_deno_org(raw: Option<&str>) -> String {
    let value = raw.unwrap_or_default().trim().to_lowercase();
    let value = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(&value);
    value
        .split('/')
        .next()
        .unwrap_or_default()
        .split('.')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const TOKEN: &str = "platform-api-token-123456";
    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

    type AnswerFn = Box<dyn Fn(&Call) -> Option<PlatformResponse> + Send + Sync>;

    #[derive(Clone)]
    struct Call {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    }
    impl Call {
        fn json_body(&self) -> Value {
            serde_json::from_slice(self.body.as_deref().unwrap_or_default()).unwrap_or(json!({}))
        }
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    /// Recording fake platform, mirroring relay-deploy.test.ts:
    /// existence checks 404 unless the name is taken; the relay
    /// itself answers verification (x-relay-key, non-API URL).
    struct Fake {
        calls: Mutex<Vec<Call>>,
        taken: Vec<String>,
        answer: AnswerFn,
    }
    fn ok(data: Value) -> PlatformResponse {
        PlatformResponse {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: data.to_string().into_bytes(),
        }
    }
    fn status(code: u16, data: Value) -> PlatformResponse {
        PlatformResponse {
            status: code,
            headers: vec![("content-type".into(), "application/json".into())],
            body: data.to_string().into_bytes(),
        }
    }
    #[async_trait]
    impl PlatformHttp for Fake {
        async fn send(&self, request: PlatformRequest) -> Result<PlatformResponse, String> {
            let call = Call {
                method: request.method,
                url: request.url,
                headers: request.headers,
                body: request.body,
            };
            self.calls.lock().unwrap().push(call.clone());
            let is_api = call.url.starts_with("https://api.vercel.com/")
                || call.url.starts_with("https://api.netlify.com/")
                || call.url.starts_with("https://api.cloudflare.com/")
                || call.url.starts_with("https://api.deno.com/");
            if call.method == "GET" && is_api {
                for marker in ["/v9/projects/", "/workers/scripts/", "/v2/apps/"] {
                    if let Some(rest) = call.url.split(marker).nth(1) {
                        if !rest.contains('/') && !rest.contains('?') {
                            return Ok(if self.taken.iter().any(|t| t == "*") {
                                // Test sentinel: existence check itself fails.
                                status(503, json!({ "error": "lookup unavailable" }))
                            } else if self.taken.iter().any(|t| t == rest) {
                                ok(json!({ "id": "existing" }))
                            } else {
                                status(404, json!({ "error": "not found" }))
                            });
                        }
                    }
                }
            }
            if !is_api && call.header("x-relay-key").is_some() {
                return Ok(ok(json!({ "data": [] })));
            }
            Ok((self.answer)(&call).unwrap_or_else(|| status(404, json!({}))))
        }
    }
    fn make_deployer(
        taken: Vec<String>,
        answer: impl Fn(&Call) -> Option<PlatformResponse> + Send + Sync + 'static,
    ) -> (RelayDeployer, Arc<Fake>) {
        let fake = Arc::new(Fake {
            calls: Mutex::new(Vec::new()),
            taken,
            answer: Box::new(answer),
        });
        let mut deployer = RelayDeployer::new(fake.clone());
        deployer.poll = Duration::from_millis(1);
        deployer.verify = Duration::from_millis(1);
        (deployer, fake)
    }
    fn input(platform: &str) -> DeployInput {
        DeployInput {
            platform: platform.into(),
            token: TOKEN.into(),
            ..Default::default()
        }
    }

    #[test]
    fn templates_embedded_and_zip_and_hashes() {
        assert!(VERCEL_TEMPLATE.contains("x-relay-runtime"));
        assert!(NETLIFY_TEMPLATE.contains("exports.handler"));
        assert!(CLOUDFLARE_TEMPLATE.contains("DEFAULT_HOSTS = '*'"));
        assert!(DENO_TEMPLATE.contains("\"__POLYGATE_RELAY_TOKEN__\""));
        let zip = zip_store(&[("a.js", "exports.x = 1;\n"), ("dir/b.txt", "héllo")]);
        let eocd = zip.len() - 22;
        assert_eq!(
            u32::from_le_bytes(zip[eocd..eocd + 4].try_into().unwrap()),
            0x0605_4b50
        );
        assert_eq!(
            u16::from_le_bytes(zip[eocd + 10..eocd + 12].try_into().unwrap()),
            2
        );
        let mut off = 0usize;
        let mut names = Vec::new();
        while u32::from_le_bytes(zip[off..off + 4].try_into().unwrap()) == 0x0403_4b50 {
            let size = u32::from_le_bytes(zip[off + 18..off + 22].try_into().unwrap()) as usize;
            let nl = u16::from_le_bytes(zip[off + 26..off + 28].try_into().unwrap()) as usize;
            let crc = u32::from_le_bytes(zip[off + 14..off + 18].try_into().unwrap());
            let data = &zip[off + 30 + nl..off + 30 + nl + size];
            assert_eq!(crc32(data), crc);
            names.push(String::from_utf8_lossy(&zip[off + 30..off + 30 + nl]).into_owned());
            off += 30 + nl + size;
        }
        assert_eq!(names, ["a.js", "dir/b.txt"]);
        assert_eq!(
            u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize,
            off
        );
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(slug(Some("My Relay!"), "x"), "my-relay");
        assert!(slug(None, "polygate-relay").starts_with("polygate-relay-"));
    }

    #[tokio::test]
    async fn vercel_deploy_bun_and_node_and_validation() {
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(if c.method == "POST" {
                ok(json!({ "id": "dpl_1", "readyState": "QUEUED" }))
            } else {
                ok(
                    json!({ "id": "dpl_1", "readyState": "READY", "alias": ["my-relay-abc123def-team.vercel.app", "my-relay.vercel.app"], "url": "x.vercel.app" }),
                )
            })
        });
        let mut req = input("vercel");
        req.name = Some("my-relay".into());
        req.region = Some("iad1".into());
        let result = deployer.deploy_relay(&req).await.unwrap();
        assert_eq!(result.url, "https://my-relay.vercel.app");
        assert_eq!(result.runtime, "bun");
        assert!(result.reachable);
        let calls = fake.calls.lock().unwrap().clone();
        let post = calls.iter().find(|c| c.method == "POST").unwrap();
        let body = post.json_body();
        assert_eq!(body["target"], "production");
        assert_eq!(body["env"]["POLYGATE_RELAY_TOKEN"], result.access_token);
        assert_eq!(body["projectSettings"]["serverlessFunctionRegion"], "iad1");
        let config: Value = serde_json::from_str(
            body["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["file"] == "vercel.json")
                .unwrap()["data"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(config["bunVersion"], "1.x");
        assert_eq!(config["regions"], json!(["iad1"]));

        // Validation happens before anything is sent.
        let (deployer, fake) = make_deployer(vec![], |_| None);
        assert!(deployer.deploy_relay(&input("heroku")).await.is_err());
        let mut short = input("vercel");
        short.token = "x".into();
        assert!(deployer.deploy_relay(&short).await.is_err());
        assert!(fake.calls.lock().unwrap().is_empty());

        // Node runtime: no bunVersion, package type module.
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(if c.method == "POST" {
                ok(json!({ "id": "dpl_3", "readyState": "QUEUED" }))
            } else {
                ok(
                    json!({ "id": "dpl_3", "readyState": "READY", "alias": ["my-node-relay.vercel.app"], "url": "x.vercel.app" }),
                )
            })
        });
        let mut req = input("vercel");
        req.name = Some("my-node-relay".into());
        req.runtime = Some("node".into());
        let result = deployer.deploy_relay(&req).await.unwrap();
        assert_eq!(result.runtime, "node-bun-ciphers");
        let calls = fake.calls.lock().unwrap().clone();
        let body = calls
            .iter()
            .find(|c| c.method == "POST")
            .unwrap()
            .json_body();
        let config: Value = serde_json::from_str(
            body["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["file"] == "vercel.json")
                .unwrap()["data"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert!(config.get("bunVersion").is_none());
        assert_eq!(config["functions"]["api/relay.js"]["maxDuration"], 300);
        let package: Value = serde_json::from_str(
            body["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["file"] == "package.json")
                .unwrap()["data"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(package["type"], "module");

        // Failed build reported with its message.
        let (deployer, _) = make_deployer(vec![], |c| {
            Some(if c.method == "POST" {
                ok(json!({ "id": "dpl_2", "readyState": "QUEUED" }))
            } else {
                ok(json!({ "id": "dpl_2", "readyState": "ERROR", "errorMessage": "Build failed" }))
            })
        });
        let error = deployer.deploy_relay(&input("vercel")).await.unwrap_err();
        assert!(error.message.contains("Build failed"), "{}", error.message);
    }

    #[tokio::test]
    async fn inspect_vercel_plan_limits() {
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(if c.url.contains("/v2/teams") {
                ok(
                    json!({ "teams": [{ "id": "team_1", "slug": "me", "billing": { "plan": "hobby" } }] }),
                )
            } else {
                ok(json!({ "projects": [{}, {}, {}], "pagination": {} }))
            })
        });
        let plan = deployer.inspect_vercel(TOKEN, None).await.unwrap();
        assert_eq!(plan["plan"], "hobby");
        assert_eq!(plan["team"], "me");
        assert_eq!(plan["projects"], 3);
        assert_eq!(plan["projectsMore"], false);
        assert_eq!(plan["limits"]["regionsPerProject"], 1);
        assert_eq!(plan["limits"]["deploymentsPerDay"], 100);
        assert_eq!(plan["limits"]["projects"], 200);
        let calls = fake.calls.lock().unwrap().clone();
        assert!(calls[1].url.contains("teamId=team_1"));
        assert_eq!(
            calls[0].header("authorization"),
            Some(&*format!("Bearer {TOKEN}"))
        );
        assert!(deployer.inspect_vercel("x", None).await.is_err());
    }

    #[tokio::test]
    async fn netlify_deploy_order_zip_and_cleanup() {
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(if c.url.ends_with("/api/v1/sites") && c.method == "POST" {
                ok(
                    json!({ "id": "s1", "account_id": "acct", "default_domain": "my-relay.netlify.app" }),
                )
            } else if c.url.ends_with("/sites/s1/deploys") && c.method == "POST" {
                ok(json!({ "id": "d1", "state": "uploading", "required": ["x"] }))
            } else if c.url.ends_with("/deploys/d1") && c.method == "GET" {
                ok(json!({ "id": "d1", "state": "ready" }))
            } else {
                ok(json!({}))
            })
        });
        let mut req = input("netlify");
        req.name = Some("my-relay".into());
        let result = deployer.deploy_relay(&req).await.unwrap();
        assert_eq!(
            result.url,
            "https://my-relay.netlify.app/.netlify/functions/relay"
        );
        assert!(result.buffered);
        assert_eq!(result.runtime, "node-bun-ciphers");
        let calls = fake.calls.lock().unwrap().clone();
        let order: Vec<String> = calls
            .iter()
            .filter(|c| c.url.starts_with("https://api.netlify.com/"))
            .map(|c| {
                format!(
                    "{} {}",
                    c.method,
                    c.url
                        .replace("https://api.netlify.com/api/v1", "")
                        .split('?')
                        .next()
                        .unwrap()
                )
            })
            .collect();
        assert_eq!(
            &order[..4],
            [
                "POST /sites",
                "PATCH /sites/s1",
                "POST /accounts/acct/env",
                "POST /sites/s1/deploys"
            ]
        );
        let env = calls
            .iter()
            .find(|c| c.url.contains("/env"))
            .unwrap()
            .json_body();
        assert_eq!(env[0]["values"][0]["value"], result.access_token);
        let function = calls
            .iter()
            .find(|c| c.url.contains("/functions/relay"))
            .unwrap();
        let zip = function.body.clone().unwrap();
        assert_eq!(
            u32::from_le_bytes(zip[..4].try_into().unwrap()),
            0x0403_4b50
        );
        assert!(String::from_utf8_lossy(&zip).contains("exports.handler"));

        // A failing step removes the half-made site.
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(if c.url.ends_with("/api/v1/sites") && c.method == "POST" {
                ok(json!({ "id": "s2", "account_id": "acct" }))
            } else if c.method == "DELETE" {
                ok(json!({}))
            } else {
                status(500, json!({ "message": "nope" }))
            })
        });
        let error = deployer.deploy_relay(&input("netlify")).await.unwrap_err();
        assert!(error.message.contains("nope"));
        assert!(fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.method == "DELETE" && c.url.ends_with("/sites/s2")));
    }

    #[tokio::test]
    async fn cloudflare_deploy_secret_subdomain_and_cleanup() {
        let cf = format!("https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}");
        let (deployer, fake) = make_deployer(vec![], {
            let cf = cf.clone();
            move |c| {
                Some(if c.url == format!("{cf}/workers/subdomain") {
                    ok(json!({ "success": true, "result": { "subdomain": "acme" } }))
                } else if c.url.ends_with("/subdomain") && c.method == "POST" {
                    ok(json!({ "success": true, "result": { "enabled": true } }))
                } else {
                    ok(json!({ "success": true, "result": {} }))
                })
            }
        });
        let mut req = input("cloudflare");
        req.account_id = Some(ACCOUNT.into());
        req.name = Some("my-worker".into());
        let result = deployer.deploy_relay(&req).await.unwrap();
        assert_eq!(result.url, "https://my-worker.acme.workers.dev");
        assert_eq!(result.runtime, "cloudflare-worker");
        assert_eq!(result.only.as_deref(), Some("kilo"));
        assert!(result.reachable);
        let calls = fake.calls.lock().unwrap().clone();
        let put = calls.iter().find(|c| c.method == "PUT").unwrap();
        assert_eq!(put.url, format!("{cf}/workers/scripts/my-worker"));
        let form = String::from_utf8_lossy(put.body.as_deref().unwrap()).into_owned();
        assert!(form.contains("\"main_module\":\"worker.js\""));
        assert!(form.contains(&format!(
            "{{\"type\":\"secret_text\",\"name\":\"RELAY_TOKEN\",\"text\":\"{}\"}}",
            result.access_token
        )));
        assert!(form.contains("DEFAULT_HOSTS = '*'"));
        assert!(calls.iter().all(|c| !c.url.contains(TOKEN)));
        // Status check passed several times in a row.
        assert!(
            calls
                .iter()
                .filter(|c| !c.url.starts_with("https://api.cloudflare.com/"))
                .count()
                >= 4
        );

        // Account ID checked first; missing workers.dev explained.
        let (deployer, fake) = make_deployer(vec![], |_| {
            Some(ok(json!({ "success": true, "result": {} })))
        });
        let mut req = input("cloudflare");
        req.account_id = Some("not-an-id".into());
        assert!(deployer
            .deploy_relay(&req)
            .await
            .unwrap_err()
            .message
            .contains("Account ID"));
        assert!(fake.calls.lock().unwrap().is_empty());
        req.account_id = Some(ACCOUNT.into());
        assert!(deployer
            .deploy_relay(&req)
            .await
            .unwrap_err()
            .message
            .contains("workers.dev address"));

        // Subdomain enable failure removes the confirmed upload;
        // the platform token never appears in the error.
        let (deployer, fake) = make_deployer(vec![], {
            let cf = cf.clone();
            move |c| {
                Some(if c.url == format!("{cf}/workers/subdomain") {
                    ok(json!({ "result": { "subdomain": "acme" } }))
                } else if c.url.ends_with("/subdomain") && c.method == "POST" {
                    status(
                        400,
                        json!({ "errors": [{ "message": "subdomain refused" }] }),
                    )
                } else {
                    ok(json!({ "success": true }))
                })
            }
        });
        let mut req = input("cloudflare");
        req.account_id = Some(ACCOUNT.into());
        req.name = Some("half-made".into());
        let error = deployer.deploy_relay(&req).await.unwrap_err();
        assert!(error.message.contains("subdomain refused"));
        assert!(!error.message.contains(TOKEN));
        assert!(fake.calls.lock().unwrap().iter().any(|c| {
            c.method == "DELETE" && c.url == format!("{cf}/workers/scripts/half-made")
        }));

        // Uncertain upload (PUT refused) never deletes.
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(if c.url.ends_with("/workers/subdomain") {
                ok(json!({ "result": { "subdomain": "fixture" } }))
            } else if c.method == "PUT" {
                status(503, json!({ "errors": [{ "message": "write failed" }] }))
            } else {
                ok(json!({}))
            })
        });
        let mut req = input("cloudflare");
        req.account_id = Some(ACCOUNT.into());
        req.name = Some("uncertain".into());
        assert!(deployer.deploy_relay(&req).await.is_err());
        assert!(!fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.method == "DELETE"));
    }

    #[tokio::test]
    async fn taken_names_and_failed_existence_checks_change_nothing() {
        let (deployer, fake) = make_deployer(vec!["my-relay".into()], |_| {
            Some(ok(
                json!({ "id": "d1", "readyState": "READY", "alias": ["my-relay.vercel.app"] }),
            ))
        });
        let mut req = input("vercel");
        req.name = Some("my-relay".into());
        assert!(deployer
            .deploy_relay(&req)
            .await
            .unwrap_err()
            .message
            .contains("already exists"));
        assert!(fake.calls.lock().unwrap().iter().all(|c| c.method == "GET"));

        for platform in ["vercel", "cloudflare"] {
            let (deployer, fake) = make_deployer(vec!["*".into()], |c| {
                Some(if c.url.ends_with("/workers/subdomain") {
                    ok(json!({ "result": { "subdomain": "fixture" } }))
                } else {
                    status(503, json!({ "error": "lookup unavailable" }))
                })
            });
            let mut req = input(platform);
            req.name = Some("existing-project".into());
            req.account_id = Some(ACCOUNT.into());
            assert!(deployer
                .deploy_relay(&req)
                .await
                .unwrap_err()
                .message
                .contains("could not confirm"));
            assert!(fake.calls.lock().unwrap().iter().all(|c| c.method == "GET"));
        }
    }

    #[tokio::test]
    async fn deno_deploy_bakes_token_polls_and_removes() {
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(
                if c.url == "https://api.deno.com/v2/apps" && c.method == "POST" {
                    ok(json!({ "id": "app_123", "slug": "my-deno-relay" }))
                } else if c.url == "https://api.deno.com/v2/apps/app_123/deploy" {
                    ok(json!({ "id": "rev_1", "status": "queued" }))
                } else if c.url == "https://api.deno.com/v2/revisions/rev_1" {
                    ok(json!({ "id": "rev_1", "status": "succeeded" }))
                } else {
                    ok(json!({}))
                },
            )
        });
        let mut req = input("deno");
        req.account_id = Some("my-org.deno.net".into());
        req.name = Some("my-deno-relay".into());
        let result = deployer.deploy_relay(&req).await.unwrap();
        assert_eq!(result.url, "https://my-deno-relay.my-org.deno.net");
        assert_eq!(result.runtime, "deno-deploy");
        assert_eq!(result.site_id.as_deref(), Some("app_123"));
        assert_eq!(result.account.as_deref(), Some("my-org"));
        assert!(result.reachable);
        let calls = fake.calls.lock().unwrap().clone();
        let deploy = calls.iter().find(|c| c.url.ends_with("/deploy")).unwrap();
        let content = deploy.json_body()["assets"]["main.ts"]["content"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(content.contains(&result.access_token));
        assert!(content.contains("x-relay-runtime"));
        deployer
            .remove_from_platform("deno", TOKEN, "my-deno-relay", Some("app_123"), None, None)
            .await
            .unwrap();
        assert!(fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| { c.method == "DELETE" && c.url == "https://api.deno.com/v2/apps/app_123" }));

        // Failed revision cleans up the newly created app.
        let (deployer, fake) = make_deployer(vec![], |c| {
            Some(
                if c.url == "https://api.deno.com/v2/apps" && c.method == "POST" {
                    ok(json!({ "id": "app_bad", "slug": "bad-deno" }))
                } else if c.url.ends_with("/deploy") {
                    ok(json!({ "id": "rev_bad", "status": "failed" }))
                } else {
                    ok(json!({}))
                },
            )
        });
        let mut req = input("deno");
        req.account_id = Some("acme".into());
        req.name = Some("bad-deno".into());
        assert!(deployer
            .deploy_relay(&req)
            .await
            .unwrap_err()
            .message
            .contains("status \"failed\""));
        assert!(fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| { c.method == "DELETE" && c.url == "https://api.deno.com/v2/apps/app_bad" }));
    }

    #[tokio::test]
    async fn remove_from_platform_shapes_and_gone_counts() {
        let (deployer, fake) = make_deployer(vec![], |_| Some(status(404, json!({}))));
        deployer
            .remove_from_platform("vercel", TOKEN, "my-relay", None, None, Some("team_9"))
            .await
            .unwrap();
        deployer
            .remove_from_platform("netlify", TOKEN, "my-relay", Some("site-1"), None, None)
            .await
            .unwrap();
        deployer
            .remove_from_platform("cloudflare", TOKEN, "my-relay", None, Some(ACCOUNT), None)
            .await
            .unwrap();
        let urls: Vec<String> = fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|c| format!("{} {}", c.method, c.url))
            .collect();
        assert_eq!(
            urls,
            [
                "DELETE https://api.vercel.com/v9/projects/my-relay?teamId=team_9",
                "DELETE https://api.netlify.com/api/v1/sites/site-1",
                &format!(
                    "DELETE https://api.cloudflare.com/client/v4/accounts/{ACCOUNT}/workers/scripts/my-relay"
                ),
            ]
        );
        assert!(deployer
            .remove_from_platform("vercel", TOKEN, "Bad Name", None, None, None)
            .await
            .is_err());
    }
}
