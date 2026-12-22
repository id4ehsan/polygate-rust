//! `HttpsSettings` (types.ts:98) + apply-input validation and listener
//! planning from `backend/https.ts`. Pure functions; no I/O.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::Ipv4Addr;

pub const LETSENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const DAY_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HttpsMode {
    Off,
    Domain,
    Ip,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpsSettings {
    pub mode: HttpsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub http_port: u16,
    pub redirect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl Default for HttpsSettings {
    fn default() -> Self {
        // Original httpsConfig(): {mode:'off', httpPort:80, redirect:true, ...settings.https}
        Self {
            mode: HttpsMode::Off,
            domain: None,
            ip: None,
            email: None,
            port: None,
            http_port: 80,
            redirect: true,
            staging: None,
            issued_at: None,
            expires_at: None,
            last_error: None,
        }
    }
}

impl HttpsSettings {
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(443)
    }
    pub fn directory_url(&self, env_override: Option<&str>) -> String {
        if let Some(url) = env_override.filter(|u| !u.is_empty()) {
            return url.to_string();
        }
        if self.staging.unwrap_or(false) {
            LETSENCRYPT_STAGING.into()
        } else {
            LETSENCRYPT.into()
        }
    }
    /// Cert-file id for this mode (original `readTls`).
    pub fn cert_id(&self) -> Option<&'static str> {
        match self.mode {
            HttpsMode::Off => None,
            HttpsMode::Domain => Some("domain"),
            HttpsMode::Ip => Some("ip"),
            HttpsMode::Custom => Some("custom"),
        }
    }
    pub fn host_name(&self) -> Option<&str> {
        self.domain.as_deref().or(self.ip.as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub message: String,
    pub status: u16,
}
impl ConfigError {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: 400,
        }
    }
}
impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ConfigError {}

/// Original `privateV4`.
pub fn private_v4(ip: &str) -> bool {
    let Ok(ip) = ip.parse::<Ipv4Addr>() else {
        return true;
    };
    let p = ip.octets();
    p[0] == 10
        || p[0] == 127
        || p[0] == 0
        || (p[0] == 169 && p[1] == 254)
        || (p[0] == 172 && (16..=31).contains(&p[1]))
        || (p[0] == 192 && p[1] == 168)
        || (p[0] == 100 && (64..=127).contains(&p[1]))
        || p[0] >= 224
}

pub fn hostname_ok(h: &str) -> bool {
    // /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || tld.len() > 63 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    labels[..labels.len() - 1].iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn email_ok(email: &str) -> bool {
    // /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    let mut parts = email.splitn(2, '@');
    let (Some(local), Some(domain)) = (parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && !email.chars().any(char::is_whitespace)
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identifier {
    Dns(String),
    Ip(String),
}
impl Identifier {
    pub fn value(&self) -> &str {
        match self {
            Self::Dns(v) | Self::Ip(v) => v,
        }
    }
    /// IP certificates must use the `shortlived` profile (research §2).
    pub fn profile(&self) -> Option<&'static str> {
        match self {
            Self::Ip(_) => Some("shortlived"),
            Self::Dns(_) => None,
        }
    }
}

pub struct ApplyPlan {
    pub next: HttpsSettings,
    pub identifier: Option<Identifier>,
    pub custom: Option<(String, String)>,
}

/// Validation half of original `applyHttps` (everything before the job
/// starts). `detected_public_ip` is the caller's `detectPublicIp(true)`
/// result for ip mode with no explicit address; custom-cert PEM parsing
/// happens in [`crate::certs::inspect_custom`], called by the caller to
/// fill domain/ip — here we only require both PEMs present.
pub fn plan_apply(
    previous: &HttpsSettings,
    body: &Value,
    detected_public_ip: &str,
) -> Result<ApplyPlan, ConfigError> {
    let mode = body.get("mode").and_then(Value::as_str).unwrap_or_default();
    let mode = match mode {
        "domain" => HttpsMode::Domain,
        "ip" => HttpsMode::Ip,
        "custom" => HttpsMode::Custom,
        _ => return Err(ConfigError::bad("Choose domain, ip or custom")),
    };
    let port = body
        .get("port")
        .and_then(Value::as_f64)
        .filter(|p| *p != 0.0)
        .unwrap_or(443.0);
    let http_port = body
        .get("httpPort")
        .and_then(Value::as_f64)
        .filter(|p| *p != 0.0)
        .unwrap_or(80.0);
    if !(1.0..=65535.0).contains(&port) || !(1.0..=65535.0).contains(&http_port) {
        return Err(ConfigError::bad("Ports must be between 1 and 65535"));
    }
    let email = body
        .get("email")
        .and_then(Value::as_str)
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    if let Some(email) = &email {
        if !email_ok(email) {
            return Err(ConfigError::bad(
                "Enter a valid e-mail address or leave it empty",
            ));
        }
    }
    let mut next = HttpsSettings {
        mode,
        port: Some(port as u16),
        http_port: http_port as u16,
        redirect: body.get("redirect") != Some(&Value::Bool(false)),
        staging: Some(body.get("staging") == Some(&Value::Bool(true))),
        email,
        last_error: Some(String::new()),
        ..previous.clone()
    };
    let mut identifier = None;
    let mut custom = None;
    match mode {
        HttpsMode::Domain => {
            let d = body
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_lowercase();
            if !hostname_ok(&d) {
                return Err(ConfigError::bad(
                    "Enter a full domain name such as panel.example.com (wildcards are not supported)",
                ));
            }
            next.domain = Some(d.clone());
            next.ip = None;
            identifier = Some(Identifier::Dns(d));
        }
        HttpsMode::Ip => {
            let ip = body
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            let ip = if ip.is_empty() {
                detected_public_ip.to_string()
            } else {
                ip
            };
            if ip.parse::<Ipv4Addr>().is_err() || private_v4(&ip) {
                return Err(ConfigError::bad(if ip.is_empty() {
                    "Could not detect this server's public IP address. Enter it manually."
                } else {
                    "That is not a public IPv4 address, so a certificate cannot be issued for it."
                }));
            }
            next.ip = Some(ip.clone());
            next.domain = None;
            identifier = Some(Identifier::Ip(ip));
        }
        HttpsMode::Custom => {
            let cert = body
                .get("certPem")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            let key = body
                .get("keyPem")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_string();
            if cert.is_empty() || key.is_empty() {
                return Err(ConfigError::bad(
                    "Paste both the certificate chain and the private key",
                ));
            }
            custom = Some((format!("{cert}\n"), format!("{key}\n")));
        }
        HttpsMode::Off => unreachable!(),
    }
    Ok(ApplyPlan {
        next,
        identifier,
        custom,
    })
}

// ------------------------------------------------------------ listener plan

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerPlan {
    /// Plain HTTP on the loopback/plain port (mode off).
    Plain { port: u16, host: String },
    /// Public HTTPS with this cert pair.
    Tls { port: u16, host: String },
    /// Configured HTTPS without usable files: loopback-only HTTP recovery.
    /// NEVER public plaintext (original `applyListener` invariant).
    LoopbackRecovery { port: u16 },
}

pub fn listener_plan(
    cfg: &HttpsSettings,
    plain_port: u16,
    plain_host: &str,
    has_usable_tls: bool,
) -> ListenerPlan {
    if cfg.mode != HttpsMode::Off && !has_usable_tls {
        return ListenerPlan::LoopbackRecovery { port: plain_port };
    }
    if cfg.mode == HttpsMode::Off {
        ListenerPlan::Plain {
            port: plain_port,
            host: plain_host.to_string(),
        }
    } else {
        ListenerPlan::Tls {
            port: cfg.port(),
            host: "0.0.0.0".into(),
        }
    }
}

/// Original `localTarget`: where a program on this machine reaches the
/// gateway.
pub fn local_target(has_usable_tls: bool, cfg: &HttpsSettings, plain_port: u16) -> (bool, u16) {
    if has_usable_tls {
        (true, cfg.port())
    } else {
        (false, plain_port)
    }
}

/// Original renewal rule: renew when `expires - now < max(1 day, lifetime/3)`.
/// (ARI suggested-window support is in the issuer; this stays the fallback.)
pub fn renewal_due(now_ms: i64, issued_ms: Option<i64>, expires_ms: Option<i64>) -> bool {
    let (Some(issued), Some(expires)) = (issued_ms, expires_ms) else {
        return true;
    };
    let lifetime = expires - issued;
    let threshold = DAY_MS.max(lifetime / 3);
    expires - now_ms < threshold
}
