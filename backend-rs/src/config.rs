//! POLYGATE_* environment parsing (ADR-005: routes/env stay).
//! Mirrors `serverConfig()` in auth.ts and the env reads in main.ts/state.ts.
//! Parsing is from a lookup closure so it is testable offline.

use crate::vault::state_dir_from_env;
use std::path::PathBuf;

pub const VERSION: &str = "0.8.0-beta.3"; // original/package.json via backend/version.ts

#[derive(Debug, Clone)]
pub struct Config {
    /// POLYGATE_PORT, default 4317 (main.ts startGateway default).
    pub port: u16,
    /// POLYGATE_HOST, default 127.0.0.1.
    pub host: String,
    /// POLYGATE_STATE / XDG / LOCALAPPDATA resolution.
    pub state_dir: PathBuf,
    /// POLYGATE_ADMIN_TOKEN (None = generate + write state/admin-token).
    pub admin_token: Option<String>,
    /// POLYGATE_ADMIN_PASSWORD present (value kept for verifyPassword).
    pub admin_password: Option<String>,
    /// POLYGATE_DESKTOP=1.
    pub desktop: bool,
    /// POLYGATE_READ_ONLY_STATE=1.
    pub read_only_state: bool,
    /// POLYGATE_TEST_MODE=1.
    pub test_mode: bool,
    /// POLYGATE_NO_DISCOVERY=1.
    pub no_discovery: bool,
    /// POLYGATE_ALLOWED_HOSTS (comma list, lowercased).
    pub allowed_hosts: Vec<String>,
    /// POLYGATE_TRUST_PROXY hops (digits only, capped at 10).
    pub proxy_hops: u32,
    /// POLYGATE_DASHBOARD_PATH validated prefix, "" = root.
    pub dashboard_path: String,
    /// POLYGATE_COOKIE_SECURE, default "auto".
    pub cookie_secure: String,
    /// POLYGATE_UI_DIST, default "dist" (relative to cwd, as in main.ts).
    pub ui_dist: PathBuf,
    /// POLYGATE_DEV=1 (allows the Vite dev origin).
    pub dev: bool,
    /// POLYGATE_PUBLIC_IP (HTTPS public-IP override; server installs).
    pub public_ip: Option<String>,
    /// POLYGATE_ACME_DIRECTORY (ACME directory override, e.g. staging).
    pub acme_directory: Option<String>,
}

fn is_loopback_host(host: &str) -> bool {
    // /^(127\.0\.0\.1|localhost|\[?::1\]?)$/i
    let h = host.to_ascii_lowercase();
    h == "127.0.0.1" || h == "localhost" || h == "::1" || h == "[::1]"
}

impl Config {
    pub fn from_env() -> Config {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Config {
        let port = get("POLYGATE_PORT")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(4317);
        let host = get("POLYGATE_HOST")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "127.0.0.1".into());
        let allowed_hosts: Vec<String> = get("POLYGATE_ALLOWED_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|x| x.trim().to_ascii_lowercase())
            .filter(|x| !x.is_empty())
            .collect();
        let proxy_hops = get("POLYGATE_TRUST_PROXY")
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
            .map(|n| n.min(10))
            .unwrap_or(0);
        let raw_path = get("POLYGATE_DASHBOARD_PATH").unwrap_or_default();
        let raw_path = raw_path.trim();
        let dashboard_path = if valid_dashboard_path(raw_path) {
            raw_path.trim_end_matches('/').to_string()
        } else {
            String::new()
        };
        Config {
            port,
            host,
            state_dir: state_dir_from_env(&get),
            admin_token: get("POLYGATE_ADMIN_TOKEN").filter(|s| !s.is_empty()),
            admin_password: get("POLYGATE_ADMIN_PASSWORD").filter(|s| !s.is_empty()),
            desktop: get("POLYGATE_DESKTOP").as_deref() == Some("1"),
            read_only_state: get("POLYGATE_READ_ONLY_STATE").as_deref() == Some("1"),
            test_mode: get("POLYGATE_TEST_MODE").as_deref() == Some("1"),
            no_discovery: get("POLYGATE_NO_DISCOVERY").as_deref() == Some("1"),
            allowed_hosts,
            proxy_hops,
            dashboard_path,
            cookie_secure: get("POLYGATE_COOKIE_SECURE")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "auto".into()),
            ui_dist: get("POLYGATE_UI_DIST")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("dist")),
            dev: get("POLYGATE_DEV").as_deref() == Some("1"),
            public_ip: get("POLYGATE_PUBLIC_IP").filter(|s| !s.is_empty()),
            acme_directory: get("POLYGATE_ACME_DIRECTORY").filter(|s| !s.is_empty()),
        }
    }

    pub fn trust_proxy(&self) -> bool {
        self.proxy_hops > 0
    }

    /// Host-header pinning defends a loopback listener; a public listener is
    /// protected by login/API keys instead (auth.ts serverConfig).
    pub fn allow_any_host(&self) -> bool {
        self.allowed_hosts.iter().any(|h| h == "*") || !is_loopback_host(&self.host)
    }

    pub fn mode(&self) -> &'static str {
        if self.desktop {
            "desktop"
        } else {
            "server"
        }
    }
}

fn valid_dashboard_path(p: &str) -> bool {
    // /^\/[A-Za-z0-9._~-]+(\/[A-Za-z0-9._~-]+)*\/?$/ and no "." / ".." parts
    if p.is_empty() || !p.starts_with('/') {
        return false;
    }
    let body = p.strip_suffix('/').unwrap_or(p);
    body[1..].split('/').all(|part| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    })
}

/// `hostAllowed()` from auth.ts. The HTTPS-certificate name allowance is
/// applied by the gateway dispatch on top of this (it owns the settings).
pub fn host_allowed(cfg: &Config, host_header: &str) -> bool {
    let name = if host_header.starts_with('[') {
        match host_header.find(']') {
            Some(i) => host_header[..=i].to_ascii_lowercase(),
            None => host_header.to_ascii_lowercase(),
        }
    } else {
        match host_header.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                h.to_ascii_lowercase()
            }
            _ => host_header.to_ascii_lowercase(),
        }
    };
    if cfg.allow_any_host() || is_loopback_host(&name) {
        return true;
    }
    let bare = |h: &str| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase()
    };
    cfg.allowed_hosts.iter().any(|h| bare(h) == bare(&name))
}
