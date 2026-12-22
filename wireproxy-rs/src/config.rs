//! WireGuard/wireproxy config: emit exactly what Polygate emits
//! (`configText` in `backend/surfshark.ts`) and parse that subset back.
//!
//! Polygate's emitted file is, byte for byte:
//! ```text
//! [Interface]
//! Address = 10.14.0.2/32
//! PrivateKey = <base64>
//! DNS = 162.252.172.57
//! MTU = 1280
//!
//! [Peer]
//! PublicKey = <base64>
//! Endpoint = <id>.prod.surfshark.com:51820
//! AllowedIPs = 0.0.0.0/0
//! PersistentKeepalive = 25
//!
//! [Socks5]
//! BindAddress = 127.0.0.1:<port>
//! ```
//! (with a trailing newline after the last line, from the final `''`
//! element of the original's `join('\n')`).

use crate::keys::{is_valid_key, KeyError, NOT_A_KEY};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Surfshark constants from the original (every account, per its comment).
pub const DEFAULT_ADDRESS: &str = "10.14.0.2/16";
pub const DNS: &str = "162.252.172.57";
pub const WG_PORT: u16 = 51820;
pub const MTU: u16 = 1280;
pub const BASE_PORT: u16 = 47400;
pub const PERSISTENT_KEEPALIVE: u16 = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub address: String, // CIDR, e.g. "10.14.0.2/32"
    pub private_key: String,
    pub dns: Option<String>,
    pub mtu: Option<u16>,
    pub peer_public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String, // host:port, host may be a DNS name
    pub allowed_ips: String,
    pub persistent_keepalive: Option<u16>,
    pub socks5_bind: Option<SocketAddr>,
    /// wireproxy also supports an `[http]` CONNECT proxy section.
    /// Polygate never emits it; parsed/generated only for completeness.
    pub http_bind: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ConfigError {}
impl From<KeyError> for ConfigError {
    fn from(e: KeyError) -> Self {
        ConfigError(e.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

/// Build the config exactly as `configText(server, port)` does: the stored
/// address's prefix is rewritten to /32, DNS/MTU/port are the Surfshark
/// constants, AllowedIPs is 0.0.0.0/0, keepalive 25, SOCKS5 on loopback.
pub fn polygate_config(
    server_host: &str,
    server_public_key: &str,
    private_key: &str,
    stored_address: Option<&str>,
    socks_port: u16,
) -> Config {
    let address = normalize_address(stored_address.unwrap_or(DEFAULT_ADDRESS));
    Config {
        address,
        private_key: private_key.to_string(),
        dns: Some(DNS.to_string()),
        mtu: Some(MTU),
        peer_public_key: server_public_key.to_string(),
        preshared_key: None,
        endpoint: format!("{server_host}:{WG_PORT}"),
        allowed_ips: "0.0.0.0/0".to_string(),
        persistent_keepalive: Some(PERSISTENT_KEEPALIVE),
        socks5_bind: Some(SocketAddr::from(([127, 0, 0, 1], socks_port))),
        http_bind: None,
    }
}

/// `String(address).replace(/\/\d+$/, '/32')` from the original. An address
/// with no `/digits` suffix is left unchanged (and will fail validation).
pub fn normalize_address(address: &str) -> String {
    if let Some(slash) = address.rfind('/') {
        let suffix = &address[slash + 1..];
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{}/32", &address[..slash]);
        }
    }
    address.to_string()
}

impl Config {
    /// Serialize in Polygate's exact field order/spelling. Optional fields
    /// Polygate always sets are emitted when present; `[http]` only when set.
    pub fn to_text(&self) -> String {
        let mut lines: Vec<String> = vec![
            "[Interface]".into(),
            format!("Address = {}", self.address),
            format!("PrivateKey = {}", self.private_key),
        ];
        if let Some(dns) = &self.dns {
            lines.push(format!("DNS = {dns}"));
        }
        if let Some(mtu) = self.mtu {
            lines.push(format!("MTU = {mtu}"));
        }
        lines.push(String::new());
        lines.push("[Peer]".into());
        lines.push(format!("PublicKey = {}", self.peer_public_key));
        if let Some(psk) = &self.preshared_key {
            lines.push(format!("PresharedKey = {psk}"));
        }
        lines.push(format!("Endpoint = {}", self.endpoint));
        lines.push(format!("AllowedIPs = {}", self.allowed_ips));
        if let Some(ka) = self.persistent_keepalive {
            lines.push(format!("PersistentKeepalive = {ka}"));
        }
        if let Some(bind) = self.socks5_bind {
            lines.push(String::new());
            lines.push("[Socks5]".into());
            lines.push(format!("BindAddress = {bind}"));
        }
        if let Some(bind) = self.http_bind {
            lines.push(String::new());
            lines.push("[http]".into());
            lines.push(format!("BindAddress = {bind}"));
        }
        lines.push(String::new());
        lines.join("\n")
    }

    /// Parse the subset above. Strict: unknown sections/keys, duplicates,
    /// missing required fields and invalid values are errors, so a config
    /// this crate accepts is one it can re-emit faithfully. Comments (`#`,
    /// `;`) and blank lines are accepted (wireproxy/INI behaviour) but not
    /// preserved.
    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let mut section = String::new();
        let mut fields: Vec<(String, String, String)> = Vec::new(); // (section, key, value)
        for (n, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = name.trim().to_string();
                if !matches!(section.as_str(), "Interface" | "Peer" | "Socks5" | "http") {
                    return err(format!("line {}: unknown section [{section}]", n + 1));
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return err(format!("line {}: expected key = value", n + 1));
            };
            if section.is_empty() {
                return err(format!("line {}: key outside any section", n + 1));
            }
            let key = key.trim().to_string();
            let value = value.trim().to_string();
            if fields.iter().any(|(s, k, _)| s == &section && k == &key) {
                return err(format!("line {}: duplicate {section}.{key}", n + 1));
            }
            fields.push((section.clone(), key, value));
        }
        let field = |sec: &str, key: &str| -> Option<String> {
            fields
                .iter()
                .find(|(s, k, _)| s == sec && k == key)
                .map(|(_, _, v)| v.clone())
        };
        for (sec, key, _) in &fields {
            let known = matches!(
                (sec.as_str(), key.as_str()),
                ("Interface", "Address" | "PrivateKey" | "DNS" | "MTU")
                    | (
                        "Peer",
                        "PublicKey"
                            | "PresharedKey"
                            | "Endpoint"
                            | "AllowedIPs"
                            | "PersistentKeepalive"
                    )
                    | ("Socks5" | "http", "BindAddress")
            );
            if !known {
                return err(format!("unknown key {sec}.{key}"));
            }
        }
        let required = |sec: &str, key: &str| -> Result<String, ConfigError> {
            field(sec, key).ok_or_else(|| ConfigError(format!("missing {sec}.{key}")))
        };
        let parse_u16 = |sec: &str, key: &str| -> Result<Option<u16>, ConfigError> {
            match field(sec, key) {
                None => Ok(None),
                Some(v) => v
                    .parse::<u16>()
                    .map(Some)
                    .map_err(|_| ConfigError(format!("{sec}.{key} is not a number: {v:?}"))),
            }
        };
        let parse_bind = |sec: &str| -> Result<Option<SocketAddr>, ConfigError> {
            match field(sec, "BindAddress") {
                None => Ok(None),
                Some(v) => v
                    .parse::<SocketAddr>()
                    .map(Some)
                    .map_err(|_| ConfigError(format!("{sec}.BindAddress is not host:port: {v:?}"))),
            }
        };
        let cfg = Config {
            address: required("Interface", "Address")?,
            private_key: required("Interface", "PrivateKey")?,
            dns: field("Interface", "DNS"),
            mtu: parse_u16("Interface", "MTU")?,
            peer_public_key: required("Peer", "PublicKey")?,
            preshared_key: field("Peer", "PresharedKey"),
            endpoint: required("Peer", "Endpoint")?,
            allowed_ips: required("Peer", "AllowedIPs")?,
            persistent_keepalive: parse_u16("Peer", "PersistentKeepalive")?,
            socks5_bind: parse_bind("Socks5")?,
            http_bind: parse_bind("http")?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !is_valid_key(&self.private_key) {
            return err(NOT_A_KEY);
        }
        if !is_valid_key(&self.peer_public_key) {
            return err(
                "Peer.PublicKey is not a WireGuard public key (44 characters ending in \"=\")",
            );
        }
        if let Some(psk) = &self.preshared_key {
            if !is_valid_key(psk) {
                return err("Peer.PresharedKey is not a WireGuard key");
            }
        }
        let (ip, prefix) = self.address.split_once('/').ok_or_else(|| {
            ConfigError(format!(
                "Interface.Address has no /prefix: {:?}",
                self.address
            ))
        })?;
        ip.parse::<IpAddr>().map_err(|_| {
            ConfigError(format!(
                "Interface.Address is not an IP address: {:?}",
                self.address
            ))
        })?;
        let prefix: u8 = prefix.parse().map_err(|_| {
            ConfigError(format!(
                "Interface.Address prefix is not a number: {:?}",
                self.address
            ))
        })?;
        let max = if ip.contains(':') { 128 } else { 32 };
        if prefix > max {
            return err(format!("Interface.Address prefix /{prefix} exceeds /{max}"));
        }
        if let Some(dns) = &self.dns {
            dns.parse::<IpAddr>()
                .map_err(|_| ConfigError(format!("Interface.DNS is not an IP address: {dns:?}")))?;
        }
        if let Some(mtu) = self.mtu {
            if !(576..=9000).contains(&mtu) {
                return err(format!("Interface.MTU {mtu} outside 576..=9000"));
            }
        }
        // Endpoint: host:port; host is a DNS name or IP (IPv6 bracketed).
        let (host, port) = self.endpoint.rsplit_once(':').ok_or_else(|| {
            ConfigError(format!("Peer.Endpoint has no port: {:?}", self.endpoint))
        })?;
        if host.is_empty()
            || host.bytes().any(|b| b.is_ascii_whitespace())
            || port.parse::<u16>().map_or(true, |p| p == 0)
        {
            return err(format!(
                "Peer.Endpoint is not host:port: {:?}",
                self.endpoint
            ));
        }
        for cidr in self.allowed_ips.split(',') {
            let cidr = cidr.trim();
            let Some((ip, prefix)) = cidr.split_once('/') else {
                return err(format!("Peer.AllowedIPs entry has no /prefix: {cidr:?}"));
            };
            if ip.parse::<IpAddr>().is_err() || prefix.parse::<u8>().is_err() {
                return err(format!("Peer.AllowedIPs entry is not CIDR: {cidr:?}"));
            }
        }
        Ok(())
    }

    /// Endpoint host and port split (host unbracketed for IPv6).
    pub fn endpoint_parts(&self) -> Option<(String, u16)> {
        let (host, port) = self.endpoint.rsplit_once(':')?;
        Some((
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_string(),
            port.parse().ok()?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const PRIV: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    pub(crate) const SERVER_PUB: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

    #[test]
    fn polygate_text_is_byte_exact() {
        // Fixture derived from configText() in backend/surfshark.ts and the
        // assertions in tests/surfshark.test.ts (za-jnb, port 47410).
        let cfg = polygate_config(
            "za-jnb.prod.surfshark.com",
            SERVER_PUB,
            PRIV,
            Some("10.14.0.2/16"),
            47410,
        );
        let expected = format!(
            "[Interface]\nAddress = 10.14.0.2/32\nPrivateKey = {PRIV}\nDNS = 162.252.172.57\nMTU = 1280\n\n[Peer]\nPublicKey = {SERVER_PUB}\nEndpoint = za-jnb.prod.surfshark.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n\n[Socks5]\nBindAddress = 127.0.0.1:47410\n"
        );
        assert_eq!(cfg.to_text(), expected);
    }

    #[test]
    fn round_trip() {
        let cfg = polygate_config(
            "de-fra.prod.surfshark.com",
            SERVER_PUB,
            PRIV,
            None,
            BASE_PORT,
        );
        let text = cfg.to_text();
        let parsed = Config::parse(&text).unwrap();
        assert_eq!(parsed, cfg);
        assert_eq!(parsed.to_text(), text);
    }

    #[test]
    fn address_normalization_matches_original() {
        assert_eq!(normalize_address("10.14.0.2/16"), "10.14.0.2/32");
        assert_eq!(normalize_address("10.14.0.2"), "10.14.0.2");
        assert_eq!(normalize_address("10.14.0.2/"), "10.14.0.2/");
    }

    #[test]
    fn parse_rejects_garbage() {
        let good =
            polygate_config("de-fra.prod.surfshark.com", SERVER_PUB, PRIV, None, 47400).to_text();
        assert!(Config::parse(&good.replace("MTU = 1280", "MTU = soon")).is_err());
        assert!(Config::parse(&good.replace("[Socks5]", "[Socks6]")).is_err());
        assert!(
            Config::parse(&good.replace("DNS = 162.252.172.57", "ListenPort = 51820")).is_err()
        );
        assert!(Config::parse(&good.replace(PRIV, "not-a-key")).is_err());
        assert!(Config::parse(&format!("{good}MTU = 1280\n")).is_err()); // duplicate/wrong section
        assert!(Config::parse("[Interface]\nAddress = 10.14.0.2/32\n").is_err());
    }

    #[test]
    fn http_section_round_trips_but_polygate_never_emits_it() {
        let mut cfg = polygate_config("de-fra.prod.surfshark.com", SERVER_PUB, PRIV, None, 47400);
        assert!(!cfg.to_text().contains("[http]"));
        cfg.http_bind = Some(SocketAddr::from(([127, 0, 0, 1], 47401)));
        assert_eq!(Config::parse(&cfg.to_text()).unwrap(), cfg);
    }
}
