//! The MASQUE transport boundary.
//!
//! Polygate spawns the helper as:
//! `usque -c <identity> socks --http2 -b 127.0.0.1 -p <port> -d 8.8.8.8
//!  -d 9.9.9.9 --keepalive-period 10s --always-reconnect`
//! with `USQUE_FRAGMENT` set when handshake splitting is on.
//!
//! [`TunnelConfig`] reproduces that invocation exactly (so a supervisor
//! can still drive the Go helper during migration), and [`MasqueTransport`]
//! is the seam where a native implementation plugs in. The only
//! implementation in this crate, [`UnsupportedTransport`], fails
//! explicitly: CONNECT-IP over HTTP/2 in Cloudflare's dialect (extended
//! CONNECT, mTLS with a self-signed cert from the device key, endpoint
//! public-key pinning, capsule datagrams) plus a userspace TCP/IP stack
//! are not implemented here. See `rust/research/usque.md` for the
//! remaining-work estimate.

use crate::config::Identity;
use crate::{Error, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";
pub const L4_CONNECT_SNI: &str = "consumer-masque-proxy.cloudflareclient.com";
/// URI usque passes to connect-ip-go for the CONNECT-IP request.
/// UNVERIFIED against the pinned v4.2.1 source in this pass (seen in a
/// fork's constants); confirm before implementing the transport.
pub const CONNECT_URI: &str = "https://cloudflareaccess.com";
/// Extended-CONNECT `:protocol` token. RFC 9484 says `connect-ip`;
/// Cloudflare's dialect reportedly uses `cf-connect-ip`. UNVERIFIED
/// against live traffic in this pass — a transport implementer must
/// confirm which token the HTTP/2 endpoint accepts.
pub const PROTOCOL_TOKEN_RFC: &str = "connect-ip";
pub const PROTOCOL_TOKEN_CLOUDFLARE: &str = "cf-connect-ip";

#[derive(Debug, Clone, PartialEq)]
pub struct TunnelConfig {
    pub identity_path: PathBuf,
    pub bind: String,
    pub port: u16,
    pub dns: Vec<String>,
    pub keepalive: Duration,
    pub always_reconnect: bool,
    /// `USQUE_FRAGMENT` value, empty for a plain handshake.
    pub fragment: String,
}

impl TunnelConfig {
    /// The exact configuration Polygate uses per tunnel.
    pub fn polygate(identity_path: PathBuf, port: u16, fragment: String) -> Self {
        TunnelConfig {
            identity_path,
            bind: "127.0.0.1".into(),
            port,
            dns: vec!["8.8.8.8".into(), "9.9.9.9".into()],
            keepalive: Duration::from_secs(10),
            always_reconnect: true,
            fragment,
        }
    }

    /// argv for the Go helper's SOCKS mode, exactly as Polygate spawns it.
    pub fn helper_socks_args(&self) -> Vec<String> {
        let mut args = vec![
            "-c".into(),
            self.identity_path.display().to_string(),
            "socks".into(),
            "--http2".into(),
            "-b".into(),
            self.bind.clone(),
            "-p".into(),
            self.port.to_string(),
        ];
        for dns in &self.dns {
            args.push("-d".into());
            args.push(dns.clone());
        }
        args.push("--keepalive-period".into());
        args.push(format!("{}s", self.keepalive.as_secs()));
        if self.always_reconnect {
            args.push("--always-reconnect".into());
        }
        args
    }

    /// Environment for the helper: parent env minus `USQUE_FRAGMENT`,
    /// plus it when splitting. Returned as (key, value) overrides to
    /// apply; `None` value means remove.
    pub fn helper_env_overrides(&self) -> Vec<(&'static str, Option<String>)> {
        if self.fragment.is_empty() {
            vec![("USQUE_FRAGMENT", None)]
        } else {
            vec![("USQUE_FRAGMENT", Some(self.fragment.clone()))]
        }
    }
}

/// argv for one-shot registration, exactly as Polygate runs it.
pub fn helper_register_args(identity_path: &Path) -> Vec<String> {
    vec![
        "-c".into(),
        identity_path.display().to_string(),
        "register".into(),
        "--accept-tos".into(),
    ]
}

/// A live MASQUE tunnel: IP packets in/out. The SOCKS front-end needs a
/// userspace TCP/IP stack on top of this; neither exists in this crate.
pub trait MasqueTransport {
    fn connect(&mut self, identity: &Identity, endpoint: &str) -> Result<()>;
    fn send_ip_packet(&mut self, packet: &[u8]) -> Result<()>;
    fn close(&mut self);
}

pub struct UnsupportedTransport;

impl MasqueTransport for UnsupportedTransport {
    fn connect(&mut self, _identity: &Identity, _endpoint: &str) -> Result<()> {
        Err(Error::UnsupportedTransport(
            "CONNECT-IP over HTTP/2 (Cloudflare dialect: extended CONNECT, \
             mTLS client certificate, endpoint public-key pinning, capsule \
             datagrams) is not implemented in usque-rs"
                .into(),
        ))
    }

    fn send_ip_packet(&mut self, _packet: &[u8]) -> Result<()> {
        Err(Error::UnsupportedTransport("no MASQUE tunnel".into()))
    }

    fn close(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polygate_argv_exact() {
        let cfg = TunnelConfig::polygate(
            PathBuf::from("/state/warp/identity-1.json"),
            40000,
            String::new(),
        );
        assert_eq!(
            cfg.helper_socks_args(),
            [
                "-c",
                "/state/warp/identity-1.json",
                "socks",
                "--http2",
                "-b",
                "127.0.0.1",
                "-p",
                "40000",
                "-d",
                "8.8.8.8",
                "-d",
                "9.9.9.9",
                "--keepalive-period",
                "10s",
                "--always-reconnect",
            ]
        );
        assert_eq!(cfg.helper_env_overrides(), [("USQUE_FRAGMENT", None)]);
        let cfg = TunnelConfig::polygate(PathBuf::from("id.json"), 40001, "64:2:2048".into());
        assert_eq!(
            cfg.helper_env_overrides(),
            [("USQUE_FRAGMENT", Some("64:2:2048".to_owned()))]
        );
        assert_eq!(
            helper_register_args(Path::new("id.json")),
            ["-c", "id.json", "register", "--accept-tos"]
        );
    }

    #[test]
    fn unsupported_transport_errors_explicitly() {
        let mut t = UnsupportedTransport;
        let err = t
            .connect(&Identity::default(), "162.159.198.2")
            .unwrap_err();
        assert!(matches!(err, Error::UnsupportedTransport(_)));
        assert!(t.send_ip_packet(&[0x45]).is_err());
    }
}
