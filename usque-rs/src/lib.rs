//! Feasible-subset Rust replacement for the `usque` sidecar interface that
//! Polygate actually uses (see `rust/research/usque.md`).
//!
//! Implemented for real: identity/config parsing and writing, settings
//! normalisation/validation, helper discovery, handshake-split policy,
//! helper-output classification, free-port scanning, the loopback SOCKS5
//! front-end (CONNECT, no auth — the only mode Polygate's client uses),
//! SOCKS liveness probing, `cdn-cgi/trace` parsing, WARP registration /
//! MASQUE enrolment request construction and response parsing (offline),
//! P-256 device-key generation, the RFC 9297/9484 capsule + varint codec,
//! and the restart/health policy of Polygate's tunnel supervisor.
//!
//! NOT implemented: the MASQUE transport itself (CONNECT-IP over HTTP/2
//! with Cloudflare's dialect, mTLS client certificate, endpoint public-key
//! pinning) and the userspace TCP/IP stack that turns IP packets into
//! SOCKS streams. Those entry points return
//! [`Error::UnsupportedTransport`] explicitly; nothing here silently
//! falls back to a direct connection. This crate is not a full usque
//! reimplementation and must not be shipped as one.

pub mod capsule;
pub mod config;
pub mod discovery;
pub mod policy;
pub mod register;
pub mod settings;
pub mod socks;
pub mod text;
pub mod transport;

use std::fmt;

#[derive(Debug)]
pub enum Error {
    /// The MASQUE data plane is not implemented in this crate.
    UnsupportedTransport(String),
    Invalid(String),
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnsupportedTransport(m) => write!(f, "unsupported MASQUE transport: {m}"),
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Json(e) => write!(f, "json: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Json(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
