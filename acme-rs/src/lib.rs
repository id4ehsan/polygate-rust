//! Polygate built-in HTTPS, ported from `backend/https.ts`.
//!
//! Let's Encrypt via instant-acme 0.8.6 (HTTP-01 only, `shortlived`
//! profile for IP certs), port-80 challenge + host-allow-listed redirect
//! listener, atomic cert-pair journal, axum-server hot-reload seam, and
//! the never-downgrade-to-public-plaintext rule. No Caddy/DuckDNS/
//! Cloudflare DNS-01: the original has none (research/acme-https.md §1.1).
//!
//! Integration (coordinator): implement [`service::HttpsDeps`], build
//! [`service::HttpsService`] with [`issuer::InstantAcmeIssuer`], serve
//! [`challenge::router`] on `httpPort`, schedule `renewal_check` (30 s
//! after start, then every 6 h). See README.md.

pub mod certs;
pub mod challenge;
pub mod config;
pub mod issuer;
pub mod listener;
pub mod service;

pub use config::{HttpsMode, HttpsSettings};
pub use service::{HttpsDeps, HttpsService};

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
