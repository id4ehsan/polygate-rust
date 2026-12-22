//! wireproxy-rs: Rust replacement for the wireproxy sidecar as Polygate
//! uses it for the Surfshark route.
//!
//! Implemented: exact config emit/parse (`config`), X25519 key validation
//! and public-key derivation (`keys`), a SOCKS5 CONNECT front-end over a
//! `Dialer` trait (`socks5`), boringtun packet transport with handshake /
//! encapsulate / decapsulate / timers (`transport`), the userspace
//! netstack dialer that turns tunnel IP packets into TCP streams with
//! in-tunnel DNS (`netstack`, smoltcp over boringtun), and bundled-binary
//! discovery for the fallback path (`discovery`).
//!
//! NOT implemented: IPv6 inner tunnel (Polygate's config is IPv4-only;
//! IPv6 SOCKS targets fail closed), UDP relay, HTTP proxy front-end
//! (unused by Polygate), and the per-location lifecycle — deadlines,
//! backoff, renew — which stays with the gateway, as today with
//! `backend/surfshark.ts`; renew is drop + `NetstackDialer::start`
//! again, mirroring the original's respawn. Not yet live-tested against
//! Surfshark. See README.md and `rust/research/wireproxy.md`.

pub mod config;
pub mod discovery;
pub mod keys;
pub mod netstack;
pub mod socks5;
pub mod transport;

pub use netstack::{
    DatagramTransport, NetstackDialer, NetstackOptions, NetstackStream, TunnelStats,
    UdpDatagramTransport,
};
