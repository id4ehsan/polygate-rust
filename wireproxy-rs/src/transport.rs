//! Tunnel transport via boringtun (Cloudflare, BSD-3-Clause, crate 0.7.1
//! fetched from crates.io in this run; not in the local cache beforehand).
//!
//! boringtun is packet-level only: `Tunn::encapsulate` turns an inner IP
//! packet into a UDP datagram for the endpoint, `decapsulate` the reverse,
//! `format_handshake_initiation` / `update_timers` drive handshake,
//! keepalive (PersistentKeepalive = 25) and rekey. It provides NO
//! userspace TCP/IP stack, NO DNS resolver and NO SOCKS server — wireproxy
//! gets those from wireguard-go's gVisor netstack. The Rust equivalent
//! lives in [`crate::netstack`]: a smoltcp `Interface` on an IP-medium
//! device over this packet pump, plus a DNS client socket resolving
//! through the tunnel to the config's DNS server (162.252.172.57).

use crate::config::Config;
use crate::keys::decode_key;
use boringtun::noise::{Tunn, TunnResult};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

/// The SOCKS5 dialer backed by this transport's userspace netstack.
/// Implemented in [`crate::netstack`]; re-exported here because this
/// module previously held the explicit-Unsupported stub.
pub use crate::netstack::{
    DatagramTransport, NetstackDialer, NetstackOptions, NetstackStream, TunnelStats,
    UdpDatagramTransport,
};

/// Largest inner packet we will encapsulate: Polygate's MTU is 1280.
const MAX_PACKET: usize = 9000;
/// boringtun wants dst >= src + 32 and >= 148 (handshake initiation).
const OVERHEAD: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// UDP datagram to send to the peer endpoint.
    ToNetwork(Vec<u8>),
    /// Decapsulated inner IP packet (source address as reported by
    /// boringtun) to hand to the userspace netstack.
    ToTunnel(Vec<u8>, IpAddr),
    /// Nothing to do (e.g. keepalive received, handshake already running).
    Done,
    /// WireGuard protocol error; the datagram/packet was dropped.
    Error(String),
}

pub struct BoringTunTransport {
    tunn: Tunn,
    mtu: u16,
}

impl BoringTunTransport {
    /// `index` distinguishes tunnels sharing one process (boringtun shifts
    /// it into the session index space); use a per-location counter.
    pub fn new(config: &Config, index: u32) -> io::Result<Self> {
        config
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.0))?;
        let private = decode_key(&config.private_key)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad private key"))?;
        let peer = decode_key(&config.peer_public_key)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad peer public key"))?;
        let psk =
            match &config.preshared_key {
                Some(k) => Some(decode_key(k).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "bad preshared key")
                })?),
                None => None,
            };
        Ok(Self {
            tunn: Tunn::new(
                StaticSecret::from(private),
                PublicKey::from(peer),
                psk,
                config.persistent_keepalive,
                index,
                None,
            ),
            mtu: config.mtu.unwrap_or(1280),
        })
    }

    /// Start (or, with `force`, restart) the handshake. The caller sends
    /// the returned datagram to the resolved endpoint and watches for a
    /// response — Polygate's equivalent signal is wireproxy printing
    /// "Received handshake response", with a 45 s deadline.
    pub fn initiate_handshake(&mut self, force: bool) -> Output {
        let mut dst = vec![0u8; 2048];
        convert(self.tunn.format_handshake_initiation(&mut dst, force))
    }

    /// Encapsulate one inner IP packet. Before the handshake completes
    /// boringtun queues the packet and returns a handshake initiation.
    pub fn encapsulate(&mut self, ip_packet: &[u8]) -> Output {
        if ip_packet.len() > self.mtu as usize || ip_packet.len() > MAX_PACKET {
            return Output::Error(format!(
                "inner packet {} bytes exceeds MTU {}",
                ip_packet.len(),
                self.mtu
            ));
        }
        let mut dst = vec![0u8; ip_packet.len() + OVERHEAD + 148];
        convert(self.tunn.encapsulate(ip_packet, &mut dst))
    }

    /// Decapsulate one UDP datagram from the endpoint, draining boringtun's
    /// queued packets (its contract: repeat with an empty datagram until
    /// Done). Returns every output in order.
    pub fn decapsulate(&mut self, src: Option<IpAddr>, datagram: &[u8]) -> Vec<Output> {
        let mut out = Vec::new();
        let mut dst = vec![0u8; MAX_PACKET + OVERHEAD + 148];
        let first = convert(self.tunn.decapsulate(src, datagram, &mut dst));
        let drain = matches!(first, Output::ToNetwork(_) | Output::ToTunnel(..));
        out.push(first);
        if drain {
            // Bounded drain: boringtun queues at most 256 packets.
            for _ in 0..300 {
                let next = convert(self.tunn.decapsulate(None, &[], &mut dst));
                let done = matches!(next, Output::Done);
                if !done {
                    out.push(next);
                } else {
                    break;
                }
            }
        }
        out
    }

    /// Drive keepalive/rekey timers; call about once a second and send
    /// any returned datagram. PersistentKeepalive = 25 in Polygate's config.
    pub fn update_timers(&mut self) -> Output {
        let mut dst = vec![0u8; 2048];
        convert(self.tunn.update_timers(&mut dst))
    }

    /// (time since last handshake, tx bytes, rx bytes). `None` handshake
    /// time means the tunnel is not up yet.
    pub fn stats(&self) -> (Option<Duration>, usize, usize) {
        let (since, tx, rx, _loss, _rtt) = self.tunn.stats();
        (since, tx, rx)
    }

    pub fn handshake_complete(&self) -> bool {
        self.stats().0.is_some()
    }
}

fn convert(result: TunnResult<'_>) -> Output {
    match result {
        TunnResult::Done => Output::Done,
        TunnResult::Err(e) => Output::Error(format!("{e:?}")),
        TunnResult::WriteToNetwork(bytes) => Output::ToNetwork(bytes.to_vec()),
        TunnResult::WriteToTunnelV4(bytes, src) => {
            Output::ToTunnel(bytes.to_vec(), IpAddr::V4(src))
        }
        TunnResult::WriteToTunnelV6(bytes, src) => {
            Output::ToTunnel(bytes.to_vec(), IpAddr::V6(src))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::polygate_config;
    use crate::keys::public_key_of;

    const CLIENT_PRIV: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    // RFC 7748 Bob private key, base64.
    const SERVER_PRIV: &str = "pUbja/BSfJ07FhVLgkZe3WIUTArB/FoYUGoiRLpEmsQ=";

    fn pair() -> (BoringTunTransport, BoringTunTransport) {
        let client_pub = public_key_of(CLIENT_PRIV).unwrap();
        let server_pub = public_key_of(SERVER_PRIV).unwrap();
        let client_cfg = polygate_config(
            "de-fra.prod.surfshark.com",
            &server_pub,
            CLIENT_PRIV,
            None,
            47400,
        );
        let server_cfg = polygate_config(
            "client.invalid",
            &client_pub,
            SERVER_PRIV,
            Some("10.14.0.1/32"),
            47401,
        );
        (
            BoringTunTransport::new(&client_cfg, 1).unwrap(),
            BoringTunTransport::new(&server_cfg, 2).unwrap(),
        )
    }

    fn ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64; // TTL
        p[9] = 6; // TCP (payload is opaque to WireGuard)
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p[20..].copy_from_slice(payload);
        p
    }

    #[test]
    fn two_peer_handshake_and_packet_round_trip() {
        let (mut client, mut server) = pair();
        assert!(!client.handshake_complete());

        // Client -> handshake initiation (148 bytes) -> server.
        let Output::ToNetwork(init) = client.initiate_handshake(false) else {
            panic!("expected handshake initiation datagram");
        };
        assert_eq!(init.len(), 148);
        let server_out = server.decapsulate(None, &init);
        let response = server_out
            .iter()
            .find_map(|o| match o {
                Output::ToNetwork(b) => Some(b.clone()),
                _ => None,
            })
            .expect("server handshake response");
        assert_eq!(response.len(), 92);

        // Server -> handshake response -> client (client answers keepalive).
        let client_out = client.decapsulate(None, &response);
        assert!(client.handshake_complete());
        for out in &client_out {
            if let Output::ToNetwork(bytes) = out {
                let _ = server.decapsulate(None, bytes);
            }
        }

        // Inner packet client -> server, byte-identical after decapsulation.
        let packet = ipv4_packet([10, 14, 0, 2], [1, 1, 1, 1], b"hello tunnel");
        let Output::ToNetwork(datagram) = client.encapsulate(&packet) else {
            panic!("expected data datagram");
        };
        let received = server.decapsulate(None, &datagram);
        assert!(
            received.iter().any(|o| matches!(o, Output::ToTunnel(p, src)
                if p == &packet && *src == IpAddr::from([10, 14, 0, 2]))),
            "server outputs: {received:?}"
        );

        // And back.
        let reply = ipv4_packet([1, 1, 1, 1], [10, 14, 0, 2], b"hello back");
        let Output::ToNetwork(datagram) = server.encapsulate(&reply) else {
            panic!("expected reply datagram");
        };
        let received = client.decapsulate(None, &datagram);
        assert!(received
            .iter()
            .any(|o| matches!(o, Output::ToTunnel(p, _) if p == &reply)));
        let (_, tx, rx) = client.stats();
        assert!(tx > 0 && rx > 0);
    }

    #[test]
    fn oversize_packet_rejected_by_mtu() {
        let (mut client, _) = pair();
        let big = vec![0x45u8; 1281];
        assert!(matches!(client.encapsulate(&big), Output::Error(_)));
    }

    #[test]
    fn garbage_datagram_is_error_not_panic() {
        let (mut client, _) = pair();
        let out = client.decapsulate(None, &[0xff; 40]);
        assert!(matches!(out[0], Output::Error(_)));
    }
}
