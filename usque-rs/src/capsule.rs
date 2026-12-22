//! RFC 9297 capsule protocol + QUIC varints + RFC 9484 CONNECT-IP capsule
//! types: the wire codec a future HTTP/2 transport needs (over HTTP/2,
//! CONNECT-IP datagrams travel as DATAGRAM capsules, since HTTP/2 has no
//! datagram frames). Pure codec, exhaustively testable offline.
//!
//! Caveat: Cloudflare's CONNECT-IP dialect is not exactly RFC 9484
//! (upstream usque forks connect-ip-go for this reason), so this codec is
//! necessary but not sufficient; verify against the live dialect before
//! relying on it.

use crate::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CAPSULE_DATAGRAM: u64 = 0x00;
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// QUIC variable-length integer (RFC 9000 §16).
pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16_384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

/// Returns (value, bytes consumed).
pub fn decode_varint(input: &[u8]) -> Result<(u64, usize)> {
    let first = *input
        .first()
        .ok_or_else(|| Error::Invalid("truncated varint".into()))?;
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Err(Error::Invalid("truncated varint".into()));
    }
    let mut value = (first & 0x3F) as u64;
    for &b in &input[1..len] {
        value = (value << 8) | b as u64;
    }
    Ok((value, len))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capsule {
    pub capsule_type: u64,
    pub value: Vec<u8>,
}

pub fn encode_capsule(capsule: &Capsule, out: &mut Vec<u8>) {
    encode_varint(capsule.capsule_type, out);
    encode_varint(capsule.value.len() as u64, out);
    out.extend_from_slice(&capsule.value);
}

/// Decode one capsule; returns (capsule, bytes consumed). Unknown types
/// are returned as-is (RFC 9297: recipients ignore unknown capsules).
pub fn decode_capsule(input: &[u8]) -> Result<(Capsule, usize)> {
    let (capsule_type, n1) = decode_varint(input)?;
    let (len, n2) = decode_varint(&input[n1..])?;
    let start = n1 + n2;
    let end = start
        .checked_add(len as usize)
        .filter(|e| *e <= input.len())
        .ok_or_else(|| Error::Invalid("truncated capsule".into()))?;
    Ok((
        Capsule {
            capsule_type,
            value: input[start..end].to_vec(),
        },
        end,
    ))
}

/// CONNECT-IP datagram payload: Context ID 0 (raw IP packet) prefix.
pub fn encode_ip_datagram(packet: &[u8], out: &mut Vec<u8>) {
    encode_varint(0, out);
    out.extend_from_slice(packet);
}

/// Split a CONNECT-IP datagram payload into (context id, packet).
pub fn decode_ip_datagram(input: &[u8]) -> Result<(u64, &[u8])> {
    let (context, n) = decode_varint(input)?;
    Ok((context, &input[n..]))
}

/// One ADDRESS_ASSIGN / ADDRESS_REQUEST entry (RFC 9484 §4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressEntry {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

pub fn encode_address_entries(entries: &[AddressEntry], out: &mut Vec<u8>) {
    for e in entries {
        encode_varint(e.request_id, out);
        match e.ip {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.push(e.prefix_len);
    }
}

pub fn decode_address_entries(input: &[u8]) -> Result<Vec<AddressEntry>> {
    let mut entries = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (request_id, n) = decode_varint(rest)?;
        rest = &rest[n..];
        let version = *rest
            .first()
            .ok_or_else(|| Error::Invalid("truncated address entry".into()))?;
        rest = &rest[1..];
        let ip = match version {
            4 => {
                if rest.len() < 5 {
                    return Err(Error::Invalid("truncated IPv4 address entry".into()));
                }
                let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                rest = &rest[4..];
                IpAddr::V4(ip)
            }
            6 => {
                if rest.len() < 17 {
                    return Err(Error::Invalid("truncated IPv6 address entry".into()));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&rest[..16]);
                rest = &rest[16..];
                IpAddr::V6(Ipv6Addr::from(octets))
            }
            v => return Err(Error::Invalid(format!("IP version {v} in address capsule"))),
        };
        let prefix_len = *rest
            .first()
            .ok_or_else(|| Error::Invalid("truncated address entry".into()))?;
        rest = &rest[1..];
        entries.push(AddressEntry {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(entries)
}

/// One ROUTE_ADVERTISEMENT entry (RFC 9484 §4.7.3): inclusive IP range
/// plus IP protocol number (0 = all protocols).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub start: IpAddr,
    pub end: IpAddr,
    pub ip_protocol: u8,
}

pub fn encode_route_entries(entries: &[RouteEntry], out: &mut Vec<u8>) -> Result<()> {
    for e in entries {
        match (e.start, e.end) {
            (IpAddr::V4(s), IpAddr::V4(en)) => {
                out.push(4);
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&en.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(en)) => {
                out.push(6);
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&en.octets());
            }
            _ => return Err(Error::Invalid("route range mixes IP versions".into())),
        }
        out.push(e.ip_protocol);
    }
    Ok(())
}

pub fn decode_route_entries(input: &[u8]) -> Result<Vec<RouteEntry>> {
    let mut entries = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let version = rest[0];
        rest = &rest[1..];
        let (start, end) = match version {
            4 => {
                if rest.len() < 9 {
                    return Err(Error::Invalid("truncated route entry".into()));
                }
                let s = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
                let e = Ipv4Addr::new(rest[4], rest[5], rest[6], rest[7]);
                rest = &rest[8..];
                (IpAddr::V4(s), IpAddr::V4(e))
            }
            6 => {
                if rest.len() < 33 {
                    return Err(Error::Invalid("truncated route entry".into()));
                }
                let mut s = [0u8; 16];
                let mut e = [0u8; 16];
                s.copy_from_slice(&rest[..16]);
                e.copy_from_slice(&rest[16..32]);
                rest = &rest[32..];
                (IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(e)))
            }
            v => return Err(Error::Invalid(format!("IP version {v} in route capsule"))),
        };
        let ip_protocol = *rest
            .first()
            .ok_or_else(|| Error::Invalid("truncated route entry".into()))?;
        rest = &rest[1..];
        entries.push(RouteEntry {
            start,
            end,
            ip_protocol,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_all_widths() {
        for v in [
            0u64,
            63,
            64,
            16_383,
            16_384,
            1_073_741_823,
            1_073_741_824,
            u64::MAX >> 2,
        ] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (got, n) = decode_varint(&buf).unwrap();
            assert_eq!((got, n), (v, buf.len()), "{v}");
        }
        // RFC 9000 Appendix A example: 0x9d7f3e7d = 494878333.
        assert_eq!(
            decode_varint(&[0x9d, 0x7f, 0x3e, 0x7d]).unwrap().0,
            494_878_333
        );
        assert!(decode_varint(&[]).is_err());
        assert!(decode_varint(&[0x40]).is_err());
    }

    #[test]
    fn capsule_round_trip_and_truncation() {
        let cap = Capsule {
            capsule_type: CAPSULE_DATAGRAM,
            value: vec![0x45, 0x00, 0x00, 0x1c],
        };
        let mut buf = Vec::new();
        encode_capsule(&cap, &mut buf);
        let (got, n) = decode_capsule(&buf).unwrap();
        assert_eq!(got, cap);
        assert_eq!(n, buf.len());
        assert!(decode_capsule(&buf[..buf.len() - 1]).is_err());
    }

    #[test]
    fn ip_datagram_context_zero() {
        let packet = [0x45u8; 20];
        let mut buf = Vec::new();
        encode_ip_datagram(&packet, &mut buf);
        assert_eq!(buf[0], 0);
        let (ctx, got) = decode_ip_datagram(&buf).unwrap();
        assert_eq!(ctx, 0);
        assert_eq!(got, &packet);
    }

    #[test]
    fn address_and_route_entries() {
        let entries = vec![
            AddressEntry {
                request_id: 0,
                ip: "172.16.0.2".parse().unwrap(),
                prefix_len: 32,
            },
            AddressEntry {
                request_id: 1,
                ip: "2606:4700:110::1".parse().unwrap(),
                prefix_len: 128,
            },
        ];
        let mut buf = Vec::new();
        encode_address_entries(&entries, &mut buf);
        assert_eq!(decode_address_entries(&buf).unwrap(), entries);

        let routes = vec![RouteEntry {
            start: "0.0.0.0".parse().unwrap(),
            end: "255.255.255.255".parse().unwrap(),
            ip_protocol: 0,
        }];
        let mut buf = Vec::new();
        encode_route_entries(&routes, &mut buf).unwrap();
        assert_eq!(decode_route_entries(&buf).unwrap(), routes);
        assert!(decode_address_entries(&[0, 9, 1, 2]).is_err());
    }
}
