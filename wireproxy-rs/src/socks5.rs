//! SOCKS5 front-end: the only proxy surface Polygate uses. Its client
//! (`backend/socks-bridge.ts` `socksConnect`) offers no-auth (0x00), sends
//! CONNECT with the target as a domain name so the proxy resolves it (no
//! DNS leak), or as IPv4/IPv6 literals, and expects a standard reply.
//! No UDP ASSOCIATE, no BIND, no username/password: the emitted config has
//! no credentials and wireproxy itself lists SOCKS5 UDP as TODO upstream.
//!
//! The front-end is transport-agnostic: a [`Dialer`] turns a target into a
//! byte stream. In the finished port that dialer is the userspace netstack
//! over the WireGuard tunnel (`crate::netstack::NetstackDialer`, which
//! resolves domain targets through the tunnel and fails closed rather
//! than dialling directly); frontend tests use a direct loopback dialer.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ipv4(Ipv4Addr, u16),
    Ipv6(Ipv6Addr, u16),
    /// Domain name: MUST be resolved inside the tunnel by the dialer,
    /// never by the system resolver (that would leak DNS outside Surfshark).
    Domain(String, u16),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Ipv4(_, p) | Target::Ipv6(_, p) | Target::Domain(_, p) => *p,
        }
    }
}

pub trait Stream: Read + Write + Send {
    fn shutdown_both(&mut self);
    /// Clone a handle to the same stream so relay can run both directions
    /// on separate threads. A netstack stream implements this over its
    /// shared socket state.
    fn try_clone_box(&self) -> io::Result<Box<dyn Stream>>;
}
impl Stream for TcpStream {
    fn shutdown_both(&mut self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
    fn try_clone_box(&self) -> io::Result<Box<dyn Stream>> {
        Ok(Box::new(self.try_clone()?))
    }
}

pub trait Dialer: Send + Sync {
    fn dial(&self, target: &Target) -> io::Result<Box<dyn Stream>>;
}

/// Direct TCP dialer. TEST/DEV ONLY: domain targets go through the system
/// resolver, which is exactly the DNS leak the tunnel dialer must avoid.
pub struct DirectDialer;
impl Dialer for DirectDialer {
    fn dial(&self, target: &Target) -> io::Result<Box<dyn Stream>> {
        let stream = match target {
            Target::Ipv4(ip, port) => TcpStream::connect((*ip, *port))?,
            Target::Ipv6(ip, port) => TcpStream::connect((*ip, *port))?,
            Target::Domain(host, port) => TcpStream::connect((host.as_str(), *port))?,
        };
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}

/// Accept loop: one thread per connection. Blocks forever; run it on its
/// own thread. Bind loopback only, as Polygate's config does.
pub fn serve(listener: TcpListener, dialer: Arc<dyn Dialer>) -> io::Result<()> {
    for conn in listener.incoming() {
        let client = conn?;
        let dialer = Arc::clone(&dialer);
        thread::spawn(move || {
            let _ = handle(client, dialer.as_ref());
        });
    }
    Ok(())
}

const REP_OK: u8 = 0x00;
const REP_GENERAL: u8 = 0x01;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_REFUSED: u8 = 0x05;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ATYP_UNSUPPORTED: u8 = 0x08;

fn reply(client: &mut TcpStream, code: u8) -> io::Result<()> {
    // BND.ADDR/PORT are not meaningful for Polygate's client; report 0.0.0.0:0
    // as wireproxy's go-socks5 does for a netstack dial.
    client.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
}

fn read_exact_vec(client: &mut TcpStream, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    client.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn handle(mut client: TcpStream, dialer: &dyn Dialer) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    // Greeting: VER, NMETHODS, METHODS...
    let head = read_exact_vec(&mut client, 2)?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let methods = read_exact_vec(&mut client, head[1] as usize)?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xff])?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x00])?;

    // Request: VER, CMD, RSV, ATYP, DST, PORT
    let req = read_exact_vec(&mut client, 4)?;
    if req[0] != 0x05 {
        return Ok(());
    }
    if req[1] != 0x01 {
        // CONNECT only; BIND/UDP ASSOCIATE are not used by Polygate.
        return reply(&mut client, REP_CMD_UNSUPPORTED);
    }
    let target = match req[3] {
        0x01 => {
            let b = read_exact_vec(&mut client, 6)?;
            Target::Ipv4(
                Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                u16::from_be_bytes([b[4], b[5]]),
            )
        }
        0x03 => {
            let len = read_exact_vec(&mut client, 1)?[0] as usize;
            if len == 0 {
                return reply(&mut client, REP_GENERAL);
            }
            let b = read_exact_vec(&mut client, len + 2)?;
            let host = String::from_utf8_lossy(&b[..len]).into_owned();
            // A domain that is actually an IP literal stays a domain target;
            // the dialer decides. Empty/control chars are refused.
            if host.bytes().any(|c| c <= b' ' || c == 0x7f) {
                return reply(&mut client, REP_GENERAL);
            }
            Target::Domain(host, u16::from_be_bytes([b[len], b[len + 1]]))
        }
        0x04 => {
            let b = read_exact_vec(&mut client, 18)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            Target::Ipv6(Ipv6Addr::from(octets), u16::from_be_bytes([b[16], b[17]]))
        }
        _ => return reply(&mut client, REP_ATYP_UNSUPPORTED),
    };
    if target.port() == 0 {
        return reply(&mut client, REP_GENERAL);
    }

    let mut upstream = match dialer.dial(&target) {
        Ok(s) => s,
        Err(e) => {
            let code = match e.kind() {
                io::ErrorKind::ConnectionRefused => REP_REFUSED,
                io::ErrorKind::TimedOut | io::ErrorKind::HostUnreachable => REP_HOST_UNREACHABLE,
                _ => REP_GENERAL,
            };
            return reply(&mut client, code);
        }
    };
    reply(&mut client, REP_OK)?;
    relay(client, upstream.as_mut())
}

/// Bidirectional relay until either side closes: one thread per direction,
/// each shutting down the opposite stream when its source ends.
fn relay(client: TcpStream, upstream: &mut dyn Stream) -> io::Result<()> {
    let mut upstream_read = upstream.try_clone_box()?;
    let mut client_write = client.try_clone()?;
    let up_to_client = thread::spawn(move || {
        let _ = io::copy(&mut upstream_read, &mut client_write);
        let _ = client_write.shutdown(std::net::Shutdown::Write);
    });
    let mut client_read = client;
    let _ = io::copy(&mut client_read, upstream);
    upstream.shutdown_both();
    let _ = up_to_client.join();
    Ok(())
}
