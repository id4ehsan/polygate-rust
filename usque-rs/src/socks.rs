//! Loopback SOCKS5 front-end: the interface Polygate consumes.
//!
//! Polygate's client (`backend/socks-bridge.ts`) uses no-auth SOCKS5
//! CONNECT with IPv4, IPv6, or domain targets (domain = remote DNS, no
//! leak). That subset is implemented here for real, delegating each
//! connection to a [`Dialer`]. The production dialer would be the MASQUE
//! tunnel + userspace stack, which this crate does not implement:
//! [`UnsupportedDialer`] fails every CONNECT explicitly (SOCKS reply
//! `0x01` general failure) instead of silently dialling directly.
//! UDP ASSOCIATE and username/password auth are not implemented
//! (Polygate never requests them from the WARP helper).

use crate::{Error, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(a) => a.port(),
            Target::Domain(_, p) => *p,
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Ip(a) => write!(f, "{a}"),
            Target::Domain(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

/// Opens a TCP stream to `target` through the tunnel.
pub trait Dialer: Send + Sync {
    fn dial(&self, target: &Target) -> Result<TcpStream>;
}

/// The dialer this crate ships until the MASQUE transport exists.
pub struct UnsupportedDialer;

impl Dialer for UnsupportedDialer {
    fn dial(&self, _target: &Target) -> Result<TcpStream> {
        Err(Error::UnsupportedTransport(
            "CONNECT-IP over HTTP/2 (Cloudflare dialect) + userspace TCP/IP stack not implemented"
                .into(),
        ))
    }
}

pub struct SocksServer {
    listener: TcpListener,
    dialer: Arc<dyn Dialer>,
}

impl SocksServer {
    pub fn bind(addr: SocketAddr, dialer: Arc<dyn Dialer>) -> Result<Self> {
        Ok(SocksServer {
            listener: TcpListener::bind(addr)?,
            dialer,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept loop; run on a dedicated thread. Each connection is handled
    /// on its own thread, mirroring the helper's process isolation.
    pub fn serve(self) {
        for stream in self.listener.incoming() {
            match stream {
                Ok(client) => {
                    let dialer = Arc::clone(&self.dialer);
                    std::thread::spawn(move || {
                        let _ = handle_client(client, dialer.as_ref());
                    });
                }
                Err(_) => break,
            }
        }
    }
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<()> {
    stream.read_exact(buf)?;
    Ok(())
}

fn reply(stream: &mut TcpStream, code: u8) -> Result<()> {
    // VER, REP, RSV, ATYP=IPv4, BND.ADDR 0.0.0.0, BND.PORT 0
    stream.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
    Ok(())
}

pub fn handle_client(mut client: TcpStream, dialer: &dyn Dialer) -> Result<()> {
    let _ = client.set_nodelay(true);
    let mut head = [0u8; 2];
    read_exact(&mut client, &mut head)?;
    if head[0] != 0x05 {
        return Err(Error::Invalid("not SOCKS5".into()));
    }
    let mut methods = vec![0u8; head[1] as usize];
    read_exact(&mut client, &mut methods)?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xFF])?;
        return Err(Error::Invalid("no acceptable SOCKS5 auth method".into()));
    }
    client.write_all(&[0x05, 0x00])?;

    let mut req = [0u8; 4];
    read_exact(&mut client, &mut req)?;
    if req[0] != 0x05 {
        return Err(Error::Invalid("not SOCKS5".into()));
    }
    let cmd = req[1];
    let atyp = req[3];
    let target = match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            read_exact(&mut client, &mut b)?;
            Target::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        0x04 => {
            let mut b = [0u8; 18];
            read_exact(&mut client, &mut b)?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            Target::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            read_exact(&mut client, &mut len)?;
            let mut host = vec![0u8; len[0] as usize + 2];
            read_exact(&mut client, &mut host)?;
            let port = u16::from_be_bytes([host[host.len() - 2], host[host.len() - 1]]);
            let name = String::from_utf8_lossy(&host[..host.len() - 2]).into_owned();
            if name.is_empty() || port == 0 {
                reply(&mut client, 0x01)?;
                return Err(Error::Invalid("empty SOCKS5 target".into()));
            }
            Target::Domain(name, port)
        }
        _ => {
            reply(&mut client, 0x08)?; // address type not supported
            return Err(Error::Invalid(format!("SOCKS5 atyp {atyp} unsupported")));
        }
    };

    if cmd != 0x01 {
        // CONNECT only; UDP ASSOCIATE (0x03) / BIND (0x02) unsupported.
        reply(&mut client, 0x07)?;
        return Err(Error::UnsupportedTransport(format!(
            "SOCKS5 command {cmd} not implemented"
        )));
    }

    match dialer.dial(&target) {
        Ok(upstream) => {
            reply(&mut client, 0x00)?;
            relay(client, upstream);
            Ok(())
        }
        Err(e) => {
            let code = match &e {
                Error::UnsupportedTransport(_) => 0x01,
                Error::Io(io) if io.kind() == std::io::ErrorKind::ConnectionRefused => 0x05,
                _ => 0x01,
            };
            let _ = reply(&mut client, code);
            Err(e)
        }
    }
}

fn relay(client: TcpStream, upstream: TcpStream) {
    let mut a = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut b = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a, &mut b);
        let _ = b.shutdown(std::net::Shutdown::Write);
    });
    let mut c = client;
    let mut d = upstream;
    let _ = std::io::copy(&mut d, &mut c);
    let _ = c.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

/// Liveness probe mirroring Polygate's `socksAlive`: greeting only.
/// Note this proves the listener is up, NOT that the tunnel works —
/// Polygate additionally pushes a real request through (trace).
pub fn socks_alive(host: &str, port: u16, timeout: Duration) -> bool {
    let addr: SocketAddr = match format!("{host}:{port}").parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(timeout));
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).is_ok() && reply == [0x05, 0x00]
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DirectDialer;
    impl Dialer for DirectDialer {
        fn dial(&self, target: &Target) -> Result<TcpStream> {
            // Test-only loopback dialer; production must use the tunnel.
            match target {
                Target::Ip(a) => Ok(TcpStream::connect(a)?),
                Target::Domain(h, p) => Ok(TcpStream::connect((h.as_str(), *p))?),
            }
        }
    }

    fn echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf) {
                        let _ = s.write_all(&buf[..n]);
                    }
                });
            }
        });
        addr
    }

    fn socks_connect(proxy: SocketAddr, request: &[u8]) -> TcpStream {
        let mut s = TcpStream::connect(proxy).unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).unwrap();
        assert_eq!(greet, [0x05, 0x00]);
        s.write_all(request).unwrap();
        s
    }

    #[test]
    fn connect_ipv4_and_domain_relay() {
        let echo = echo_server();
        let server =
            SocksServer::bind("127.0.0.1:0".parse().unwrap(), Arc::new(DirectDialer)).unwrap();
        let proxy = server.local_addr().unwrap();
        std::thread::spawn(move || server.serve());
        assert!(socks_alive(
            "127.0.0.1",
            proxy.port(),
            Duration::from_secs(2)
        ));

        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&echo.port().to_be_bytes());
        let mut s = socks_connect(proxy, &req);
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(b"ping").unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");

        let mut req = vec![0x05, 0x01, 0x00, 0x03, 9];
        req.extend_from_slice(b"localhost");
        req.extend_from_slice(&echo.port().to_be_bytes());
        let mut s = socks_connect(proxy, &req);
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);
    }

    #[test]
    fn unsupported_dialer_fails_closed() {
        let server =
            SocksServer::bind("127.0.0.1:0".parse().unwrap(), Arc::new(UnsupportedDialer)).unwrap();
        let proxy = server.local_addr().unwrap();
        std::thread::spawn(move || server.serve());
        let mut s = socks_connect(proxy, &[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 80]);
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x01, "general failure, never a direct dial");
    }

    #[test]
    fn udp_associate_rejected() {
        let server =
            SocksServer::bind("127.0.0.1:0".parse().unwrap(), Arc::new(DirectDialer)).unwrap();
        let proxy = server.local_addr().unwrap();
        std::thread::spawn(move || server.serve());
        let mut s = socks_connect(proxy, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x07);
    }
}
