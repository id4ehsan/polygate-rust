//! Offline SOCKS5 front-end tests: loopback echo upstream, direct dialer.
//! This proves the proxy surface Polygate's client speaks; it does not
//! prove tunnel egress (NetstackDialer is Unsupported, tested in-crate).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use wireproxy_rs::socks5::{serve, Dialer, DirectDialer, Stream, Target};

fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let mut s = conn.unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn socks_server(dialer: Arc<dyn Dialer>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let _ = serve(listener, dialer);
    });
    port
}

/// Speak exactly what backend/socks-bridge.ts socksConnect speaks:
/// greeting [05 01 00], then CONNECT.
fn connect_via_socks(socks_port: u16, request_tail: &[u8]) -> (TcpStream, u8) {
    let mut c = TcpStream::connect(("127.0.0.1", socks_port)).unwrap();
    c.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut greet = [0u8; 2];
    c.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(request_tail);
    c.write_all(&req).unwrap();
    let mut reply = [0u8; 10];
    c.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0], 0x05);
    (c, reply[1])
}

#[test]
fn ipv4_connect_relays_both_ways() {
    let echo = echo_server();
    let socks = socks_server(Arc::new(DirectDialer));
    let tail = [0x01, 127, 0, 0, 1, (echo >> 8) as u8, echo as u8];
    let (mut c, code) = connect_via_socks(socks, &tail);
    assert_eq!(code, 0x00);
    c.write_all(b"ping through socks").unwrap();
    let mut buf = [0u8; 18];
    c.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping through socks");
}

#[test]
fn domain_connect_is_passed_to_dialer() {
    // Polygate sends domain names so the proxy resolves them; here the
    // direct dialer resolves "localhost" via the system (test only).
    let echo = echo_server();
    let socks = socks_server(Arc::new(DirectDialer));
    let mut tail = vec![0x03, 9];
    tail.extend_from_slice(b"localhost");
    tail.extend_from_slice(&echo.to_be_bytes());
    let (mut c, code) = connect_via_socks(socks, &tail);
    assert_eq!(code, 0x00);
    c.write_all(b"domain").unwrap();
    let mut buf = [0u8; 6];
    c.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"domain");
}

struct RefusingDialer;
impl Dialer for RefusingDialer {
    fn dial(&self, _target: &Target) -> std::io::Result<Box<dyn Stream>> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported in test",
        ))
    }
}

#[test]
fn unsupported_dialer_yields_general_failure_not_hang() {
    let socks = socks_server(Arc::new(RefusingDialer));
    let tail = [0x01, 127, 0, 0, 1, 0x01, 0xbb];
    let (_c, code) = connect_via_socks(socks, &tail);
    assert_eq!(code, 0x01);
}

#[test]
fn refused_upstream_yields_connection_refused_code() {
    // Bind then drop to get a port nothing listens on.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let socks = socks_server(Arc::new(DirectDialer));
    let tail = [0x01, 127, 0, 0, 1, (port >> 8) as u8, port as u8];
    let (_c, code) = connect_via_socks(socks, &tail);
    assert_eq!(code, 0x05);
}
