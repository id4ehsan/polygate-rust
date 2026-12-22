//! Listener rebinding: plain <-> TLS swap, candidate-bind failure
//! leaves the old listener serving, same-address rollback, TLS
//! hot-reload, loopback recovery. Offline, loopback only, self-signed
//! certs; no live ACME.

use acme_rs::config::ListenerPlan;
use acme_rs::listener::{ListenerController, ListenerKind, RouterFactory};
use axum::routing::get;
use axum::Router;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn factory() -> RouterFactory {
    Arc::new(|| Router::new().route("/healthz", get(|| async { "ok" })))
}

fn self_signed(name: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

async fn http_get(port: u16) -> String {
    let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    sock.write_all(
        format!("GET /healthz HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nconnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = String::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_string(&mut buf))
        .await
        .expect("response")
        .unwrap();
    buf
}

#[tokio::test]
async fn rebind_plain_tls_plain_same_port() {
    let ctl = ListenerController::new();
    let addr = ctl.serve_initial(factory(), "127.0.0.1", 0).await.unwrap();
    let port = addr.port();
    assert!(http_get(port).await.contains("ok"));

    // Plain -> TLS on the same port (same-address swap).
    let (cert, key) = self_signed("panel.example.com");
    ctl.rebind(
        &ListenerPlan::Tls {
            port,
            host: "0.0.0.0".into(),
        },
        Some((cert.clone(), key.clone())),
    )
    .await
    .unwrap();
    assert_eq!(ctl.current().unwrap().1, ListenerKind::Tls);
    // Plain HTTP to a TLS listener must not answer "ok".
    let plain = tokio::time::timeout(Duration::from_secs(3), async {
        match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            Ok(mut sock) => {
                let _ = sock
                    .write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
                    .await;
                let mut buf = String::new();
                let _ = sock.read_to_string(&mut buf).await;
                buf
            }
            Err(_) => String::new(),
        }
    })
    .await
    .unwrap_or_default();
    assert!(
        !plain.contains("\r\n\r\nok"),
        "TLS listener answered plaintext: {plain}"
    );

    // TLS -> TLS renewal: hot reload, still TLS on the same port.
    let (cert2, key2) = self_signed("panel.example.com");
    ctl.rebind(
        &ListenerPlan::Tls {
            port,
            host: "0.0.0.0".into(),
        },
        Some((cert2, key2)),
    )
    .await
    .unwrap();
    assert_eq!(ctl.current().unwrap().1, ListenerKind::Tls);

    // TLS -> plain (disable): same port serves HTTP again.
    ctl.rebind(
        &ListenerPlan::Plain {
            port,
            host: "127.0.0.1".into(),
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(ctl.current().unwrap().1, ListenerKind::Plain);
    assert!(http_get(port).await.contains("ok"));
    ctl.shutdown();
}

#[tokio::test]
async fn rebind_candidate_bind_failure_keeps_old_listener() {
    let ctl = ListenerController::new();
    let addr = ctl.serve_initial(factory(), "127.0.0.1", 0).await.unwrap();
    let port = addr.port();
    // Occupy the candidate port with an unrelated listener.
    let blocker = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let blocked_port = blocker.local_addr().unwrap().port();
    let (cert, key) = self_signed("panel.example.com");
    let err = ctl
        .rebind(
            &ListenerPlan::Tls {
                port: blocked_port,
                host: "127.0.0.1".into(),
            },
            Some((cert, key)),
        )
        .await
        .unwrap_err();
    assert!(err.contains("Could not listen"), "{err}");
    // Old plain listener untouched and still serving.
    assert_eq!(ctl.current().unwrap(), (addr, ListenerKind::Plain));
    assert!(http_get(port).await.contains("ok"));
    ctl.shutdown();
}

#[tokio::test]
async fn rebind_same_port_bad_cert_rolls_back() {
    let ctl = ListenerController::new();
    let addr = ctl.serve_initial(factory(), "127.0.0.1", 0).await.unwrap();
    let port = addr.port();
    // Bad cert pair: reloader construction fails before the old
    // listener is stopped, so plain keeps serving.
    let err = ctl
        .rebind(
            &ListenerPlan::Tls {
                port,
                host: "0.0.0.0".into(),
            },
            Some(("not a cert".into(), "not a key".into())),
        )
        .await
        .unwrap_err();
    assert!(!err.is_empty());
    assert_eq!(ctl.current().unwrap().1, ListenerKind::Plain);
    assert!(http_get(port).await.contains("ok"));

    // Loopback recovery plan: plain on 127.0.0.1 only.
    ctl.rebind(&ListenerPlan::LoopbackRecovery { port }, None)
        .await
        .unwrap();
    let (addr, kind) = ctl.current().unwrap();
    assert_eq!(kind, ListenerKind::LoopbackRecovery);
    assert!(addr.ip().is_loopback());
    assert!(http_get(port).await.contains("ok"));
    ctl.shutdown();
}

#[tokio::test]
async fn rebind_without_host_attach_is_explicit_error() {
    let ctl = ListenerController::new();
    let err = ctl
        .rebind(
            &ListenerPlan::Plain {
                port: 0,
                host: "127.0.0.1".into(),
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(err.contains("not wired"), "{err}");
    assert!(ctl.current().is_none());
}

#[tokio::test]
async fn serve_initial_listener_adopts_prebound_socket() {
    // Desktop host path: pre-bind (saved/free-port fallback), then hand
    // the socket to the controller; the serving port is the pre-bound
    // one, and rebind/rollback work from there.
    let std_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = std_listener.local_addr().unwrap().port();
    let ctl = ListenerController::new();
    let addr = ctl
        .serve_initial_listener(factory(), std_listener)
        .await
        .unwrap();
    assert_eq!(addr.port(), port);
    assert!(ctl.is_attached());
    assert_eq!(ctl.current().unwrap(), (addr, ListenerKind::Plain));
    assert!(http_get(port).await.contains("ok"));
    // Same-port plain -> TLS -> plain from the adopted listener.
    let (cert, key) = self_signed("panel.example.com");
    ctl.rebind(
        &ListenerPlan::Tls {
            port,
            host: "127.0.0.1".into(),
        },
        Some((cert, key)),
    )
    .await
    .unwrap();
    assert_eq!(ctl.current().unwrap().1, ListenerKind::Tls);
    ctl.rebind(
        &ListenerPlan::Plain {
            port,
            host: "127.0.0.1".into(),
        },
        None,
    )
    .await
    .unwrap();
    assert!(http_get(port).await.contains("ok"));
    ctl.shutdown();
}
