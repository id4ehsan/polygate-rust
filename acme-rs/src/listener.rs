//! HTTPS listener rebinding (original `applyListener`/`rebind` in
//! main.ts): swap the gateway listener between plain HTTP, TLS and
//! loopback-recovery without restarting the process.
//!
//! Ownership: the host binary attaches a router factory and starts the
//! initial plain listener through [`ListenerController::serve_initial`]
//! (or [`ListenerController::serve_initial_listener`] when the host
//! pre-bound the socket itself, as the Tauri shell does for its
//! saved-port/free-port fallback); `HttpsDeps::rebind` then delegates
//! here. A host that never attaches gets an explicit error from
//! `rebind`, never a faked swap. Attaching does not by itself enable
//! HTTPS admin: the desktop host attaches and owns its loopback
//! listener through this controller while `/admin/https/*` stays the
//! original desktop 404 (the desktop app never serves HTTPS).
//!
//! Rollback rules:
//! - Different address: the candidate listener is bound and serving
//!   *before* the old one stops; a bind failure leaves the old
//!   listener untouched.
//! - Same address, different kind (plain <-> TLS): the old listener
//!   must stop first; if the candidate then fails to bind/serve, the
//!   previous kind is re-bound on the same address before the error
//!   is returned.
//! - Same address, TLS -> TLS (renewal): the certificate is hot
//!   reloaded through [`AxumServerReloader`]; no rebind at all.
//! - `LoopbackRecovery` is plain HTTP on 127.0.0.1 only — the
//!   never-downgrade invariant (configured HTTPS without usable files
//!   is never served as public plaintext).

use crate::certs::{AxumServerReloader, TlsReloader};
use crate::config::ListenerPlan;
use axum::Router;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub type RouterFactory = Arc<dyn Fn() -> Router + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    Plain,
    Tls,
    LoopbackRecovery,
}

impl ListenerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ListenerKind::Plain => "plain",
            ListenerKind::Tls => "tls",
            ListenerKind::LoopbackRecovery => "loopback-recovery",
        }
    }
}

struct Running {
    addr: SocketAddr,
    kind: ListenerKind,
    handle: tokio::task::JoinHandle<()>,
    reloader: Option<AxumServerReloader>,
    /// Last TLS pair served, so a same-address rollback can restore it.
    tls_pair: Option<(String, String)>,
}

#[derive(Default)]
struct Inner {
    factory: Option<RouterFactory>,
    running: Option<Running>,
}

#[derive(Default)]
pub struct ListenerController {
    inner: Mutex<Inner>,
}

fn plan_target(plan: &ListenerPlan) -> (String, u16, ListenerKind) {
    match plan {
        ListenerPlan::Plain { port, host } => (host.clone(), *port, ListenerKind::Plain),
        ListenerPlan::Tls { port, host } => (host.clone(), *port, ListenerKind::Tls),
        ListenerPlan::LoopbackRecovery { port } => {
            ("127.0.0.1".into(), *port, ListenerKind::LoopbackRecovery)
        }
    }
}

impl ListenerController {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Host hook: remember how to build the gateway router. Called
    /// once at startup; `serve_initial` also attaches.
    pub fn attach(&self, factory: RouterFactory) {
        self.inner.lock().unwrap().factory = Some(factory);
    }

    pub fn is_attached(&self) -> bool {
        self.inner.lock().unwrap().factory.is_some()
    }

    /// (address, kind) currently serving, if any.
    pub fn current(&self) -> Option<(SocketAddr, ListenerKind)> {
        self.inner
            .lock()
            .unwrap()
            .running
            .as_ref()
            .map(|r| (r.addr, r.kind))
    }

    fn factory(&self) -> Result<RouterFactory, String> {
        self.inner.lock().unwrap().factory.clone().ok_or_else(|| {
            "HTTPS listener rebinding is not wired in this host yet; \
             the certificate was not switched on"
                .to_string()
        })
    }

    /// Bind and serve the initial plain listener (host startup).
    /// Returns the actual bound address (port 0 = ephemeral, tests).
    pub async fn serve_initial(
        &self,
        factory: RouterFactory,
        host: &str,
        port: u16,
    ) -> Result<SocketAddr, String> {
        self.attach(factory.clone());
        let running = spawn_plain(&factory, host, port, ListenerKind::Plain).await?;
        let addr = running.addr;
        let mut inner = self.inner.lock().unwrap();
        if let Some(old) = inner.running.replace(running) {
            old.handle.abort();
        }
        Ok(addr)
    }

    /// Adopt a plain listener the host already bound (host startup).
    /// The Tauri shell pre-binds to learn the actual port (saved port,
    /// else a free one) before building its config/window URL; adopting
    /// that socket avoids a drop-and-rebind race and keeps the port the
    /// host persisted identical to the port serving. Returns the bound
    /// address. Must be called inside a tokio runtime.
    pub async fn serve_initial_listener(
        &self,
        factory: RouterFactory,
        listener: std::net::TcpListener,
    ) -> Result<SocketAddr, String> {
        self.attach(factory.clone());
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let listener = tokio::net::TcpListener::from_std(listener)
            .map_err(|e| format!("Could not adopt the pre-bound listener ({e})"))?;
        let running = spawn_plain_listener(&factory, listener, ListenerKind::Plain)?;
        let addr = running.addr;
        let mut inner = self.inner.lock().unwrap();
        if let Some(old) = inner.running.replace(running) {
            old.handle.abort();
        }
        Ok(addr)
    }

    /// Stop serving entirely (host shutdown).
    pub fn shutdown(&self) {
        if let Some(old) = self.inner.lock().unwrap().running.take() {
            old.handle.abort();
        }
    }

    /// `HttpsDeps::rebind`: move the gateway listener to `plan`.
    /// `tls` is the (cert_pem, key_pem) pair for a TLS plan.
    pub async fn rebind(
        &self,
        plan: &ListenerPlan,
        tls: Option<(String, String)>,
    ) -> Result<(), String> {
        let factory = self.factory()?;
        let (host, port, kind) = plan_target(plan);
        if kind == ListenerKind::Tls && tls.is_none() {
            return Err(
                "HTTPS listener rebinding was asked for TLS without a certificate pair".into(),
            );
        }
        // Snapshot the current listener; decide the swap strategy.
        let (cur_addr, cur_kind) = match self.current() {
            Some(c) => c,
            None => {
                // Nothing serving yet (host attached a factory but did
                // not start): just start the planned listener.
                let running = spawn(&factory, &host, port, kind, tls).await?;
                self.inner.lock().unwrap().running = Some(running);
                return Ok(());
            }
        };
        // Same port = the candidate bind would collide with the
        // running listener (e.g. plain 127.0.0.1:4317 -> TLS
        // 0.0.0.0:4317), so it must stop first either way.
        let same_addr = cur_addr.port() == port;
        let same_host = host == cur_addr.ip().to_string()
            || (host == "0.0.0.0" && cur_addr.ip().is_unspecified());
        if same_addr && same_host && cur_kind == kind {
            if kind == ListenerKind::Tls {
                // Renewal: hot-reload the cert in place, no rebind.
                let (cert, key) = tls.expect("checked above");
                let inner = self.inner.lock().unwrap();
                let running = inner.running.as_ref().expect("current checked");
                let reloader = running
                    .reloader
                    .as_ref()
                    .ok_or("TLS listener has no certificate reloader")?;
                reloader.reload(&cert, &key)?;
                drop(inner);
                if let Some(running) = self.inner.lock().unwrap().running.as_mut() {
                    running.tls_pair = Some((cert, key));
                }
            }
            return Ok(());
        }
        if !same_addr {
            // Candidate first: bind+serve, then stop the old listener.
            // A bind failure leaves the old listener untouched.
            let candidate = spawn(&factory, &host, port, kind, tls).await?;
            let mut inner = self.inner.lock().unwrap();
            if let Some(old) = inner.running.replace(candidate) {
                old.handle.abort();
            }
            return Ok(());
        }
        // Same address, different kind: stop, bind candidate, and on
        // failure re-bind the previous kind (rollback) before erroring.
        let old = self
            .inner
            .lock()
            .unwrap()
            .running
            .take()
            .expect("current checked");
        let old_pair = old.tls_pair.clone();
        old.handle.abort();
        // Wait for the socket to actually close before rebinding.
        let _ = old.handle.await;
        match spawn(&factory, &host, port, kind, tls).await {
            Ok(candidate) => {
                self.inner.lock().unwrap().running = Some(candidate);
                Ok(())
            }
            Err(e) => {
                let rollback = spawn(
                    &factory,
                    &cur_addr.ip().to_string(),
                    cur_addr.port(),
                    cur_kind,
                    old_pair,
                )
                .await;
                match rollback {
                    Ok(restored) => {
                        self.inner.lock().unwrap().running = Some(restored);
                        Err(format!(
                            "{e}; the previous {} listener was restored",
                            cur_kind.as_str()
                        ))
                    }
                    Err(rb) => Err(format!(
                        "{e}; restoring the previous {} listener also failed: {rb}",
                        cur_kind.as_str()
                    )),
                }
            }
        }
    }
}

async fn spawn(
    factory: &RouterFactory,
    host: &str,
    port: u16,
    kind: ListenerKind,
    tls: Option<(String, String)>,
) -> Result<Running, String> {
    match kind {
        ListenerKind::Tls => {
            let (cert, key) = tls.ok_or("TLS listener requested without a certificate pair")?;
            spawn_tls(factory, host, port, cert, key).await
        }
        ListenerKind::Plain | ListenerKind::LoopbackRecovery => {
            spawn_plain(factory, host, port, kind).await
        }
    }
}

async fn spawn_plain(
    factory: &RouterFactory,
    host: &str,
    port: u16,
    kind: ListenerKind,
) -> Result<Running, String> {
    let listener = tokio::net::TcpListener::bind((host, port))
        .await
        .map_err(|e| format!("Could not listen on {host}:{port} ({e})"))?;
    spawn_plain_listener(factory, listener, kind)
}

fn spawn_plain_listener(
    factory: &RouterFactory,
    listener: tokio::net::TcpListener,
    kind: ListenerKind,
) -> Result<Running, String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let router = factory();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(Running {
        addr,
        kind,
        handle,
        reloader: None,
        tls_pair: None,
    })
}

async fn spawn_tls(
    factory: &RouterFactory,
    host: &str,
    port: u16,
    cert: String,
    key: String,
) -> Result<Running, String> {
    let reloader = AxumServerReloader::new(&cert, &key)?;
    // Pre-bind so a bind failure is reported before the old listener
    // is stopped (candidate-first rollback).
    let std_listener = std::net::TcpListener::bind((host, port))
        .map_err(|e| format!("Could not listen on {host}:{port} ({e})"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| e.to_string())?;
    let addr = std_listener.local_addr().map_err(|e| e.to_string())?;
    let server = axum_server::from_tcp_rustls(std_listener, reloader.rustls_config())
        .map_err(|e| format!("Could not listen on {host}:{port} ({e})"))?;
    let router = factory();
    let handle = tokio::spawn(async move {
        let _ = server.serve(router.into_make_service()).await;
    });
    Ok(Running {
        addr,
        kind: ListenerKind::Tls,
        handle,
        reloader: Some(reloader),
        tls_pair: Some((cert, key)),
    })
}
