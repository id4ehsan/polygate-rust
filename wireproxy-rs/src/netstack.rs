//! Userspace netstack dialer: smoltcp over the boringtun packet pump.
//!
//! This is the piece wireproxy gets from wireguard-go's gVisor netstack
//! (`CreateNetTUN` + `Tnet.DialContext` + netstack DNS resolver) and the
//! reason the previous `NetstackDialer` was explicitly Unsupported.
//! Architecture, mirroring that shape with the crates available:
//!
//! - One poll thread owns everything stateful: the
//!   [`BoringTunTransport`], a smoltcp `Interface` on a `Medium::Ip`
//!   device whose rx/tx queues are inner IP packets, the `SocketSet`
//!   (TCP sockets + one DNS client socket), and the outer UDP socket to
//!   the WireGuard endpoint.
//! - [`NetstackDialer::dial`] (the SOCKS5 front-end's `Dialer`) sends a
//!   command to the poll thread and blocks until the TCP connection is
//!   established, refused, or the dial deadline passes. The returned
//!   [`NetstackStream`] bridges blocking `Read`/`Write` to the smoltcp
//!   socket through shared buffers + a condvar; a loopback wakeup
//!   datagram to the outer UDP socket interrupts the poll thread's
//!   receive wait so writes/dials are not delayed by its timeout.
//! - Domain targets are resolved by smoltcp's DNS client socket through
//!   the tunnel to the config's DNS server (Polygate: 162.252.172.57),
//!   never by the system resolver. The endpoint hostname is the one
//!   name resolved outside the tunnel, exactly as wireproxy does today;
//!   renew/reconnect re-resolves by constructing a fresh dialer, which
//!   matches the original's respawn-per-renew lifecycle.
//! - Fail closed, never direct-dial: IPv6 targets (inner tunnel is
//!   IPv4-only), domain targets with no config DNS, targets outside
//!   `AllowedIPs`, and a dead tunnel all produce errors. There is no
//!   code path from `dial` to a system TCP connect or system DNS lookup
//!   for the target.
//!
//! Endpoint roaming follows WireGuard convention: the outer endpoint
//! address is updated when an authenticated datagram (one boringtun
//! decapsulates to an inner packet or answers) arrives from a new
//! source. Handshake/keepalive/rekey timers are driven once a second
//! via `update_timers` (PersistentKeepalive = 25 in Polygate's config).
//!
//! Known limits vs gVisor (see README): IPv4 inner only, no ICMP, no
//! UDP relay surface (SOCKS5 UDP is unused by Polygate and TODO in
//! wireproxy upstream), smoltcp TCP behaviour under loss/congestion is
//! not yet live-verified against Surfshark.

use crate::config::Config;
use crate::socks5::{Dialer, Stream, Target};
use crate::transport::{BoringTunTransport, Output};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{dns, tcp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Wakeup datagram sent to our own outer UDP socket to interrupt the
/// poll thread's receive wait. First byte 0x57 is not a WireGuard
/// message type (1..=4), and we additionally require a loopback source,
/// so a real endpoint datagram can never be mistaken for a wakeup; a
/// spoofed wakeup only causes one extra poll iteration.
const WAKE_MAGIC: &[u8] = b"WPWAKE\0\0";
/// Per-connection shared-buffer cap: beyond this, readers/writers apply
/// backpressure (TCP window on the tunnel side, blocking write on the
/// local side) instead of buffering unboundedly.
const BUFFER_CAP: usize = 256 * 1024;
/// Cap on queued inner packets waiting for smoltcp ingress.
const RX_QUEUE_CAP: usize = 1024;

#[derive(Debug, Clone)]
pub struct NetstackOptions {
    /// Whole-dial deadline (DNS + TCP connect). Default 15 s matches
    /// the SOCKS client's own timeout in `backend/socks-bridge.ts`;
    /// wireproxy/go would otherwise wait on OS TCP timers.
    pub dial_timeout: Duration,
    /// In-tunnel DNS deadline within the dial budget. smoltcp's DNS
    /// socket itself gives up after 10 s per server.
    pub dns_timeout: Duration,
    /// smoltcp TCP rx/tx buffer per connection.
    pub tcp_buffer: usize,
    /// Refuse new dials beyond this many live connections (the gateway
    /// fans out many; this is a runaway guard, not a product limit).
    pub max_connections: usize,
}

impl Default for NetstackOptions {
    fn default() -> Self {
        Self {
            dial_timeout: Duration::from_secs(15),
            dns_timeout: Duration::from_secs(10),
            tcp_buffer: 64 * 1024,
            max_connections: 512,
        }
    }
}

/// Snapshot of tunnel state for the gateway's readiness/health logic:
/// the in-process equivalent of wireproxy printing "Received handshake
/// response" plus its byte counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelStats {
    pub handshake_complete: bool,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
    /// Last outer-datagram send failure (e.g. UDP egress blocked),
    /// cleared on the next successful send. The original surfaces the
    /// equivalent as its "UDP 51820 may be blocked" failure message.
    pub last_send_error: Option<String>,
}

// ---------------------------------------------------------------------------
// smoltcp device over inner-packet queues
// ---------------------------------------------------------------------------

/// `phy::Device` whose frames are bare IP packets (Medium::Ip, like a
/// TUN device): rx queue is filled from boringtun decapsulation, tx
/// queue is drained into boringtun encapsulation after each poll.
struct TunnelDevice {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl TunnelDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

struct RxToken(Vec<u8>);
impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for TunnelDevice {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = None;
        caps
    }
}

// ---------------------------------------------------------------------------
// Shared per-connection state (poll thread <-> blocking stream handles)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Connecting,
    Connected,
    Failed(io::ErrorKind, String),
}

struct ConnState {
    phase: Phase,
    read_buf: VecDeque<u8>,
    read_eof: bool,
    read_error: Option<(io::ErrorKind, String)>,
    write_buf: VecDeque<u8>,
    write_closed: bool,
    write_error: Option<(io::ErrorKind, String)>,
    /// Live NetstackStream handles; zero means abort the socket.
    handles: usize,
    aborted: bool,
}

struct Shared {
    state: Mutex<ConnState>,
    changed: Condvar,
    wake: Wake,
}

impl Shared {
    fn new(wake: Wake) -> Self {
        Self {
            state: Mutex::new(ConnState {
                phase: Phase::Connecting,
                read_buf: VecDeque::new(),
                read_eof: false,
                read_error: None,
                write_buf: VecDeque::new(),
                write_closed: false,
                write_error: None,
                handles: 1,
                aborted: false,
            }),
            changed: Condvar::new(),
            wake,
        }
    }

    fn notify(&self) {
        self.changed.notify_all();
    }
}

/// Interrupts the poll thread's datagram receive wait.
#[derive(Clone)]
struct Wake {
    transport: Arc<dyn DatagramTransport>,
}

impl Wake {
    fn poke(&self) {
        self.transport.poke();
    }
}

/// Outer datagram carrier for WireGuard packets. Production uses UDP
/// ([`UdpDatagramTransport`]); the trait exists so tests can run the
/// full two-peer tunnel over an in-process channel (this sandbox
/// blocks even loopback UDP sends with EPERM) and so a gateway could
/// supply its own carrier. Implementations must be safe to call from
/// many threads: `poke` is called by every stream handle.
pub trait DatagramTransport: Send + Sync {
    fn send(&self, datagram: &[u8], dst: SocketAddr) -> io::Result<()>;
    /// Receive one datagram, waiting at most `timeout`
    /// (`WouldBlock`/`TimedOut` when none arrives).
    fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)>;
    fn local_addr(&self) -> SocketAddr;
    /// Interrupt a blocked `recv` in the poll thread. The datagram it
    /// wakes with must be recognisable as a wakeup (see WAKE_MAGIC)
    /// or otherwise harmless.
    fn poke(&self);
}

/// UDP carrier: the real WireGuard outer transport.
pub struct UdpDatagramTransport {
    socket: UdpSocket,
    wake_socket: UdpSocket,
    wake_target: SocketAddr,
}

impl UdpDatagramTransport {
    pub fn bind_for(endpoint: SocketAddr) -> io::Result<Self> {
        let bind: SocketAddr = if endpoint.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let socket = UdpSocket::bind(bind)?;
        let local = socket.local_addr()?;
        // Wakeups go to our own socket via loopback; the bound address
        // may be unspecified, so target loopback with the same port
        // (delivered to the wildcard-bound socket).
        let (wake_bind, wake_ip) = if endpoint.is_ipv4() {
            (
                SocketAddr::from(([127, 0, 0, 1], 0)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            )
        } else {
            (
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0)),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            )
        };
        Ok(Self {
            socket,
            wake_socket: UdpSocket::bind(wake_bind)?,
            wake_target: SocketAddr::new(wake_ip, local.port()),
        })
    }
}

impl DatagramTransport for UdpDatagramTransport {
    fn send(&self, datagram: &[u8], dst: SocketAddr) -> io::Result<()> {
        self.socket.send_to(datagram, dst)?;
        Ok(())
    }

    fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)> {
        if timeout.is_zero() {
            self.socket.set_nonblocking(true)?;
            let result = self.socket.recv_from(buf);
            let _ = self.socket.set_nonblocking(false);
            result
        } else {
            self.socket.set_read_timeout(Some(timeout))?;
            self.socket.recv_from(buf)
        }
    }

    fn local_addr(&self) -> SocketAddr {
        self.socket
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    fn poke(&self) {
        let _ = self.wake_socket.send_to(WAKE_MAGIC, self.wake_target);
    }
}

/// Blocking byte stream over a smoltcp TCP socket inside the tunnel.
/// Cloneable (via `Stream::try_clone_box`) for the SOCKS relay's two
/// directions; dropping the last handle aborts the tunnel socket.
pub struct NetstackStream {
    shared: Arc<Shared>,
}

impl Read for NetstackStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut state = self.shared.state.lock().unwrap();
        loop {
            if !state.read_buf.is_empty() {
                let n = state.read_buf.len().min(buf.len());
                for (dst, src) in buf[..n].iter_mut().zip(state.read_buf.drain(..n)) {
                    *dst = src;
                }
                drop(state);
                // Drained space: let the poll thread refill from the
                // smoltcp socket (reopens the TCP window).
                self.shared.wake.poke();
                return Ok(n);
            }
            if let Some((kind, msg)) = &state.read_error {
                return Err(io::Error::new(*kind, msg.clone()));
            }
            if state.read_eof {
                return Ok(0);
            }
            state = self.shared.changed.wait(state).unwrap();
        }
    }
}

impl Write for NetstackStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = self.shared.state.lock().unwrap();
        loop {
            if let Some((kind, msg)) = &state.write_error {
                return Err(io::Error::new(*kind, msg.clone()));
            }
            if state.write_closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "netstack stream shut down for writing",
                ));
            }
            if state.write_buf.len() < BUFFER_CAP {
                state.write_buf.extend(buf.iter().copied());
                drop(state);
                self.shared.wake.poke();
                return Ok(buf.len());
            }
            // Backpressure: wait for the poll thread to drain into the
            // smoltcp socket. It notifies on every drain.
            state = self.shared.changed.wait(state).unwrap();
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // Bytes are queued to the poll thread on write; like TcpStream,
        // flush does not wait for the peer's ACK.
        Ok(())
    }
}

impl Stream for NetstackStream {
    /// Send FIN after queued bytes (half-close). The read side stays
    /// open until the peer closes, matching go-socks5 relay behaviour
    /// when the local client half-closes after its request; dropping
    /// the last handle is what aborts the socket outright.
    fn shutdown_both(&mut self) {
        {
            let mut state = self.shared.state.lock().unwrap();
            state.write_closed = true;
        }
        self.shared.notify();
        self.shared.wake.poke();
    }

    fn try_clone_box(&self) -> io::Result<Box<dyn Stream>> {
        {
            let mut state = self.shared.state.lock().unwrap();
            state.handles += 1;
        }
        Ok(Box::new(NetstackStream {
            shared: Arc::clone(&self.shared),
        }))
    }
}

impl Drop for NetstackStream {
    fn drop(&mut self) {
        {
            let mut state = self.shared.state.lock().unwrap();
            state.handles = state.handles.saturating_sub(1);
            if state.handles == 0 {
                state.aborted = true;
                state.read_eof = true;
            }
        }
        self.shared.notify();
        self.shared.wake.poke();
    }
}

// ---------------------------------------------------------------------------
// Dialer handle
// ---------------------------------------------------------------------------

enum Command {
    Dial {
        target: DialTarget,
        shared: Arc<Shared>,
        deadline: Instant,
    },
}

enum DialTarget {
    Ip(Ipv4Addr, u16),
    Domain(String, u16),
}

struct DialerInner {
    commands: mpsc::Sender<Command>,
    wake: Wake,
    options: NetstackOptions,
    dns_server: Option<Ipv4Addr>,
    allowed_ips: Vec<(Ipv4Addr, u8)>,
    stats: Arc<Mutex<TunnelStats>>,
    endpoint: SocketAddr,
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for DialerInner {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.wake.poke();
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
}

/// SOCKS5 `Dialer` backed by the WireGuard tunnel's userspace netstack.
/// Constructing it binds the outer UDP socket, spawns the poll thread
/// and starts the WireGuard handshake; dropping the last clone stops
/// the thread and closes the tunnel. Cloneable for `Arc<dyn Dialer>`.
#[derive(Clone)]
pub struct NetstackDialer {
    inner: Arc<DialerInner>,
}

impl NetstackDialer {
    /// Start with the config's endpoint hostname resolved by the system
    /// resolver — outside the tunnel, as wireproxy does today (the
    /// endpoint is the tunnel's outer address; resolving it inside
    /// would be circular). Renew/reconnect = drop and start again,
    /// which re-resolves and can land on a different server.
    /// `index` distinguishes tunnels sharing one process (boringtun
    /// session index space); use a per-location counter.
    pub fn start(config: Config, index: u32) -> io::Result<Self> {
        Self::start_with_options(config, index, NetstackOptions::default())
    }

    pub fn start_with_options(
        config: Config,
        index: u32,
        options: NetstackOptions,
    ) -> io::Result<Self> {
        let (host, port) = config.endpoint_parts().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad Peer.Endpoint: {:?}", config.endpoint),
            )
        })?;
        let mut addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("resolving WireGuard endpoint {host}:{port}: {e}"),
                )
            })?
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::HostUnreachable,
                format!("WireGuard endpoint {host}:{port} resolved to no addresses"),
            ));
        }
        // Prefer IPv4 outer (Polygate's servers are reached over IPv4
        // today); fall back to whatever resolved.
        addrs.sort_by_key(|a| !a.is_ipv4());
        Self::start_with_endpoint(config, addrs[0], index, options)
    }

    /// Start with a pre-resolved endpoint address (tests, or a gateway
    /// that resolves/rotates endpoints itself).
    pub fn start_with_endpoint(
        config: Config,
        endpoint: SocketAddr,
        index: u32,
        options: NetstackOptions,
    ) -> io::Result<Self> {
        let carrier = UdpDatagramTransport::bind_for(endpoint)?;
        Self::start_with_transport(config, endpoint, index, options, Arc::new(carrier))
    }

    /// Start over a caller-supplied datagram carrier instead of UDP
    /// (tests use an in-process channel pair; see
    /// [`DatagramTransport`]).
    pub fn start_with_transport(
        config: Config,
        endpoint: SocketAddr,
        index: u32,
        options: NetstackOptions,
        carrier: Arc<dyn DatagramTransport>,
    ) -> io::Result<Self> {
        config
            .validate()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.0))?;
        let (inner_ip, inner_prefix) = parse_ipv4_cidr(&config.address).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "netstack dialer is IPv4-inner only; Interface.Address {:?} is not IPv4 CIDR",
                    config.address
                ),
            )
        })?;
        let dns_server = match &config.dns {
            None => None,
            Some(dns) => Some(dns.parse::<Ipv4Addr>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("netstack dialer needs an IPv4 DNS server; config DNS {dns:?}"),
                )
            })?),
        };
        let allowed_ips = parse_allowed_ips(&config.allowed_ips);
        let mtu = config.mtu.unwrap_or(1280) as usize;
        let transport = BoringTunTransport::new(&config, index)?;
        let local_addr = carrier.local_addr();
        let wake = Wake {
            transport: Arc::clone(&carrier),
        };

        let stats = Arc::new(Mutex::new(TunnelStats::default()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<Command>();
        let mut device = TunnelDevice::new(mtu);
        let iface = make_interface(inner_ip, inner_prefix, &mut device);
        let engine = Engine {
            transport,
            carrier,
            endpoint,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            dns_handle: None,
            dns_server,
            allowed_ips: allowed_ips.clone(),
            conns: HashMap::new(),
            next_conn_id: 1,
            next_port: 49152,
            reap_queries: Vec::new(),
            options: options.clone(),
            stats: Arc::clone(&stats),
            shutdown: Arc::clone(&shutdown),
            commands: rx,
        };
        let thread = thread::Builder::new()
            .name("wireproxy-netstack".into())
            .spawn(move || engine.run())?;

        Ok(Self {
            inner: Arc::new(DialerInner {
                commands: tx,
                wake,
                options,
                dns_server,
                allowed_ips,
                stats,
                endpoint,
                local_addr,
                shutdown,
                thread: Mutex::new(Some(thread)),
            }),
        })
    }

    pub fn stats(&self) -> TunnelStats {
        self.inner.stats.lock().unwrap().clone()
    }

    pub fn handshake_complete(&self) -> bool {
        self.stats().handshake_complete
    }

    /// Wait for the WireGuard handshake, the in-process equivalent of
    /// watching wireproxy stdout for "Received handshake response"
    /// (Polygate's deadline there is 45 s; the caller picks).
    pub fn wait_handshake(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.handshake_complete() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.inner.endpoint
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    fn allowed(&self, ip: Ipv4Addr) -> bool {
        self.inner
            .allowed_ips
            .iter()
            .any(|(net, prefix)| cidr_contains(*net, *prefix, ip))
    }
}

impl Dialer for NetstackDialer {
    fn dial(&self, target: &Target) -> io::Result<Box<dyn Stream>> {
        // Fail closed before touching the tunnel for anything this
        // IPv4-inner netstack cannot carry. No branch here (or below)
        // falls back to a direct system dial or system DNS.
        let dial_target = match target {
            Target::Ipv6(ip, _) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "IPv6 target {ip} cannot be carried by the IPv4-only \
                         WireGuard tunnel; refusing to dial outside it"
                    ),
                ));
            }
            Target::Ipv4(ip, port) => {
                check_dialable(*ip)?;
                if !self.allowed(*ip) {
                    return Err(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        format!("target {ip} is outside the peer AllowedIPs; refusing to dial"),
                    ));
                }
                DialTarget::Ip(*ip, *port)
            }
            Target::Domain(name, port) => {
                if let Ok(ip) = name.parse::<Ipv4Addr>() {
                    check_dialable(ip)?;
                    if !self.allowed(ip) {
                        return Err(io::Error::new(
                            io::ErrorKind::HostUnreachable,
                            format!("target {ip} is outside the peer AllowedIPs; refusing to dial"),
                        ));
                    }
                    DialTarget::Ip(ip, *port)
                } else if name.parse::<IpAddr>().is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "IPv6 target {name} cannot be carried by the IPv4-only \
                             WireGuard tunnel; refusing to dial outside it"
                        ),
                    ));
                } else if self.inner.dns_server.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "cannot resolve {name}: config has no in-tunnel DNS server; \
                             refusing to use the system resolver (would leak DNS)"
                        ),
                    ));
                } else {
                    DialTarget::Domain(name.clone(), *port)
                }
            }
        };

        let shared = Arc::new(Shared::new(self.inner.wake.clone()));
        let deadline = Instant::now() + self.inner.options.dial_timeout;
        self.inner
            .commands
            .send(Command::Dial {
                target: dial_target,
                shared: Arc::clone(&shared),
                deadline,
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "wireproxy netstack poll thread is not running",
                )
            })?;
        self.inner.wake.poke();

        // The poll thread enforces the deadline and reports the exact
        // failure; this wait only needs a slack margin beyond it.
        let wait_deadline = deadline + Duration::from_secs(2);
        let mut state = shared.state.lock().unwrap();
        loop {
            match &state.phase {
                Phase::Connected => {
                    return Ok(Box::new(NetstackStream {
                        shared: Arc::clone(&shared),
                    }));
                }
                Phase::Failed(kind, msg) => {
                    return Err(io::Error::new(*kind, msg.clone()));
                }
                Phase::Connecting => {}
            }
            let now = Instant::now();
            if now >= wait_deadline {
                state.aborted = true;
                drop(state);
                self.inner.wake.poke();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "dial through WireGuard tunnel timed out",
                ));
            }
            let (guard, _) = shared
                .changed
                .wait_timeout(state, wait_deadline - now)
                .unwrap();
            state = guard;
        }
    }
}

fn check_dialable(ip: Ipv4Addr) -> io::Result<()> {
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target {ip} is not a unicast address"),
        ));
    }
    Ok(())
}

fn parse_ipv4_cidr(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, prefix) = text.split_once('/')?;
    Some((ip.parse().ok()?, prefix.parse().ok()?))
}

fn parse_allowed_ips(text: &str) -> Vec<(Ipv4Addr, u8)> {
    text.split(',')
        .filter_map(|entry| parse_ipv4_cidr(entry.trim()))
        .collect()
}

fn cidr_contains(net: Ipv4Addr, prefix: u8, ip: Ipv4Addr) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(net) & mask) == (u32::from(ip) & mask)
}

fn make_interface(ip: Ipv4Addr, prefix: u8, device: &mut TunnelDevice) -> Interface {
    let mut config = IfaceConfig::new(HardwareAddress::Ip);
    // ISN / IP-ID seed only (boringtun's crypto has its own RNG):
    // RandomState is OS-seeded per process.
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(u32::from(ip));
    hasher.write_usize(device.mtu);
    config.random_seed = hasher.finish();
    let mut iface = Interface::new(config, device, SmolInstant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip), prefix));
    });
    // Default route into the tunnel. On a point-to-point IP-medium
    // device the next hop is never resolved (no ARP/NDISC), so the
    // interface's own address stands in as gateway; AllowedIPs is
    // enforced separately in the dialer.
    let _ = iface.routes_mut().add_default_ipv4_route(ip);
    iface
}

// ---------------------------------------------------------------------------
// Poll thread engine
// ---------------------------------------------------------------------------

struct Conn {
    shared: Arc<Shared>,
    /// None while DNS resolution is pending or between candidates.
    handle: Option<SocketHandle>,
    candidates: VecDeque<Ipv4Addr>,
    port: u16,
    local_port: u16,
    deadline: Instant,
    dns_query: Option<dns::QueryHandle>,
    dns_name: Option<String>,
    dns_deadline: Instant,
    connected: bool,
    fin_sent: bool,
    saw_peer_fin: bool,
}

struct Engine {
    transport: BoringTunTransport,
    carrier: Arc<dyn DatagramTransport>,
    endpoint: SocketAddr,
    device: TunnelDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    dns_handle: Option<SocketHandle>,
    dns_server: Option<Ipv4Addr>,
    allowed_ips: Vec<(Ipv4Addr, u8)>,
    conns: HashMap<u64, Conn>,
    next_conn_id: u64,
    next_port: u16,
    /// DNS queries abandoned at their deadline; reaped once smoltcp
    /// completes/fails them so query slots do not leak.
    reap_queries: Vec<dns::QueryHandle>,
    options: NetstackOptions,
    stats: Arc<Mutex<TunnelStats>>,
    shutdown: Arc<AtomicBool>,
    commands: mpsc::Receiver<Command>,
}

impl Engine {
    fn run(mut self) {
        if let Some(server) = self.dns_server {
            let socket = dns::Socket::new(&[IpAddress::Ipv4(server)], vec![]);
            self.dns_handle = Some(self.sockets.add(socket));
        }
        // Start the handshake immediately, as wireproxy does on spawn;
        // readiness is observed via stats/wait_handshake.
        let initiation = self.transport.initiate_handshake(false);
        self.send_output(initiation);
        let mut last_timer = Instant::now();
        let mut pending: Option<(Vec<u8>, SocketAddr)> = None;

        while !self.shutdown.load(Ordering::SeqCst) {
            while let Ok(command) = self.commands.try_recv() {
                match command {
                    Command::Dial {
                        target,
                        shared,
                        deadline,
                    } => self.start_dial(target, shared, deadline),
                }
            }

            if let Some((datagram, src)) = pending.take() {
                self.handle_datagram(&datagram, src);
            }
            self.drain_udp();

            self.service_conns();
            self.iface
                .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
            self.flush_device_tx();
            self.service_conns();
            self.reap_dns();

            if last_timer.elapsed() >= Duration::from_secs(1) {
                last_timer = Instant::now();
                let output = self.transport.update_timers();
                self.send_output(output);
            }
            self.publish_stats();

            // Sleep until the next smoltcp timer, the next dial/DNS
            // deadline, the 1 s WireGuard timer tick, or an arriving
            // datagram/wakeup — whichever comes first.
            let mut wait = self
                .iface
                .poll_delay(SmolInstant::now(), &self.sockets)
                .map(|d| Duration::from_millis(d.total_millis()))
                .unwrap_or(Duration::from_secs(1))
                .min(Duration::from_secs(1));
            let now = Instant::now();
            for conn in self.conns.values() {
                if !conn.connected {
                    wait = wait.min(conn.deadline.saturating_duration_since(now));
                }
                if conn.dns_query.is_some() {
                    wait = wait.min(conn.dns_deadline.saturating_duration_since(now));
                }
            }
            if wait.is_zero() {
                // Timers already due; loop immediately but yield so a
                // pathological zero-delay state cannot starve others.
                thread::yield_now();
                continue;
            }
            let mut buf = vec![0u8; 65536];
            // Timeout (or transient error) just re-loops.
            if let Ok((n, src)) = self
                .carrier
                .recv(&mut buf, wait.max(Duration::from_millis(1)))
            {
                buf.truncate(n);
                pending = Some((buf, src));
            }
        }

        // Shutdown: fail anything still connecting and wake readers so
        // no blocking stream handle hangs on a dead tunnel.
        for conn in self.conns.values() {
            let mut state = conn.shared.state.lock().unwrap();
            if state.phase == Phase::Connecting {
                state.phase = Phase::Failed(
                    io::ErrorKind::BrokenPipe,
                    "WireGuard tunnel shut down while dialling".into(),
                );
            }
            state.read_eof = true;
            if state.write_error.is_none() {
                state.write_error = Some((
                    io::ErrorKind::BrokenPipe,
                    "WireGuard tunnel shut down".into(),
                ));
            }
            drop(state);
            conn.shared.notify();
        }
    }

    fn publish_stats(&self) {
        let (since, tx, rx) = self.transport.stats();
        let mut stats = self.stats.lock().unwrap();
        stats.handshake_complete = since.is_some();
        stats.tx_bytes = tx;
        stats.rx_bytes = rx;
    }

    fn send_datagram(&self, datagram: &[u8]) {
        match self.carrier.send(datagram, self.endpoint) {
            Ok(()) => {
                self.stats.lock().unwrap().last_send_error = None;
            }
            Err(e) => {
                self.stats.lock().unwrap().last_send_error = Some(format!(
                    "sending WireGuard datagram to {}: {e}",
                    self.endpoint
                ));
            }
        }
    }

    fn send_output(&self, output: Output) {
        if let Output::ToNetwork(datagram) = output {
            self.send_datagram(&datagram);
        }
    }

    fn drain_udp(&mut self) {
        let mut buf = vec![0u8; 65536];
        for _ in 0..256 {
            match self.carrier.recv(&mut buf, Duration::ZERO) {
                Ok((n, src)) => {
                    let datagram = buf[..n].to_vec();
                    self.handle_datagram(&datagram, src);
                }
                Err(_) => break,
            }
        }
    }

    fn handle_datagram(&mut self, datagram: &[u8], src: SocketAddr) {
        if datagram == WAKE_MAGIC && src.ip().is_loopback() {
            return;
        }
        let outputs = self.transport.decapsulate(Some(src.ip()), datagram);
        // Roaming: an authenticated datagram (inner packet delivered,
        // or a handshake/keepalive answer produced) from a new source
        // moves the endpoint, as wireguard-go does.
        let authenticated = outputs
            .iter()
            .any(|o| matches!(o, Output::ToTunnel(..) | Output::ToNetwork(_)));
        if authenticated && src != self.endpoint {
            self.endpoint = src;
        }
        for output in outputs {
            match output {
                Output::ToNetwork(bytes) => {
                    self.send_datagram(&bytes);
                }
                Output::ToTunnel(packet, _src_ip) => {
                    if self.device.rx.len() < RX_QUEUE_CAP {
                        self.device.rx.push_back(packet);
                    }
                    // Excess is dropped; TCP retransmission recovers.
                }
                Output::Done | Output::Error(_) => {}
            }
        }
    }

    /// Encapsulate everything smoltcp emitted and send it to the
    /// endpoint. Pre-handshake, boringtun queues the inner packet and
    /// returns a handshake initiation instead, which we send; the
    /// queued packet is flushed when the handshake response is
    /// decapsulated.
    fn flush_device_tx(&mut self) {
        while let Some(packet) = self.device.tx.pop_front() {
            let output = self.transport.encapsulate(&packet);
            self.send_output(output);
        }
    }

    fn start_dial(&mut self, target: DialTarget, shared: Arc<Shared>, deadline: Instant) {
        let live = self
            .conns
            .values()
            .filter(|c| c.handle.is_some() || c.dns_query.is_some())
            .count();
        if live >= self.options.max_connections {
            fail_conn(
                &shared,
                io::ErrorKind::ResourceBusy,
                "too many concurrent tunnel connections".into(),
            );
            return;
        }
        let id = self.next_conn_id;
        self.next_conn_id += 1;
        let mut conn = Conn {
            shared,
            handle: None,
            candidates: VecDeque::new(),
            port: 0,
            local_port: self.alloc_port(),
            deadline,
            dns_query: None,
            dns_name: None,
            dns_deadline: deadline,
            connected: false,
            fin_sent: false,
            saw_peer_fin: false,
        };
        match target {
            DialTarget::Ip(ip, port) => {
                conn.port = port;
                conn.candidates.push_back(ip);
                self.conns.insert(id, conn);
                self.try_next_candidate(id);
            }
            DialTarget::Domain(name, port) => {
                conn.port = port;
                conn.dns_deadline = Instant::now()
                    + self
                        .options
                        .dns_timeout
                        .min(deadline.saturating_duration_since(Instant::now()));
                let Some(dns_handle) = self.dns_handle else {
                    fail_conn(
                        &conn.shared,
                        io::ErrorKind::Unsupported,
                        format!(
                            "cannot resolve {name}: no in-tunnel DNS server configured; \
                             refusing to use the system resolver"
                        ),
                    );
                    return;
                };
                let socket = self.sockets.get_mut::<dns::Socket>(dns_handle);
                match socket.start_query(self.iface.context(), &name, DnsQueryType::A) {
                    Ok(query) => {
                        conn.dns_query = Some(query);
                        conn.dns_name = Some(name);
                        self.conns.insert(id, conn);
                    }
                    Err(_) => {
                        fail_conn(
                            &conn.shared,
                            io::ErrorKind::InvalidInput,
                            format!("invalid domain name for in-tunnel DNS: {name:?}"),
                        );
                    }
                }
            }
        }
    }

    fn alloc_port(&mut self) -> u16 {
        for _ in 0..(65535 - 49152) {
            let port = self.next_port;
            self.next_port = if self.next_port == 65535 {
                49152
            } else {
                self.next_port + 1
            };
            if !self.conns.values().any(|c| c.local_port == port) {
                return port;
            }
        }
        self.next_port
    }

    /// Create a fresh smoltcp TCP socket for the next candidate address.
    /// Returns false when no candidate remains (caller fails the dial).
    fn try_next_candidate(&mut self, id: u64) -> bool {
        let Some(conn) = self.conns.get_mut(&id) else {
            return false;
        };
        let Some(ip) = conn.candidates.pop_front() else {
            return false;
        };
        if !self
            .allowed_ips
            .iter()
            .any(|(net, prefix)| cidr_contains(*net, *prefix, ip))
        {
            // Resolved outside AllowedIPs: skip this candidate rather
            // than sending it anywhere else.
            return self.try_next_candidate(id);
        }
        let port = conn.port;
        let local_port = conn.local_port;
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; self.options.tcp_buffer]),
            tcp::SocketBuffer::new(vec![0u8; self.options.tcp_buffer]),
        );
        socket.set_nagle_enabled(false);
        let handle = self.sockets.add(socket);
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        let remote = (IpAddress::Ipv4(ip), port);
        match socket.connect(self.iface.context(), remote, local_port) {
            Ok(()) => {
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.handle = Some(handle);
                }
                true
            }
            Err(_) => {
                self.sockets.remove(handle);
                self.try_next_candidate(id)
            }
        }
    }

    fn reap_dns(&mut self) {
        let Some(dns_handle) = self.dns_handle else {
            return;
        };
        let mut i = 0;
        while i < self.reap_queries.len() {
            let query = self.reap_queries[i];
            let socket = self.sockets.get_mut::<dns::Socket>(dns_handle);
            match socket.get_query_result(query) {
                Err(dns::GetQueryResultError::Pending) => i += 1,
                _ => {
                    self.reap_queries.remove(i);
                }
            }
        }
    }

    fn service_conns(&mut self) {
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            if self.service_conn(id) {
                if let Some(conn) = self.conns.remove(&id) {
                    if let Some(handle) = conn.handle {
                        self.sockets.remove(handle);
                    }
                    if let Some(query) = conn.dns_query {
                        self.reap_queries.push(query);
                    }
                }
            }
        }
    }

    /// Advance one connection. Returns true when it is finished and
    /// should be removed (socket dropped from the set).
    fn service_conn(&mut self, id: u64) -> bool {
        let now = Instant::now();
        // Snapshot shared flags first; never hold the lock across
        // smoltcp calls that could block (they cannot, but the stream
        // threads contend for this mutex on every read/write).
        let (aborted, write_closed) = {
            let Some(conn) = self.conns.get(&id) else {
                return true;
            };
            let state = conn.shared.state.lock().unwrap();
            (state.aborted, state.write_closed)
        };
        if aborted {
            if let Some(conn) = self.conns.get(&id) {
                if !conn.connected {
                    fail_conn(
                        &conn.shared,
                        io::ErrorKind::Interrupted,
                        "dial through WireGuard tunnel aborted".into(),
                    );
                } else {
                    let mut state = conn.shared.state.lock().unwrap();
                    state.read_eof = true;
                    drop(state);
                    conn.shared.notify();
                }
                if let Some(handle) = conn.handle {
                    self.sockets.get_mut::<tcp::Socket>(handle).abort();
                }
            }
            return true;
        }

        // DNS phase.
        let dns_pending = self
            .conns
            .get(&id)
            .map(|c| c.dns_query.is_some())
            .unwrap_or(false);
        if dns_pending {
            return self.service_dns(id, now);
        }

        let Some(handle) = self.conns.get(&id).and_then(|c| c.handle) else {
            // Between candidates with none left, or never started.
            if let Some(conn) = self.conns.get(&id) {
                if !conn.connected {
                    fail_conn(
                        &conn.shared,
                        io::ErrorKind::HostUnreachable,
                        "no dialable address through the WireGuard tunnel".into(),
                    );
                }
            }
            return true;
        };

        let socket_state = self.sockets.get::<tcp::Socket>(handle).state();
        let connected_before = self.conns.get(&id).map(|c| c.connected).unwrap_or(false);

        if !connected_before {
            match socket_state {
                tcp::State::Established | tcp::State::CloseWait => {
                    if let Some(conn) = self.conns.get_mut(&id) {
                        conn.connected = true;
                        let mut state = conn.shared.state.lock().unwrap();
                        state.phase = Phase::Connected;
                        drop(state);
                        conn.shared.notify();
                    }
                }
                tcp::State::Closed => {
                    // RST (e.g. no listener at the target) or the
                    // attempt died: try the next resolved address.
                    self.sockets.remove(handle);
                    if let Some(conn) = self.conns.get_mut(&id) {
                        conn.handle = None;
                    }
                    if self.try_next_candidate(id) {
                        return false;
                    }
                    if let Some(conn) = self.conns.get(&id) {
                        fail_conn(
                            &conn.shared,
                            io::ErrorKind::ConnectionRefused,
                            "connection refused through the WireGuard tunnel".into(),
                        );
                    }
                    return true;
                }
                _ => {
                    if now >= self.conns.get(&id).map(|c| c.deadline).unwrap_or(now) {
                        self.sockets.get_mut::<tcp::Socket>(handle).abort();
                        if let Some(conn) = self.conns.get(&id) {
                            fail_conn(
                                &conn.shared,
                                io::ErrorKind::TimedOut,
                                "dial through WireGuard tunnel timed out \
                                 (handshake or SYN unanswered)"
                                    .into(),
                            );
                        }
                        return true;
                    }
                    return false;
                }
            }
        }

        // Connected: move bytes both ways.
        self.pump_conn_bytes(id, handle);

        let socket = self.sockets.get::<tcp::Socket>(handle);
        let state_after = socket.state();
        let may_recv = socket.may_recv();
        let can_recv = socket.can_recv();
        let may_send = socket.may_send();
        if matches!(
            state_after,
            tcp::State::CloseWait
                | tcp::State::Closing
                | tcp::State::LastAck
                | tcp::State::TimeWait
        ) {
            if let Some(conn) = self.conns.get_mut(&id) {
                conn.saw_peer_fin = true;
            }
        }

        let (write_buf_empty, read_eof_set) = {
            let conn = self.conns.get(&id).unwrap();
            let state = conn.shared.state.lock().unwrap();
            (state.write_buf.is_empty(), state.read_eof)
        };

        // Half-close: local side shut down writing and everything
        // queued has entered the smoltcp socket -> send FIN.
        let fin_sent = self.conns.get(&id).map(|c| c.fin_sent).unwrap_or(false);
        if write_closed && write_buf_empty && !fin_sent && may_send {
            self.sockets.get_mut::<tcp::Socket>(handle).close();
            if let Some(conn) = self.conns.get_mut(&id) {
                conn.fin_sent = true;
            }
            return false;
        }

        if !may_recv && !can_recv && !read_eof_set {
            let conn = self.conns.get(&id).unwrap();
            let reset = state_after == tcp::State::Closed && !conn.saw_peer_fin && !conn.fin_sent;
            let mut state = conn.shared.state.lock().unwrap();
            if reset && state.read_buf.is_empty() {
                state.read_error = Some((
                    io::ErrorKind::ConnectionReset,
                    "connection reset through the WireGuard tunnel".into(),
                ));
            }
            state.read_eof = true;
            if !write_buf_empty && state.write_error.is_none() {
                state.write_error = Some((
                    io::ErrorKind::BrokenPipe,
                    "connection closed through the WireGuard tunnel".into(),
                ));
            }
            drop(state);
            conn.shared.notify();
        }

        // Finished when the socket is fully closed, or both directions
        // are done and only TIME_WAIT bookkeeping remains in smoltcp
        // (keeping the socket lets it answer retransmitted FINs; the
        // connection entry is dropped once handles are gone).
        let handles = {
            let conn = self.conns.get(&id).unwrap();
            conn.shared.state.lock().unwrap().handles
        };
        if state_after == tcp::State::Closed {
            return true;
        }
        if state_after == tcp::State::TimeWait && handles == 0 {
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
            return true;
        }
        false
    }

    fn service_dns(&mut self, id: u64, now: Instant) -> bool {
        let (query, name, dns_deadline, deadline) = {
            let conn = self.conns.get(&id).unwrap();
            (
                conn.dns_query.unwrap(),
                conn.dns_name.clone().unwrap_or_default(),
                conn.dns_deadline,
                conn.deadline,
            )
        };
        let Some(dns_handle) = self.dns_handle else {
            return true;
        };
        let socket = self.sockets.get_mut::<dns::Socket>(dns_handle);
        match socket.get_query_result(query) {
            Ok(addrs) => {
                let mut candidates: VecDeque<Ipv4Addr> = addrs
                    .iter()
                    .map(|addr| {
                        let IpAddress::Ipv4(v4) = addr;
                        Ipv4Addr::from(v4.octets())
                    })
                    .filter(|ip| check_dialable(*ip).is_ok())
                    .collect();
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.dns_query = None;
                    conn.candidates.append(&mut candidates);
                }
                if self.conns.get(&id).map(|c| c.candidates.is_empty()) == Some(true) {
                    if let Some(conn) = self.conns.get(&id) {
                        fail_conn(
                            &conn.shared,
                            io::ErrorKind::HostUnreachable,
                            format!("in-tunnel DNS returned no A records for {name}"),
                        );
                    }
                    return true;
                }
                if !self.try_next_candidate(id) {
                    if let Some(conn) = self.conns.get(&id) {
                        fail_conn(
                            &conn.shared,
                            io::ErrorKind::HostUnreachable,
                            format!("in-tunnel DNS addresses for {name} are outside AllowedIPs"),
                        );
                    }
                    return true;
                }
                false
            }
            Err(dns::GetQueryResultError::Failed) => {
                if let Some(conn) = self.conns.get_mut(&id) {
                    conn.dns_query = None;
                }
                if let Some(conn) = self.conns.get(&id) {
                    fail_conn(
                        &conn.shared,
                        io::ErrorKind::HostUnreachable,
                        format!("in-tunnel DNS resolution failed for {name}"),
                    );
                }
                true
            }
            Err(dns::GetQueryResultError::Pending) => {
                if now >= dns_deadline || now >= deadline {
                    // Abandon the query; reap_dns frees its slot when
                    // smoltcp eventually completes/fails it.
                    if let Some(conn) = self.conns.get_mut(&id) {
                        if let Some(query) = conn.dns_query.take() {
                            self.reap_queries.push(query);
                        }
                    }
                    if let Some(conn) = self.conns.get(&id) {
                        fail_conn(
                            &conn.shared,
                            io::ErrorKind::TimedOut,
                            format!("in-tunnel DNS resolution timed out for {name}"),
                        );
                    }
                    return true;
                }
                false
            }
        }
    }

    fn pump_conn_bytes(&mut self, id: u64, handle: SocketHandle) {
        // Tunnel -> local reader.
        loop {
            let read_len = {
                let conn = self.conns.get(&id).unwrap();
                conn.shared.state.lock().unwrap().read_buf.len()
            };
            if read_len >= BUFFER_CAP {
                break;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if !socket.can_recv() {
                break;
            }
            let mut tmp = [0u8; 16384];
            match socket.recv_slice(&mut tmp) {
                Ok(n) if n > 0 => {
                    let conn = self.conns.get(&id).unwrap();
                    {
                        let mut state = conn.shared.state.lock().unwrap();
                        state.read_buf.extend(tmp[..n].iter().copied());
                    }
                    conn.shared.notify();
                }
                _ => break,
            }
        }
        // Local writer -> tunnel.
        loop {
            let chunk: Vec<u8> = {
                let conn = self.conns.get(&id).unwrap();
                let state = conn.shared.state.lock().unwrap();
                state.write_buf.iter().take(16384).copied().collect()
            };
            if chunk.is_empty() {
                break;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);
            if !socket.can_send() {
                break;
            }
            match socket.send_slice(&chunk) {
                Ok(sent) if sent > 0 => {
                    let conn = self.conns.get(&id).unwrap();
                    {
                        let mut state = conn.shared.state.lock().unwrap();
                        state.write_buf.drain(..sent);
                    }
                    conn.shared.notify();
                }
                _ => break,
            }
        }
    }
}

fn fail_conn(shared: &Shared, kind: io::ErrorKind, msg: String) {
    {
        let mut state = shared.state.lock().unwrap();
        if state.phase == Phase::Connecting {
            state.phase = Phase::Failed(kind, msg);
        }
        state.read_eof = true;
    }
    shared.notify();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::polygate_config;
    use crate::keys::public_key_of;
    use crate::socks5;
    use smoltcp::socket::udp;
    use std::net::{TcpListener, TcpStream};

    const CLIENT_PRIV: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const SERVER_PRIV: &str = "pUbja/BSfJ07FhVLgkZe3WIUTArB/FoYUGoiRLpEmsQ=";
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 14, 0, 1);
    const ECHO_PORT: u16 = 18080;

    /// In-process WireGuard peer: boringtun transport + its own smoltcp
    /// interface at 10.14.0.1 with a TCP echo server and a UDP DNS
    /// responder (answers every A query with 10.14.0.1 and records the
    /// queried names, proving resolution happened inside the tunnel).
    /// In-process datagram carrier pair standing in for UDP loopback
    /// (this sandbox blocks even loopback UDP sends with EPERM; the
    /// WireGuard/smoltcp code under test is identical either way).
    struct ChannelTransport {
        addr: SocketAddr,
        inbox: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
        outbox: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        self_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    }

    impl DatagramTransport for ChannelTransport {
        fn send(&self, datagram: &[u8], _dst: SocketAddr) -> io::Result<()> {
            self.outbox
                .send((datagram.to_vec(), self.addr))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))
        }

        fn recv(&self, buf: &mut [u8], timeout: Duration) -> io::Result<(usize, SocketAddr)> {
            let inbox = self.inbox.lock().unwrap();
            match inbox.recv_timeout(timeout) {
                Ok((datagram, src)) => {
                    let n = datagram.len().min(buf.len());
                    buf[..n].copy_from_slice(&datagram[..n]);
                    Ok((n, src))
                }
                Err(_) => Err(io::Error::new(io::ErrorKind::WouldBlock, "no datagram")),
            }
        }

        fn local_addr(&self) -> SocketAddr {
            self.addr
        }

        fn poke(&self) {
            let _ = self
                .self_tx
                .send((WAKE_MAGIC.to_vec(), SocketAddr::from(([127, 0, 0, 1], 9))));
        }
    }

    fn channel_pair() -> (Arc<ChannelTransport>, Arc<ChannelTransport>) {
        let (client_tx, peer_rx) = mpsc::channel();
        let (peer_tx, client_rx) = mpsc::channel();
        let client = Arc::new(ChannelTransport {
            addr: SocketAddr::from(([127, 0, 0, 1], 40000)),
            inbox: Mutex::new(client_rx),
            outbox: client_tx.clone(),
            self_tx: peer_tx.clone(),
        });
        let peer = Arc::new(ChannelTransport {
            addr: SocketAddr::from(([127, 0, 0, 1], 51820)),
            inbox: Mutex::new(peer_rx),
            outbox: peer_tx,
            self_tx: client_tx,
        });
        (client, peer)
    }

    struct Peer {
        addr: SocketAddr,
        client_carrier: Arc<dyn DatagramTransport>,
        dns_queries: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn spawn_peer() -> Peer {
        let client_pub = public_key_of(CLIENT_PRIV).unwrap();
        let mut server_cfg = polygate_config(
            "client.invalid",
            &client_pub,
            SERVER_PRIV,
            Some("10.14.0.1/32"),
            47401,
        );
        server_cfg.dns = None;
        let (client_carrier, peer_carrier) = channel_pair();
        let addr = peer_carrier.local_addr();
        let dns_queries = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let dns_queries = Arc::clone(&dns_queries);
            let stop = Arc::clone(&stop);
            thread::spawn(move || peer_loop(server_cfg, peer_carrier, dns_queries, stop))
        };
        Peer {
            addr,
            client_carrier,
            dns_queries,
            stop,
            thread: Some(thread),
        }
    }

    fn peer_loop(
        config: Config,
        carrier: Arc<ChannelTransport>,
        dns_queries: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
    ) {
        let mut transport = BoringTunTransport::new(&config, 2).unwrap();
        let mut device = TunnelDevice::new(1280);
        let mut iface = make_interface(PEER_IP, 32, &mut device);
        let mut sockets = SocketSet::new(vec![]);
        let mut listener = Some(new_listener(&mut sockets));
        let mut conns: Vec<SocketHandle> = Vec::new();
        let dns_handle = {
            let mut socket = udp::Socket::new(
                udp::PacketBuffer::new(
                    vec![smoltcp::storage::PacketMetadata::EMPTY; 16],
                    vec![0u8; 8192],
                ),
                udp::PacketBuffer::new(
                    vec![smoltcp::storage::PacketMetadata::EMPTY; 16],
                    vec![0u8; 8192],
                ),
            );
            socket.bind(53).unwrap();
            sockets.add(socket)
        };
        let mut client_addr: Option<SocketAddr> = None;
        let mut last_timer = Instant::now();

        while !stop.load(Ordering::SeqCst) {
            let mut buf = [0u8; 65536];
            if let Ok((n, src)) = carrier.recv(&mut buf, Duration::from_millis(2)) {
                client_addr = Some(src);
                for output in transport.decapsulate(Some(src.ip()), &buf[..n]) {
                    match output {
                        Output::ToNetwork(bytes) => {
                            let _ = carrier.send(&bytes, src);
                        }
                        Output::ToTunnel(packet, _) => device.rx.push_back(packet),
                        Output::Done | Output::Error(_) => {}
                    }
                }
            }

            iface.poll(SmolInstant::now(), &mut device, &mut sockets);

            // Accept: a listening socket that became active is a
            // connection; replace it with a fresh listener.
            if let Some(handle) = listener {
                if sockets.get::<tcp::Socket>(handle).is_active() {
                    conns.push(handle);
                    listener = Some(new_listener(&mut sockets));
                }
            }
            // Echo.
            let mut finished = Vec::new();
            for &handle in &conns {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                let mut tmp = [0u8; 16384];
                while socket.can_recv() && socket.can_send() {
                    match socket.recv_slice(&mut tmp) {
                        Ok(n) if n > 0 => {
                            let _ = socket.send_slice(&tmp[..n]);
                        }
                        _ => break,
                    }
                }
                // CloseWait = peer FIN received and drained. (Guard on
                // the state: in SynReceived may_recv is also false, and
                // closing then would kill the connection pre-Established.)
                if socket.state() == tcp::State::CloseWait && !socket.can_recv() {
                    socket.close();
                }
                if socket.state() == tcp::State::Closed {
                    finished.push(handle);
                }
            }
            for handle in finished {
                conns.retain(|h| *h != handle);
                sockets.remove(handle);
            }
            // DNS responder.
            loop {
                let socket = sockets.get_mut::<udp::Socket>(dns_handle);
                if !socket.can_recv() {
                    break;
                }
                let mut query = [0u8; 512];
                match socket.recv_slice(&mut query) {
                    Ok((n, meta)) => {
                        if let Some((name, response)) = dns_response(&query[..n]) {
                            dns_queries.lock().unwrap().push(name);
                            let _ = socket.send_slice(&response, meta.endpoint);
                        }
                    }
                    Err(_) => break,
                }
            }

            iface.poll(SmolInstant::now(), &mut device, &mut sockets);
            while let Some(packet) = device.tx.pop_front() {
                if let (Output::ToNetwork(bytes), Some(dst)) =
                    (transport.encapsulate(&packet), client_addr)
                {
                    let _ = carrier.send(&bytes, dst);
                }
            }
            if last_timer.elapsed() >= Duration::from_secs(1) {
                last_timer = Instant::now();
                if let (Output::ToNetwork(bytes), Some(dst)) =
                    (transport.update_timers(), client_addr)
                {
                    let _ = carrier.send(&bytes, dst);
                }
            }
        }
    }

    fn new_listener(sockets: &mut SocketSet<'static>) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        socket.listen(ECHO_PORT).unwrap();
        sockets.add(socket)
    }

    /// Minimal DNS A-record response: echo the question, answer
    /// 10.14.0.1. Returns (queried name, response bytes).
    fn dns_response(query: &[u8]) -> Option<(String, Vec<u8>)> {
        if query.len() < 12 {
            return None;
        }
        let mut pos = 12;
        let mut labels = Vec::new();
        loop {
            let len = *query.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            labels.push(String::from_utf8_lossy(query.get(pos..pos + len)?).into_owned());
            pos += len;
        }
        let question_end = pos + 4; // QTYPE + QCLASS
        if query.len() < question_end {
            return None;
        }
        let mut response = Vec::new();
        response.extend_from_slice(&query[0..2]); // ID
        response.extend_from_slice(&[0x81, 0x80]); // QR, RD, RA, no error
        response.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // QD/AN/NS/AR
        response.extend_from_slice(&query[12..question_end]);
        response.extend_from_slice(&[0xc0, 0x0c]); // name pointer
        response.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        response.extend_from_slice(&60u32.to_be_bytes()); // TTL
        response.extend_from_slice(&[0, 4]);
        response.extend_from_slice(&PEER_IP.octets());
        Some((labels.join("."), response))
    }

    fn client_dialer(peer: &Peer, with_dns: bool, options: NetstackOptions) -> NetstackDialer {
        client_dialer_tweaked(peer, with_dns, options, |_| {})
    }

    fn client_dialer_tweaked(
        peer: &Peer,
        with_dns: bool,
        options: NetstackOptions,
        tweak: impl FnOnce(&mut Config),
    ) -> NetstackDialer {
        let server_pub = public_key_of(SERVER_PRIV).unwrap();
        let mut config = polygate_config(
            "de-fra.prod.surfshark.com",
            &server_pub,
            CLIENT_PRIV,
            None,
            47400,
        );
        config.dns = if with_dns {
            Some(PEER_IP.to_string())
        } else {
            None
        };
        tweak(&mut config);
        NetstackDialer::start_with_transport(
            config,
            peer.addr,
            1,
            options,
            Arc::clone(&peer.client_carrier),
        )
        .unwrap()
    }

    fn fast_options() -> NetstackOptions {
        NetstackOptions {
            dial_timeout: Duration::from_secs(5),
            dns_timeout: Duration::from_secs(3),
            ..NetstackOptions::default()
        }
    }

    fn read_exact(stream: &mut dyn Stream, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        let mut filled = 0;
        while filled < n {
            let read = stream.read(&mut buf[filled..]).unwrap();
            assert!(read > 0, "EOF after {filled}/{n} bytes");
            filled += read;
        }
        buf
    }

    #[test]
    fn tcp_echo_through_two_peer_tunnel() {
        let peer = spawn_peer();
        let dialer = client_dialer(&peer, false, fast_options());
        assert!(
            dialer.wait_handshake(Duration::from_secs(5)),
            "handshake with in-process peer"
        );
        let mut stream = dialer.dial(&Target::Ipv4(PEER_IP, ECHO_PORT)).unwrap();

        // Larger than MTU and both socket buffers' segment size:
        // exercises segmentation, ACKs and window management.
        let payload: Vec<u8> = (0..128 * 1024u32).map(|i| (i % 251) as u8).collect();
        let writer_payload = payload.clone();
        let mut writer = stream.try_clone_box().unwrap();
        let write_thread = thread::spawn(move || {
            writer.write_all(&writer_payload).unwrap();
            writer.shutdown_both();
        });
        let echoed = read_exact(stream.as_mut(), payload.len());
        assert_eq!(echoed, payload);
        write_thread.join().unwrap();
        // Half-close propagated: peer saw FIN, echoed everything, then
        // closed its side, so we now read EOF.
        let mut one = [0u8; 1];
        assert_eq!(stream.read(&mut one).unwrap(), 0);
        let stats = dialer.stats();
        assert!(stats.handshake_complete && stats.tx_bytes > 0 && stats.rx_bytes > 0);
    }

    #[test]
    fn concurrent_connections_through_tunnel() {
        let peer = spawn_peer();
        let dialer = client_dialer(&peer, false, fast_options());
        assert!(dialer.wait_handshake(Duration::from_secs(5)));
        let mut threads = Vec::new();
        for i in 0..8u8 {
            let dialer = dialer.clone();
            threads.push(thread::spawn(move || {
                let mut stream = dialer.dial(&Target::Ipv4(PEER_IP, ECHO_PORT)).unwrap();
                let payload = vec![i; 8192];
                stream.write_all(&payload).unwrap();
                assert_eq!(read_exact(stream.as_mut(), payload.len()), payload);
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn socks5_connect_domain_resolved_inside_tunnel() {
        let peer = spawn_peer();
        let dialer = client_dialer(&peer, true, fast_options());
        assert!(dialer.wait_handshake(Duration::from_secs(5)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = listener.local_addr().unwrap();
        let dialer_arc: Arc<dyn Dialer> = Arc::new(dialer);
        thread::spawn(move || {
            let _ = socks5::serve(listener, dialer_arc);
        });

        let mut client = TcpStream::connect(socks_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        // CONNECT echo.test:18080 as a domain target (ATYP 0x03), the
        // exact shape backend/socks-bridge.ts sends.
        let host = b"echo.test";
        let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        request.extend_from_slice(host);
        request.extend_from_slice(&ECHO_PORT.to_be_bytes());
        client.write_all(&request).unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply[1], 0x00, "SOCKS reply code: {reply:?}");
        client.write_all(b"through the tunnel").unwrap();
        let mut echoed = [0u8; 18];
        client.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"through the tunnel");
        // The name was resolved by the peer's in-tunnel DNS responder,
        // not the system resolver (echo.test does not exist outside).
        assert_eq!(
            peer.dns_queries.lock().unwrap().as_slice(),
            ["echo.test".to_string()]
        );
    }

    #[test]
    fn socks5_refused_through_tunnel() {
        let peer = spawn_peer();
        let dialer = client_dialer(&peer, false, fast_options());
        assert!(dialer.wait_handshake(Duration::from_secs(5)));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = listener.local_addr().unwrap();
        let dialer_arc: Arc<dyn Dialer> = Arc::new(dialer);
        thread::spawn(move || {
            let _ = socks5::serve(listener, dialer_arc);
        });

        let mut client = TcpStream::connect(socks_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).unwrap();
        // CONNECT 10.14.0.1:9 — nothing listens there on the peer, its
        // stack RSTs, and the front-end maps that to REP 0x05.
        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(&PEER_IP.octets());
        request.extend_from_slice(&9u16.to_be_bytes());
        client.write_all(&request).unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(
            reply[1], 0x05,
            "expected connection-refused reply: {reply:?}"
        );
    }

    #[test]
    fn failure_closed_never_dials_directly() {
        let peer = spawn_peer();
        let options = NetstackOptions {
            dial_timeout: Duration::from_millis(800),
            dns_timeout: Duration::from_millis(500),
            ..NetstackOptions::default()
        };
        // No in-tunnel DNS configured.
        let dialer = client_dialer(&peer, false, options);
        assert!(dialer.wait_handshake(Duration::from_secs(5)));

        // IPv6 target: explicit Unsupported, not a direct dial.
        let err = dialer
            .dial(&Target::Ipv6("::1".parse().unwrap(), 443))
            .err()
            .expect("IPv6 dial must fail");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        // Domain with no in-tunnel DNS: refuse rather than leak to the
        // system resolver.
        let err = dialer
            .dial(&Target::Domain("example.com".into(), 443))
            .err()
            .expect("domain dial without in-tunnel DNS must fail");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("system resolver"));

        // Direct-dial trap: a local listener that must never see a
        // connection. 127.0.0.1:<trap> is sent into the tunnel, where
        // the peer drops it (not its address), so the dial times out.
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        let trap_port = trap.local_addr().unwrap().port();
        let err = dialer
            .dial(&Target::Ipv4(Ipv4Addr::LOCALHOST, trap_port))
            .err()
            .expect("loopback target must not be dialled directly");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            matches!(trap.accept(), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "trap listener received a direct connection"
        );
    }

    #[test]
    fn dead_endpoint_times_out_fail_closed() {
        // A silent carrier (peer end held but never answered):
        // handshake never completes and the dial fails with TimedOut
        // instead of falling back.
        let (client_carrier, _silent_peer) = channel_pair();
        let server_pub = public_key_of(SERVER_PRIV).unwrap();
        let config = polygate_config(
            "de-fra.prod.surfshark.com",
            &server_pub,
            CLIENT_PRIV,
            None,
            47400,
        );
        let options = NetstackOptions {
            dial_timeout: Duration::from_millis(700),
            dns_timeout: Duration::from_millis(500),
            ..NetstackOptions::default()
        };
        let dialer = NetstackDialer::start_with_transport(
            config,
            _silent_peer.local_addr(),
            1,
            options,
            client_carrier,
        )
        .unwrap();
        assert!(!dialer.wait_handshake(Duration::from_millis(300)));
        let err = dialer
            .dial(&Target::Ipv4(PEER_IP, ECHO_PORT))
            .err()
            .expect("dial to dead tunnel must fail");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(!dialer.handshake_complete());
    }

    #[test]
    fn dns_timeout_and_allowed_ips_fail_closed() {
        let peer = spawn_peer();
        let options = NetstackOptions {
            dial_timeout: Duration::from_secs(2),
            dns_timeout: Duration::from_millis(600),
            ..NetstackOptions::default()
        };
        // DNS server inside the tunnel that never answers (not the
        // peer's address): resolution times out in-tunnel.
        let dialer = client_dialer_tweaked(&peer, true, options.clone(), |config| {
            config.dns = Some("10.14.0.99".into());
        });
        assert!(dialer.wait_handshake(Duration::from_secs(5)));
        let err = dialer
            .dial(&Target::Domain("echo.test".into(), ECHO_PORT))
            .err()
            .expect("unanswered in-tunnel DNS must fail the dial");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("in-tunnel DNS"), "{err}");
        drop(dialer);

        // Target outside AllowedIPs is refused before any packet.
        let dialer = client_dialer_tweaked(&peer, false, options, |config| {
            config.allowed_ips = "10.14.0.0/24".into();
        });
        assert!(dialer.wait_handshake(Duration::from_secs(5)));
        let err = dialer
            .dial(&Target::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443))
            .err()
            .expect("outside AllowedIPs must fail");
        assert_eq!(err.kind(), io::ErrorKind::HostUnreachable);
        // ...while an in-range target still works.
        let mut stream = dialer.dial(&Target::Ipv4(PEER_IP, ECHO_PORT)).unwrap();
        stream.write_all(b"in range").unwrap();
        assert_eq!(read_exact(stream.as_mut(), 8), b"in range");
    }

    #[test]
    fn start_resolves_endpoint_and_binds_udp() {
        // Endpoint as an IP literal: system resolution + UDP bind path
        // of NetstackDialer::start, no peer required. (Where UDP
        // egress is blocked, the handshake simply never completes and
        // the send error is surfaced in stats; either way no panic
        // and clean shutdown on drop.)
        let server_pub = public_key_of(SERVER_PRIV).unwrap();
        let mut config = polygate_config("127.0.0.1", &server_pub, CLIENT_PRIV, None, 47400);
        config.endpoint = "127.0.0.1:51820".into();
        let dialer = NetstackDialer::start(config, 7).unwrap();
        assert_eq!(dialer.endpoint(), SocketAddr::from(([127, 0, 0, 1], 51820)));
        assert_ne!(dialer.local_addr().port(), 0);
        assert!(!dialer.wait_handshake(Duration::from_millis(200)));
    }

    #[test]
    fn udp_carrier_loopback_or_blocked() {
        // Real UDP carrier round-trip where the OS permits loopback
        // UDP; this sandbox returns EPERM on send, in which case the
        // error must surface (not panic/hang) and we skip the rest.
        let endpoint = SocketAddr::from(([127, 0, 0, 1], 51820));
        let carrier = UdpDatagramTransport::bind_for(endpoint).unwrap();
        let receiver = UdpSocket::bind(endpoint).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        match carrier.send(b"ping", endpoint) {
            Ok(()) => {
                let mut buf = [0u8; 16];
                let (n, src) = receiver.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..n], b"ping");
                receiver.send_to(b"pong", src).unwrap();
                let (n, _) = carrier.recv(&mut buf, Duration::from_secs(2)).unwrap();
                assert_eq!(&buf[..n], b"pong");
                carrier.poke();
                let (n, src) = carrier.recv(&mut buf, Duration::from_secs(2)).unwrap();
                assert_eq!(&buf[..n], WAKE_MAGIC);
                assert!(src.ip().is_loopback());
            }
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
            }
        }
    }

    #[test]
    fn cidr_contains_checks() {
        assert!(cidr_contains(
            Ipv4Addr::new(0, 0, 0, 0),
            0,
            Ipv4Addr::new(1, 2, 3, 4)
        ));
        assert!(cidr_contains(
            Ipv4Addr::new(10, 14, 0, 0),
            16,
            Ipv4Addr::new(10, 14, 9, 9)
        ));
        assert!(!cidr_contains(
            Ipv4Addr::new(10, 14, 0, 0),
            16,
            Ipv4Addr::new(10, 15, 0, 1)
        ));
        assert!(cidr_contains(PEER_IP, 32, PEER_IP));
        assert!(!cidr_contains(PEER_IP, 32, Ipv4Addr::new(10, 14, 0, 2)));
    }
}
