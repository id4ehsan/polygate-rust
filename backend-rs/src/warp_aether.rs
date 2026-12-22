//! WARP sidecar manager over the bundled Aether v2.5.4 binary
//! (patterniha/Aether, a fork of CluvexStudio/Aether,
//! AGPL-3.0-only, run as a separate process;
//! see `rust/resources/aether/README.md` and
//! `rust/research/aether.md`). Replaces the patched usque helper
//! from original `backend/warp.ts`: same dashboard status shape,
//! pool/rotate/autoStart/endpoint/split settings semantics,
//! registration pacing, and trace-through-tunnel readiness gate,
//! with Aether's `--register masque` / `--masque --h2` CLI.
//!
//! Consent: the original has no separate ToS gate in the backend;
//! user acceptance is the act of connecting (registration passed
//! `--accept-tos` to usque). Aether has no `--accept-tos` flag and
//! fills the `tos` field itself, so connecting here is likewise
//! the acceptance action; no extra gate is invented.
//!
//! Split mapping: original `split` split the TLS ClientHello via
//! `USQUE_FRAGMENT`. Here `off` = plain, `on` = `--fragment`,
//! `auto` = plain first then `--fragment`, remembering whichever
//! worked (original `splitOrder` semantics). Endpoint mapping: a
//! configured endpoint becomes `--peer <ip>:443` (a value already
//! carrying a port is passed through); unset means Aether's own
//! gateway scan (`--scan balanced --quick-reconnect`) instead of
//! the original fixed candidate list.
//!
//! Readiness is never port-open alone: a tunnel counts only after
//! the trace endpoint answers through its SOCKS5 proxy with
//! `warp=on`. Failure kills the slot and errors explicitly; there
//! is no direct (untunnelled) fallback.
//!
//! Lifecycle (Bob, 2026-12-21: "you forgot to kill aether on
//! exit"): quit paths never called `shutdown()`, and the child was
//! in no Job Object, so aether.exe survived Polygate exit. Now the
//! same three layers as OpenCode (agent_lifecycle): explicit
//! bounded termination on every quit path (desktop tray/window/
//! ExitRequested, `/admin/shutdown` hook, backend signals, via
//! `engines::shutdown_sidecars_blocking`), a Windows
//! kill-on-close Job Object assigned at spawn (Unix: own process
//! group + kill_on_drop), and a per-slot pid record
//! (`warp/aether-<n>.pid.json`) with startup orphan cleanup that
//! only kills a process whose exe + creation identity match the
//! record and whose recorded parent is gone.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const AETHER_VERSION: &str = "2.5.4";

/// SHA-256 of the bundled binaries, pinned from the official
/// patterniha/Aether v2.5.4 release archives (fork of
/// CluvexStudio/Aether; verified against the fork's
/// `SHA256SUMS.txt` + per-archive `.sha256` at pin time; archive
/// hashes/sizes are recorded in `rust/resources/aether/README.md`).
/// A bundled binary that does not match fails closed
/// (`warp_helper_changed`) and is never spawned.
pub const PINNED_SHA256_WINDOWS_X86_64: &str =
    "53b05e7e1e0ea115cede0da114a12556179b37747feaab6ed2c26fda60772692";
pub const PINNED_SHA256_LINUX_X86_64: &str =
    "058932ef581521a6b0db6c27afa8d1a57619eecfde760e02000638adc8b3b6e3";
pub const PINNED_SHA256_LINUX_ARM64: &str =
    "b5437c16de1d4484b01d387beec450ac3d44eff7088acbf60b7dc22a7da78bb6";

const DEFAULT_TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const REGISTER_TIMEOUT: Duration = Duration::from_secs(90);
const REGISTER_PACE: Duration = Duration::from_secs(12);
const RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(15 * 60);
const TRACE_DEADLINE: Duration = Duration::from_secs(90);
const MAX_RESTARTS: u32 = 6;
const LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct WarpError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl WarpError {
    fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        WarpError {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for WarpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for WarpError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperSource {
    /// `settings.warp.helperPath` — the user's own choice; checked
    /// for existence + executable bit only (original semantics).
    UserPath,
    /// `POLYGATE_WARP_HELPER` env override; same treatment.
    Env,
    /// Bundled under a resource/app root; SHA-256 verified
    /// against the pinned constants before any spawn.
    Bundled,
}

#[derive(Debug, Clone)]
pub struct DiscoveredHelper {
    pub path: PathBuf,
    pub source: HelperSource,
}

/// Bundled subdirectory for this platform, or `None` where
/// upstream ships no build (Windows arm64, macOS, …). A
/// user-supplied helper still works there, as in the original.
pub fn platform_dir() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("windows-x86_64"),
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-arm64"),
        _ => None,
    }
}

pub fn binary_name() -> &'static str {
    if cfg!(windows) {
        "aether.exe"
    } else {
        "aether"
    }
}

pub fn pinned_sha256() -> Option<&'static str> {
    match platform_dir() {
        Some("windows-x86_64") => Some(PINNED_SHA256_WINDOWS_X86_64),
        Some("linux-x86_64") => Some(PINNED_SHA256_LINUX_X86_64),
        Some("linux-arm64") => Some(PINNED_SHA256_LINUX_ARM64),
        _ => None,
    }
}

pub fn sha256_hex_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// True only when the file's SHA-256 equals `expected`
/// (case-insensitive). Any read error is a mismatch: fail closed.
pub fn verify_bundled_hash(path: &Path, expected: &str) -> bool {
    match sha256_hex_file(path) {
        Ok(actual) => actual.eq_ignore_ascii_case(expected.trim()),
        Err(_) => false,
    }
}

/// A directory or a file without the execute bit is not a helper
/// (original `runnable`).
fn runnable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

/// Ordered helper candidates: settings helperPath, env override,
/// then per bundled root `aether/<platform>/aether[.exe]`,
/// `aether/aether[.exe]`, and the same two under `resources/`
/// (app-root layouts). Duplicates are dropped, order preserved.
pub fn helper_candidates(
    helper_path: &str,
    env_helper: &str,
    bundled_roots: &[PathBuf],
) -> Vec<(PathBuf, HelperSource)> {
    let mut out: Vec<(PathBuf, HelperSource)> = Vec::new();
    let mut push = |p: PathBuf, s: HelperSource| {
        if !p.as_os_str().is_empty() && !out.iter().any(|(q, _)| *q == p) {
            out.push((p, s));
        }
    };
    if !helper_path.trim().is_empty() {
        push(PathBuf::from(helper_path.trim()), HelperSource::UserPath);
    }
    if !env_helper.trim().is_empty() {
        push(PathBuf::from(env_helper.trim()), HelperSource::Env);
    }
    if let Some(plat) = platform_dir() {
        for root in bundled_roots {
            if root.as_os_str().is_empty() {
                continue;
            }
            push(
                root.join("aether").join(plat).join(binary_name()),
                HelperSource::Bundled,
            );
            push(
                root.join("aether").join(binary_name()),
                HelperSource::Bundled,
            );
            push(
                root.join("resources")
                    .join("aether")
                    .join(plat)
                    .join(binary_name()),
                HelperSource::Bundled,
            );
            push(
                root.join("resources").join("aether").join(binary_name()),
                HelperSource::Bundled,
            );
        }
    }
    out
}

/// Roots searched for the bundled binary, in order:
/// `POLYGATE_APP_DIR`, `POLYGATE_RESOURCE_DIR`, the executable's
/// directory, its parent, and the current directory.
pub fn bundled_roots_from_env() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for var in ["POLYGATE_APP_DIR", "POLYGATE_RESOURCE_DIR"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                roots.push(PathBuf::from(v.trim()));
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            roots.push(dir.to_path_buf());
            if let Some(parent) = dir.parent() {
                roots.push(parent.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    roots
}

// --- settings ---------------------------------------------------------------

#[derive(Debug, Clone)]
struct WarpConfig {
    engine: String,
    auto_start: bool,
    pool: usize,
    rotate_minutes: i64,
    helper_path: String,
    endpoint: String,
    split: String,
    base_port: u16,
}

fn warp_config(settings: &Value) -> WarpConfig {
    let saved = settings.get("warp").cloned().unwrap_or_else(|| json!({}));
    let engine = if saved.get("engine").and_then(Value::as_str) == Some("disabled") {
        "disabled"
    } else {
        "embedded"
    }
    .to_string();
    let split = saved
        .get("split")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "auto" | "off" | "on"))
        .unwrap_or("auto")
        .to_string();
    let pool = saved
        .get("pool")
        .and_then(Value::as_i64)
        .unwrap_or(2)
        .clamp(1, 4) as usize;
    let rotate_minutes = saved
        .get("rotateMinutes")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .clamp(0, 10080);
    let base_port = settings
        .get("warpProxyPort")
        .and_then(Value::as_i64)
        .filter(|p| (1..=65535).contains(p))
        .unwrap_or(40000) as u16;
    WarpConfig {
        engine,
        auto_start: saved
            .get("autoStart")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        pool,
        rotate_minutes,
        helper_path: saved
            .get("helperPath")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        endpoint: saved
            .get("endpoint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        split,
        base_port,
    }
}

/// Original `splitOrder`: `off` plain only, `on` fragment only,
/// `auto` plain then fragment, with the last working mode first.
pub fn split_order(mode: &str, working: Option<bool>) -> Vec<bool> {
    match mode {
        "off" => vec![false],
        "on" => vec![true],
        _ => match working {
            Some(w) => vec![w, !w],
            None => vec![false, true],
        },
    }
}

/// `--peer` value for a configured endpoint: bare IPv4 gets the
/// MASQUE port appended; `ip:port` passes through. Empty = scan.
pub fn peer_arg(endpoint: &str) -> Option<String> {
    let e = endpoint.trim();
    if e.is_empty() {
        None
    } else if e.contains(':') {
        Some(e.to_string())
    } else {
        Some(format!("{e}:443"))
    }
}

pub fn register_args(config: &Path, masque_config: &Path) -> Vec<String> {
    vec![
        "--register".into(),
        "masque".into(),
        "--config".into(),
        config.display().to_string(),
        "--masque-config".into(),
        masque_config.display().to_string(),
        "--tls-verify".into(),
    ]
}

/// Bob's exact Aether flag set (2026-12-21; --tls-server-padding
/// 6000 removed by Bob 2026-12-22), verified against
/// Aether v2.5.0 `--help`; unchanged for the patterniha/Aether
/// v2.5.4 fork (every flag re-verified present in v2.5.4 `--help`
/// at pin time). Kept verbatim and in order; supervisor-only args
/// (bind/config/dns/log/peer/fragment)
/// are appended after. Note: no `--h2`, so MASQUE runs over
/// HTTP/3/QUIC as Bob's flags specify.
pub const AETHER_BOB_ARGS: &[&str] = &[
    "--protocol", "masque",
    "--scan", "balanced",
    "--ip", "v4",
    "--masque-sni", "www.grok.com",
    "--tls-ciphers", "ALL:!aPSK:!ECDSA+SHA1:!3DES",
    "--tls-groups", "X25519MLKEM768:X25519:P-256:P-384",
    "--tls-sigalgs", "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    "--tls-cert-compression", "brotli",
    "--tls-alps", "new",
    "--tls-trust-anchors", "44947.2.1:44947.2.6:44947.2.13:44947.2.14:44947.2.15:44947.2.18:44947.2.19:44947.2.20:52580.200109.1.7:52580.200109.1.8:52580.200109.1.9:52580.200109.1.10:52580.200109.1.11:52580.200109.1.12:52580.200109.1.13:52580.200109.1.18:52580.200109.1.19:11129.9.1:11129.9.4:11129.9.5:11129.9.6:11129.9.7:11129.9.8:11129.9.10:11129.9.11:11129.9.12:11129.9.13:11129.9.15",
    "--enable-grease-sigalgs",
    "--enable-ech-grease",
    "--opener", "stun",
    "--quick-reconnect",
];

pub fn tunnel_args(
    port: u16,
    config: &Path,
    masque_config: &Path,
    endpoint: &str,
    fragment: bool,
) -> Vec<String> {
    let mut args: Vec<String> = AETHER_BOB_ARGS.iter().map(|s| s.to_string()).collect();
    args.extend([
        "--bind".into(),
        format!("127.0.0.1:{port}"),
        "--config".into(),
        config.display().to_string(),
        "--masque-config".into(),
        masque_config.display().to_string(),
        "--dns".into(),
        "8.8.8.8,9.9.9.9".into(),
        "--tls-verify".into(),
        "--log-level".into(),
        "info".into(),
    ]);
    if let Some(peer) = peer_arg(endpoint) {
        args.push("--peer".into());
        args.push(peer);
    }
    if fragment {
        args.push("--fragment".into());
    }
    args
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    pub ip: String,
    pub colo: String,
    pub warp: String,
    pub loc: String,
}

impl Egress {
    fn to_json(&self) -> Value {
        json!({
            "ip": self.ip, "colo": self.colo,
            "warp": self.warp, "loc": self.loc,
        })
    }
}

/// Parse a Cloudflare trace body. `None` without an `ip=` line
/// (original `traceVia`); readiness additionally requires
/// `warp=on`, checked by the caller.
pub fn parse_trace(text: &str) -> Option<Egress> {
    let pick = |key: &str| -> String {
        for line in text.lines() {
            if let Some(v) = line.trim().strip_prefix(&format!("{key}=")) {
                return v.trim().to_string();
            }
        }
        String::new()
    };
    let ip = pick("ip");
    if ip.is_empty() {
        return None;
    }
    Some(Egress {
        ip,
        colo: pick("colo"),
        warp: pick("warp"),
        loc: pick("loc"),
    })
}

/// Short dashboard reason from helper output (original
/// `shortReason`/`helperProblem`, trimmed to the tail lines).
pub fn helper_problem(raw: &str, max: usize) -> String {
    let lines: Vec<&str> = raw
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    let joined = lines[lines.len().saturating_sub(3)..].join(" · ");
    let s = if joined.is_empty() {
        raw.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        joined
    };
    let chars: Vec<char> = s.chars().collect();
    if chars.len() > max {
        chars[chars.len() - max..].iter().collect()
    } else {
        s
    }
}

fn short_reason(raw: &str) -> String {
    let lower = raw.to_lowercase();
    if lower.contains("forcibly closed")
        || lower.contains("connection reset")
        || lower.contains("reset by peer")
        || lower.contains("econnreset")
    {
        "connection reset".into()
    } else if lower.contains("eof")
        || lower.contains("connection closed")
        || lower.contains("connection was closed")
        || lower.contains("broken pipe")
    {
        "connection closed".into()
    } else if lower.contains("timed out") || lower.contains("timeout") || lower.contains("deadline")
    {
        "no answer in time".into()
    } else if lower.contains("no such host") || lower.contains("lookup") || lower.contains("dns") {
        "name lookup failed".into()
    } else if lower.contains("certificate") || lower.contains("x509") {
        "certificate error".into()
    } else {
        let p = helper_problem(raw, 90);
        if p.is_empty() {
            "helper stopped".into()
        } else {
            p
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn env_ms(var: &str, default: Duration) -> Duration {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(default)
}

/// Original `warpTarget()` slot selection: cooling slots are
/// excluded while a live slot exists; if every slot is cooling,
/// all stay eligible rather than failing closed.
pub fn select_ready_ports(slots: &[(u16, u64)], now_ms: u64) -> Vec<u16> {
    let live: Vec<u16> = slots
        .iter()
        .filter(|(_, cooldown)| *cooldown <= now_ms)
        .map(|(port, _)| *port)
        .collect();
    let mut ports = if live.is_empty() {
        slots.iter().map(|(port, _)| *port).collect()
    } else {
        live
    };
    ports.sort_unstable();
    ports
}

// --- manager ----------------------------------------------------------------

struct Tunnel {
    index: usize,
    port: u16,
    child: Arc<Mutex<tokio::process::Child>>,
    /// Windows kill-on-close job: dropping it (tunnel removal or
    /// Polygate process death) terminates the aether tree.
    #[cfg(windows)]
    _job: Option<crate::agent_lifecycle::KillOnCloseJob>,
    endpoint: String,
    split: bool,
    started_at_ms: u64,
    egress: Egress,
    ready: bool,
    restarts: u32,
    /// Original `warpFailure`/`refreshStatus(probe)` bookkeeping:
    /// real-request failures cool the slot down (excluded from
    /// selection while another slot is live), three failed trace
    /// probes retire it (watcher restarts it). Without this an
    /// idle-blackholed MASQUE session stayed "ready" forever and
    /// the first real request ate the ~10 s connect timeout
    /// (Bob 2026-12-22 route test).
    failures: u32,
    probe_failures: u32,
    cooldown_until_ms: u64,
    last_probe_ms: u64,
}

#[derive(Clone)]
struct Progress {
    percent: u32,
    stage: String,
    message: String,
}

struct State {
    busy: bool,
    stopping: bool,
    desired: bool,
    epoch: u64,
    tunnels: BTreeMap<usize, Tunnel>,
    progress: Progress,
    last_error: String,
    egress: Option<Egress>,
    last_registration: Option<Instant>,
    register_backoff_until: Option<Instant>,
    working_split: Option<bool>,
    last_settings: Option<Value>,
    last_can_set_helper: bool,
    /// (path, size, mtime_ms) -> hash verdict, so status polls do
    /// not re-hash a ~25 MB binary every time.
    hash_cache: Option<(PathBuf, u64, u64, bool)>,
}

struct Inner {
    state_dir: PathBuf,
    /// `None` = compute bundled roots from the environment on
    /// every discovery (original behaviour).
    bundled_roots: Option<Vec<PathBuf>>,
    state: Mutex<State>,
}

#[derive(Clone)]
pub struct AetherManager {
    inner: Arc<Inner>,
}

impl AetherManager {
    pub fn new(state_dir: PathBuf) -> Self {
        AetherManager {
            inner: Arc::new(Inner {
                state_dir,
                bundled_roots: None,
                state: Mutex::new(State::new()),
            }),
        }
    }

    /// Manager with explicit bundled roots (tests, packaged
    /// layouts that know their resource dir).
    pub fn with_bundled_roots(state_dir: PathBuf, bundled_roots: Vec<PathBuf>) -> Self {
        AetherManager {
            inner: Arc::new(Inner {
                state_dir,
                bundled_roots: Some(bundled_roots),
                state: Mutex::new(State::new()),
            }),
        }
    }

    fn warp_dir(&self) -> PathBuf {
        self.inner.state_dir.join("warp")
    }
    fn config_path(&self, index: usize) -> PathBuf {
        self.warp_dir().join(format!("aether-{}.toml", index + 1))
    }
    fn masque_config_path(&self, index: usize) -> PathBuf {
        self.warp_dir()
            .join(format!("aether-{}-masque.toml", index + 1))
    }
    fn log_path(&self, index: usize) -> PathBuf {
        self.warp_dir().join(format!("aether-{}.log", index + 1))
    }
    fn pid_path(&self, index: usize) -> PathBuf {
        self.warp_dir()
            .join(format!("aether-{}.pid.json", index + 1))
    }

    /// Startup orphan cleanup for every slot: a previous Polygate
    /// that died without killing its aether (crash, pre-fix build)
    /// leaves exactly the recorded process; kill only that.
    pub fn cleanup_orphans(&self) {
        let current_exe = std::env::current_exe().ok();
        for index in 0..4 {
            let outcome = crate::agent_lifecycle::cleanup_orphaned_record(
                &self.pid_path(index),
                current_exe.as_deref(),
            );
            if let crate::agent_lifecycle::CleanupOutcome::Killed(pid) = outcome {
                eprintln!("[warp] killed orphaned aether (pid {pid}) from a previous run");
            }
        }
    }

    fn candidates(&self, cfg: &WarpConfig) -> Vec<(PathBuf, HelperSource)> {
        let roots = match &self.inner.bundled_roots {
            Some(r) => r.clone(),
            None => bundled_roots_from_env(),
        };
        let env_helper = std::env::var("POLYGATE_WARP_HELPER").unwrap_or_default();
        helper_candidates(&cfg.helper_path, &env_helper, &roots)
    }

    /// First runnable candidate. Bundled candidates are returned
    /// even when their hash mismatches so callers can fail closed
    /// with `warp_helper_changed` instead of silently falling
    /// through to another binary.
    fn discover(&self, cfg: &WarpConfig) -> Option<DiscoveredHelper> {
        self.candidates(cfg)
            .into_iter()
            .find(|(p, _)| runnable(p))
            .map(|(path, source)| DiscoveredHelper { path, source })
    }

    /// Hash verdict for a discovered helper: user/env overrides
    /// are the user's choice (no pin); bundled must match.
    fn helper_verified(&self, helper: &DiscoveredHelper) -> bool {
        if helper.source != HelperSource::Bundled {
            return true;
        }
        let Some(expected) = pinned_sha256() else {
            return false;
        };
        let meta = std::fs::metadata(&helper.path).ok();
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        {
            let st = self.inner.state.lock().unwrap();
            if let Some((p, s, m, ok)) = &st.hash_cache {
                if *p == helper.path && *s == size && *m == mtime {
                    return *ok;
                }
            }
        }
        let ok = verify_bundled_hash(&helper.path, expected);
        let mut st = self.inner.state.lock().unwrap();
        st.hash_cache = Some((helper.path.clone(), size, mtime, ok));
        ok
    }

    fn helper_missing_message(&self, cfg: &WarpConfig) -> String {
        // Present but not executable is a different problem from
        // missing, with a one-line fix (original `helperMissing`).
        for (p, _) in self.candidates(cfg) {
            if p.is_file() && !runnable(&p) {
                return format!(
                    "The WARP helper at {} cannot be run (it has no execute permission). Fix it with: chmod +x {}",
                    p.display(),
                    p.display()
                );
            }
        }
        "WARP helper is not installed. The bundled Aether binary is missing from this build's aether folder; restore it or set its path in WARP settings.".to_string()
    }

    /// Resolve a spawnable helper or the explicit error.
    fn require_helper(&self, cfg: &WarpConfig) -> Result<DiscoveredHelper, WarpError> {
        let Some(helper) = self.discover(cfg) else {
            return Err(WarpError::new(
                503,
                "warp_not_installed",
                self.helper_missing_message(cfg),
            ));
        };
        if !self.helper_verified(&helper) {
            return Err(WarpError::new(
                503,
                "warp_helper_changed",
                format!(
                    "The bundled WARP helper at {} does not match its pinned SHA-256 and will not be run. Reinstall Polygate or set a helper path in WARP settings.",
                    helper.path.display()
                ),
            ));
        }
        Ok(helper)
    }

    fn set_progress(&self, percent: u32, stage: &str, message: impl Into<String>) {
        let mut st = self.inner.state.lock().unwrap();
        st.progress = Progress {
            percent,
            stage: stage.to_string(),
            message: message.into(),
        };
    }

    pub fn status(&self, settings: &Value, can_set_helper: bool) -> Value {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.last_can_set_helper = can_set_helper;
            st.last_settings = Some(settings.clone());
        }
        self.status_inner(settings, can_set_helper)
    }

    fn status_inner(&self, settings: &Value, can_set_helper: bool) -> Value {
        let cfg = warp_config(settings);
        let helper = self.discover(&cfg);
        let verified = helper
            .as_ref()
            .map(|h| self.helper_verified(h))
            .unwrap_or(false);
        let st = self.inner.state.lock().unwrap();
        let ready: Vec<&Tunnel> = st.tunnels.values().filter(|t| t.ready).collect();
        let connected = cfg.engine != "disabled" && !ready.is_empty();
        let state = if cfg.engine == "disabled" {
            "disabled"
        } else if st.busy {
            "connecting"
        } else if connected {
            "connected"
        } else if helper.is_none() {
            "not_installed"
        } else if !verified {
            "error"
        } else if st.desired {
            // Supervision is restarting a dropped tunnel.
            if st.last_error.is_empty() {
                "connecting"
            } else {
                "error"
            }
        } else {
            "disconnected"
        };
        let egress = if connected {
            st.egress
                .clone()
                .or_else(|| ready.first().map(|t| t.egress.clone()))
        } else {
            None
        };
        let last_error = match &helper {
            Some(h) if !verified && st.last_error.is_empty() => format!(
                "The bundled WARP helper at {} does not match its pinned SHA-256 and will not be run.",
                h.path.display()
            ),
            _ => st.last_error.clone(),
        };
        json!({
            "engine": cfg.engine,
            "state": state,
            "connected": connected,
            "busy": st.busy,
            "host": "127.0.0.1",
            "port": cfg.base_port,
            "helper": {
                "path": helper.as_ref().map(|h| h.path.display().to_string()).unwrap_or_default(),
                "installed": helper.is_some() && verified,
                "kind": "aether",
                "version": if helper.as_ref().map(|h| h.source) == Some(HelperSource::Bundled) { AETHER_VERSION } else { "" },
            },
            "egress": egress.as_ref().map(|e| e.to_json()).unwrap_or(Value::Null),
            "tunnels": st.tunnels.values().map(|t| json!({
                "port": t.port,
                "egressIp": t.egress.ip,
                "endpoint": t.endpoint,
                "split": t.split,
                "since": t.started_at_ms,
                "cooling": t.cooldown_until_ms > now_ms(),
            })).collect::<Vec<_>>(),
            "progress": {
                "percent": st.progress.percent,
                "stage": st.progress.stage,
                "message": st.progress.message,
            },
            "lastError": last_error,
            "config": {
                "helperPath": cfg.helper_path,
                "endpoint": cfg.endpoint,
                "split": cfg.split,
            },
            "autoStart": cfg.auto_start,
            "pool": cfg.pool,
            "rotateMinutes": cfg.rotate_minutes,
            "platform": std::env::consts::OS,
            "canRotate": cfg.engine == "embedded",
            "install": {
                "kind": "aether",
                "automatic": false,
                "note": "The bundled Aether helper speaks MASQUE over HTTP/3. If this build has no helper, restore the aether folder or set its path in WARP settings.",
            },
            "canSetHelper": can_set_helper,
        })
    }

    fn status_last(&self, settings: &Value) -> Value {
        let can = self.inner.state.lock().unwrap().last_can_set_helper;
        self.status_inner(settings, can)
    }

    pub fn ready_ports(&self) -> Vec<u16> {
        let st = self.inner.state.lock().unwrap();
        let slots: Vec<(u16, u64)> = st
            .tunnels
            .values()
            .filter(|t| t.ready)
            .map(|t| (t.port, t.cooldown_until_ms))
            .collect();
        select_ready_ports(&slots, now_ms())
    }

    /// Original `warpFailure(port)`: three real-request failures
    /// cool the slot for 30 s.
    pub fn note_failure(&self, port: u16) {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(t) = st.tunnels.values_mut().find(|t| t.port == port) {
            t.failures += 1;
            if t.failures >= 3 {
                t.cooldown_until_ms = now_ms() + 30_000;
                t.failures = 0;
            }
        }
    }

    /// Original `warpSuccess(port)`.
    pub fn note_success(&self, port: u16) {
        let mut st = self.inner.state.lock().unwrap();
        if let Some(t) = st.tunnels.values_mut().find(|t| t.port == port) {
            t.failures = 0;
            t.probe_failures = 0;
        }
    }

    /// Original `refreshStatus(force, probe)` monitor probe: push
    /// one tiny real request (trace) through the
    /// least-recently-probed tunnel. Warms NAT/MASQUE idle
    /// state, refreshes egress, and retires a dead tunnel after
    /// three failed probes (killing the child lets the watcher
    /// restart it). This loop was never ported — the monitor
    /// only rotated/reconnected — so an idle-blackholed tunnel
    /// stayed "connected" until a real request timed out.
    pub async fn probe_once(&self) {
        let pick = {
            let mut st = self.inner.state.lock().unwrap();
            if !st.desired || st.busy || st.stopping || st.tunnels.is_empty() {
                return;
            }
            let Some(t) = st
                .tunnels
                .values_mut()
                .filter(|t| t.ready)
                .min_by_key(|t| t.last_probe_ms)
            else {
                return;
            };
            t.last_probe_ms = now_ms();
            (t.index, t.port, t.child.clone())
        };
        let (index, port, child) = pick;
        let egress = trace_via(port, Duration::from_secs(10)).await;
        let mut retire = false;
        {
            let mut st = self.inner.state.lock().unwrap();
            // Tunnel may have been replaced/removed meanwhile.
            let Some(t) = st.tunnels.get_mut(&index).filter(|t| t.port == port) else {
                return;
            };
            match egress {
                Some(e) if !e.ip.is_empty() => {
                    t.egress = e.clone();
                    t.probe_failures = 0;
                    t.failures = 0;
                    st.egress = Some(e);
                }
                _ => {
                    t.probe_failures += 1;
                    if t.probe_failures >= 3 {
                        retire = true;
                    }
                }
            }
        }
        if retire {
            eprintln!("[warp] tunnel on port {port} failed 3 trace probes; restarting it");
            self.note_failure(port);
            kill_child(&child);
        }
    }

    pub fn is_connected(&self) -> bool {
        let st = self.inner.state.lock().unwrap();
        st.desired && st.tunnels.values().any(|t| t.ready)
    }

    pub fn install(&self, settings: &Value) -> Result<Value, WarpError> {
        let cfg = warp_config(settings);
        let helper = self.discover(&cfg);
        match helper {
            None => Err(WarpError::new(
                503,
                "warp_not_installed",
                "The WARP helper is not bundled with this build. Restore the aether folder beside the app, or set its path in WARP settings.",
            )),
            Some(h) if !self.helper_verified(&h) => Err(WarpError::new(
                503,
                "warp_helper_changed",
                format!(
                    "The bundled WARP helper at {} does not match its pinned SHA-256 and will not be run. Reinstall Polygate or set a helper path in WARP settings.",
                    h.path.display()
                ),
            )),
            Some(_) => {
                self.set_progress(100, "installed", "WARP helper found");
                let mut status = self.status_last(settings);
                status["installed"] = json!(true);
                Ok(status)
            }
        }
    }

    fn begin_op(&self, settings: &Value) -> Result<u64, WarpError> {
        let mut st = self.inner.state.lock().unwrap();
        if st.busy {
            return Err(WarpError::new(
                409,
                "warp_busy",
                "WARP setup is already running",
            ));
        }
        st.busy = true;
        st.stopping = false;
        st.desired = true;
        st.last_error = String::new();
        st.last_settings = Some(settings.clone());
        Ok(st.epoch)
    }

    fn finish_op(
        &self,
        settings: &Value,
        epoch: u64,
        result: Result<(), WarpError>,
    ) -> Result<Value, WarpError> {
        // A disconnect during setup wins over a late success.
        let result = match result {
            Ok(()) => self.check_epoch(epoch),
            Err(e) => Err(e),
        };
        match result {
            Ok(()) => {
                let egress = {
                    let mut st = self.inner.state.lock().unwrap();
                    st.busy = false;
                    let e = st
                        .tunnels
                        .values()
                        .find(|t| t.ready)
                        .map(|t| t.egress.clone());
                    st.egress = e.clone();
                    e
                };
                if let Some(e) = egress {
                    self.set_progress(
                        100,
                        "connected",
                        format!(
                            "Connected through Cloudflare ({}{})",
                            e.ip,
                            if e.colo.is_empty() {
                                String::new()
                            } else {
                                format!(", {}", e.colo)
                            }
                        ),
                    );
                }
                Ok(self.status_last(settings))
            }
            Err(e) => {
                {
                    let mut st = self.inner.state.lock().unwrap();
                    st.busy = false;
                    if e.code != "warp_cancelled" {
                        st.last_error = e.message.clone();
                    }
                    if !st.tunnels.values().any(|t| t.ready) {
                        st.desired = false;
                        st.egress = None;
                    }
                }
                if e.code == "warp_cancelled" {
                    self.set_progress(0, "idle", "WARP setup was cancelled");
                } else {
                    let msg = e.message.clone();
                    self.set_progress(0, "error", msg);
                }
                Err(e)
            }
        }
    }

    fn check_epoch(&self, epoch: u64) -> Result<(), WarpError> {
        let st = self.inner.state.lock().unwrap();
        if st.epoch != epoch || st.stopping {
            return Err(WarpError::new(
                409,
                "warp_cancelled",
                "WARP setup was cancelled",
            ));
        }
        Ok(())
    }

    pub async fn connect(&self, settings: &Value) -> Result<Value, WarpError> {
        let cfg = warp_config(settings);
        if cfg.engine == "disabled" {
            return Err(WarpError::new(
                400,
                "warp_disabled",
                "WARP is turned off. Turn it on in the WARP settings first.",
            ));
        }
        let epoch = self.begin_op(settings)?;
        let result = self.connect_inner(settings, &cfg, epoch, false).await;
        self.finish_op(settings, epoch, result)
    }

    pub async fn rotate(&self, settings: &Value) -> Result<Value, WarpError> {
        let cfg = warp_config(settings);
        if cfg.engine == "disabled" {
            return Err(WarpError::new(400, "warp_disabled", "WARP is turned off"));
        }
        // Fail before tearing anything down if no helper can run.
        self.require_helper(&cfg)?;
        let epoch = self.begin_op(settings)?;
        self.stop_tunnels();
        // stop_tunnels bumped the epoch; adopt the new one.
        let epoch = {
            let mut st = self.inner.state.lock().unwrap();
            st.stopping = false;
            st.desired = true;
            st.busy = true;
            let _ = epoch;
            st.epoch
        };
        self.set_progress(10, "rotating", "Creating new WARP identities…");
        let result = self.connect_inner(settings, &cfg, epoch, true).await;
        self.finish_op(settings, epoch, result)
    }

    pub async fn disconnect(&self, settings: &Value) -> Value {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.desired = false;
            st.egress = None;
        }
        self.stop_tunnels();
        self.set_progress(0, "idle", "WARP is disconnected");
        self.status_last(settings)
    }

    /// Synchronous bounded shutdown for quit paths (desktop tray
    /// Exit cannot await): kill every tunnel tree, wait briefly
    /// for the pids to die, drop pid records. Returns all-dead.
    pub fn shutdown_blocking(&self, timeout: Duration) -> bool {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.desired = false;
            st.egress = None;
        }
        let pids = self.stop_tunnels();
        let deadline = Instant::now() + timeout;
        pids.iter().all(|pid| {
            crate::agent_lifecycle::wait_process_dead(
                *pid,
                deadline.saturating_duration_since(Instant::now()),
            )
        })
    }

    pub async fn shutdown(&self) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.desired = false;
            st.egress = None;
        }
        self.stop_tunnels();
        self.set_progress(0, "idle", "WARP is disconnected");
    }

    /// Kill every tunnel and cancel any in-flight setup (epoch
    /// bump), like original `stopTunnels`. Idempotent.
    fn stop_tunnels(&self) -> Vec<u32> {
        let tunnels: Vec<Tunnel> = {
            let mut st = self.inner.state.lock().unwrap();
            st.epoch += 1;
            st.stopping = true;
            st.busy = false;
            std::mem::take(&mut st.tunnels).into_values().collect()
        };
        let mut pids = Vec::new();
        for t in tunnels {
            if let Some(pid) = t.child.lock().unwrap().id() {
                pids.push(pid);
                crate::agent_lifecycle::remove_pid_record_file(&self.pid_path(t.index), Some(pid));
            }
            kill_child(&t.child);
            // Dropping t closes the job handle: kernel kills any
            // aether descendant taskkill missed.
        }
        pids
    }

    async fn connect_inner(
        &self,
        settings: &Value,
        cfg: &WarpConfig,
        epoch: u64,
        fresh: bool,
    ) -> Result<(), WarpError> {
        // A pre-fix/crashed run may have left its aether holding
        // the SOCKS port; clear verified orphans before spawning.
        if self.inner.state.lock().unwrap().tunnels.is_empty() {
            self.cleanup_orphans();
        }
        let helper = self.require_helper(cfg)?;
        self.set_progress(15, "accounts", "Preparing WARP identities…");
        let mut first_error: Option<WarpError> = None;
        for index in 0..cfg.pool {
            self.check_epoch(epoch)?;
            {
                let st = self.inner.state.lock().unwrap();
                if st.tunnels.get(&index).map(|t| t.ready).unwrap_or(false) {
                    continue;
                }
            }
            if fresh {
                self.delete_identity(index);
            }
            if !valid_identity(&self.masque_config_path(index)) {
                self.set_progress(
                    25 + (index as u32) * 10,
                    "registering",
                    format!("Registering WARP identity {}/{}…", index + 1, cfg.pool),
                );
                if let Err(e) = self.register(&helper, index, epoch).await {
                    self.check_epoch(epoch)?;
                    if self.is_connected() {
                        break;
                    }
                    return Err(e);
                }
            }
            self.check_epoch(epoch)?;
            let wanted = cfg.base_port.saturating_add(index as u16);
            let port = match self.free_port(wanted) {
                Ok(p) => p,
                Err(e) => {
                    if self.is_connected() {
                        break;
                    }
                    return Err(e);
                }
            };
            self.set_progress(
                50 + (index as u32) * 10,
                "starting",
                format!(
                    "Starting WARP tunnel {}/{} on port {}…",
                    index + 1,
                    cfg.pool,
                    port
                ),
            );
            match self.start_slot(&helper, cfg, index, port, epoch, 0).await {
                Ok(tunnel) => {
                    if let Err(e) = self.check_epoch(epoch) {
                        kill_child(&tunnel.child);
                        return Err(e);
                    }
                    self.insert_tunnel(tunnel, epoch);
                }
                Err(e) => {
                    self.check_epoch(epoch)?;
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                    if !self.is_connected() && index + 1 == cfg.pool {
                        break;
                    }
                }
            }
        }
        if self.ready_ports().is_empty() {
            return Err(first_error.unwrap_or_else(|| {
                WarpError::new(502, "warp_error", "No WARP tunnel could be started.")
            }));
        }
        let _ = settings;
        Ok(())
    }

    fn insert_tunnel(&self, tunnel: Tunnel, epoch: u64) {
        let index = tunnel.index;
        let child = tunnel.child.clone();
        {
            let mut st = self.inner.state.lock().unwrap();
            st.tunnels.insert(index, tunnel);
        }
        self.spawn_watcher(index, child, epoch);
    }

    fn delete_identity(&self, index: usize) {
        let base = self.config_path(index);
        let masque = self.masque_config_path(index);
        for p in [
            base.clone(),
            masque.clone(),
            PathBuf::from(format!("{}-lastconn.toml", masque.display())),
            PathBuf::from(format!("{}-secondary.toml", masque.display())),
        ] {
            let _ = std::fs::remove_file(p);
        }
    }

    fn free_port(&self, from: u16) -> Result<u16, WarpError> {
        let used: Vec<u16> = {
            let st = self.inner.state.lock().unwrap();
            st.tunnels.values().map(|t| t.port).collect()
        };
        let end = (from as u32 + 300).min(65535) as u16;
        for port in from..=end {
            if used.contains(&port) {
                continue;
            }
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return Ok(port);
            }
        }
        Err(WarpError::new(
            503,
            "warp_no_port",
            format!(
                "No free local port was found from {from} up. Free one or choose another SOCKS port."
            ),
        ))
    }

    fn child_command(&self, helper: &DiscoveredHelper) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&helper.path);
        // Scrub inherited Aether/log/TLS env; set ours explicitly
        // (research §2 env hygiene). Registration pacing and
        // rate-limit backoff stay Polygate's: no auto-reprovision.
        for (key, _) in std::env::vars_os() {
            let k = key.to_string_lossy();
            if k.starts_with("AETHER_")
                || k == "RUST_LOG"
                || k == "SSL_CERT_FILE"
                || k == "SSL_CERT_DIR"
                || k == "USQUE_FRAGMENT"
            {
                cmd.env_remove(&key);
            }
        }
        cmd.env("AETHER_REPROVISION", "0")
            .env("AETHER_MASQUE_H2_KEEPALIVE_SECS", "10")
            .env("AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS", "5")
            .stdin(Stdio::null());
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        cmd
    }

    async fn register(
        &self,
        helper: &DiscoveredHelper,
        index: usize,
        epoch: u64,
    ) -> Result<(), WarpError> {
        // Rate-limit backoff + pacing between registrations
        // (original: 12 s apart, 15 min after a 429).
        let pace = env_ms("POLYGATE_WARP_REGISTER_PACE_MS", REGISTER_PACE);
        loop {
            self.check_epoch(epoch)?;
            let wait = {
                let st = self.inner.state.lock().unwrap();
                if let Some(until) = st.register_backoff_until {
                    if Instant::now() < until {
                        let mins = (until - Instant::now()).as_secs().div_ceil(60);
                        return Err(WarpError::new(
                            429,
                            "warp_rate_limited",
                            format!(
                                "Cloudflare is rate limiting WARP registrations; waiting {mins} more minute(s)."
                            ),
                        ));
                    }
                }
                st.last_registration
                    .map(|last| pace.saturating_sub(last.elapsed()))
                    .unwrap_or(Duration::ZERO)
            };
            if wait.is_zero() {
                break;
            }
            tokio::time::sleep(wait.min(Duration::from_millis(250))).await;
        }
        {
            let mut st = self.inner.state.lock().unwrap();
            st.last_registration = Some(Instant::now());
        }
        std::fs::create_dir_all(self.warp_dir()).map_err(|e| {
            WarpError::new(502, "warp_register_failed", format!("WARP state dir: {e}"))
        })?;
        // Only an invalid/absent identity reaches here; a valid
        // existing identity is never replaced on connect. Clear
        // the invalid files so Aether registers fresh instead of
        // keeping/quarantining them (original removed the file).
        self.delete_identity(index);
        let config = self.config_path(index);
        let masque = self.masque_config_path(index);
        let mut cmd = self.child_command(helper);
        cmd.args(register_args(&config, &masque))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let output = match tokio::time::timeout(REGISTER_TIMEOUT, cmd.output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                return Err(WarpError::new(
                    503,
                    "warp_not_installed",
                    format!(
                        "WARP helper could not be started ({}): {e}",
                        helper.path.display()
                    ),
                ))
            }
            Err(_) => {
                return Err(WarpError::new(
                    502,
                    "warp_register_failed",
                    "WARP registration timed out",
                ))
            }
        };
        self.check_epoch(epoch)?;
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !output.status.success() {
            let lower = text.to_lowercase();
            if lower.contains("429")
                || lower.contains("1015")
                || lower.contains("rate limit")
                || lower.contains("rate-limit")
                || lower.contains("too many")
            {
                let mut st = self.inner.state.lock().unwrap();
                st.register_backoff_until = Some(Instant::now() + RATE_LIMIT_BACKOFF);
                return Err(WarpError::new(
                    429,
                    "warp_rate_limited",
                    "Cloudflare is rate limiting WARP registrations; try again in 15 minutes.",
                ));
            }
            return Err(WarpError::new(
                502,
                "warp_register_failed",
                format!("WARP registration failed: {}", helper_problem(&text, 300)),
            ));
        }
        if let Some(problem) = identity_problem(&masque) {
            // Stage + detail + next step, never a bare verdict.
            // If Aether itself reported the identity ready, say so:
            // the failure is then in persisting/reading the file,
            // not in Cloudflare registration.
            let stage = if registration_reported_ready(&text) {
                "Aether reported the MASQUE identity ready, but Polygate could not use the saved identity"
            } else {
                "WARP registration finished without a usable identity"
            };
            return Err(WarpError::new(
                502,
                "warp_register_failed",
                format!(
                    "{stage}: {problem}. Next step: check that the state folder is writable by the user running Polygate (not only an administrator), then connect again to re-register."
                ),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&config, &masque] {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
            }
        }
        Ok(())
    }

    /// Spawn one slot, trying split modes in order, gated on a
    /// trace `warp=on` through the slot's SOCKS5 port.
    async fn start_slot(
        &self,
        helper: &DiscoveredHelper,
        cfg: &WarpConfig,
        index: usize,
        port: u16,
        epoch: u64,
        restarts: u32,
    ) -> Result<Tunnel, WarpError> {
        let working = self.inner.state.lock().unwrap().working_split;
        let mut tried: Vec<String> = Vec::new();
        for fragment in split_order(&cfg.split, working) {
            self.check_epoch(epoch)?;
            let label = format!(
                "{} {}",
                if cfg.endpoint.is_empty() {
                    "scan".to_string()
                } else {
                    cfg.endpoint.clone()
                },
                if fragment { "fragment" } else { "plain" }
            );
            self.set_progress(55, "starting", format!("Trying {label}…"));
            match self
                .spawn_and_verify(helper, cfg, index, port, fragment, epoch)
                .await
            {
                Ok(mut tunnel) => {
                    tunnel.restarts = restarts;
                    {
                        let mut st = self.inner.state.lock().unwrap();
                        st.working_split = Some(fragment);
                    }
                    return Ok(tunnel);
                }
                Err(e) => {
                    if e.code == "warp_cancelled" {
                        return Err(e);
                    }
                    tried.push(format!("{label}: {}", e.message));
                }
            }
        }
        Err(WarpError::new(502, "warp_error", explain_failure(&tried)))
    }

    async fn spawn_and_verify(
        &self,
        helper: &DiscoveredHelper,
        cfg: &WarpConfig,
        index: usize,
        port: u16,
        fragment: bool,
        epoch: u64,
    ) -> Result<Tunnel, WarpError> {
        std::fs::create_dir_all(self.warp_dir())
            .map_err(|e| WarpError::new(502, "warp_error", format!("WARP state dir: {e}")))?;
        let log = open_log(&self.log_path(index));
        let (stdout, stderr) = match log {
            Ok(f) => {
                let f2 = f.try_clone().ok();
                (
                    Stdio::from(f),
                    f2.map(Stdio::from).unwrap_or_else(Stdio::null),
                )
            }
            Err(_) => (Stdio::null(), Stdio::null()),
        };
        let mut cmd = self.child_command(helper);
        cmd.args(tunnel_args(
            port,
            &self.config_path(index),
            &self.masque_config_path(index),
            &cfg.endpoint,
            fragment,
        ))
        .stdout(stdout)
        .stderr(stderr)
        .kill_on_drop(true);
        #[cfg(unix)]
        {
            cmd.process_group(0); // own group: tree-kill by group
        }
        let child = cmd.spawn().map_err(|e| {
            WarpError::new(
                503,
                "warp_not_installed",
                format!(
                    "WARP helper could not be started ({}): {e}",
                    helper.path.display()
                ),
            )
        })?;
        // Kill-on-close job + pid record before readiness wait, so
        // even a crash during trace verification is covered.
        #[cfg(windows)]
        let job = {
            use std::os::windows::io::AsRawHandle;
            let assigned = child
                .raw_handle()
                .map(crate::agent_lifecycle::KillOnCloseJob::assign)
                .unwrap_or(None);
            if assigned.is_none() {
                eprintln!("[warp] could not assign aether to a kill-on-close job; quit-time termination and orphan cleanup still apply");
            }
            assigned
        };
        if let Some(pid) = child.id() {
            let record = crate::agent_lifecycle::EnginePidRecord {
                pid,
                exe: helper.path.to_string_lossy().into_owned(),
                port,
                parent_pid: std::process::id(),
                started_at_ms: now_ms(),
                creation: crate::agent_lifecycle::process_creation(pid),
            };
            let _ = crate::agent_lifecycle::write_pid_record_file(&self.pid_path(index), &record);
        }
        let child = Arc::new(Mutex::new(child));
        let egress = match self
            .wait_trace(port, &child, epoch, &self.log_path(index))
            .await
        {
            Ok(e) => e,
            Err(e) => {
                if let Some(pid) = child.lock().unwrap().id() {
                    crate::agent_lifecycle::remove_pid_record_file(
                        &self.pid_path(index),
                        Some(pid),
                    );
                }
                kill_child(&child);
                #[cfg(windows)]
                drop(job);
                // Give the OS a moment to release the SOCKS port
                // before the next attempt rebinds it.
                tokio::time::sleep(Duration::from_millis(150)).await;
                return Err(e);
            }
        };
        Ok(Tunnel {
            index,
            port,
            child,
            #[cfg(windows)]
            _job: job,
            endpoint: cfg.endpoint.clone(),
            split: fragment,
            started_at_ms: now_ms(),
            egress,
            ready: true,
            restarts: 0,
            failures: 0,
            probe_failures: 0,
            cooldown_until_ms: 0,
            last_probe_ms: now_ms(),
        })
    }

    async fn wait_trace(
        &self,
        port: u16,
        child: &Arc<Mutex<tokio::process::Child>>,
        epoch: u64,
        log_path: &Path,
    ) -> Result<Egress, WarpError> {
        let deadline = Instant::now() + env_ms("POLYGATE_WARP_TRACE_DEADLINE_MS", TRACE_DEADLINE);
        let mut last = "no request passed through".to_string();
        loop {
            self.check_epoch(epoch)?;
            {
                let mut c = child.lock().unwrap();
                if let Ok(Some(status)) = c.try_wait() {
                    return Err(WarpError::new(
                        502,
                        "warp_error",
                        format!("helper stopped ({status})"),
                    ));
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let tail = log_tail(log_path);
                if !tail.is_empty() && last == "no request passed through" {
                    last = tail;
                }
                return Err(WarpError::new(502, "warp_error", last));
            }
            match trace_via(port, remaining.min(Duration::from_secs(4))).await {
                Some(e) if e.warp == "on" => return Ok(e),
                Some(e) => {
                    last =
                        format!(
                        "traffic reaches Cloudflare but is not tunnelled through WARP (warp={})",
                        if e.warp.is_empty() { "missing" } else { &e.warp }
                    );
                }
                None => {}
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }

    /// Supervision: a tunnel process that exits while WARP is
    /// meant to be connected is restarted with backoff (5 s
    /// doubling, capped, max 6 consecutive — original
    /// `tunnelExited`/`restartTunnel`). A deliberate stop removes
    /// the tunnel first, so no restart is scheduled.
    fn spawn_watcher(&self, index: usize, child: Arc<Mutex<tokio::process::Child>>, epoch: u64) {
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let exited = {
                    let mut c = child.lock().unwrap();
                    matches!(c.try_wait(), Ok(Some(_)))
                };
                if !exited {
                    // Stop watching if this tunnel was replaced or
                    // removed deliberately.
                    let st = manager.inner.state.lock().unwrap();
                    match st.tunnels.get(&index) {
                        Some(t) if Arc::ptr_eq(&t.child, &child) => continue,
                        _ => return,
                    }
                }
                let (restarts, started, port) = {
                    let mut st = manager.inner.state.lock().unwrap();
                    match st.tunnels.get(&index) {
                        Some(t) if Arc::ptr_eq(&t.child, &child) => {
                            let t = st.tunnels.remove(&index).unwrap();
                            (t.restarts, t.started_at_ms, t.port)
                        }
                        _ => return,
                    }
                };
                let (desired, stopping, cur_epoch, settings) = {
                    let st = manager.inner.state.lock().unwrap();
                    (st.desired, st.stopping, st.epoch, st.last_settings.clone())
                };
                if !desired || stopping || cur_epoch != epoch {
                    return;
                }
                let stable = now_ms().saturating_sub(started) >= 60_000;
                let next_restarts = if stable { 1 } else { restarts + 1 };
                if next_restarts > MAX_RESTARTS {
                    let mut st = manager.inner.state.lock().unwrap();
                    st.last_error = format!(
                        "WARP tunnel {} stopped and will not be restarted",
                        index + 1
                    );
                    if st.tunnels.is_empty() {
                        st.egress = None;
                    }
                    return;
                }
                {
                    let mut st = manager.inner.state.lock().unwrap();
                    st.last_error = format!(
                        "WARP tunnel {} stopped; restarting (attempt {})",
                        index + 1,
                        next_restarts
                    );
                    if st.tunnels.is_empty() {
                        st.egress = None;
                    }
                }
                let Some(settings) = settings else { return };
                let cfg = warp_config(&settings);
                if cfg.engine == "disabled" {
                    return;
                }
                let base = env_ms("POLYGATE_WARP_RESTART_BASE_MS", Duration::from_secs(5));
                let mut attempt = next_restarts;
                let mut port = port;
                loop {
                    let backoff = if stable && attempt == next_restarts {
                        base
                    } else {
                        (base * 2u32.saturating_pow(attempt.saturating_sub(1)))
                            .min(Duration::from_secs(60))
                    };
                    tokio::time::sleep(backoff).await;
                    // Wait out any user-driven connect/rotate.
                    loop {
                        let (busy, desired, stopping, cur) = {
                            let st = manager.inner.state.lock().unwrap();
                            (st.busy, st.desired, st.stopping, st.epoch)
                        };
                        if !desired || stopping || cur != epoch {
                            return;
                        }
                        if !busy {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    let helper = match manager.require_helper(&cfg) {
                        Ok(h) => h,
                        Err(e) => {
                            let mut st = manager.inner.state.lock().unwrap();
                            st.last_error = e.message;
                            return;
                        }
                    };
                    if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
                        match manager.free_port(port.saturating_add(1)) {
                            Ok(p) => port = p,
                            Err(_) => return,
                        }
                    }
                    match manager
                        .start_slot(&helper, &cfg, index, port, epoch, attempt)
                        .await
                    {
                        Ok(tunnel) => {
                            let (desired, stopping, cur) = {
                                let st = manager.inner.state.lock().unwrap();
                                (st.desired, st.stopping, st.epoch)
                            };
                            if !desired || stopping || cur != epoch {
                                kill_child(&tunnel.child);
                                return;
                            }
                            {
                                let mut st = manager.inner.state.lock().unwrap();
                                st.last_error = String::new();
                                st.egress = Some(tunnel.egress.clone());
                            }
                            manager.insert_tunnel(tunnel, epoch);
                            return;
                        }
                        Err(e) => {
                            if e.code == "warp_cancelled" {
                                return;
                            }
                            {
                                let mut st = manager.inner.state.lock().unwrap();
                                st.last_error = e.message;
                                if st.tunnels.is_empty() {
                                    st.egress = None;
                                }
                            }
                            attempt += 1;
                            if attempt > MAX_RESTARTS {
                                return;
                            }
                        }
                    }
                }
            }
        });
    }
}

impl State {
    fn new() -> Self {
        State {
            busy: false,
            stopping: false,
            desired: false,
            epoch: 0,
            tunnels: BTreeMap::new(),
            progress: Progress {
                percent: 0,
                stage: "idle".into(),
                message: "WARP is idle".into(),
            },
            last_error: String::new(),
            egress: None,
            last_registration: None,
            register_backoff_until: None,
            working_split: None,
            last_settings: None,
            last_can_set_helper: false,
            hash_cache: None,
        }
    }
}

/// Required non-empty MASQUE identity fields (research §7).
pub const IDENTITY_FIELDS: [&str; 5] = ["device_id", "access_token", "cert_pem", "key_pem", "ipv4"];

/// Extract a TOML string value for `key`, handling every form
/// Aether's serializer (`toml::to_string_pretty`, toml 1.x) can
/// emit: single-line basic/literal strings and — crucially for
/// the PEM fields, whose values contain newlines — multi-line
/// basic strings (`cert_pem = """` … `"""`) and multi-line
/// literal strings (`'''`). A naive first-line check sees only
/// `"""` and reports the field empty, which made every fresh
/// registration fail with "without a usable identity" even
/// though Aether logged `masque identity ready` (2026-12-21).
fn toml_string_value(text: &str, key: &str) -> Option<String> {
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let line = raw_line.trim_start();
        let Some(rest) = line.strip_prefix(key) else {
            continue;
        };
        // Key must end here (not e.g. `ipv4_extra`).
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = rest.trim_start();
        for delim in ["\"\"\"", "'''"] {
            if let Some(after) = value.strip_prefix(delim) {
                // Content may start on the same line and/or run
                // until the closing delimiter on a later line.
                let start = line_start + (raw_line.len() - after.len());
                let body = &text[start..];
                return Some(match body.find(delim) {
                    Some(end) => body[..end].to_string(),
                    None => body.to_string(),
                });
            }
        }
        for quote in ['"', '\''] {
            if let Some(after) = value.strip_prefix(quote) {
                // Single-line string; honour backslash escapes in
                // basic strings so an escaped quote does not end
                // the value early.
                let mut out = String::new();
                let mut chars = after.chars();
                while let Some(c) = chars.next() {
                    if quote == '"' && c == '\\' {
                        match chars.next() {
                            Some('n') => out.push('\n'),
                            Some('t') => out.push('\t'),
                            Some(other) => out.push(other),
                            None => break,
                        }
                    } else if c == quote {
                        break;
                    } else {
                        out.push(c);
                    }
                }
                return Some(out);
            }
        }
        // Bare (non-string) value: take the token as-is.
        return Some(value.split_whitespace().next().unwrap_or("").to_string());
    }
    None
}

/// Why the MASQUE identity at `masque_config` is not usable, or
/// `None` when it is: names the missing/empty fields so error
/// messages carry stage + next step instead of a bare verdict.
pub fn identity_problem(masque_config: &Path) -> Option<String> {
    let text = match std::fs::read_to_string(masque_config) {
        Ok(t) => t,
        Err(e) => {
            return Some(format!(
                "identity file {} could not be read ({e})",
                masque_config.display()
            ))
        }
    };
    let missing: Vec<&str> = IDENTITY_FIELDS
        .iter()
        .copied()
        .filter(|key| {
            toml_string_value(&text, key)
                .map(|v| v.trim().is_empty())
                .unwrap_or(true)
        })
        .collect();
    if missing.is_empty() {
        None
    } else {
        Some(format!(
            "identity file {} is missing or has empty field(s): {}",
            masque_config.display(),
            missing.join(", ")
        ))
    }
}

/// A usable MASQUE identity: the TOML carries non-empty
/// `device_id`, `access_token`, `cert_pem`, `key_pem`, `ipv4`
/// (research §7). The base config is not required to exist.
pub fn valid_identity(masque_config: &Path) -> bool {
    identity_problem(masque_config).is_none()
}

/// True when Aether's registration output reports the MASQUE
/// identity ready (`[+] masque identity ready: …` /
/// `[+] identities ready: masque`), regardless of log prefix.
pub fn registration_reported_ready(text: &str) -> bool {
    text.lines().any(|line| {
        line.contains("masque identity ready:")
            || (line.contains("identities ready:")
                && line
                    .rsplit("identities ready:")
                    .next()
                    .map(|rest| rest.split(',').any(|p| p.trim() == "masque"))
                    .unwrap_or(false))
    })
}

fn explain_failure(tried: &[String]) -> String {
    let all = tried.join(" ");
    let cause = if all.contains("connection reset") {
        "Your network reset the connection to Cloudflare's WARP servers, so it is probably blocking them."
    } else if all.contains("connection closed") {
        "The connection to Cloudflare's WARP servers was closed before it was ready. A VPN or proxy on the way, or a network that blocks them, is the usual cause."
    } else if all.contains("no answer in time") || all.contains("no request passed") {
        "Cloudflare's WARP servers did not answer in time, so the network may be dropping this traffic or is very slow."
    } else if all.contains("name lookup failed") {
        "A name could not be looked up. Check this computer's DNS."
    } else if all.contains("certificate error") {
        "The secure connection to Cloudflare failed. Something on the network may be interfering with it."
    } else {
        "The WARP helper could not open its tunnel."
    };
    format!(
        "Could not start a WARP tunnel. {cause} Tried {}. If a VPN or proxy program is running on this computer, turn it off and try again. Otherwise try another network, or use a proxy or relay route instead.",
        tried.join("; ")
    )
}

fn open_log(path: &Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > LOG_ROTATE_BYTES {
            let _ = std::fs::rename(path, path.with_extension("log.1"));
        }
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
}

/// Kill the helper and, on Windows, its whole process tree.
fn kill_child(child: &Arc<Mutex<tokio::process::Child>>) {
    let mut c = child.lock().unwrap();
    #[cfg(unix)]
    {
        // Own process group (spawn sets process_group(0)): kill
        // the tree, not just the root.
        if let Some(pid) = c.id() {
            crate::agent_lifecycle::kill_process_tree(pid, Duration::from_secs(2));
        }
    }
    #[cfg(windows)]
    {
        if let Some(pid) = c.id() {
            let mut cmd = std::process::Command::new("taskkill");
            cmd.args(["/T", "/F", "/PID", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            crate::hide_console_std(&mut cmd);
            let _ = cmd.status();
        }
    }
    let _ = c.start_kill();
}

/// One trace request through the slot's SOCKS5 proxy. `socks5h`
/// so the trace hostname resolves inside the tunnel, never
/// locally. URL overridable via `POLYGATE_WARP_TRACE_URL`
/// (original env, kept for tests).
async fn trace_via(port: u16, timeout: Duration) -> Option<Egress> {
    let url = std::env::var("POLYGATE_WARP_TRACE_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_TRACE_URL.to_string());
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")).ok()?;
    // no_proxy() first: it clears the proxy list, so the SOCKS
    // proxy must be added after it.
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .timeout(timeout)
        .build()
        .ok()?;
    let resp = client
        .get(&url)
        .header("user-agent", "curl/8.0")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    parse_trace(&text)
}

/// Short reason from the tail of a slot log, for failure
/// messages (the full log stays in `<state>/warp/aether-<n>.log`).
fn log_tail(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let tail: String = text
                .chars()
                .rev()
                .take(1600)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if tail.trim().is_empty() {
                String::new()
            } else {
                short_reason(&tail)
            }
        }
        Err(_) => String::new(),
    }
}
