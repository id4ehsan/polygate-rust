//! Tor exit prototype (Bob 2026-12-22: opt-in, both modes A/B).
//!
//! The bundled Aether v2.5.4 helper embeds arti (Tor). Two modes:
//! - `tor-only` (A): `aether --tor-only --bind 127.0.0.1:<port>`
//!   — plain Tor SOCKS5, no WARP tunnel.
//! - `warp-tor` (B): Bob's current WARP flag set verbatim
//!   (`warp_aether::AETHER_BOB_ARGS`, grok SNI, no
//!   --tls-server-padding) + `--tor --tor-bind 127.0.0.1:<port>`
//!   — aether -> WARP -> Tor -> internet; the Tor SOCKS is the
//!   second proxy, WARP's own SOCKS stays on an allocated bind.
//!   `--tor-reverse` is deliberately not offered.
//!
//! Opt-in only: `settings.tor.enabled` defaults false, autoStart
//! defaults false, and the managed `tor` route is excluded from
//! auto-rotation/spread and failover candidate selection
//! (transport.rs) — it carries traffic only when Bob selects it
//! manually (or pins a provider to it). Tor exits are slow, have
//! poor provider reputation, rotate IP, and offer no exit-country
//! choice or renew; the panel says so.
//!
//! Lifecycle mirrors WARP/Psiphon: bundled aether + pt/lyrebird
//! SHA-256 pins verified before spawn, Windows kill-on-close Job
//! Object, Unix own process group, pid record
//! (`tor/aether-tor.pid.json`) with startup orphan cleanup, and
//! bounded termination on quit via
//! `engines::shutdown_sidecars_blocking` (tray Exit included).

use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Pinned SHA-256 of pt/lyrebird[.exe] from the same verified
/// patterniha/Aether v2.5.4 archives as the aether/psiphon pins
/// (archive hashes in resources/aether/README.md).
pub const LYREBIRD_PIN_WINDOWS_X86_64: &str =
    "a829d460bdfa9c21e124f093a7ed7e8baaabfb96c153b478a9428ef409ee5c41";
pub const LYREBIRD_PIN_LINUX_X86_64: &str =
    "87a5fd8939e3a66899c1ae20640928da55ab8a6931f79e420bc72374ed781fcf";
pub const LYREBIRD_PIN_LINUX_ARM64: &str =
    "d4d5574222b5c90fdde0e0195ad8397997b5ecb8fe1c1679a236148c22e27f32";

pub fn lyrebird_pin() -> Option<&'static str> {
    match crate::warp_aether::platform_dir() {
        Some("windows-x86_64") => Some(LYREBIRD_PIN_WINDOWS_X86_64),
        Some("linux-x86_64") => Some(LYREBIRD_PIN_LINUX_X86_64),
        Some("linux-arm64") => Some(LYREBIRD_PIN_LINUX_ARM64),
        _ => None,
    }
}

pub fn lyrebird_name() -> &'static str {
    if cfg!(windows) {
        "lyrebird.exe"
    } else {
        "lyrebird"
    }
}

/// First allocated Tor SOCKS port (Psiphon uses 47100+; WARP base
/// 40000). Allocation scans upward for a free loopback port.
pub const TOR_BASE_PORT: u16 = 47300;

#[derive(Debug, Clone)]
pub struct TorError {
    pub status: u16,
    pub code: String,
    pub message: String,
}
impl TorError {
    fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        TorError {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }
}
impl std::fmt::Display for TorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for TorError {}
pub type TResult<T> = Result<T, TorError>;

// --- settings ---------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorConfig {
    pub enabled: bool,
    /// "tor-only" | "warp-tor"
    pub mode: String,
    /// "auto" | "always" | "off" | "custom"
    pub bridges: String,
    pub bridge_lines: Vec<String>,
    pub auto_start: bool,
}

impl Default for TorConfig {
    fn default() -> Self {
        TorConfig {
            enabled: false,
            mode: "tor-only".into(),
            bridges: "auto".into(),
            bridge_lines: Vec::new(),
            auto_start: false,
        }
    }
}

impl TorConfig {
    pub fn to_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "mode": self.mode,
            "bridges": self.bridges,
            "bridgeLines": self.bridge_lines,
            "autoStart": self.auto_start,
        })
    }
}

pub fn tor_config(settings: &Value) -> TorConfig {
    let saved = settings.get("tor").cloned().unwrap_or_else(|| json!({}));
    let mut cfg = TorConfig {
        enabled: saved
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        mode: saved
            .get("mode")
            .and_then(Value::as_str)
            .filter(|m| matches!(*m, "tor-only" | "warp-tor"))
            .unwrap_or("tor-only")
            .to_string(),
        bridges: saved
            .get("bridges")
            .and_then(Value::as_str)
            .filter(|b| matches!(*b, "auto" | "always" | "off" | "custom"))
            .unwrap_or("auto")
            .to_string(),
        bridge_lines: saved
            .get("bridgeLines")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
        auto_start: saved
            .get("autoStart")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    if cfg.bridge_lines.len() > 32 {
        cfg.bridge_lines.truncate(32);
    }
    cfg
}

/// Validate + merge a settings patch. Unknown keys ignored (admin
/// parity); invalid mode/bridges/line shapes are explicit 400s.
pub fn apply_tor_patch(current: &TorConfig, patch: &Value) -> TResult<TorConfig> {
    let mut next = current.clone();
    if let Some(v) = patch.get("enabled") {
        next.enabled = v
            .as_bool()
            .ok_or_else(|| TorError::new(400, "tor_invalid", "enabled must be a boolean"))?;
    }
    if let Some(v) = patch.get("autoStart") {
        next.auto_start = v
            .as_bool()
            .ok_or_else(|| TorError::new(400, "tor_invalid", "autoStart must be a boolean"))?;
    }
    if let Some(v) = patch.get("mode") {
        let mode = v.as_str().unwrap_or("");
        if !matches!(mode, "tor-only" | "warp-tor") {
            return Err(TorError::new(
                400,
                "tor_invalid",
                "mode must be \"tor-only\" or \"warp-tor\"",
            ));
        }
        next.mode = mode.to_string();
    }
    if let Some(v) = patch.get("bridges") {
        let bridges = v.as_str().unwrap_or("");
        if !matches!(bridges, "auto" | "always" | "off" | "custom") {
            return Err(TorError::new(
                400,
                "tor_invalid",
                "bridges must be \"auto\", \"always\", \"off\" or \"custom\"",
            ));
        }
        next.bridges = bridges.to_string();
    }
    if let Some(v) = patch.get("bridgeLines") {
        // Accept a list, or one string with a line per row (panel
        // textarea shape).
        let lines: Vec<String> = match v {
            Value::Array(a) => a
                .iter()
                .map(|l| {
                    l.as_str().map(|s| s.trim().to_string()).ok_or_else(|| {
                        TorError::new(400, "tor_invalid", "bridgeLines must be strings")
                    })
                })
                .collect::<TResult<Vec<_>>>()?,
            Value::String(s) => s.lines().map(|l| l.trim().to_string()).collect(),
            _ => {
                return Err(TorError::new(
                    400,
                    "tor_invalid",
                    "bridgeLines must be a list of bridge lines",
                ))
            }
        };
        let lines: Vec<String> = lines.into_iter().filter(|l| !l.is_empty()).collect();
        if lines.len() > 32 {
            return Err(TorError::new(
                400,
                "tor_invalid",
                "at most 32 custom bridge lines",
            ));
        }
        for line in &lines {
            // A bridge line is `obfs4 <ip:port> <fingerprint> cert=…`
            // shaped; reject anything that could smuggle argv/flags.
            if line.len() > 512
                || line.starts_with('-')
                || line.chars().any(|c| c.is_control())
                || line.split_whitespace().count() < 2
            {
                return Err(TorError::new(
                    400,
                    "tor_invalid",
                    format!("not a bridge line: {line}"),
                ));
            }
        }
        next.bridge_lines = lines;
    }
    if next.bridges == "custom" && next.bridge_lines.is_empty() && next.enabled {
        return Err(TorError::new(
            400,
            "tor_invalid",
            "Custom bridges need at least one bridge line (obfs4 … cert=…).",
        ));
    }
    Ok(next)
}

// --- argv -------------------------------------------------------------------

fn bridge_args(cfg: &TorConfig) -> Vec<String> {
    match cfg.bridges.as_str() {
        // Aether default: try Tor plainly, fetch bridges itself
        // when the network looks blocked.
        "auto" => Vec::new(),
        "always" => vec!["--tor-bridges".into()],
        "off" => vec!["--no-tor-bridges".into()],
        "custom" => cfg
            .bridge_lines
            .iter()
            .flat_map(|line| ["--tor-bridge".to_string(), line.clone()])
            .collect(),
        _ => Vec::new(),
    }
}

/// Mode A argv (exact; exe first, like psiphon spawn_args).
pub fn tor_only_args(
    aether: &Path,
    port: u16,
    tor_dir: &Path,
    lyrebird: &Path,
    cfg: &TorConfig,
) -> Vec<String> {
    let mut args = vec![
        aether.to_string_lossy().into_owned(),
        "--tor-only".into(),
        "--bind".into(),
        format!("127.0.0.1:{port}"),
        "--tor-dir".into(),
        tor_dir.to_string_lossy().into_owned(),
        "--tor-pt".into(),
        lyrebird.to_string_lossy().into_owned(),
    ];
    args.extend(bridge_args(cfg));
    args
}

/// Mode B argv: Bob's current WARP flags verbatim (grok SNI, no
/// --tls-server-padding) + `--tor --tor-bind 127.0.0.1:<tor_port>`,
/// then supervisor-appended bind/config identity/dns/tls-verify/
/// log-level/tor-dir/tor-pt (+ bridge args). Own WARP identity
/// under state/tor/, never shared with the WARP route slots.
#[allow(clippy::too_many_arguments)]
pub fn warp_tor_args(
    aether: &Path,
    tor_port: u16,
    warp_bind_port: u16,
    config: &Path,
    masque_config: &Path,
    tor_dir: &Path,
    lyrebird: &Path,
    cfg: &TorConfig,
) -> Vec<String> {
    let mut args = vec![aether.to_string_lossy().into_owned()];
    args.extend(
        crate::warp_aether::AETHER_BOB_ARGS
            .iter()
            .map(|s| s.to_string()),
    );
    args.extend([
        "--tor".into(),
        "--tor-bind".into(),
        format!("127.0.0.1:{tor_port}"),
        "--bind".into(),
        format!("127.0.0.1:{warp_bind_port}"),
        "--config".into(),
        config.to_string_lossy().into_owned(),
        "--masque-config".into(),
        masque_config.to_string_lossy().into_owned(),
        "--dns".into(),
        "8.8.8.8,9.9.9.9".into(),
        "--tls-verify".into(),
        "--log-level".into(),
        "info".into(),
        "--tor-dir".into(),
        tor_dir.to_string_lossy().into_owned(),
        "--tor-pt".into(),
        lyrebird.to_string_lossy().into_owned(),
    ]);
    args.extend(bridge_args(cfg));
    args
}

// --- log parsing --------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorLog {
    /// Bootstrap progress text (percent when the line carries one).
    Bootstrap(String),
    Ready,
    Error(String),
}

/// Aether/arti status is log-only (no control port): parse
/// bootstrap/ready/error lines. Readiness is additionally gated
/// on a trace through the SOCKS proxy before `ready` is claimed
/// with an exit IP; a ready log line alone marks ready with the
/// exit still being learned (Psiphon parity).
pub fn parse_tor_log_line(line: &str) -> Option<TorLog> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let lower = line.to_lowercase();
    let torish = lower.contains("tor") || lower.contains("arti") || lower.contains("bootstrap");
    if torish
        && (lower.contains("tor is ready")
            || lower.contains("tor ready")
            || lower.contains("bootstrap complete")
            || lower.contains("bootstrapped 100")
            || lower.contains("bootstrap 100%")
            || lower.contains("100% (done)"))
    {
        return Some(TorLog::Ready);
    }
    if (lower.contains("bootstrap")
        || lower.contains("tor reaching the network")
        || lower.contains("bootstrapping tor"))
        && !lower.contains("failed")
        && !lower.contains("[-]")
    {
        // Keep the human tail, capped.
        let text: String = line.chars().take(160).collect();
        return Some(TorLog::Bootstrap(text));
    }
    if torish
        && (lower.contains("[-]")
            || lower.contains("tor failed")
            || lower.contains("tor stopped")
            || lower.contains("bootstrap failed")
            || lower.contains("could not bootstrap"))
    {
        return Some(TorLog::Error(line.chars().take(300).collect()));
    }
    None
}

// --- discovery ----------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct FoundTor {
    pub aether: PathBuf,
    pub lyrebird: PathBuf,
}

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

/// Bundled roots plus the deb/AppImage layout (exe in usr/bin,
/// resources in usr/lib/Polygate) that warp discovery reaches via
/// POLYGATE_RESOURCE_DIR; harmless duplicates are dropped.
fn tor_roots(explicit: &Option<Vec<PathBuf>>) -> Vec<PathBuf> {
    if let Some(roots) = explicit {
        return roots.clone();
    }
    let mut roots = crate::warp_aether::bundled_roots_from_env();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if let Some(parent) = dir.parent() {
                roots.push(parent.join("lib").join("Polygate"));
                roots.push(parent.join("resources"));
            }
        }
    }
    roots
}

pub fn find_tor(roots: &[PathBuf]) -> Option<FoundTor> {
    for (path, source) in crate::warp_aether::helper_candidates("", "", roots) {
        if source != crate::warp_aether::HelperSource::Bundled || !runnable(&path) {
            continue;
        }
        let Some(dir) = path.parent() else { continue };
        let lyrebird = dir.join("pt").join(lyrebird_name());
        if runnable(&lyrebird) {
            return Some(FoundTor {
                aether: path,
                lyrebird,
            });
        }
    }
    None
}

fn verify_pins(found: &FoundTor) -> TResult<()> {
    let aether_pin = crate::warp_aether::pinned_sha256().ok_or_else(|| {
        TorError::new(
            503,
            "tor_not_installed",
            "Tor is not available on this platform (no bundled Aether build).",
        )
    })?;
    if !crate::warp_aether::verify_bundled_hash(&found.aether, aether_pin) {
        return Err(TorError::new(
            503,
            "tor_helper_changed",
            "The bundled Aether helper does not match its pinned SHA-256 and was not run. Re-extract the full portable package.",
        ));
    }
    let lyrebird_pin = lyrebird_pin().ok_or_else(|| {
        TorError::new(
            503,
            "tor_not_installed",
            "Tor is not available on this platform (no bundled lyrebird build).",
        )
    })?;
    if !crate::warp_aether::verify_bundled_hash(&found.lyrebird, lyrebird_pin) {
        return Err(TorError::new(
            503,
            "tor_helper_changed",
            "The bundled pt/lyrebird does not match its pinned SHA-256 and was not run. Re-extract the full portable package.",
        ));
    }
    Ok(())
}

/// Doctor/status probe: files present + pins verify + mode.
/// Hashing ~43 MB total is the same cost class as the Psiphon
/// backend check; Doctor is an explicit page, not a poll.
pub fn doctor_info(settings: &Value) -> (bool, String) {
    let cfg = tor_config(settings);
    let roots = tor_roots(&None);
    match find_tor(&roots) {
        None => (
            false,
            format!(
                "mode={} enabled={}; aether + pt/{} not found beside the executable, in the app/resource folder, or in the state folder",
                cfg.mode,
                cfg.enabled,
                lyrebird_name()
            ),
        ),
        Some(found) => match verify_pins(&found) {
            Ok(()) => (
                true,
                format!(
                    "mode={} enabled={} bridges={}; aether {} + pt/{} pins verified (opt-in; excluded from auto-rotation)",
                    cfg.mode,
                    cfg.enabled,
                    cfg.bridges,
                    crate::warp_aether::AETHER_VERSION,
                    lyrebird_name()
                ),
            ),
            Err(e) => (false, format!("mode={}; {}", cfg.mode, e.message)),
        },
    }
}

fn free_port(from: u16, avoid: &HashSet<u16>) -> TResult<u16> {
    psiphon_rs::sidecar::free_port(from, avoid).map_err(|e| {
        TorError::new(
            503,
            "tor_unavailable",
            format!("Tor could not get a local port: {e}"),
        )
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// --- manager ------------------------------------------------------------------

struct Running {
    child: Arc<Mutex<Child>>,
    pid: u32,
    stopping: Arc<AtomicBool>,
    #[cfg(windows)]
    _job: Option<crate::agent_lifecycle::KillOnCloseJob>,
}

#[derive(Clone, Default)]
struct State {
    /// stopped | starting | ready | failed
    state: String,
    busy: String,
    port: u16,
    warp_port: u16,
    mode: String,
    exit_ip: String,
    location: String,
    bootstrap: String,
    last_error: String,
    since: u64,
    generation: u64,
}

struct Inner {
    state_dir: PathBuf,
    bundled_roots: Option<Vec<PathBuf>>,
    state: Mutex<State>,
    running: Mutex<Option<Running>>,
}

#[derive(Clone)]
pub struct TorManager {
    inner: Arc<Inner>,
}

impl TorManager {
    pub fn new(state_dir: PathBuf) -> Self {
        TorManager {
            inner: Arc::new(Inner {
                state_dir,
                bundled_roots: None,
                state: Mutex::new(State {
                    state: "stopped".into(),
                    ..State::default()
                }),
                running: Mutex::new(None),
            }),
        }
    }

    pub fn with_bundled_roots(state_dir: PathBuf, roots: Vec<PathBuf>) -> Self {
        let mut manager = TorManager::new(state_dir);
        Arc::get_mut(&mut manager.inner)
            .expect("fresh manager")
            .bundled_roots = Some(roots);
        manager
    }

    fn tor_dir(&self) -> PathBuf {
        self.inner.state_dir.join("tor")
    }
    fn pid_path(&self) -> PathBuf {
        self.tor_dir().join("aether-tor.pid.json")
    }
    fn log_path(&self) -> PathBuf {
        self.tor_dir().join("aether-tor.log")
    }

    pub fn cleanup_orphans(&self) {
        let current_exe = std::env::current_exe().ok();
        let outcome = crate::agent_lifecycle::cleanup_orphaned_record(
            &self.pid_path(),
            current_exe.as_deref(),
        );
        if let crate::agent_lifecycle::CleanupOutcome::Killed(pid) = outcome {
            eprintln!("[tor] killed orphaned aether tor (pid {pid}) from a previous run");
        }
    }

    fn find(&self) -> Option<FoundTor> {
        find_tor(&tor_roots(&self.inner.bundled_roots))
    }

    pub fn installed(&self) -> bool {
        self.find().is_some()
    }

    pub fn is_running(&self) -> bool {
        self.inner.running.lock().unwrap().is_some()
    }

    pub fn ready_port(&self) -> Option<u16> {
        let st = self.inner.state.lock().unwrap();
        if st.state == "ready" && st.port != 0 && self.is_running() {
            Some(st.port)
        } else {
            None
        }
    }

    pub fn status(&self, settings: &Value) -> Value {
        let cfg = tor_config(settings);
        let found = self.find();
        let st = self.inner.state.lock().unwrap().clone();
        let running = self.is_running();
        let route = settings
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some("tor"))
            });
        json!({
            "installed": found.is_some(),
            "problem": if found.is_some() { String::new() } else {
                format!("Tor needs the bundled Aether helper with pt/{} beside it. Re-extract the full portable package.", lyrebird_name())
            },
            "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            "busy": st.busy,
            "lastError": st.last_error,
            "running": running,
            "live": if running && st.state == "ready" { 1 } else { 0 },
            "ready": running && st.state == "ready",
            "state": if running { st.state.clone() } else if st.state == "failed" { "failed".to_string() } else { "stopped".to_string() },
            "mode": if st.mode.is_empty() { cfg.mode.clone() } else { st.mode.clone() },
            "port": if running { st.port } else { 0 },
            "exitIp": st.exit_ip,
            "location": st.location,
            "bootstrap": st.bootstrap,
            "since": st.since,
            "config": cfg.to_json(),
            "route": {
                "exists": route.is_some(),
                "enabled": route.and_then(|r| r.get("enabled")).and_then(Value::as_bool).unwrap_or(false),
                "inUse": settings.get("routeId").and_then(Value::as_str) == Some("tor"),
            },
        })
    }

    /// Connect (spawn). Returns once the process is running;
    /// readiness follows via bootstrap logs + trace through the
    /// SOCKS proxy (Psiphon parity — Tor bootstrap can take
    /// minutes, the panel polls status).
    pub fn connect(&self, settings: &Value) -> TResult<Value> {
        let cfg = tor_config(settings);
        if !cfg.enabled {
            return Err(TorError::new(
                400,
                "tor_disabled",
                "Tor is turned off. Turn it on in the Tor panel first (it is opt-in).",
            ));
        }
        if cfg.bridges == "custom" && cfg.bridge_lines.is_empty() {
            return Err(TorError::new(
                400,
                "tor_invalid",
                "Custom bridges need at least one bridge line (obfs4 … cert=…).",
            ));
        }
        {
            let st = self.inner.state.lock().unwrap();
            if !st.busy.is_empty() {
                return Err(TorError::new(
                    409,
                    "tor_busy",
                    format!("Tor is busy ({}). Try again in a moment.", st.busy),
                ));
            }
        }
        if self.is_running() {
            let same_mode = self.inner.state.lock().unwrap().mode == cfg.mode;
            if same_mode {
                return Ok(self.status(settings));
            }
            // Mode changed under a running process: restart.
            self.disconnect_inner();
        }
        let found = self.find().ok_or_else(|| {
            TorError::new(
                503,
                "tor_not_installed",
                format!(
                    "Tor is not in this build for {} {} (needs aether/<platform>/aether with pt/{} beside it). Re-extract the full portable package.",
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    lyrebird_name()
                ),
            )
        })?;
        verify_pins(&found)?;
        self.cleanup_orphans();

        let tor_state = self.tor_dir().join("state");
        std::fs::create_dir_all(&tor_state)
            .map_err(|e| TorError::new(502, "tor_error", format!("Tor state dir: {e}")))?;
        // arti's fs-mistrust refuses group/world-writable state:
        // keep tor/ + tor/state owner-only (the child also gets
        // umask 077 below so subdirs it creates stay private —
        // a group-writable umask made every attempt fail with
        // "problem with filesystem permissions" in smoke).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [self.tor_dir(), tor_state.clone()] {
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let port = free_port(TOR_BASE_PORT, &HashSet::new())?;
        let (args, warp_port) = if cfg.mode == "warp-tor" {
            let warp_port = free_port(TOR_BASE_PORT + 50, &HashSet::from([port]))?;
            (
                warp_tor_args(
                    &found.aether,
                    port,
                    warp_port,
                    &self.tor_dir().join("aether-warp.toml"),
                    &self.tor_dir().join("aether-warp-masque.toml"),
                    &tor_state,
                    &found.lyrebird,
                    &cfg,
                ),
                warp_port,
            )
        } else {
            (
                tor_only_args(&found.aether, port, &tor_state, &found.lyrebird, &cfg),
                0,
            )
        };

        // Rotate the log at spawn (bounded, like WARP slots).
        if std::fs::metadata(self.log_path())
            .map(|m| m.len() > 5 * 1024 * 1024)
            .unwrap_or(false)
        {
            let _ = std::fs::remove_file(self.log_path());
        }

        let mut command = Command::new(&args[0]);
        command
            .args(&args[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::hide_console_std(&mut command);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
            // SAFETY: pre_exec runs in the forked child before
            // exec; umask is async-signal-safe and touches only
            // the child's own mask.
            unsafe {
                command.pre_exec(|| {
                    extern "C" {
                        fn umask(mask: u32) -> u32;
                    }
                    umask(0o077);
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().map_err(|e| {
            TorError::new(
                502,
                "tor_error",
                format!("The Aether Tor helper could not start: {e}"),
            )
        })?;
        let pid = child.id();
        #[cfg(windows)]
        let job = {
            use std::os::windows::io::AsRawHandle;
            let job = crate::agent_lifecycle::KillOnCloseJob::assign(child.as_raw_handle());
            if job.is_none() {
                eprintln!("[tor] could not assign aether tor to a kill-on-close job; quit-time termination and orphan cleanup still apply");
            }
            job
        };
        let record = crate::agent_lifecycle::EnginePidRecord {
            pid,
            exe: found.aether.to_string_lossy().into_owned(),
            port,
            parent_pid: std::process::id(),
            started_at_ms: now_ms(),
            creation: crate::agent_lifecycle::process_creation(pid),
        };
        let _ = crate::agent_lifecycle::write_pid_record_file(&self.pid_path(), &record);

        let generation = {
            let mut st = self.inner.state.lock().unwrap();
            st.generation += 1;
            st.state = "starting".into();
            st.busy = String::new();
            st.port = port;
            st.warp_port = warp_port;
            st.mode = cfg.mode.clone();
            st.exit_ip = String::new();
            st.location = String::new();
            st.bootstrap = String::new();
            st.last_error = String::new();
            st.since = now_ms();
            st.generation
        };
        let stopping = Arc::new(AtomicBool::new(false));
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let child = Arc::new(Mutex::new(child));
        *self.inner.running.lock().unwrap() = Some(Running {
            child: Arc::clone(&child),
            pid,
            stopping: Arc::clone(&stopping),
            #[cfg(windows)]
            _job: job,
        });

        fn spawn_reader(
            manager: TorManager,
            generation: u64,
            stream: impl std::io::Read + Send + 'static,
        ) {
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    manager.on_log_line(generation, &line);
                }
            });
        }
        if let Some(stream) = stdout {
            spawn_reader(self.clone(), generation, stream);
        }
        if let Some(stream) = stderr {
            spawn_reader(self.clone(), generation, stream);
        }
        // Watcher: child death -> failed (unless stopping); trace
        // through SOCKS -> ready + exit IP (log-ready alone also
        // marks ready, exit learned here).
        {
            let manager = self.clone();
            std::thread::spawn(move || manager.watch(generation, child, stopping, port));
        }
        Ok(self.status(settings))
    }

    fn on_log_line(&self, generation: u64, line: &str) {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path())
        {
            let _ = writeln!(file, "{line}");
        }
        let Some(event) = parse_tor_log_line(line) else {
            return;
        };
        let mut st = self.inner.state.lock().unwrap();
        if st.generation != generation {
            return;
        }
        match event {
            TorLog::Bootstrap(text) => {
                st.bootstrap = text;
                st.last_error = String::new();
            }
            TorLog::Ready => {
                if st.state == "starting" {
                    st.state = "ready".into();
                    st.bootstrap = "Tor is ready".into();
                    st.last_error = String::new();
                }
            }
            TorLog::Error(text) => {
                st.last_error = text;
            }
        }
    }

    fn watch(
        &self,
        generation: u64,
        child: Arc<Mutex<Child>>,
        stopping: Arc<AtomicBool>,
        port: u16,
    ) {
        loop {
            std::thread::sleep(Duration::from_secs(3));
            if stopping.load(Ordering::SeqCst) {
                return;
            }
            {
                let st = self.inner.state.lock().unwrap();
                if st.generation != generation {
                    return;
                }
            }
            let exited = {
                let mut guard = child.lock().unwrap();
                matches!(guard.try_wait(), Ok(Some(_)))
            };
            if exited {
                if stopping.load(Ordering::SeqCst) {
                    return;
                }
                let mut st = self.inner.state.lock().unwrap();
                if st.generation == generation {
                    st.state = "failed".into();
                    if st.last_error.is_empty() {
                        st.last_error =
                            "The Aether Tor helper stopped before Tor was ready. See tor/aether-tor.log in the state folder; try bridges (auto/always) or the other mode."
                                .into();
                    }
                }
                drop(st);
                let mut running = self.inner.running.lock().unwrap();
                if running.as_ref().map(|r| r.pid) == Some(child.lock().unwrap().id()) {
                    *running = None;
                }
                crate::agent_lifecycle::remove_pid_record_file(
                    &self.pid_path(),
                    Some(child.lock().unwrap().id()),
                );
                return;
            }
            // Trace through the Tor SOCKS: exit IP + readiness
            // proof. Slow by design (Tor); background only.
            let need_exit = {
                let st = self.inner.state.lock().unwrap();
                st.generation == generation && st.exit_ip.is_empty()
            };
            if need_exit {
                if let Some((ip, location)) = psiphon_rs::sidecar::learn_exit_via_socks(port) {
                    let mut st = self.inner.state.lock().unwrap();
                    if st.generation == generation && !stopping.load(Ordering::SeqCst) {
                        st.exit_ip = ip;
                        st.location = location;
                        st.state = "ready".into();
                        if st.bootstrap.is_empty() {
                            st.bootstrap = "Tor is ready".into();
                        }
                    }
                }
            }
        }
    }

    fn disconnect_inner(&self) {
        let running = self.inner.running.lock().unwrap().take();
        if let Some(running) = running {
            running.stopping.store(true, Ordering::SeqCst);
            let pid = running.pid;
            crate::agent_lifecycle::kill_process_tree(pid, Duration::from_secs(2));
            {
                let mut child = running.child.lock().unwrap();
                let _ = child.kill();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => break,
                        _ if std::time::Instant::now() >= deadline => break,
                        _ => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            }
            crate::agent_lifecycle::remove_pid_record_file(&self.pid_path(), Some(pid));
            // Dropping `running` closes the Job Object handle:
            // kernel kills any lyrebird descendant taskkill missed.
        }
        let mut st = self.inner.state.lock().unwrap();
        st.generation += 1;
        st.state = "stopped".into();
        st.port = 0;
        st.warp_port = 0;
        st.exit_ip = String::new();
        st.location = String::new();
        st.bootstrap = String::new();
        st.since = 0;
    }

    pub fn disconnect(&self, settings: &Value) -> Value {
        self.disconnect_inner();
        self.status(settings)
    }

    /// Bounded termination for quit paths (tray Exit, window
    /// close, /admin/shutdown, backend signals). Idempotent.
    pub fn shutdown_blocking(&self, timeout: Duration) -> bool {
        let pid = self.inner.running.lock().unwrap().as_ref().map(|r| r.pid);
        let Some(pid) = pid else {
            return true;
        };
        self.disconnect_inner();
        crate::agent_lifecycle::wait_process_dead(pid, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(mode: &str, bridges: &str) -> TorConfig {
        TorConfig {
            enabled: true,
            mode: mode.into(),
            bridges: bridges.into(),
            bridge_lines: vec!["obfs4 1.2.3.4:443 ABCDEF cert=xyz iat-mode=0".into()],
            auto_start: false,
        }
    }

    #[test]
    fn tor_defaults_are_opt_in_off() {
        let c = tor_config(&json!({}));
        assert!(!c.enabled);
        assert!(!c.auto_start);
        assert_eq!(c.mode, "tor-only");
        assert_eq!(c.bridges, "auto");
        assert!(c.bridge_lines.is_empty());
    }

    #[test]
    fn tor_only_exact_argv() {
        let args = tor_only_args(
            Path::new("/app/aether/linux-x86_64/aether"),
            47311,
            Path::new("/state/tor/state"),
            Path::new("/app/aether/linux-x86_64/pt/lyrebird"),
            &cfg("tor-only", "auto"),
        );
        assert_eq!(
            args,
            vec![
                "/app/aether/linux-x86_64/aether",
                "--tor-only",
                "--bind",
                "127.0.0.1:47311",
                "--tor-dir",
                "/state/tor/state",
                "--tor-pt",
                "/app/aether/linux-x86_64/pt/lyrebird",
            ]
        );
        // Bridge variants append exactly one shape.
        let always = tor_only_args(
            Path::new("aether"),
            1,
            Path::new("d"),
            Path::new("pt"),
            &cfg("tor-only", "always"),
        );
        assert_eq!(always.last().unwrap(), "--tor-bridges");
        let off = tor_only_args(
            Path::new("aether"),
            1,
            Path::new("d"),
            Path::new("pt"),
            &cfg("tor-only", "off"),
        );
        assert_eq!(off.last().unwrap(), "--no-tor-bridges");
        let custom = tor_only_args(
            Path::new("aether"),
            1,
            Path::new("d"),
            Path::new("pt"),
            &cfg("tor-only", "custom"),
        );
        assert_eq!(
            &custom[custom.len() - 2..],
            [
                "--tor-bridge",
                "obfs4 1.2.3.4:443 ABCDEF cert=xyz iat-mode=0"
            ]
        );
        assert!(!args.iter().any(|a| a == "--tor-reverse"));
    }

    #[test]
    fn warp_tor_exact_argv_bob_flags_verbatim() {
        let args = warp_tor_args(
            Path::new("/app/aether.exe"),
            47322,
            47372,
            Path::new("/state/tor/aether-warp.toml"),
            Path::new("/state/tor/aether-warp-masque.toml"),
            Path::new("/state/tor/state"),
            Path::new("/app/pt/lyrebird.exe"),
            &cfg("warp-tor", "auto"),
        );
        // Bob's WARP set verbatim first (grok SNI, no padding)…
        let bob: Vec<String> = crate::warp_aether::AETHER_BOB_ARGS
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(&args[1..1 + bob.len()], bob.as_slice());
        assert!(args
            .windows(2)
            .any(|w| w == ["--masque-sni", "www.grok.com"]));
        assert!(!args.iter().any(|a| a.contains("tls-server-padding")));
        assert!(!args.iter().any(|a| a == "--tor-reverse"));
        // …then --tor/--tor-bind, then supervisor appends.
        assert_eq!(
            &args[1 + bob.len()..],
            [
                "--tor",
                "--tor-bind",
                "127.0.0.1:47322",
                "--bind",
                "127.0.0.1:47372",
                "--config",
                "/state/tor/aether-warp.toml",
                "--masque-config",
                "/state/tor/aether-warp-masque.toml",
                "--dns",
                "8.8.8.8,9.9.9.9",
                "--tls-verify",
                "--log-level",
                "info",
                "--tor-dir",
                "/state/tor/state",
                "--tor-pt",
                "/app/pt/lyrebird.exe",
            ]
        );
    }

    #[test]
    fn tor_settings_patch_validation() {
        let base = TorConfig::default();
        let next = apply_tor_patch(
            &base,
            &json!({"enabled": true, "mode": "warp-tor", "bridges": "custom",
                    "bridgeLines": "obfs4 1.2.3.4:443 ABC cert=x\n\nobfs4 5.6.7.8:80 DEF cert=y"}),
        )
        .unwrap();
        assert!(next.enabled);
        assert_eq!(next.mode, "warp-tor");
        assert_eq!(next.bridge_lines.len(), 2);
        assert!(apply_tor_patch(&base, &json!({"mode": "tor-reverse"})).is_err());
        assert!(apply_tor_patch(&base, &json!({"bridges": "sometimes"})).is_err());
        assert!(apply_tor_patch(
            &base,
            &json!({"enabled": true, "bridges": "custom", "bridgeLines": []})
        )
        .is_err());
        assert!(apply_tor_patch(&base, &json!({"bridgeLines": ["--tor-reverse"]})).is_err());
    }

    #[test]
    fn tor_log_parsing() {
        assert_eq!(
            parse_tor_log_line("[*] tor bootstrap 45% (loading)"),
            Some(TorLog::Bootstrap("[*] tor bootstrap 45% (loading)".into()))
        );
        assert_eq!(parse_tor_log_line("tor is ready"), Some(TorLog::Ready));
        assert_eq!(
            parse_tor_log_line("[+] tor is ready; the tunnel goes out through it"),
            Some(TorLog::Ready)
        );
        assert!(matches!(
            parse_tor_log_line("[*] tor reaching the network: 8%: handshaking with Tor relays"),
            Some(TorLog::Bootstrap(_))
        ));
        assert_eq!(
            parse_tor_log_line("arti bootstrap complete"),
            Some(TorLog::Ready)
        );
        assert!(matches!(
            parse_tor_log_line("[-] tor: bootstrap failed: no bridges"),
            Some(TorLog::Error(_))
        ));
        assert_eq!(parse_tor_log_line("warp tunnel up"), None);
    }

    #[test]
    fn tor_status_shape_disabled_default() {
        let dir = std::env::temp_dir().join(format!("polygate-tor-test-{}", std::process::id()));
        let manager = TorManager::with_bundled_roots(dir, vec![]);
        let status = manager.status(&json!({"routeId": "direct", "routes": []}));
        assert_eq!(status["config"]["enabled"], false);
        assert_eq!(status["config"]["mode"], "tor-only");
        assert_eq!(status["running"], false);
        assert_eq!(status["ready"], false);
        assert_eq!(status["route"]["exists"], false);
        // Connect while disabled is an explicit refusal, no spawn.
        let err = manager.connect(&json!({})).unwrap_err();
        assert_eq!(err.code, "tor_disabled");
    }
}
