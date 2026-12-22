//! Polygate's Psiphon layer in Rust — supervision of the official
//! sidecar, not a tunnel reimplementation.
//!
//! Bob's decision 2026-12-19 (ADR-018, superseding the Psiphon part of
//! ADR-016): bundle the official `psiphon-tunnel-core` sidecar with the
//! Rust build, exactly as the original Electron build does
//! (`resources/psiphon/`). The tunnel transport itself
//! (SSH/OSSH/meek/QUIC/inproxy/Conjure/TLS-OSSH, tactics, handshake
//! discovery — see `rust/research/psiphon.md`) is not implemented in
//! Rust and no Rust implementation of it was found; [`Supervisor`]
//! spawns the bundled official client once per chosen region, emits its
//! config, parses its stdout notices, and only reports a region
//! `ready` when the client itself reports `Tunnels count > 0`.
//!
//! Also here: the shapes and offline logic of
//! `original/backend/psiphon.ts` (settings, status, region picking,
//! used-up-exit bookkeeping, client-config generation, bundled-client
//! discovery, notice parsing), `server-list.dat` parsing/encoding, and
//! a SOCKS5 front-end over a caller-supplied [`Dialer`].
//! [`UnsupportedBackend`] remains for callers/tests that must fail
//! closed without a sidecar.

pub mod sidecar;
pub use sidecar::{Supervisor, SupervisorConfig};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

pub const ROUTE_ID: &str = "psiphon";
/// First local SOCKS port; regions count up from here, node update uses +90.
pub const BASE_PORT: u16 = 47100;
pub const UPDATE_NODES_PORT_OFFSET: u16 = 90;
pub const UPDATE_NODES_TIMEOUT_SECS: u64 = 90;
pub const UPDATE_NODES_CONNECTED_WAIT_SECS: u64 = 15;
/// Regions Psiphon has offered; the real list comes from the client.
pub const KNOWN_REGIONS: [&str; 18] = [
    "BE", "CA", "CH", "DE", "DK", "ES", "FR", "GB", "IE", "IN", "IT", "JP", "NL", "NO", "PL", "SE",
    "SG", "US",
];

pub fn is_region_code(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase())
}

// ---------------------------------------------------------------- errors

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsiphonError {
    /// 400, no code in the original (`GatewayError(msg, 400)`).
    Invalid(String),
    /// 409 `psiphon_busy`.
    Busy(String),
    /// 409 `psiphon_stopped`.
    Stopped,
    /// 409 `psiphon_not_running`.
    NotRunning(String),
    /// 503 `psiphon_not_installed`.
    NotInstalled(String),
    /// 502 `psiphon_error`.
    Failed(String),
    /// New in the port: the tunnel transport is not implemented in Rust.
    /// 501 `psiphon_unsupported`. Never a fake success.
    Unsupported(String),
    Io(String),
    Json(String),
}

impl PsiphonError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Invalid(_) => 400,
            Self::Busy(_) | Self::Stopped | Self::NotRunning(_) => 409,
            Self::NotInstalled(_) => 503,
            Self::Failed(_) | Self::Io(_) | Self::Json(_) => 502,
            Self::Unsupported(_) => 501,
        }
    }
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "",
            Self::Busy(_) => "psiphon_busy",
            Self::Stopped => "psiphon_stopped",
            Self::NotRunning(_) => "psiphon_not_running",
            Self::NotInstalled(_) => "psiphon_not_installed",
            Self::Failed(_) | Self::Io(_) | Self::Json(_) => "psiphon_error",
            Self::Unsupported(_) => "psiphon_unsupported",
        }
    }
    pub fn unsupported_transport(what: &str) -> Self {
        Self::Unsupported(format!(
            "Psiphon {what} needs the Psiphon tunnel transport, which is not \
             implemented in Rust (no Rust Psiphon client exists; see \
             rust/research/psiphon.md). Keep the bundled psiphon-tunnel-core \
             sidecar, or fund a transport port."
        ))
    }
}

impl fmt::Display for PsiphonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m)
            | Self::Busy(m)
            | Self::NotRunning(m)
            | Self::NotInstalled(m)
            | Self::Failed(m)
            | Self::Unsupported(m)
            | Self::Io(m)
            | Self::Json(m) => write!(f, "{m}"),
            Self::Stopped => write!(f, "Psiphon was stopped"),
        }
    }
}
impl std::error::Error for PsiphonError {}
impl From<io::Error> for PsiphonError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
impl From<serde_json::Error> for PsiphonError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e.to_string())
    }
}
pub type Result<T> = std::result::Result<T, PsiphonError>;

// ---------------------------------------------------------------- settings

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Spread,
    Single,
}

/// Which supervisor runs the Psiphon tunnel-core (Bob decision
/// 2026-12-22, prototype + A/B): the official bundled client stays
/// the default; `Aether` runs the same official core through the
/// bundled Aether helper (`--psiphon-only`). When the official
/// client has no build for the platform (Linux arm64) the Aether
/// backend is used as fallback and status says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    #[default]
    Official,
    Aether,
    /// Psiphon carried inside WARP (Bob flag set 2026-12-22):
    /// one Aether process, region DK, Psiphon SOCKS on a supervisor-
    /// allocated loopback port (Bob: 10819 was an example).
    #[serde(rename = "aether-warp")]
    AetherWarp,
}

impl Backend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Official => "official",
            Self::Aether => "aether",
            Self::AetherWarp => "aether-warp",
        }
    }
}

/// `PsiphonSettings` from `original/backend/types.ts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PsiphonSettings {
    pub enabled: bool,
    pub auto_start: bool,
    pub regions: Vec<String>,
    pub mode: Mode,
    pub pinned: String,
    pub skip: bool,
    pub renew: bool,
    #[serde(default)]
    pub backend: Backend,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<u64>,
    /// Exit IP -> used-up-until (epoch ms), OpenCode scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spent: Option<BTreeMap<String, u64>>,
}

impl Default for PsiphonSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_start: false,
            regions: Vec::new(),
            mode: Mode::Spread,
            pinned: String::new(),
            skip: true,
            renew: true,
            backend: Backend::Official,
            available: None,
            updated_at: None,
            spent: None,
        }
    }
}

impl PsiphonSettings {
    /// `psiphonConfig()`: merge over defaults is the caller's job (serde
    /// `default` does it); this applies its normalisation: regions
    /// upper-cased, de-duplicated, non-`[A-Z]{2}` dropped; a pinned value
    /// that is not a region code becomes empty. (Mode already fell back to
    /// `spread` for anything but `"single"` — see [`Mode::from_loose`].)
    pub fn normalized(mut self) -> Self {
        let mut seen = HashSet::new();
        self.regions = self
            .regions
            .iter()
            .map(|r| r.to_uppercase())
            .filter(|r| is_region_code(r) && seen.insert(r.clone()))
            .collect();
        if !is_region_code(&self.pinned) {
            self.pinned = String::new();
        }
        self
    }
}

impl Mode {
    /// Original: `c.mode === 'single' ? 'single' : 'spread'`.
    pub fn from_loose(s: &str) -> Self {
        if s == "single" {
            Self::Single
        } else {
            Self::Spread
        }
    }
}

/// Patch accepted by `POST /admin/psiphon/settings` (admin.ts allow-list).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsPatch {
    pub enabled: Option<bool>,
    pub auto_start: Option<bool>,
    pub regions: Option<Vec<Value>>,
    pub mode: Option<Value>,
    pub pinned: Option<Value>,
    pub skip: Option<bool>,
    pub renew: Option<bool>,
    pub backend: Option<Value>,
}

/// Validation half of `setPsiphonSettings` (side effects live in
/// [`Manager::set_settings`]). Error strings match the original.
pub fn apply_settings_patch(
    current: &PsiphonSettings,
    patch: &SettingsPatch,
) -> Result<PsiphonSettings> {
    let mut next = current.clone();
    if let Some(v) = patch.enabled {
        next.enabled = v;
    }
    if let Some(v) = patch.auto_start {
        next.auto_start = v;
    }
    if let Some(v) = patch.skip {
        next.skip = v;
    }
    if let Some(v) = patch.renew {
        next.renew = v;
    }
    if let Some(backend) = &patch.backend {
        match backend.as_str() {
            Some("official") => next.backend = Backend::Official,
            Some("aether") => next.backend = Backend::Aether,
            Some("aether-warp") => {
                next.backend = Backend::AetherWarp;
                // Bob's exact through-WARP set is one DK process;
                // keep panel/status coherent.
                next.regions = vec!["DK".to_string()];
                next.mode = Mode::Single;
                next.pinned = "DK".to_string();
            }
            _ => {
                return Err(PsiphonError::Invalid(
                    "Backend must be official, aether or aether-warp".into(),
                ))
            }
        }
    }
    if let Some(mode) = &patch.mode {
        match mode.as_str() {
            Some("spread") => next.mode = Mode::Spread,
            Some("single") => next.mode = Mode::Single,
            _ => {
                return Err(PsiphonError::Invalid(
                    "Mode must be spread or single".into(),
                ))
            }
        }
    }
    if let Some(regions) = &patch.regions {
        let mut seen = HashSet::new();
        let mut list = Vec::new();
        for r in regions {
            let code = value_to_js_string(r).to_uppercase();
            if seen.insert(code.clone()) {
                list.push(code);
            }
        }
        if let Some(bad) = list.iter().find(|r| !is_region_code(r)) {
            return Err(PsiphonError::Invalid(format!(
                "\"{bad}\" is not a region code"
            )));
        }
        next.regions = list;
    }
    if let Some(pinned) = &patch.pinned {
        let p = value_to_js_string(pinned).to_uppercase();
        if !p.is_empty() && !is_region_code(&p) {
            return Err(PsiphonError::Invalid(format!(
                "\"{p}\" is not a region code"
            )));
        }
        next.pinned = p;
    }
    if next.mode == Mode::Single && !next.regions.contains(&next.pinned) {
        next.pinned = next.regions.first().cloned().unwrap_or_default();
    }
    Ok(next)
}

fn value_to_js_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------- discovery

/// `coreName()`: only Windows (i686 build) and Linux x86-64 have an
/// official client; everything else (incl. Linux arm64) gets `""`.
pub fn core_name(platform: &str, arch: &str) -> &'static str {
    match platform {
        "win32" => "psiphon-tunnel-core-windows-i686.exe",
        "linux" if arch == "x64" => "psiphon-tunnel-core-linux-amd64",
        _ => "",
    }
}

pub fn host_platform_arch() -> (&'static str, &'static str) {
    let platform = if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "other"
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "other"
    };
    (platform, arch)
}

/// `folders()`: `POLYGATE_PSIPHON_DIR`, `<appDir>/psiphon`,
/// `<appDir>/resources/psiphon`, `<exeDir>/psiphon`.
pub fn search_folders(
    env_dir: Option<&str>,
    app_dir: &Path,
    exe_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(d) = env_dir.filter(|d| !d.is_empty()) {
        out.push(PathBuf::from(d));
    }
    out.push(app_dir.join("psiphon"));
    out.push(app_dir.join("resources").join("psiphon"));
    if let Some(d) = exe_dir {
        out.push(d.join("psiphon"));
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundClient {
    pub core: PathBuf,
    pub folder: PathBuf,
}

fn runnable(file: &Path, is_windows: bool) -> bool {
    if !file.is_file() {
        return false;
    }
    if is_windows {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(file)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// `findPsiphon()`: binary (runnable) + `psiphon.json` + `server-list.dat`
/// must sit in the same folder.
pub fn find_psiphon(platform: &str, arch: &str, folders: &[PathBuf]) -> Option<FoundClient> {
    let name = core_name(platform, arch);
    if name.is_empty() {
        return None;
    }
    for folder in folders {
        let core = folder.join(name);
        if runnable(&core, platform == "win32")
            && folder.join("psiphon.json").exists()
            && folder.join("server-list.dat").exists()
        {
            return Some(FoundClient {
                core,
                folder: folder.clone(),
            });
        }
    }
    None
}

/// `psiphonMissing()`.
pub fn psiphon_missing(platform: &str, arch: &str, folders: &[PathBuf]) -> String {
    let name = core_name(platform, arch);
    if name.is_empty() {
        return format!(
            "Psiphon has no official client for this platform ({platform} {arch}). \
             It runs on Windows and on Linux x86-64."
        );
    }
    for folder in folders {
        let candidate = folder.join(name);
        if candidate.is_file() && !runnable(&candidate, platform == "win32") {
            return format!(
                "The Psiphon client at {} cannot be run (it has no execute \
                 permission). Fix it with: chmod +x {}",
                candidate.display(),
                candidate.display()
            );
        }
    }
    "The Psiphon client is not in this build. It belongs in the app's psiphon folder.".into()
}

// ---------------------------------------------------------------- client config

/// Keys of the bundled `psiphon.json` (values are Psiphon-issued IDs and a
/// public key; this crate never invents them).
pub const BASE_CONFIG_KEYS: [&str; 5] = [
    "ClientPlatform",
    "ClientVersion",
    "PropagationChannelId",
    "SponsorId",
    "ServerEntrySignaturePublicKey",
];

/// The per-region config `launch()` writes to `<dir>/polygate.config`:
/// bundled base plus exactly Polygate's overrides. `region: None` is the
/// update-nodes client (no `EgressRegion`). No HTTP proxy, no remote
/// server-list fetcher, no upgrade/feedback uploads.
pub fn client_config(
    base: &Value,
    data_root: &Path,
    socks_port: u16,
    region: Option<&str>,
) -> Result<Value> {
    let mut config = match base {
        Value::Object(map) => map.clone(),
        _ => {
            return Err(PsiphonError::Json(
                "psiphon.json is not a JSON object".into(),
            ))
        }
    };
    let mut set = |k: &str, v: Value| {
        config.insert(k.to_string(), v);
    };
    set(
        "DataRootDirectory",
        Value::String(data_root.to_string_lossy().into_owned()),
    );
    set("LocalSocksProxyPort", Value::from(socks_port));
    set("DisableLocalHTTPProxy", Value::Bool(true));
    set("DisableRemoteServerListFetcher", Value::Bool(true));
    set("EnableUpgradeDownload", Value::Bool(false));
    set("EnableFeedbackUpload", Value::Bool(false));
    set("EstablishTunnelTimeoutSeconds", Value::from(0));
    if let Some(region) = region {
        set("EgressRegion", Value::String(region.to_string()));
    }
    Ok(Value::Object(config))
}

/// Spawn argv of the sidecar, as `launch()` builds it; [`Supervisor`]
/// executes exactly this.
pub fn spawn_args(core: &Path, config_file: &Path, server_list: &Path) -> Vec<String> {
    vec![
        core.to_string_lossy().into_owned(),
        "-config".into(),
        config_file.to_string_lossy().into_owned(),
        "-serverList".into(),
        server_list.to_string_lossy().into_owned(),
    ]
}

/// Per-region data dir / node-list dir / tunnel-core store path, as in
/// `regionDir`/`nodesDir`/`storeOf`.
pub fn region_dir(state_dir: &Path, region: &str) -> PathBuf {
    state_dir.join("psiphon").join(region.to_lowercase())
}
pub fn nodes_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("psiphon").join("nodes")
}
pub fn store_of(dir: &Path) -> PathBuf {
    dir.join("ca.psiphon.PsiphonTunnel.tunnel-core")
}


// ---------------------------------------------------------------- aether backend
//
// Alternate supervisor (Bob 2026-12-22 prototype): the bundled Aether
// helper runs the same official psiphon-tunnel-core (its pt/ build)
// via `--psiphon-only`, one process per region. Official stays the
// default; Aether is the selector alternate and the automatic
// fallback where no official build exists (Linux arm64).

/// Pinned SHA-256 of the pt/psiphon-tunnel-core shipped in the
/// patterniha/Aether v2.5.4 release archives (archive hashes
/// verified against resources/aether/README.md pins 2026-12-22).
pub fn aether_pt_core_pin(platform: &str, arch: &str) -> Option<&'static str> {
    match (platform, arch) {
        ("win32", "x64") => Some("b59a0adf45ff697178ead62b82986d8d958dd75dff9df0680686dc05116e47a1"),
        ("linux", "x64") => Some("7973b51833d142f1a2fb53b0c6ca9fa6dfa18b745580c7deac6d21203cac7b1b"),
        ("linux", "arm64") => Some("c23e2f286d6e1872db6afe82ce342be561530495af8339d9c388d37416cabbbd"),
        _ => None,
    }
}

/// Pinned SHA-256 of the bundled Aether v2.5.4 helper itself
/// (same pins warp_aether.rs verifies for WARP).
pub fn aether_binary_pin(platform: &str, arch: &str) -> Option<&'static str> {
    match (platform, arch) {
        ("win32", "x64") => Some("53b05e7e1e0ea115cede0da114a12556179b37747feaab6ed2c26fda60772692"),
        ("linux", "x64") => Some("058932ef581521a6b0db6c27afa8d1a57619eecfde760e02000638adc8b3b6e3"),
        ("linux", "arm64") => Some("b5437c16de1d4484b01d387beec450ac3d44eff7088acbf60b7dc22a7da78bb6"),
        _ => None,
    }
}

pub fn aether_platform_dir(platform: &str, arch: &str) -> Option<&'static str> {
    match (platform, arch) {
        ("win32", "x64") => Some("windows-x86_64"),
        ("linux", "x64") => Some("linux-x86_64"),
        ("linux", "arm64") => Some("linux-arm64"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundAether {
    pub aether: PathBuf,
    pub pt_core: PathBuf,
}

/// Find `aether/<platform>/aether[.exe]` + `pt/psiphon-tunnel-core[.exe]`
/// beside the psiphon folders (each folder's parent is an app root).
pub fn find_aether_psiphon(
    platform: &str,
    arch: &str,
    psiphon_folders: &[PathBuf],
) -> Option<FoundAether> {
    let dir = aether_platform_dir(platform, arch)?;
    let exe = if platform == "win32" { ".exe" } else { "" };
    for folder in psiphon_folders {
        let Some(root) = folder.parent() else { continue };
        let base = root.join("aether").join(dir);
        let aether = base.join(format!("aether{exe}"));
        let pt_core = base.join("pt").join(format!("psiphon-tunnel-core{exe}"));
        if runnable(&aether, platform == "win32") && runnable(&pt_core, platform == "win32") {
            return Some(FoundAether { aether, pt_core });
        }
    }
    None
}

/// Overlay laid over Aether's built-in Psiphon config via
/// `--psiphon-config`: restores Polygate's issued sponsor/channel,
/// ClientVersion 189, signature key, and disables the remote
/// server-list fetcher/upgrade/feedback exactly like the official
/// path. Aether still forces its non-inproxy protocol limit and
/// inproxy probability 0 after the overlay in auto shape; that
/// residual difference is documented, not hidden.
pub fn aether_overlay_config(base: &Value, platform: &str) -> Result<Value> {
    let mut config = match base {
        Value::Object(map) => map.clone(),
        _ => return Err(PsiphonError::Json("psiphon.json is not a JSON object".into())),
    };
    let mut set = |k: &str, v: Value| {
        config.insert(k.to_string(), v);
    };
    set(
        "ClientPlatform",
        Value::String(if platform == "win32" { "Windows" } else { "Linux" }.into()),
    );
    set("DisableRemoteServerListFetcher", Value::Bool(true));
    set("RemoteServerListURLs", Value::Array(Vec::new()));
    set("EnableUpgradeDownload", Value::Bool(false));
    set("EnableFeedbackUpload", Value::Bool(false));
    set("EstablishTunnelTimeoutSeconds", Value::from(0));
    Ok(Value::Object(config))
}

/// Spawn argv for one region through Aether `--psiphon-only`.
#[allow(clippy::too_many_arguments)]
pub fn aether_spawn_args(
    aether: &Path,
    port: u16,
    region: &str,
    state_dir: &Path,
    overlay: &Path,
    pt_core: &Path,
    server_list: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        aether.to_string_lossy().into_owned(),
        "--psiphon-only".into(),
        "--bind".into(),
        format!("127.0.0.1:{port}"),
        "--psiphon-region".into(),
        region.to_string(),
        "--psiphon-dir".into(),
        state_dir.to_string_lossy().into_owned(),
        "--psiphon-config".into(),
        overlay.to_string_lossy().into_owned(),
        "--psiphon-bin".into(),
        pt_core.to_string_lossy().into_owned(),
    ];
    if let Some(list) = server_list {
        args.push("--psiphon-server-entries".into());
        args.push(list.to_string_lossy().into_owned());
    }
    args
}


/// Bob's exact Psiphon-through-WARP flag set (2026-12-22, verbatim;
/// SNI www.chess.com, no --tls-server-padding). `shipped-list` in
/// Bob's set is the bundled server-list.dat path, substituted here.
/// Supervisor-only args appended after (no duplicates of Bob's):
/// --bind (WARP SOCKS, loopback), --config/--masque-config (own
/// identity, separate from the WARP route slots), --dns,
/// --tls-verify, --log-level, --psiphon-config (overlay),
/// --psiphon-bin (pt core), --psiphon-dir (state).
pub const AETHER_WARP_PSIPHON_BOB_ARGS: &[&str] = &[
    "--protocol", "masque",
    "--scan", "balanced",
    "--ip", "v4",
    "--masque-sni", "www.chess.com",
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
    "--psiphon",
    "--psiphon-bind", "127.0.0.1:{psiphon_port}",
    "--psiphon-mode", "auto",
    "--psiphon-region", "DK",
    "--psiphon-server-entries", "shipped-list",
];

pub const AETHER_WARP_PSIPHON_REGION: &str = "DK";

#[allow(clippy::too_many_arguments)]
pub fn aether_warp_psiphon_spawn_args(
    aether: &Path,
    psiphon_port: u16,
    warp_bind_port: u16,
    identity_config: &Path,
    masque_config: &Path,
    overlay: &Path,
    pt_core: &Path,
    psiphon_dir: &Path,
    server_list: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![aether.to_string_lossy().into_owned()];
    for arg in AETHER_WARP_PSIPHON_BOB_ARGS {
        if *arg == "127.0.0.1:{psiphon_port}" {
            args.push(format!("127.0.0.1:{psiphon_port}"));
        } else if *arg == "shipped-list" {
            if let Some(list) = server_list {
                args.push(list.to_string_lossy().into_owned());
            } else {
                // No shipped list found: drop the flag pair rather
                // than pass a bogus path.
                args.pop();
            }
        } else {
            args.push(arg.to_string());
        }
    }
    args.extend([
        "--bind".into(),
        format!("127.0.0.1:{warp_bind_port}"),
        "--config".into(),
        identity_config.to_string_lossy().into_owned(),
        "--masque-config".into(),
        masque_config.to_string_lossy().into_owned(),
        "--dns".into(),
        "8.8.8.8,9.9.9.9".into(),
        "--tls-verify".into(),
        "--log-level".into(),
        "info".into(),
        "--psiphon-config".into(),
        overlay.to_string_lossy().into_owned(),
        "--psiphon-bin".into(),
        pt_core.to_string_lossy().into_owned(),
        "--psiphon-dir".into(),
        psiphon_dir.to_string_lossy().into_owned(),
    ]);
    args
}

/// Parse Aether's human log lines into the same notices the official
/// client's JSON emits, so status/regions/exit learning share one
/// path. Exit IP itself comes from the trace learner, as official.
pub fn parse_aether_log_line(line: &str) -> Option<Notice> {
    let line = line.trim();
    if let Some(rest) = line.split("psiphon can leave from:").nth(1) {
        let regions: Vec<String> = rest
            .split_whitespace()
            .map(|r| r.trim_matches(|c: char| !c.is_ascii_alphabetic()).to_ascii_uppercase())
            .filter(|r| is_region_code(r))
            .collect();
        if !regions.is_empty() {
            return Some(Notice::AvailableEgressRegions(regions));
        }
    }
    if line.contains("psiphon is ready") {
        return Some(Notice::Tunnels(1));
    }
    if line.contains("psiphon lost its tunnel") {
        return Some(Notice::Tunnels(0));
    }
    if let Some(rest) = line.split("psiphon:").nth(1) {
        if line.contains("[-]") {
            return Some(Notice::Error(rest.trim().to_string()));
        }
    }
    if line.contains("psiphon stopped before it was ready") {
        return Some(Notice::Error(line.to_string()));
    }
    None
}

// ---------------------------------------------------------------- notices

/// The three notice types `onNotice` acts on (plus Error/Alert text).
/// tunnel-core emits one JSON object per stdout/stderr line:
/// `{"noticeType": ..., "data": {...}}`.
#[derive(Debug, Clone, PartialEq)]
pub enum Notice {
    AvailableEgressRegions(Vec<String>),
    /// `Tunnels` with `data.count`.
    Tunnels(u64),
    /// `ListeningSocksProxyPort` with `data.port` (the original does
    /// not act on it; parsed so supervision can sanity-check the port).
    ListeningSocksProxyPort(u16),
    Error(String),
    Alert(String),
    Other(String),
}

pub fn parse_notice_line(line: &str) -> Option<Notice> {
    let value: Value = serde_json::from_str(line.trim()).ok()?;
    let notice_type = value.get("noticeType")?.as_str()?;
    let data = value.get("data").cloned().unwrap_or(Value::Null);
    Some(match notice_type {
        "AvailableEgressRegions" => Notice::AvailableEgressRegions(
            data.get("regions")
                .and_then(Value::as_array)
                .map(|rs| rs.iter().map(value_to_js_string).collect())
                .unwrap_or_default(),
        ),
        "Tunnels" => Notice::Tunnels(data.get("count").and_then(Value::as_u64).unwrap_or(0)),
        "ListeningSocksProxyPort" => Notice::ListeningSocksProxyPort(
            data.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
        ),
        "Error" => Notice::Error(
            data.get("message")
                .map(value_to_js_string)
                .unwrap_or_default()
                .chars()
                .take(300)
                .collect(),
        ),
        "Alert" => Notice::Alert(
            data.get("message")
                .map(value_to_js_string)
                .unwrap_or_default()
                .chars()
                .take(300)
                .collect(),
        ),
        other => Notice::Other(other.to_string()),
    })
}

/// `saveRegions`: a running client's report only *adds* regions (clients
/// on different servers know different lists); update-nodes replaces.
pub fn merge_available_regions(
    current: Option<&[String]>,
    reported: &[String],
    replace: bool,
) -> Option<Vec<String>> {
    let reported: Vec<String> = reported
        .iter()
        .map(|r| r.to_uppercase())
        .filter(|r| is_region_code(r))
        .collect();
    if reported.is_empty() {
        return None;
    }
    let mut set: BTreeSet<String> = if replace {
        BTreeSet::new()
    } else {
        current.unwrap_or(&[]).iter().cloned().collect()
    };
    set.extend(reported);
    let list: Vec<String> = set.into_iter().collect();
    if current == Some(list.as_slice()) {
        None
    } else {
        Some(list)
    }
}

// ---------------------------------------------------------------- server list

/// One `server-list.dat` entry: a hex-encoded line whose plaintext is
/// `<legacy prefix fields> <JSON object>`. Unknown JSON fields are kept
/// verbatim (forward compatibility, as upstream `ServerEntryFields`).
/// Fields include server credentials (`sshPassword`, `webServerSecret`,
/// obfuscation keys): `Debug` is redacted and [`ServerEntry::summary`]
/// never includes them. Do not log `fields`.
#[derive(Clone, PartialEq)]
pub struct ServerEntry {
    pub legacy_prefix: String,
    pub fields: Map<String, Value>,
}

const SENSITIVE_FIELDS: [&str; 8] = [
    "sshPassword",
    "webServerSecret",
    "sshObfuscatedKey",
    "meekObfuscatedKey",
    "tacticsRequestObfuscatedKey",
    "inproxySessionRootObfuscationSecret",
    "SshShadowsocksKey",
    "signature",
];

impl fmt::Debug for ServerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = self.fields.clone();
        for key in SENSITIVE_FIELDS {
            if shown.contains_key(key) {
                shown.insert(key.to_string(), Value::String("<redacted>".into()));
            }
        }
        f.debug_struct("ServerEntry")
            .field("legacy_prefix", &self.legacy_prefix)
            .field("fields", &Value::Object(shown))
            .finish()
    }
}

impl ServerEntry {
    pub fn region(&self) -> Option<&str> {
        self.fields.get("region").and_then(Value::as_str)
    }
    pub fn ip_address(&self) -> Option<&str> {
        self.fields.get("ipAddress").and_then(Value::as_str)
    }
    pub fn capabilities(&self) -> Vec<&str> {
        self.fields
            .get("capabilities")
            .and_then(Value::as_array)
            .map(|cs| cs.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default()
    }
    pub fn has_signature(&self) -> bool {
        self.fields
            .get("signature")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    }
    pub fn configuration_version(&self) -> Option<i64> {
        self.fields
            .get("configurationVersion")
            .and_then(Value::as_i64)
    }
    /// Safe-to-log summary: region + capabilities + signed-or-not only.
    pub fn summary(&self) -> String {
        format!(
            "{} [{}]{}",
            self.region().unwrap_or("??"),
            self.capabilities().join(","),
            if self.has_signature() { " signed" } else { "" }
        )
    }
    /// Signature verification is **not** implemented: upstream signs the
    /// Go-JSON marshalling of the entry minus unsigned fields with
    /// Ed25519, but the bundled entries' `signature` decodes to 72 bytes
    /// (not a raw 64-byte Ed25519 signature) and a naive canonicalisation
    /// did not verify offline (see research/psiphon.md). Claiming
    /// verification here would be worse than refusing.
    pub fn verify_signature(&self, _public_key_b64: &str) -> Result<()> {
        Err(PsiphonError::Unsupported(
            "server-entry signature verification is not implemented: the \
             exact signed payload/signature format was not verified offline"
                .into(),
        ))
    }
    /// Re-encode as one `server-list.dat` line (hex). Semantic round-trip:
    /// field order inside the JSON may differ from the source line.
    pub fn encode_line(&self) -> String {
        let json = Value::Object(self.fields.clone()).to_string();
        let plain = if self.legacy_prefix.is_empty() {
            json
        } else {
            format!("{} {}", self.legacy_prefix, json)
        };
        hex_encode(plain.as_bytes())
    }
}

pub fn parse_server_entry_line(line: &str) -> Result<ServerEntry> {
    let bytes = hex_decode(line.trim())
        .ok_or_else(|| PsiphonError::Json("server entry line is not hex".into()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| PsiphonError::Json("server entry is not UTF-8".into()))?;
    let json_start = text
        .find('{')
        .ok_or_else(|| PsiphonError::Json("server entry has no JSON object".into()))?;
    let fields: Map<String, Value> = serde_json::from_str(&text[json_start..])?;
    Ok(ServerEntry {
        legacy_prefix: text[..json_start].trim().to_string(),
        fields,
    })
}

/// Parse a whole `server-list.dat`. Blank lines are skipped; the first
/// malformed line is an error naming its 1-based line number.
pub fn parse_server_list(text: &str) -> Result<Vec<ServerEntry>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(
            parse_server_entry_line(line)
                .map_err(|e| PsiphonError::Json(format!("server-list line {}: {e}", i + 1)))?,
        );
    }
    Ok(out)
}

pub fn encode_server_list(entries: &[ServerEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&entry.encode_line());
        out.push('\n');
    }
    out
}

/// Aggregate counts (the only server-list facts safe to report).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerListSummary {
    pub entries: usize,
    pub signed: usize,
    pub regions: BTreeMap<String, usize>,
    pub capabilities: BTreeMap<String, usize>,
}

pub fn summarize_server_list(entries: &[ServerEntry]) -> ServerListSummary {
    let mut summary = ServerListSummary {
        entries: entries.len(),
        ..Default::default()
    };
    for entry in entries {
        if entry.has_signature() {
            summary.signed += 1;
        }
        if let Some(region) = entry.region() {
            *summary.regions.entry(region.to_string()).or_default() += 1;
        }
        for capability in entry.capabilities() {
            *summary
                .capabilities
                .entry(capability.to_string())
                .or_default() += 1;
        }
    }
    summary
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    s.as_bytes()
        .chunks(2)
        .map(|pair| Some((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

// ---------------------------------------------------------------- instances / status

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstanceState {
    Starting,
    Ready,
    Reconnecting,
    Failed,
    /// Status-only state for a chosen region with no instance.
    Stopped,
}

/// One region's client as `psiphon.ts` tracks it (minus the child process,
/// which belongs to the backend).
#[derive(Debug, Clone, PartialEq)]
pub struct Instance {
    pub region: String,
    pub port: u16,
    pub state: InstanceState,
    pub exit_ip: String,
    pub location: String,
    pub ready_at: u64,
    pub failures: u32,
    pub restarts: u32,
    pub error: String,
    /// Epoch-ms of automatic new-address attempts (max 3/hour/region).
    pub renewed_at: Vec<u64>,
    pub started_at: u64,
    /// Last Error/Alert notice message (300 chars), for `onExit`.
    pub output: String,
}

impl Instance {
    pub fn new(region: &str, port: u16) -> Self {
        Self {
            region: region.to_string(),
            port,
            state: InstanceState::Starting,
            exit_ip: String::new(),
            location: String::new(),
            ready_at: 0,
            failures: 0,
            restarts: 0,
            error: String::new(),
            renewed_at: Vec::new(),
            started_at: 0,
            output: String::new(),
        }
    }
}

/// Which provider's per-exit limit applies (`exit-group.ts` scopes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    OpenCode,
    Kilo,
    Other,
}

impl Scope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OpenCode => "opencode",
            Self::Kilo => "kilo",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusConfig {
    pub enabled: bool,
    pub auto_start: bool,
    pub regions: Vec<String>,
    pub mode: Mode,
    pub pinned: String,
    pub skip: bool,
    pub renew: bool,
    pub backend: Backend,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionStatus {
    pub region: String,
    pub state: InstanceState,
    pub port: u16,
    pub exit_ip: String,
    pub location: String,
    pub since: u64,
    pub used_up_until: u64,
    pub kilo_until: u64,
    /// `""`, `"opencode"` or `"kilo"` while a new address is being checked.
    pub checking: String,
    pub error: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteStatus {
    pub exists: bool,
    pub enabled: bool,
    pub in_use: bool,
}

/// Exact `psiphonStatus()` shape (admin `GET /admin/psiphon/status`,
/// `src/psiphon.tsx` `PsiphonInfo`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PsiphonStatus {
    pub installed: bool,
    /// Effective backend actually in use ("official"/"aether");
    /// differs from `config.backend` only on the arm64 fallback.
    pub backend: String,
    pub problem: String,
    pub platform: String,
    pub busy: String,
    pub last_error: String,
    pub running: bool,
    pub live: usize,
    pub config: StatusConfig,
    pub available: Vec<String>,
    pub updated_at: u64,
    pub regions: Vec<RegionStatus>,
    /// Count of unexpired used-up exit marks.
    pub spent: usize,
    pub route: RouteStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pick {
    pub region: String,
    pub port: u16,
}

/// Virtual per-region route (`psiphonVirtualRoute`), for exit checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VirtualRoute {
    pub id: String,
    pub name: String,
    pub kind: &'static str,
    pub url: String,
    pub enabled: bool,
    pub models: Vec<String>,
}

// ---------------------------------------------------------------- backend seam

/// The tunnel transport. A real implementation establishes one tunnel per
/// region and inserts `ready` instances into the manager; this crate ships
/// only [`UnsupportedBackend`].
pub trait TunnelBackend: Send + Sync {
    fn connect(&self, manager: &mut Manager) -> Result<()>;
    fn renew(&self, manager: &mut Manager, region: &str) -> Result<()>;
    fn update_nodes(&self, manager: &mut Manager) -> Result<()>;
}

/// Default backend: every tunnel operation fails explicitly. Connect
/// validation (enabled/installed/regions) still happens first, in
/// [`Manager::connect`], matching the original's error order.
#[derive(Debug, Default)]
pub struct UnsupportedBackend;

impl TunnelBackend for UnsupportedBackend {
    fn connect(&self, _manager: &mut Manager) -> Result<()> {
        Err(PsiphonError::unsupported_transport("connect"))
    }
    fn renew(&self, _manager: &mut Manager, _region: &str) -> Result<()> {
        Err(PsiphonError::unsupported_transport("new address"))
    }
    fn update_nodes(&self, _manager: &mut Manager) -> Result<()> {
        Err(PsiphonError::unsupported_transport("server update"))
    }
}

// ---------------------------------------------------------------- manager

/// State machine around the backend: settings, instances, picking,
/// used-up bookkeeping, status. Persistence (settings vault, routes) and
/// exit-IP learning/checking stay with the caller, as in the original
/// split between `psiphon.ts`, `state.ts`, `transport.ts` and `warp.ts`.
pub struct Manager {
    settings: PsiphonSettings,
    instances: HashMap<String, Instance>,
    /// region -> scope whose check the region's new address must pass.
    recheck: HashMap<String, Scope>,
    kilo_limits: HashMap<String, u64>,
    round_robin: usize,
    busy: String,
    last_error: String,
    installed: bool,
    problem: String,
    platform: String,
    route: RouteStatus,
    backend: Arc<dyn TunnelBackend>,
}

impl Manager {
    pub fn new(
        settings: PsiphonSettings,
        installed: bool,
        problem: String,
        platform: String,
        route: RouteStatus,
    ) -> Self {
        Self::with_backend(
            settings,
            installed,
            problem,
            platform,
            route,
            Arc::new(UnsupportedBackend),
        )
    }

    pub fn with_backend(
        settings: PsiphonSettings,
        installed: bool,
        problem: String,
        platform: String,
        route: RouteStatus,
        backend: Arc<dyn TunnelBackend>,
    ) -> Self {
        Self {
            settings: settings.normalized(),
            instances: HashMap::new(),
            recheck: HashMap::new(),
            kilo_limits: HashMap::new(),
            round_robin: 0,
            busy: String::new(),
            last_error: String::new(),
            installed,
            problem,
            platform,
            route,
            backend,
        }
    }

    pub fn settings(&self) -> &PsiphonSettings {
        &self.settings
    }
    pub fn set_route(&mut self, route: RouteStatus) {
        self.route = route;
    }

    /// Backend/test seam (the original's `__instances`): only a backend
    /// that really established a tunnel may insert a `ready` instance.
    pub fn insert_instance(&mut self, instance: Instance) {
        self.instances.insert(instance.region.clone(), instance);
    }
    pub fn remove_instance(&mut self, region: &str) -> Option<Instance> {
        self.recheck.remove(region);
        self.instances.remove(region)
    }
    pub fn instance(&self, region: &str) -> Option<&Instance> {
        self.instances.get(region)
    }
    pub fn instance_mut(&mut self, region: &str) -> Option<&mut Instance> {
        self.instances.get_mut(region)
    }
    pub fn instance_regions(&self) -> Vec<String> {
        let mut regions: Vec<String> = self.instances.keys().cloned().collect();
        regions.sort();
        regions
    }
    pub fn instances_empty(&self) -> bool {
        self.instances.is_empty()
    }
    /// Replace settings wholesale (vault sync by the caller). Running
    /// instances/recheck marks are kept; reconciliation is the
    /// supervisor's job.
    pub fn sync_settings(&mut self, settings: PsiphonSettings) {
        self.settings = settings.normalized();
    }
    pub fn set_installed(&mut self, installed: bool, problem: String) {
        self.installed = installed;
        self.problem = problem;
    }
    pub fn set_busy(&mut self, busy: &str) {
        self.busy = busy.to_string();
    }
    pub fn busy(&self) -> &str {
        &self.busy
    }
    pub fn set_last_error(&mut self, error: String) {
        self.last_error = error;
    }
    pub fn recheck_scope(&self, region: &str) -> Option<Scope> {
        self.recheck.get(region).copied()
    }
    /// `onNotice` for one region. Returns `true` when the region just
    /// became ready (first time or after a reconnect), which is when
    /// the original learns the exit address.
    pub fn apply_notice(&mut self, region: &str, notice: &Notice, now_ms: u64) -> bool {
        match notice {
            Notice::AvailableEgressRegions(regions) => {
                self.save_regions(regions, false);
                false
            }
            Notice::Tunnels(count) => {
                let Some(instance) = self.instances.get_mut(region) else {
                    return false;
                };
                if *count > 0 {
                    let first = instance.ready_at == 0;
                    instance.state = InstanceState::Ready;
                    instance.ready_at = now_ms;
                    instance.error = String::new();
                    instance.failures = 0;
                    instance.restarts = 0;
                    let _ = first;
                    true
                } else {
                    if instance.state == InstanceState::Ready {
                        instance.state = InstanceState::Reconnecting;
                    }
                    false
                }
            }
            Notice::Error(message) | Notice::Alert(message) => {
                if let Some(instance) = self.instances.get_mut(region) {
                    instance.output = message.chars().take(300).collect();
                }
                false
            }
            Notice::ListeningSocksProxyPort(_) | Notice::Other(_) => false,
        }
    }
    /// Record a learned exit address; returns whether it changed.
    pub fn set_exit(&mut self, region: &str, exit_ip: &str, location: &str) -> bool {
        let Some(instance) = self.instances.get_mut(region) else {
            return false;
        };
        let changed = instance.exit_ip != exit_ip;
        instance.exit_ip = exit_ip.to_string();
        instance.location = location.to_string();
        changed
    }

    fn guard<T>(&mut self, name: &str, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if !self.busy.is_empty() {
            return Err(PsiphonError::Busy(format!(
                "Psiphon is busy ({}). Try again in a moment.",
                self.busy
            )));
        }
        self.busy = name.to_string();
        self.last_error = String::new();
        let result = f(self);
        if let Err(e) = &result {
            self.last_error = e.to_string();
        }
        self.busy = String::new();
        result
    }

    /// `psiphonConnect` validation, then the backend. With the default
    /// backend this always ends in `Unsupported` and nothing runs.
    pub fn connect(&mut self, now_ms: u64) -> Result<PsiphonStatus> {
        let backend = Arc::clone(&self.backend);
        self.guard("connecting", |m| {
            if !m.settings.enabled {
                return Err(PsiphonError::Invalid(
                    "Psiphon is turned off. Turn it on first.".into(),
                ));
            }
            if !m.installed {
                return Err(PsiphonError::NotInstalled(m.problem.clone()));
            }
            if m.settings.regions.is_empty() {
                return Err(PsiphonError::Invalid("Choose at least one region.".into()));
            }
            backend.connect(m)?;
            m.route.exists = true;
            m.route.enabled = true;
            Ok(m.status(now_ms))
        })
    }

    /// `psiphonDisconnect`: stopping nothing is success; the managed route
    /// goes off (caller restores the previous route selection).
    pub fn disconnect(&mut self, now_ms: u64) -> Result<PsiphonStatus> {
        self.guard("disconnecting", |m| {
            m.instances.clear();
            m.recheck.clear();
            if m.route.exists {
                m.route.enabled = false;
                m.route.in_use = false;
            }
            Ok(m.status(now_ms))
        })
    }

    /// `renewRegion` validation, then the backend.
    pub fn renew(&mut self, region: &str, now_ms: u64) -> Result<PsiphonStatus> {
        if !self.settings.regions.iter().any(|r| r == region) {
            return Err(PsiphonError::Invalid(format!(
                "{region} is not one of the chosen regions"
            )));
        }
        if !self.busy.is_empty() {
            return Err(PsiphonError::Busy(format!(
                "Psiphon is busy ({}). Try again in a moment.",
                self.busy
            )));
        }
        if !self.instances.contains_key(region) {
            return Err(PsiphonError::NotRunning(format!(
                "Psiphon {region} is not running. Connect Psiphon first."
            )));
        }
        let backend = Arc::clone(&self.backend);
        backend.renew(self, region)?;
        Ok(self.status(now_ms))
    }

    /// `psiphonUpdateNodes`: needs a real handshake, so the default
    /// backend refuses. Plan constants: port `BASE_PORT + 90`, 90 s cap,
    /// 15 s settle after `Tunnels count > 0`, regions replaced via
    /// [`merge_available_regions`] with `replace = true`.
    pub fn update_nodes(&mut self, now_ms: u64) -> Result<PsiphonStatus> {
        let backend = Arc::clone(&self.backend);
        self.guard("updating nodes", |m| {
            if !m.installed {
                return Err(PsiphonError::NotInstalled(m.problem.clone()));
            }
            backend.update_nodes(m)?;
            m.settings.updated_at = Some(now_ms);
            Ok(m.status(now_ms))
        })
    }

    /// `setPsiphonSettings`: validate, then reconcile running instances
    /// with the new region list. Starting a newly added region needs the
    /// backend; with the default backend added regions simply stay
    /// `stopped` (the original swallows per-region start errors here too),
    /// and turning Psiphon off stops everything.
    pub fn set_settings(&mut self, patch: &SettingsPatch, now_ms: u64) -> Result<PsiphonStatus> {
        let next = apply_settings_patch(&self.settings, patch)?;
        let renew_turned_off = patch.renew == Some(false);
        self.settings = next;
        if renew_turned_off {
            self.recheck.clear();
        }
        if !self.settings.enabled {
            self.instances.clear();
            self.recheck.clear();
        } else if !self.instances.is_empty() {
            let chosen: HashSet<&str> = self.settings.regions.iter().map(String::as_str).collect();
            self.instances
                .retain(|region, _| chosen.contains(region.as_str()));
            self.recheck
                .retain(|region, _| chosen.contains(region.as_str()));
        }
        let running = !self.instances.is_empty() && self.settings.enabled;
        if running {
            self.route.exists = true;
            self.route.enabled = true;
        } else if self.route.exists {
            self.route.enabled = false;
            if patch.enabled == Some(false) || patch.regions.as_ref().is_some_and(|r| r.is_empty())
            {
                self.route.in_use = false;
            }
        }
        Ok(self.status(now_ms))
    }

    /// `saveRegions` applied to settings; returns whether it changed.
    pub fn save_regions(&mut self, reported: &[String], replace: bool) -> bool {
        match merge_available_regions(self.settings.available.as_deref(), reported, replace) {
            Some(list) => {
                self.settings.available = Some(list);
                true
            }
            None => false,
        }
    }

    // ---- used-up exits ----

    pub fn spent_until(&self, ip: &str, now_ms: u64) -> u64 {
        let until = self
            .settings
            .spent
            .as_ref()
            .and_then(|spent| spent.get(ip))
            .copied()
            .unwrap_or(0);
        if until > now_ms {
            until
        } else {
            0
        }
    }
    pub fn kilo_until(&self, ip: &str, now_ms: u64) -> u64 {
        let until = self.kilo_limits.get(ip).copied().unwrap_or(0);
        if until > now_ms {
            until
        } else {
            0
        }
    }
    /// `psiphonSpent`: remember the exit; returns whether an automatic
    /// new address may be attempted now (renew on, under 3/hour).
    pub fn mark_spent(&mut self, region: &str, until: u64, now_ms: u64) -> bool {
        let Some(ip) = self
            .instances
            .get(region)
            .map(|i| i.exit_ip.clone())
            .filter(|ip| !ip.is_empty())
        else {
            return false;
        };
        self.settings
            .spent
            .get_or_insert_with(BTreeMap::new)
            .insert(ip, until);
        self.settings.renew && self.note_renew_attempt(region, Scope::OpenCode, now_ms)
    }
    /// `psiphonKiloLimited` (in-memory only, as in the original).
    pub fn mark_kilo_limited(&mut self, region: &str, until: u64, now_ms: u64) -> bool {
        let Some(ip) = self
            .instances
            .get(region)
            .map(|i| i.exit_ip.clone())
            .filter(|ip| !ip.is_empty())
        else {
            return false;
        };
        self.kilo_limits.insert(ip, until);
        self.settings.renew && self.note_renew_attempt(region, Scope::Kilo, now_ms)
    }
    /// `tryRenew` bookkeeping: at most 3 automatic renewals/hour/region;
    /// while set, the region is skipped for `scope` pending its check.
    pub fn note_renew_attempt(&mut self, region: &str, scope: Scope, now_ms: u64) -> bool {
        let Some(instance) = self.instances.get_mut(region) else {
            return false;
        };
        instance
            .renewed_at
            .retain(|t| now_ms.saturating_sub(*t) < 3_600_000);
        if instance.renewed_at.len() >= 3 {
            return false;
        }
        instance.renewed_at.push(now_ms);
        self.recheck.insert(region.to_string(), scope);
        true
    }
    pub fn clear_recheck(&mut self, region: &str) {
        self.recheck.remove(region);
    }
    /// `psiphonClean`: a check through this exit was accepted.
    pub fn mark_clean(&mut self, region: &str) {
        if let Some(ip) = self.instances.get(region).map(|i| i.exit_ip.clone()) {
            if let Some(spent) = &mut self.settings.spent {
                spent.remove(&ip);
            }
        }
    }
    /// `psiphonFailed`: true when the caller should renew the region
    /// (3 consecutive failures while ready).
    pub fn note_failure(&mut self, region: &str) -> bool {
        let Some(instance) = self.instances.get_mut(region) else {
            return false;
        };
        instance.failures += 1;
        if instance.failures >= 3 && instance.state == InstanceState::Ready {
            instance.failures = 0;
            true
        } else {
            false
        }
    }
    pub fn note_ok(&mut self, region: &str) {
        if let Some(instance) = self.instances.get_mut(region) {
            instance.failures = 0;
        }
    }
    pub fn prune_spent(&mut self, now_ms: u64) {
        if let Some(spent) = &mut self.settings.spent {
            spent.retain(|_, until| *until > now_ms);
        }
        self.kilo_limits.retain(|_, until| *until > now_ms);
    }

    // ---- picking ----

    fn candidates(&self) -> Vec<&Instance> {
        let regions: Vec<&str> = match self.settings.mode {
            Mode::Single => vec![if self.settings.pinned.is_empty() {
                self.settings
                    .regions
                    .first()
                    .map(String::as_str)
                    .unwrap_or("")
            } else {
                self.settings.pinned.as_str()
            }],
            Mode::Spread => self.settings.regions.iter().map(String::as_str).collect(),
        };
        regions
            .into_iter()
            .filter_map(|r| self.instances.get(r))
            .collect()
    }

    fn blocked(&self, instance: &Instance, scope: Scope, now_ms: u64) -> bool {
        if !self.settings.skip || scope == Scope::Other {
            return false;
        }
        if self.recheck.get(&instance.region) == Some(&scope) {
            return true;
        }
        match scope {
            Scope::OpenCode => self.spent_until(&instance.exit_ip, now_ms) > 0,
            Scope::Kilo => self.kilo_until(&instance.exit_ip, now_ms) > 0,
            Scope::Other => false,
        }
    }

    fn usable(&self, instance: &Instance, scope: Scope, now_ms: u64) -> bool {
        instance.state == InstanceState::Ready && !self.blocked(instance, scope, now_ms)
    }

    /// `pickPsiphon`: round-robin in spread mode, pinned only in single.
    pub fn pick(&mut self, tried: &HashSet<String>, scope: Scope, now_ms: u64) -> Option<Pick> {
        if !self.settings.enabled {
            return None;
        }
        let live: Vec<Pick> = self
            .candidates()
            .into_iter()
            .filter(|i| !tried.contains(&i.region) && self.usable(i, scope, now_ms))
            .map(|i| Pick {
                region: i.region.clone(),
                port: i.port,
            })
            .collect();
        if live.is_empty() {
            return None;
        }
        let pick = match self.settings.mode {
            Mode::Single => live.into_iter().next().unwrap(),
            Mode::Spread => {
                let pick = live[self.round_robin % live.len()].clone();
                self.round_robin += 1;
                pick
            }
        };
        Some(pick)
    }

    pub fn live(&self) -> usize {
        self.instances
            .values()
            .filter(|i| i.state == InstanceState::Ready)
            .count()
    }

    /// `psiphonReady(scope)`.
    pub fn ready(&self, scope: Scope, now_ms: u64) -> usize {
        if !self.settings.enabled {
            return 0;
        }
        self.candidates()
            .into_iter()
            .filter(|i| self.usable(i, scope, now_ms))
            .count()
    }

    /// `psiphonUnavailable(scope)` — wording matches the original.
    pub fn unavailable(&self, scope: Scope, now_ms: u64) -> String {
        let c = &self.settings;
        if !c.enabled {
            return "Psiphon is turned off. Turn it on under Routing → Psiphon.".into();
        }
        if self.instances.is_empty() {
            return "Psiphon is not connected. Connect it under Routing → Psiphon.".into();
        }
        let all = self.candidates();
        let ready: Vec<&&Instance> = all
            .iter()
            .filter(|i| i.state == InstanceState::Ready)
            .collect();
        let limit = if scope == Scope::Kilo {
            "Kilo's free limit"
        } else {
            "its OpenCode Free allowance"
        };
        if c.mode == Mode::Single {
            let region = if c.pinned.is_empty() {
                c.regions.first().cloned().unwrap_or_default()
            } else {
                c.pinned.clone()
            };
            let why = match all.first() {
                Some(i) if i.state == InstanceState::Ready => {
                    format!("its exit has reached {limit}")
                }
                _ => "it is not connected".to_string(),
            };
            return format!(
                "Psiphon {region} can't take this request: {why}. \
                 Choose another region, or let Psiphon take turns."
            );
        }
        if ready.is_empty() {
            let mut states: Vec<String> = self
                .instances
                .values()
                .map(|i| format!("{}: {}", i.region, state_word(i.state)))
                .collect();
            states.sort();
            return format!(
                "No Psiphon region is connected yet ({}).",
                states.join(", ")
            );
        }
        let _ = now_ms;
        format!(
            "Every connected Psiphon exit has reached {limit}.{}",
            if c.renew {
                " Polygate is getting new addresses for them."
            } else {
                " Turn on \"Get a new address when one is used up\" to have Polygate try others."
            }
        )
    }

    pub fn virtual_route(&self, region: &str) -> Option<VirtualRoute> {
        self.instances.get(region).map(|i| VirtualRoute {
            id: format!("{ROUTE_ID}:{region}"),
            name: format!("Psiphon {region}"),
            kind: "proxy",
            url: format!("socks5://127.0.0.1:{}", i.port),
            enabled: true,
            models: Vec::new(),
        })
    }

    pub fn regions_ready(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .instances
            .values()
            .filter(|i| i.state == InstanceState::Ready)
            .map(|i| (i.region.clone(), i.exit_ip.clone()))
            .collect();
        out.sort();
        out
    }

    /// `psiphonStatus()`.
    pub fn status(&self, now_ms: u64) -> PsiphonStatus {
        let c = &self.settings;
        let mut available: BTreeSet<String> = match &c.available {
            Some(list) if !list.is_empty() => list.iter().cloned().collect(),
            _ => KNOWN_REGIONS.iter().map(|s| s.to_string()).collect(),
        };
        available.extend(c.regions.iter().cloned());
        PsiphonStatus {
            installed: self.installed,
            backend: c.backend.as_str().to_string(),
            problem: if self.installed {
                String::new()
            } else {
                self.problem.clone()
            },
            platform: self.platform.clone(),
            busy: self.busy.clone(),
            last_error: self.last_error.clone(),
            running: !self.instances.is_empty(),
            live: self.live(),
            config: StatusConfig {
                enabled: c.enabled,
                auto_start: c.auto_start,
                regions: c.regions.clone(),
                mode: c.mode,
                pinned: c.pinned.clone(),
                skip: c.skip,
                renew: c.renew,
                backend: c.backend,
            },
            available: available.into_iter().collect(),
            updated_at: c.updated_at.unwrap_or(0),
            regions: c
                .regions
                .iter()
                .map(|region| {
                    let instance = self.instances.get(region);
                    RegionStatus {
                        region: region.clone(),
                        state: instance.map(|i| i.state).unwrap_or(InstanceState::Stopped),
                        port: instance.map(|i| i.port).unwrap_or(0),
                        exit_ip: instance.map(|i| i.exit_ip.clone()).unwrap_or_default(),
                        location: instance.map(|i| i.location.clone()).unwrap_or_default(),
                        since: instance.map(|i| i.ready_at).unwrap_or(0),
                        used_up_until: instance
                            .map(|i| self.spent_until(&i.exit_ip, now_ms))
                            .unwrap_or(0),
                        kilo_until: instance
                            .map(|i| self.kilo_until(&i.exit_ip, now_ms))
                            .unwrap_or(0),
                        checking: self
                            .recheck
                            .get(region)
                            .map(|s| s.as_str().to_string())
                            .unwrap_or_default(),
                        error: instance
                            .filter(|i| i.state == InstanceState::Failed)
                            .map(|i| i.error.clone())
                            .unwrap_or_default(),
                    }
                })
                .collect(),
            spent: c
                .spent
                .as_ref()
                .map(|spent| spent.values().filter(|until| **until > now_ms).count())
                .unwrap_or(0),
            route: self.route,
        }
    }
}

fn state_word(state: InstanceState) -> &'static str {
    match state {
        InstanceState::Starting => "starting",
        InstanceState::Ready => "ready",
        InstanceState::Reconnecting => "reconnecting",
        InstanceState::Failed => "failed",
        InstanceState::Stopped => "stopped",
    }
}

// ---------------------------------------------------------------- SOCKS5 front-end

/// Outbound dialer behind the local SOCKS proxy. A real Psiphon transport
/// implements this over an SSH `direct-tcpip` channel; the shipped
/// [`UnsupportedDialer`] refuses every connection.
pub trait Dialer: Send + Sync {
    fn dial(&self, host: &str, port: u16) -> Result<TcpStream>;
}

#[derive(Debug, Default)]
pub struct UnsupportedDialer;

impl Dialer for UnsupportedDialer {
    fn dial(&self, _host: &str, _port: u16) -> Result<TcpStream> {
        Err(PsiphonError::unsupported_transport("SOCKS proxying"))
    }
}

/// Local SOCKS5 front-end (no-auth, CONNECT only — what Polygate uses the
/// per-region port for; the original disables Psiphon's HTTP proxy).
/// Binding succeeds without a transport, but every CONNECT then fails
/// with a SOCKS error reply: a listening port is never a fake tunnel.
pub struct SocksFrontEnd {
    listener: TcpListener,
    dialer: Arc<dyn Dialer>,
}

impl SocksFrontEnd {
    pub fn bind(addr: SocketAddr, dialer: Arc<dyn Dialer>) -> io::Result<Self> {
        Ok(Self {
            listener: TcpListener::bind(addr)?,
            dialer,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    /// Serve until the listener errors; one thread per connection.
    pub fn serve(self) -> io::Result<()> {
        for stream in self.listener.incoming() {
            let stream = stream?;
            let dialer = Arc::clone(&self.dialer);
            thread::spawn(move || {
                let _ = handle_socks(stream, dialer.as_ref());
            });
        }
        Ok(())
    }
    /// Handle a single accepted connection (tests, embedding).
    pub fn handle_one(&self, stream: TcpStream) -> io::Result<()> {
        handle_socks(stream, self.dialer.as_ref())
    }
}

fn handle_socks(mut client: TcpStream, dialer: &dyn Dialer) -> io::Result<()> {
    // Greeting: VER, NMETHODS, METHODS... — accept only no-auth (0x00).
    let mut head = [0u8; 2];
    client.read_exact(&mut head)?;
    if head[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        client.write_all(&[5, 0xff])?;
        return Ok(());
    }
    client.write_all(&[5, 0])?;
    // Request: VER, CMD, RSV, ATYP, ADDR, PORT.
    let mut req = [0u8; 4];
    client.read_exact(&mut req)?;
    if req[0] != 5 || req[1] != 1 {
        // Command not supported.
        client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    }
    let host = match req[3] {
        1 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets)?;
            IpAddr::V4(Ipv4Addr::from(octets)).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut octets = [0u8; 16];
            client.read_exact(&mut octets)?;
            IpAddr::V6(Ipv6Addr::from(octets)).to_string()
        }
        _ => {
            // Address type not supported.
            client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0])?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes)?;
    let port = u16::from_be_bytes(port_bytes);
    match dialer.dial(&host, port) {
        Ok(upstream) => {
            client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
            pipe_both(client, upstream)
        }
        Err(_) => {
            // General SOCKS server failure — never a fake success.
            client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0])?;
            Ok(())
        }
    }
}

fn pipe_both(client: TcpStream, upstream: TcpStream) -> io::Result<()> {
    let mut client_read = client.try_clone()?;
    let mut upstream_write = upstream.try_clone()?;
    let up = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    });
    let mut upstream_read = upstream;
    let mut client_write = client;
    let _ = io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
    Ok(())
}
