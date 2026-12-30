// OpenCode engine supervisor: the Rust port of `original/backend/agent-engine.ts`.
//
// Bob approved bundling the pinned OpenCode sidecar (like Psiphon): the
// engine is the official OpenCode 2.7.0 CLI for this platform
// (Windows/Linux/macOS, x64/arm64 — pins in `opencode-rs`), either
// bundled with the app (`agent/2.7.0/{opencode[.exe],manifest.json}`)
// or downloaded once from npm and checksum-verified, run as its own
// process on 127.0.0.1 with a random password and a configuration
// Polygate writes. Desktop only (any desktop OS). The gateway
// never depends on it: a crash, an update or a missing engine only affects
// agent sessions, never model requests from other clients.
//
// The pure decisions (config/env shaping, install verification, crash
// policy, tamper detection) live in `opencode-rs`; this module owns the
// process, the download, the timers and the status the dashboard sees.
// The engine password never leaves this module except through
// [`EngineManager::connection`]: it is kept out of status, errors and logs.

use crate::agent_lifecycle::{
    cleanup_orphaned_engine, kill_process_tree, process_creation, remove_pid_record,
    write_pid_record, CleanupOutcome, EnginePidRecord,
};
use base64::{
    engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use opencode_rs::api::{AgentInfo, ConfigDoc, EngineModelInfo, SkillInfo};
use opencode_rs::config::{
    choose_shell, choose_unix_shell, engine_env, self_test_problems, EngineConfigOptions,
    EngineModel, EnginePaths, ENGINE_VERSION, MAX_DATA_PATH,
};
use opencode_rs::engine::{
    config_changes, prepare_config, serve_args, snapshot_problem, CrashPolicy, EngineState,
    RestartDecision, HEALTH_TIMEOUT_MS,
};
use opencode_rs::install::{
    assert_registry, bundled_candidates as install_bundled_candidates, current_package,
    prune_candidates, tarball_url, verify_tarball, EnginePackage, InstallError, Manifest,
    MAX_DOWNLOAD,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Child;
use tokio::sync::Notify;

/// An engine failure in the original's `GatewayError` shape: HTTP status,
/// machine-readable code, human message. Never carries the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

impl EngineError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        EngineError {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for EngineError {}

fn desktop_only() -> EngineError {
    EngineError::new(
        404,
        "agent_desktop_only",
        "The agent runs in the desktop app.",
    )
}
fn cancelled_start() -> EngineError {
    EngineError::new(409, "cancelled", "Agent engine start was cancelled.")
}

/// Everything the supervisor needs from the rest of the backend. Closures
/// are called fresh at each start / model sync, so settings changes apply
/// without rebuilding the manager.
pub struct EngineDeps {
    /// Agent root is `POLYGATE_AGENT_DIR` when set, else `state_dir/agent`
    /// (resolved by the manager itself, as in the original).
    pub state_dir: PathBuf,
    /// The desktop app on any OS (the agent is desktop-only in
    /// production; the Tauri shell sets this on Windows/Linux/macOS).
    pub desktop: bool,
    /// Where the gateway listens, e.g. `http://127.0.0.1:4317`. The engine
    /// sends its model requests (and shared-MCP calls) there.
    pub gateway_url: String,
    /// Directories that may contain `agent/2.7.0/{opencode[.exe],manifest.json}`
    /// (a `2.7.0/` child directly under a root is also accepted). The
    /// manager additionally checks `POLYGATE_OPENCODE_DIR`, beside the
    /// current exe, one level above it, the deb/AppImage layout
    /// (`../lib/Polygate`), the macOS bundle layout (`../Resources`),
    /// and the working directory.
    pub bundled_roots: Vec<PathBuf>,
    /// The agent's own client key. `Err(message)` refuses the start with
    /// 409 `agent_key_disabled` (e.g. the key is turned off under Keys).
    pub agent_key: Arc<dyn Fn() -> Result<String, String> + Send + Sync>,
    /// Models the agent may use, at start / sync time.
    pub models: Arc<dyn Fn() -> Vec<EngineModel> + Send + Sync>,
    /// Whether shared MCP tools are configured for the engine.
    pub mcp_enabled: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Extra folders file tools must never reach (the state dir, the agent
    /// root, the data dir and any bundled-engine folders are added here).
    pub protect: Vec<PathBuf>,
    /// Test-only fake engine executable; bypasses the platform, arch and
    /// manifest/hash checks. Never set in production.
    pub test_exe: Option<PathBuf>,
}

struct Inner {
    state: EngineState,
    message: String,
    problems: Vec<String>,
    progress: Option<u64>,
    port: Option<u16>,
    pid: Option<u32>,
    started_at: Option<u64>,
    snapshots: Option<Value>,
    connection: Option<(String, String)>,
    /// The engine should be running (cleared by stop/tamper/give-up).
    wanted: bool,
    /// Bumped by stop/tamper so a pending restart or in-flight start that
    /// captured the old epoch aborts instead of resurrecting the engine.
    epoch: u64,
    crash: CrashPolicy,
    /// Id of the current child; exit/tamper watchers for older ids ignore
    /// themselves (the original's `proc !== child` check).
    child_id: u64,
    exited: Option<(u64, String)>,
    /// Hashes of the config files Polygate last wrote (tamper watch).
    written: BTreeMap<PathBuf, String>,
    installing: bool,
}

impl Inner {
    fn new() -> Self {
        Inner {
            state: EngineState::Idle,
            message: String::new(),
            problems: Vec::new(),
            progress: None,
            port: None,
            pid: None,
            started_at: None,
            snapshots: None,
            connection: None,
            wanted: false,
            epoch: 0,
            crash: CrashPolicy::new(),
            child_id: 0,
            exited: None,
            written: BTreeMap::new(),
            installing: false,
        }
    }
}

/// The supervisor. Interior mutability throughout; share as `Arc<Self>`.
pub struct EngineManager {
    state_dir: PathBuf,
    desktop: bool,
    gateway_url: String,
    bundled_roots: Vec<PathBuf>,
    agent_key: Arc<dyn Fn() -> Result<String, String> + Send + Sync>,
    models: Arc<dyn Fn() -> Vec<EngineModel> + Send + Sync>,
    mcp_enabled: Arc<dyn Fn() -> bool + Send + Sync>,
    protect: Vec<PathBuf>,
    test_exe: Option<PathBuf>,
    paths: EnginePaths,
    inner: Mutex<Inner>,
    child: Mutex<Option<(u64, Child)>>,
    /// Serialises launches (user start, crash restart) and lets stop wait
    /// for an in-flight start to cancel, as the original does.
    start_lock: tokio::sync::Mutex<()>,
    stop_lock: tokio::sync::Mutex<()>,
    /// Held while config files are written / re-armed, so the tamper poll
    /// never sees a half-written folder as tampering.
    config_lock: Mutex<()>,
    install_cancel: Arc<AtomicBool>,
    install_notify: Arc<Notify>,
    /// Set by app shutdown (`terminate_blocking`/`shutdown`): no new
    /// start (user or crash restart) may spawn after this, so a quit
    /// path that found no child cannot be raced by a queued launch.
    /// A user `stop()` does not set it.
    shutting_down: AtomicBool,
    /// Windows kill-on-close job for the current child (child_id,
    /// job). Held exactly for the child's lifetime: if this process
    /// dies any way at all, the kernel terminates the engine tree.
    #[cfg(windows)]
    job: Mutex<Option<(u64, crate::agent_lifecycle::KillOnCloseJob)>>,
    /// Loopback client for the engine itself: never through a proxy.
    engine_http: reqwest::Client,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Human platform name for gate messages.
fn platform_label() -> String {
    let os = match std::env::consts::OS {
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "macOS",
        other => other,
    };
    format!("{os} on {}", std::env::consts::ARCH)
}

fn unsupported_platform() -> EngineError {
    EngineError::new(
        501,
        "agent_engine_unsupported",
        format!(
            "The agent engine is not available for {}.",
            platform_label()
        ),
    )
}

/// Lexically absolutise + normalise (no filesystem access, so no `\\?\`
/// prefix on Windows): protected-folder rules must name the folder the way
/// the engine resolves it.
fn absolutise(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// `writeFileAtomic`: temp file in the same folder, then rename over.
fn write_atomic(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = file.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut rand = [0u8; 6];
    let _ = getrandom::fill(&mut rand);
    let tmp = dir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        rand.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    let write = (|| -> std::io::Result<()> {
        std::fs::write(&tmp, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, file)
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

/// Streaming SHA-256 of a file (the exe is ~250 MB; never held in memory).
fn sha256_file(file: &Path) -> Option<String> {
    let mut f = std::fs::File::open(file).ok()?;
    let mut hash = Sha256::new();
    let mut chunk = vec![0u8; 4 * 1024 * 1024];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => hash.update(&chunk[..n]),
            Err(_) => return None,
        }
    }
    Some(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

struct Source {
    exe: PathBuf,
    manifest: Manifest,
    bundled: bool,
}

impl EngineManager {
    pub fn new(deps: EngineDeps) -> Arc<Self> {
        let root = match std::env::var("POLYGATE_AGENT_DIR") {
            Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
            _ => deps.state_dir.join("agent"),
        };
        let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
        let home_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| root.clone());
        let paths = EnginePaths::new(&root, local_app_data.as_deref(), &home_dir);
        let engine_http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let manager = Arc::new(EngineManager {
            state_dir: deps.state_dir,
            desktop: deps.desktop,
            gateway_url: deps.gateway_url,
            bundled_roots: deps.bundled_roots,
            agent_key: deps.agent_key,
            models: deps.models,
            mcp_enabled: deps.mcp_enabled,
            protect: deps.protect,
            test_exe: deps.test_exe,
            paths,
            inner: Mutex::new(Inner::new()),
            child: Mutex::new(None),
            start_lock: tokio::sync::Mutex::new(()),
            stop_lock: tokio::sync::Mutex::new(()),
            config_lock: Mutex::new(()),
            install_cancel: Arc::new(AtomicBool::new(false)),
            install_notify: Arc::new(Notify::new()),
            shutting_down: AtomicBool::new(false),
            #[cfg(windows)]
            job: Mutex::new(None),
            engine_http,
        });
        // Startup orphan cleanup: a previous Polygate instance that
        // died without stopping its engine (crash, Task Manager kill
        // before the job object existed, pre-fix build) left a pid
        // record; terminate exactly that verified process tree.
        // Never a user's independent opencode — see agent_lifecycle.
        if manager.desktop || manager.test_exe.is_some() {
            let current_exe = std::env::current_exe().ok();
            match cleanup_orphaned_engine(&manager.paths.root, current_exe.as_deref()) {
                CleanupOutcome::Killed(pid) => {
                    eprintln!("[agent] terminated orphaned engine process {pid} from a previous Polygate run");
                }
                CleanupOutcome::KillFailed(pid) => {
                    eprintln!("[agent] could not terminate orphaned engine process {pid}; will retry next start");
                }
                _ => {}
            }
        }
        // Startup prune, as in the original's main: old engine versions and
        // a download an interrupted install left behind. Desktop only.
        if manager.desktop {
            manager.prune_old_engines(false);
        }
        manager
    }

    pub fn root(&self) -> PathBuf {
        self.paths.root.clone()
    }
    pub fn home(&self) -> PathBuf {
        self.paths.home.clone()
    }
    pub fn skills_dir(&self) -> PathBuf {
        self.paths.skills.clone()
    }

    /// Production gate: desktop app (Windows/Linux/macOS) on a
    /// platform with a pinned engine package. A test exe bypasses it.
    fn production_gate(&self) -> Result<(), EngineError> {
        if self.test_exe.is_some() {
            return Ok(());
        }
        if !self.desktop {
            return Err(desktop_only());
        }
        if current_package().is_none() {
            return Err(unsupported_platform());
        }
        Ok(())
    }

    /// Candidate bundled-engine folders (each may hold the program +
    /// `manifest.json` directly), most explicit first.
    fn bundled_candidates(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        let mut push = |dir: PathBuf| {
            let dir = absolutise(&dir);
            if !out.contains(&dir) {
                out.push(dir);
            }
        };
        if let Ok(dir) = std::env::var("POLYGATE_OPENCODE_DIR") {
            if !dir.trim().is_empty() {
                let dir = PathBuf::from(dir);
                // The exe+manifest directly, a `2.7.0` child, or `agent/2.7.0`.
                push(dir.clone());
                push(dir.join(ENGINE_VERSION));
                push(dir.join("agent").join(ENGINE_VERSION));
            }
        }
        for root in &self.bundled_roots {
            push(root.join("agent").join(ENGINE_VERSION));
            push(root.join(ENGINE_VERSION));
            // Roots that are the parent of the resource tree: deb/
            // AppImage `usr/` -> `usr/lib/Polygate/agent/2.7.0`,
            // macOS `Contents/` -> `Contents/Resources/agent/2.7.0`.
            push(
                root.join("lib")
                    .join("Polygate")
                    .join("agent")
                    .join(ENGINE_VERSION),
            );
            push(root.join("Resources").join("agent").join(ENGINE_VERSION));
        }
        // Exe-anchored layouts (beside exe, `../agent`, deb/AppImage
        // `../lib/Polygate/agent`, macOS `../Resources/agent`) and
        // the working directory, via the shared candidate builder.
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                for candidate in install_bundled_candidates(dir, &cwd, None) {
                    push(candidate);
                }
            }
        } else if let Ok(cwd) = std::env::current_dir() {
            push(cwd.join("agent").join(ENGINE_VERSION));
        }
        out
    }

    /// `activeEngineSource`: a user-installed engine wins over the bundled
    /// one; either manifest must match this platform's package,
    /// integrity and exe-SHA-256 pins.
    fn active_source(&self) -> Option<Source> {
        let pkg = current_package()?;
        let user = read_manifest(&self.paths.manifest)
            .filter(|m| m.is_valid(self.paths.exe.exists(), &pkg));
        if let Some(manifest) = user {
            return Some(Source {
                exe: self.paths.exe.clone(),
                manifest,
                bundled: false,
            });
        }
        for dir in self.bundled_candidates() {
            let exe = dir.join(pkg.exe_name);
            if let Some(manifest) =
                read_manifest(&dir.join("manifest.json")).filter(|m| m.is_valid(exe.exists(), &pkg))
            {
                return Some(Source {
                    exe,
                    manifest,
                    bundled: true,
                });
            }
        }
        None
    }

    /// What the dashboard sees (`engineStatus`). The password is never in
    /// here; `idle` is presented as installed / not_installed.
    pub fn status(&self) -> Value {
        let installed = self.test_exe.is_some() || self.active_source().is_some();
        let inner = self.inner.lock().unwrap();
        let mut map = Map::new();
        map.insert("message".into(), json!(inner.message));
        map.insert("problems".into(), json!(inner.problems));
        if let Some(progress) = inner.progress {
            map.insert("progress".into(), json!(progress));
        }
        if let Some(port) = inner.port {
            map.insert("port".into(), json!(port));
        }
        if let Some(pid) = inner.pid {
            map.insert("pid".into(), json!(pid));
        }
        if let Some(started_at) = inner.started_at {
            map.insert("startedAt".into(), json!(started_at));
        }
        map.insert("restarts".into(), json!(inner.crash.restarts));
        if let Some(snapshots) = &inner.snapshots {
            map.insert("snapshots".into(), snapshots.clone());
        }
        map.insert(
            "state".into(),
            json!(inner.state.presented(installed).as_str()),
        );
        map.insert("installed".into(), json!(installed));
        map.insert("version".into(), json!(ENGINE_VERSION));
        Value::Object(map)
    }

    pub fn is_running(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.state == EngineState::Running && inner.connection.is_some()
    }

    /// Where the running engine listens and its Authorization header value.
    /// For the agent controller only; never sent to the dashboard.
    pub fn connection(&self) -> Option<(String, String)> {
        self.inner.lock().unwrap().connection.clone()
    }
}

fn read_manifest(file: &Path) -> Option<Manifest> {
    let bytes = std::fs::read(file).ok()?;
    serde_json::from_slice(&bytes).ok()
}

// --- Install ---------------------------------------------------------------
//
// The pinned tarball from registry.npmjs.org only: no redirects, env
// proxies honoured (reqwest default), 300 MiB cap, 15-minute timeout,
// progress in the status, cancellable. SHA-512 + tar picking are
// `opencode_rs::install::verify_tarball`; the verified exe and its manifest
// are staged beside the target folder and renamed into place atomically,
// then old versions / leftover staging folders are pruned.

impl EngineManager {
    /// Start the async install (the original admin route: 202 + status, the
    /// status carries progress and, on failure, the reason). Already
    /// installed/bundled and hash-verified is a no-op. The desktop/arch
    /// gates answer synchronously, before anything is spawned.
    pub async fn install(self: &Arc<Self>) -> Result<(u16, Value), EngineError> {
        let installing = self.inner.lock().unwrap().installing;
        if installing {
            return Ok((202, self.status()));
        }
        if self.test_exe.is_some() {
            return Ok((202, self.status()));
        }
        // A verified engine (user-installed or bundled) needs no download;
        // the original checks this before the platform gate.
        if let Some(source) = self.active_source() {
            let exe = source.exe.clone();
            let expected = source.manifest.exe_sha256.to_lowercase();
            let verified = tokio::task::spawn_blocking(move || {
                sha256_file(&exe).is_some_and(|h| h == expected)
            })
            .await
            .unwrap_or(false);
            if verified {
                return Ok((202, self.status()));
            }
        }
        self.production_gate()?;
        let pkg = current_package().ok_or_else(unsupported_platform)?;
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.installing {
                drop(inner);
                return Ok((202, self.status()));
            }
            inner.installing = true;
            inner.state = EngineState::Installing;
            inner.progress = Some(0);
            inner.message = format!("Downloading OpenCode {ENGINE_VERSION}");
            inner.problems = Vec::new();
        }
        self.install_cancel.store(false, Ordering::SeqCst);
        let manager = self.clone();
        tokio::spawn(async move {
            manager.do_install(pkg).await;
        });
        Ok((202, self.status()))
    }

    /// The Agent page's Cancel button: ends the download, nothing is
    /// installed. Answers `{cancelled, ...status}` like the original admin.
    pub fn cancel_install(&self) -> Value {
        let installing = self.inner.lock().unwrap().installing;
        if installing {
            self.install_cancel.store(true, Ordering::SeqCst);
            self.install_notify.notify_waiters();
        }
        let mut map = Map::new();
        map.insert("cancelled".into(), json!(installing));
        if let Value::Object(status) = self.status() {
            map.extend(status);
        }
        Value::Object(map)
    }

    async fn do_install(&self, pkg: EnginePackage) {
        let result = self.download_and_stage(pkg).await;
        let mut inner = self.inner.lock().unwrap();
        inner.installing = false;
        inner.state = EngineState::Idle;
        inner.progress = None;
        match result {
            Ok(()) => {
                inner.message = String::new();
                inner.problems = Vec::new();
            }
            Err(message) => {
                // A cancel says so in the message, as in the original; the
                // dashboard shows `message` for a not-installed engine.
                inner.message = message;
            }
        }
    }

    /// Download, verify, stage, rename, prune. `Err(message)` is what the
    /// status shows; nothing is installed on any failure.
    async fn download_and_stage(&self, pkg: EnginePackage) -> Result<(), String> {
        let url = tarball_url(pkg.name, ENGINE_VERSION);
        assert_registry(&url).map_err(|e| e.to_string())?;
        let engine_dir = self
            .paths
            .bin
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.paths.root.join("engine"));
        std::fs::create_dir_all(&engine_dir).map_err(|e| e.to_string())?;
        let mut rand = [0u8; 4];
        let _ = getrandom::fill(&mut rand);
        let staging = engine_dir.join(format!(
            ".download-{}",
            rand.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        let staged = self.download_verify_stage(&url, pkg, &staging).await;
        if let Err(message) = staged {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(message);
        }
        if self.install_cancel.load(Ordering::SeqCst) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err("The engine download was cancelled. Nothing was installed.".into());
        }
        // Atomic swap into place (same folder, so a rename), then prune.
        let _ = std::fs::remove_dir_all(&self.paths.bin);
        std::fs::rename(&staging, &self.paths.bin).map_err(|e| {
            let _ = std::fs::remove_dir_all(&staging);
            e.to_string()
        })?;
        self.prune_old_engines(true);
        Ok(())
    }

    async fn download_verify_stage(
        &self,
        url: &str,
        pkg: EnginePackage,
        staging: &Path,
    ) -> Result<(), String> {
        let cancelled = || "The engine download was cancelled. Nothing was installed.".to_string();
        // Env proxies honoured (the default); redirects refused, and the
        // final URL re-checked against the registry allow-list.
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15 * 60))
            .build()
            .map_err(|e| e.to_string())?;
        let send = client.get(url).send();
        let mut response = tokio::select! {
            _ = self.install_notify.notified() => return Err(cancelled()),
            r = send => r.map_err(|e| download_error(&e))?,
        };
        assert_registry(response.url().as_str()).map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(format!(
                "The engine download failed ({}). Try again.",
                response.status().as_u16()
            ));
        }
        let total = response.content_length().unwrap_or(0);
        if total > MAX_DOWNLOAD as u64 {
            return Err(InstallError::TooLarge.to_string());
        }
        let mut bytes: Vec<u8> = Vec::with_capacity((total as usize).min(MAX_DOWNLOAD));
        let mut shown = Instant::now() - Duration::from_millis(250);
        loop {
            if self.install_cancel.load(Ordering::SeqCst) {
                return Err(cancelled());
            }
            let chunk = tokio::select! {
                _ = self.install_notify.notified() => return Err(cancelled()),
                c = response.chunk() => c.map_err(|e| download_error(&e))?,
            };
            let Some(chunk) = chunk else { break };
            if bytes.len() + chunk.len() > MAX_DOWNLOAD {
                return Err(InstallError::TooLarge.to_string());
            }
            bytes.extend_from_slice(&chunk);
            if total > 0 && shown.elapsed() >= Duration::from_millis(250) {
                shown = Instant::now();
                let progress = ((bytes.len() as u64 * 100) / total).min(99);
                self.inner.lock().unwrap().progress = Some(progress);
            }
        }
        if self.install_cancel.load(Ordering::SeqCst) {
            return Err(cancelled());
        }
        // SHA-512 against the pin, tar picking, native-magic +
        // package + exe-hash checks.
        let installed_at = now_ms();
        let (exe, manifest) =
            tokio::task::spawn_blocking(move || verify_tarball(&bytes, &pkg, installed_at))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
        std::fs::create_dir_all(staging).map_err(|e| e.to_string())?;
        let staged_exe = staging.join(pkg.exe_name);
        std::fs::write(&staged_exe, &exe).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            // The tar entry is 0755; the staged copy must be
            // executable too or the first spawn fails EACCES.
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged_exe, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        let manifest_json = serde_json::to_string(&manifest).map_err(|e| e.to_string())?;
        write_atomic(&staging.join("manifest.json"), manifest_json.as_bytes())
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Each Polygate update pins a new OpenCode, and every engine is about
    /// 250 MB: old version folders and interrupted-download staging folders
    /// are removed, anything else is left alone.
    fn prune_old_engines(&self, after_install: bool) {
        let Some(dir) = self.paths.bin.parent() else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        let installing = self.inner.lock().unwrap().installing;
        for name in prune_candidates(&names, after_install, installing) {
            let _ = std::fs::remove_dir_all(dir.join(name));
        }
    }
}

fn download_error(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "The engine download took too long. Try again.".to_string()
    } else {
        // reqwest errors name the URL (the registry tarball), never a secret.
        e.to_string()
    }
}

// --- Configuration ---------------------------------------------------------

impl EngineManager {
    /// Write the engine's configuration atomically and return it with the
    /// hash of every file written (the tamper watch compares against
    /// them). Anything else in the configuration folder would be read by
    /// the engine too (an agent, a command, another plugin): it goes.
    /// Caller holds `config_lock`.
    fn write_engine_files(&self) -> Result<(Value, BTreeMap<PathBuf, String>, usize), EngineError> {
        let p = &self.paths;
        let plugin_dir = p.config_dir.join(opencode_rs::config::PLUGIN_NAME);
        for dir in [
            &p.config_dir,
            &plugin_dir,
            &p.cache,
            &p.state,
            &p.userhome,
            &p.data,
            &p.skills,
            &p.home,
        ] {
            std::fs::create_dir_all(dir)
                .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        }
        // File tools never reach Polygate's own folders, nor a bundled
        // engine's (the original protects the backend/resources folders;
        // here: the bundled folder, its `agent/` parent and our exe dir).
        let mut protect: Vec<String> = [
            absolutise(&self.state_dir),
            absolutise(&p.root),
            absolutise(&p.data),
        ]
        .iter()
        .map(|d| d.to_string_lossy().into_owned())
        .collect();
        for dir in &self.protect {
            protect.push(absolutise(dir).to_string_lossy().into_owned());
        }
        if let Some(source) = self.active_source() {
            if source.bundled {
                if let Some(dir) = source.exe.parent() {
                    protect.push(absolutise(dir).to_string_lossy().into_owned());
                    if let Some(parent) = dir.parent() {
                        protect.push(absolutise(parent).to_string_lossy().into_owned());
                    }
                }
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(dir) = exe.parent() {
                        protect.push(absolutise(dir).to_string_lossy().into_owned());
                    }
                }
            }
        }
        let models = (self.models)();
        let shell = if cfg!(windows) {
            choose_shell(which_on_path, &system_root())
        } else {
            choose_unix_shell(
                std::env::var("SHELL").ok().as_deref(),
                which_on_path,
                |path| Path::new(path).is_file(),
            )
        };
        let skills = p.skills.to_string_lossy().into_owned();
        let written = prepare_config(
            p,
            &EngineConfigOptions {
                gateway_url: &self.gateway_url,
                models: &models,
                protect: &protect,
                shell: Some(&shell),
                mcp: (self.mcp_enabled)(),
                skills: Some(&skills),
            },
        );
        let keep: Vec<&PathBuf> = written.files.iter().map(|(f, _)| f).collect();
        for dir in [&p.config_dir, &plugin_dir] {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let file = entry.path();
                    let is_plugin_dir = dir == &p.config_dir
                        && entry.file_name() == opencode_rs::config::PLUGIN_NAME;
                    if !is_plugin_dir && !keep.contains(&&file) {
                        if file.is_dir() {
                            let _ = std::fs::remove_dir_all(&file);
                        } else {
                            let _ = std::fs::remove_file(&file);
                        }
                    }
                }
            }
        }
        for (file, text) in &written.files {
            write_atomic(file, text.as_bytes())
                .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        }
        let count = written
            .cfg
            .pointer("/providers/polygate/models")
            .and_then(Value::as_object)
            .map(|m| m.len())
            .unwrap_or(0);
        Ok((written.cfg, written.hashes, count))
    }

    /// The engine knows the models that were in the catalog when it
    /// started. A provider added or a catalog refreshed since: the
    /// configuration is written again with the models now usable, and the
    /// engine reloads it. The tamper watch is re-armed with the new hashes
    /// first (under `config_lock`), so this change is not taken for
    /// tampering. Returns how many models the engine was given.
    pub fn sync_models(&self) -> Result<usize, EngineError> {
        if !self.is_running() || self.gateway_url.is_empty() {
            return Err(EngineError::new(
                409,
                "agent_engine_not_running",
                "Start the agent engine first.",
            ));
        }
        let _guard = self.config_lock.lock().unwrap();
        let (_cfg, hashes, count) = self.write_engine_files()?;
        self.inner.lock().unwrap().written = hashes;
        Ok(count)
    }
}

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())
}

/// `Bun.which` equivalent for the shell choice: first PATH hit.
fn which_on_path(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".to_string())
            .split(';')
            .map(|e| e.to_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        for ext in &extensions {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Undo depends on OpenCode's Git snapshots. Checked at each start with a
/// repository at the same depth OpenCode uses; the answer goes in the
/// status, so the workspace can hide Undo rather than offer one that
/// silently does nothing (`snapshotCheck`).
fn snapshot_check(paths: &EnginePaths) -> Value {
    let parent = paths
        .data
        .join("opencode")
        .join("snapshot")
        .join(format!("polygate-check{}", "0".repeat(26)));
    let dir = parent.join("0".repeat(40));
    let result = (|| -> Result<Value, String> {
        std::fs::create_dir_all(&parent)
            .map_err(|e| format!("The snapshot folder could not be prepared: {e}"))?;
        let init = run_git(&["init", "--bare", "--quiet", &dir.to_string_lossy()]);
        let (init_ok, init_stderr) = match &init {
            Ok((ok, _out, err)) => (*ok, err.clone()),
            Err(_) => {
                return Ok(json!({
                    "ok": false,
                    "reason": snapshot_problem(Some("spawn"), false, ""),
                }))
            }
        };
        let rev = run_git(&[
            "--git-dir",
            &dir.to_string_lossy(),
            "rev-parse",
            "--is-bare-repository",
        ]);
        let rev_ok = matches!(&rev, Ok((true, out, _)) if out.trim() == "true") && init_ok;
        if rev_ok {
            return Ok(json!({ "ok": true }));
        }
        let stderr = match &rev {
            Ok((_, _, err)) if !err.trim().is_empty() => err.clone(),
            _ => init_stderr,
        };
        let first_line = stderr.trim().lines().next().unwrap_or("").to_string();
        Ok(json!({
            "ok": false,
            "reason": snapshot_problem(None, false, &first_line),
        }))
    })();
    let _ = std::fs::remove_dir_all(&parent);
    result.unwrap_or_else(|reason| json!({ "ok": false, "reason": reason }))
}

/// Run git with the original's 15 s timeout: `(success, stdout, stderr)`,
/// `Err` only when git could not be spawned at all.
fn run_git(args: &[&str]) -> Result<(bool, String, String), std::io::Error> {
    let mut cmd = std::process::Command::new("git");
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait()? {
            Some(status) => {
                let mut out = String::new();
                let mut err = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = pipe.read_to_string(&mut out);
                }
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut err);
                }
                return Ok((status.success(), out, err));
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok((false, String::new(), "git timed out".to_string()));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

// --- Run -------------------------------------------------------------------

impl EngineManager {
    /// Spawn + health + self-test. Idempotent while running. A start the
    /// user asks for begins a fresh crash count.
    pub async fn start(self: &Arc<Self>) -> Result<Value, EngineError> {
        if self.is_running() {
            return Ok(self.status());
        }
        self.production_gate()?;
        self.start_inner(false, None).await
    }

    /// Serialised launch. `epoch` is `Some` for a crash restart (the epoch
    /// captured when the restart was scheduled; a stop since then cancels
    /// it) and `None` for a user start (reads the current epoch once the
    /// launch lock is held, so a start queued behind a stop still runs).
    async fn start_inner(
        self: &Arc<Self>,
        restart: bool,
        epoch: Option<u64>,
    ) -> Result<Value, EngineError> {
        let _guard = self.start_lock.lock().await;
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(cancelled_start());
        }
        if self.is_running() {
            return Ok(self.status());
        }
        let epoch = {
            let mut inner = self.inner.lock().unwrap();
            if let Some(captured) = epoch {
                if captured != inner.epoch {
                    return Err(cancelled_start());
                }
            }
            if !restart {
                inner.crash.reset();
            }
            inner.wanted = true;
            inner.epoch
        };
        self.launch(epoch, restart).await
    }

    fn epoch_live(&self, epoch: u64) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.wanted && inner.epoch == epoch
    }

    /// The installed program, re-hashed against its manifest before every
    /// start (`verifiedExe`).
    async fn verified_exe(&self) -> Result<PathBuf, EngineError> {
        let source = self.active_source().ok_or_else(|| {
            EngineError::new(
                409,
                "agent_engine_not_installed",
                "Install the agent engine first.",
            )
        })?;
        let exe = source.exe.clone();
        let expected = source.manifest.exe_sha256.to_lowercase();
        let check = exe.clone();
        let verified =
            tokio::task::spawn_blocking(move || sha256_file(&check).is_some_and(|h| h == expected))
                .await
                .unwrap_or(false);
        if !verified {
            return Err(EngineError::new(
                409,
                "agent_engine_changed",
                "The agent engine program has changed since it was installed. Remove it and install it again.",
            ));
        }
        Ok(exe)
    }

    async fn launch(self: &Arc<Self>, epoch: u64, restart: bool) -> Result<Value, EngineError> {
        match self.launch_inner(epoch, restart).await {
            Ok(status) => Ok(status),
            Err(error) => {
                let mut inner = self.inner.lock().unwrap();
                inner.wanted = false;
                inner.connection = None;
                inner.state = EngineState::Failed;
                inner.message = error.message.clone();
                inner.port = None;
                inner.pid = None;
                Err(error)
            }
        }
    }

    async fn launch_inner(
        self: &Arc<Self>,
        epoch: u64,
        restart: bool,
    ) -> Result<Value, EngineError> {
        let p = self.paths.clone();
        let exe = match &self.test_exe {
            Some(exe) => exe.clone(),
            None => self.verified_exe().await?,
        };
        if cfg!(windows) && p.data.to_string_lossy().len() > MAX_DATA_PATH {
            return Err(EngineError::new(
                409,
                "agent_engine_path",
                format!(
                    "The agent's data folder path is too long for Git snapshots ({}).",
                    p.data.display()
                ),
            ));
        }
        if self.gateway_url.is_empty() {
            return Err(EngineError::new(
                503,
                "gateway_error",
                "The gateway address is not known yet. Try again in a moment.",
            ));
        }
        let agent_key = (self.agent_key)()
            .map_err(|message| EngineError::new(409, "agent_key_disabled", message))?;
        let (cfg, hashes) = {
            let _guard = self.config_lock.lock().unwrap();
            let (cfg, hashes, _count) = self.write_engine_files()?;
            self.inner.lock().unwrap().written = hashes.clone();
            (cfg, hashes)
        };
        let snapshots = {
            let paths = p.clone();
            tokio::task::spawn_blocking(move || snapshot_check(&paths))
                .await
                .unwrap_or_else(|_| json!({ "ok": false, "reason": "Git is not installed, so the agent cannot undo its changes." }))
        };
        let port =
            free_port().map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw)
            .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        let password = URL_SAFE_NO_PAD.encode(raw);
        if !self.epoch_live(epoch) {
            return Err(cancelled_start());
        }
        let auth = format!("Basic {}", STANDARD.encode(format!("opencode:{password}")));
        let url = format!("http://127.0.0.1:{port}");
        {
            let mut inner = self.inner.lock().unwrap();
            inner.state = if restart || inner.state == EngineState::Restarting {
                EngineState::Restarting
            } else {
                EngineState::Starting
            };
            inner.message = "Starting the agent engine".to_string();
            inner.problems = Vec::new();
            inner.port = None;
            inner.pid = None;
            inner.exited = None;
        }
        let log =
            open_log(&p).map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        let parent_env: BTreeMap<String, String> = std::env::vars().collect();
        let env = engine_env(&p, &password, &agent_key, &parent_env);
        let mut command = tokio::process::Command::new(&exe);
        command
            .args(serve_args(port))
            .current_dir(&p.home)
            .env_clear()
            .envs(&env)
            .stdin(std::process::Stdio::null())
            .stdout(
                log.try_clone()
                    .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?,
            )
            .stderr(log);
        #[cfg(windows)]
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        #[cfg(unix)]
        command.process_group(0); // own group: tree-kill by group
        let child = command
            .spawn()
            .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        let pid = child.id();
        let child_id = {
            let mut inner = self.inner.lock().unwrap();
            inner.child_id += 1;
            inner.child_id
        };
        // Lifecycle, before the health check: assign the Windows
        // kill-on-close job (kernel kills the tree if Polygate dies
        // any way at all) and write the pid record the next startup
        // uses for orphan cleanup. Both best-effort — explicit
        // termination on quit is the primary path.
        #[cfg(windows)]
        {
            let job = child
                .raw_handle()
                .and_then(crate::agent_lifecycle::KillOnCloseJob::assign);
            if job.is_none() {
                eprintln!("[agent] could not assign engine to a kill-on-close job; quit-time termination and orphan cleanup still apply");
            }
            *self.job.lock().unwrap() = job.map(|job| (child_id, job));
        }
        if let Some(pid) = pid {
            let record = EnginePidRecord {
                pid,
                exe: absolutise(&exe).to_string_lossy().into_owned(),
                port,
                parent_pid: std::process::id(),
                started_at_ms: now_ms(),
                creation: process_creation(pid),
            };
            if let Err(e) = write_pid_record(&p.root, &record) {
                eprintln!("[agent] could not write engine pid record: {e}");
            }
        }
        *self.child.lock().unwrap() = Some((child_id, child));
        if !self.epoch_live(epoch) {
            // Stop/shutdown landed while spawning: kill what we just
            // started instead of relying on the health loop to notice.
            {
                let mut inner = self.inner.lock().unwrap();
                if inner.child_id == child_id {
                    inner.child_id += 1;
                }
            }
            self.kill_and_reap(child_id).await;
            return Err(cancelled_start());
        }
        {
            let manager = self.clone();
            tokio::spawn(async move { manager.watch_exit(child_id).await });
        }
        // Health, then self-test. Any failure forgets the child before
        // killing it, so its exit is not taken for a crash.
        let ready = self
            .health_and_self_test(epoch, child_id, &url, &auth, &cfg, &hashes, &agent_key)
            .await;
        if let Err(error) = ready {
            {
                let mut inner = self.inner.lock().unwrap();
                if inner.child_id == child_id {
                    inner.child_id += 1;
                }
            }
            self.kill_and_reap(child_id).await;
            return Err(error);
        }
        {
            let mut inner = self.inner.lock().unwrap();
            inner.connection = Some((url, auth));
            inner.state = EngineState::Running;
            inner.message = String::new();
            inner.problems = Vec::new();
            inner.port = Some(port);
            inner.pid = pid;
            inner.started_at = Some(now_ms());
            inner.snapshots = Some(snapshots);
        }
        {
            let manager = self.clone();
            tokio::spawn(async move { manager.watch_config(child_id).await });
        }
        Ok(self.status())
    }

    #[allow(clippy::too_many_arguments)]
    async fn health_and_self_test(
        &self,
        epoch: u64,
        child_id: u64,
        url: &str,
        auth: &str,
        cfg: &Value,
        hashes: &BTreeMap<PathBuf, String>,
        agent_key: &str,
    ) -> Result<(), EngineError> {
        let deadline = Instant::now() + Duration::from_millis(HEALTH_TIMEOUT_MS);
        loop {
            if !self.epoch_live(epoch) {
                return Err(cancelled_start());
            }
            if let Some(exited) = self.exited(child_id) {
                return Err(EngineError::new(
                    502,
                    "agent_engine_start",
                    format!(
                        "The agent engine did not start: {exited}. See {}.",
                        self.paths.log.display()
                    ),
                ));
            }
            if Instant::now() >= deadline {
                return Err(EngineError::new(
                    504,
                    "agent_engine_start",
                    format!(
                        "The agent engine did not answer within {} s. See {}.",
                        HEALTH_TIMEOUT_MS / 1000,
                        self.paths.log.display()
                    ),
                ));
            }
            let healthy = self
                .engine_get(url, auth, "/api/info", Duration::from_secs(2))
                .await
                .is_ok();
            if healthy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        // OpenCode 2.7.0 answers /api/info before the location's
        // configuration is applied (custom agents/models/permissions
        // appear seconds later), so a single immediate self-test races
        // the engine boot and reports phantom problems. Retry until the
        // health deadline; only the final problems are fatal. Config
        // tampering (below) still fails immediately.
        let mut problems = loop {
            match self.self_test(url, auth, cfg, agent_key).await {
                Ok(found) if found.is_empty() => break found,
                Ok(found) => {
                    if Instant::now() >= deadline {
                        break found;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
            if !self.epoch_live(epoch) {
                return Err(cancelled_start());
            }
            if let Some(exited) = self.exited(child_id) {
                return Err(EngineError::new(
                    502,
                    "agent_engine_start",
                    format!(
                        "The agent engine did not start: {exited}. See {}.",
                        self.paths.log.display()
                    ),
                ));
            }
        };
        problems.extend(config_changes(&self.paths, hashes));
        if !self.epoch_live(epoch) {
            return Err(cancelled_start());
        }
        if !problems.is_empty() {
            self.inner.lock().unwrap().problems = problems.clone();
            return Err(EngineError::new(
                502,
                "agent_engine_self_test",
                format!("The agent engine was stopped: {}.", problems.join("; ")),
            ));
        }
        Ok(())
    }

    fn exited(&self, child_id: u64) -> Option<String> {
        let inner = self.inner.lock().unwrap();
        match &inner.exited {
            Some((id, message)) if *id == child_id => Some(message.clone()),
            _ => None,
        }
    }

    async fn engine_get(
        &self,
        url: &str,
        auth: &str,
        route: &str,
        timeout: Duration,
    ) -> Result<Value, EngineError> {
        let directory = percent_encode(&self.paths.home.to_string_lossy());
        let response = self
            .engine_http
            .get(format!("{url}{route}?directory={directory}"))
            .header(reqwest::header::AUTHORIZATION, auth)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))?;
        if !response.status().is_success() {
            return Err(EngineError::new(
                502,
                "agent_engine_start",
                format!("{route} answered {}", response.status().as_u16()),
            ));
        }
        response
            .json::<Value>()
            .await
            .map_err(|e| EngineError::new(502, "agent_engine_start", e.to_string()))
    }

    /// After every start: the right version, configuration read only from
    /// Polygate's folder, Polygate as the only provider, Polygate's skills
    /// only, and Polygate's rules in force for every mode agent. Any
    /// problem stops the engine; it is never used with a configuration it
    /// was not given.
    async fn self_test(
        &self,
        url: &str,
        auth: &str,
        cfg: &Value,
        agent_key: &str,
    ) -> Result<Vec<String>, EngineError> {
        let timeout = Duration::from_secs(10);
        let info = self.engine_get(url, auth, "/api/info", timeout).await?;
        let version = info
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let config_docs: Vec<ConfigDoc> = parse_payload(
            self.engine_get(url, auth, "/api/config", timeout).await?,
            "/api/config",
        )?;
        let skills: Vec<SkillInfo> = parse_data(
            self.engine_get(url, auth, "/api/skill", timeout).await?,
            "/api/skill",
        )?;
        let models: Vec<EngineModelInfo> = parse_data(
            self.engine_get(url, auth, "/api/model", timeout).await?,
            "/api/model",
        )?;
        let agents: Vec<AgentInfo> = parse_data(
            self.engine_get(url, auth, "/api/agent", timeout).await?,
            "/api/agent",
        )?;
        // The MCP block as the engine reports it back: the env placeholder
        // in the written config is substituted with the agent key.
        let expected_mcp = cfg.get("mcp").map(|mcp| {
            let mut expected = mcp.clone();
            if let Some(headers) = expected
                .pointer_mut("/servers/polygate_shared/headers")
                .and_then(Value::as_object_mut)
            {
                headers.insert(
                    "Authorization".to_string(),
                    json!(format!("Bearer {agent_key}")),
                );
            }
            expected
        });
        Ok(self_test_problems(
            &version,
            &config_docs,
            &skills,
            &models,
            &agents,
            cfg,
            &self.paths,
            expected_mcp.as_ref(),
        ))
    }
}

#[derive(Deserialize)]
struct DataPayload<T> {
    data: Vec<T>,
}

fn parse_payload<T: serde::de::DeserializeOwned>(
    value: Value,
    route: &str,
) -> Result<T, EngineError> {
    serde_json::from_value(value).map_err(|_| {
        EngineError::new(
            502,
            "agent_engine_start",
            format!("{route} answered something Polygate does not understand"),
        )
    })
}

fn parse_data<T: serde::de::DeserializeOwned>(
    value: Value,
    route: &str,
) -> Result<Vec<T>, EngineError> {
    Ok(parse_payload::<DataPayload<T>>(value, route)?.data)
}

fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn free_port() -> std::io::Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

/// `engine.log`, appended, rotated past 5 MiB.
fn open_log(paths: &EnginePaths) -> std::io::Result<std::fs::File> {
    std::fs::create_dir_all(&paths.root)?;
    if let Ok(meta) = std::fs::metadata(&paths.log) {
        if meta.len() > 5 * 1024 * 1024 {
            let rotated = PathBuf::from(format!("{}.1", paths.log.display()));
            let _ = std::fs::rename(&paths.log, rotated);
        }
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.log)
}

// --- Supervision -----------------------------------------------------------

impl EngineManager {
    /// Reap one child and report its exit (`onExit`). Polls `try_wait` so
    /// stop/tamper can still kill through the same handle.
    /// Drop the pid record + kill-on-close job for one child once it
    /// is dead/reaped. Guarded by child_id/pid so an old child's
    /// teardown never clears a newer child's record or job (closing
    /// the job early would kill the new engine).
    fn clear_lifecycle(&self, child_id: u64, pid: Option<u32>) {
        match pid {
            Some(pid) => remove_pid_record(&self.paths.root, Some(pid)),
            None => {
                // No pid captured (child already reaped elsewhere):
                // only clear when no newer child owns the record.
                let slot_id = self.child.lock().unwrap().as_ref().map(|(id, _)| *id);
                if slot_id.is_none() || slot_id == Some(child_id) {
                    remove_pid_record(&self.paths.root, None);
                }
            }
        }
        #[cfg(windows)]
        {
            let mut job = self.job.lock().unwrap();
            if matches!(job.as_ref(), Some((id, _)) if *id == child_id) {
                *job = None; // close handle: kills any job survivors
            }
        }
        #[cfg(not(windows))]
        let _ = child_id;
    }

    async fn watch_exit(self: Arc<Self>, child_id: u64) {
        loop {
            let status = {
                let mut slot = self.child.lock().unwrap();
                match slot.as_mut() {
                    Some((id, child)) if *id == child_id => match child.try_wait() {
                        Ok(Some(status)) => {
                            let pid = child.id();
                            *slot = None;
                            Some((status, pid))
                        }
                        Ok(None) => None,
                        Err(_) => {
                            *slot = None;
                            break;
                        }
                    },
                    // Forgotten (killed by launch failure / stop / tamper,
                    // or replaced): its exit is not a crash.
                    _ => break,
                }
            };
            match status {
                Some((status, pid)) => {
                    self.clear_lifecycle(child_id, pid);
                    self.on_exit(child_id, &status);
                    break;
                }
                None => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    fn on_exit(self: &Arc<Self>, child_id: u64, status: &std::process::ExitStatus) {
        let description = exit_description(status);
        let restart = {
            let mut inner = self.inner.lock().unwrap();
            if inner.child_id != child_id {
                return;
            }
            inner.connection = None;
            inner.exited = Some((child_id, format!("it exited ({description})")));
            match inner.state {
                // launch() reports it through the health loop.
                EngineState::Starting | EngineState::Restarting => return,
                EngineState::Stopping => return,
                _ => {}
            }
            if !inner.wanted {
                if inner.state != EngineState::Failed {
                    inner.state = EngineState::Idle;
                    inner.message = String::new();
                    inner.port = None;
                    inner.pid = None;
                }
                return;
            }
            // It stopped by itself: started again after a growing pause,
            // until it has stopped too often (1/2/5/10/30 s, >5 in 10 min).
            match inner.crash.on_crash(now_ms()) {
                RestartDecision::GiveUp { crashes } => {
                    inner.wanted = false;
                    inner.state = EngineState::Failed;
                    inner.message = format!(
                        "The agent engine stopped {crashes} times in 10 minutes and was left off."
                    );
                    inner.port = None;
                    inner.pid = None;
                    None
                }
                RestartDecision::Restart { delay_ms, .. } => {
                    inner.state = EngineState::Restarting;
                    inner.message = format!(
                        "The agent engine stopped ({description}); starting it again in {} s",
                        delay_ms / 1000
                    );
                    inner.port = None;
                    inner.pid = None;
                    Some((delay_ms, inner.epoch))
                }
            }
        };
        if let Some((delay_ms, epoch)) = restart {
            let manager = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                // A stop/tamper since the crash bumped the epoch; the
                // restart then cancels itself inside start_inner.
                let _ = manager.start_inner(true, Some(epoch)).await;
            });
        }
    }

    /// OpenCode reloads its configuration the moment it changes, so a
    /// change Polygate did not make is acted on as it happens: while the
    /// engine runs the configuration folder is polled, and anything that
    /// is not exactly what Polygate wrote stops the engine.
    async fn watch_config(self: Arc<Self>, child_id: u64) {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let hashes = {
                let inner = self.inner.lock().unwrap();
                if inner.child_id != child_id
                    || inner.state != EngineState::Running
                    || !inner.wanted
                {
                    return;
                }
                inner.written.clone()
            };
            let changes = {
                let _guard = self.config_lock.lock().unwrap();
                // Re-check under the lock: a model sync may have re-armed
                // the hashes while this poll waited.
                let current = self.inner.lock().unwrap().written.clone();
                let hashes = if current == hashes { hashes } else { current };
                config_changes(&self.paths, &hashes)
            };
            if !changes.is_empty() {
                self.tampered(child_id, changes).await;
                return;
            }
        }
    }

    async fn tampered(&self, child_id: u64, changes: Vec<String>) {
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.child_id != child_id || inner.state != EngineState::Running {
                return;
            }
            inner.wanted = false;
            inner.epoch += 1;
            inner.connection = None;
            inner.state = EngineState::Failed;
            inner.message = format!(
                "The agent engine was stopped: its configuration was changed outside Polygate ({}).",
                changes.join("; ")
            );
            inner.problems = changes;
            inner.port = None;
            inner.pid = None;
            inner.child_id += 1;
        }
        self.kill_and_reap(child_id).await;
    }

    /// Tree-kill (`taskkill /T /F` on Windows, process-group SIGKILL
    /// on Unix: the engine spawns shell children), then reap,
    /// bounded. Clears the pid record + job for this child.
    async fn kill_and_reap(&self, child_id: u64) {
        let pid = {
            let slot = self.child.lock().unwrap();
            match slot.as_ref() {
                Some((id, child)) if *id == child_id => child.id(),
                _ => None,
            }
        };
        let tree_killed = match pid {
            Some(pid) => {
                tokio::task::spawn_blocking(move || kill_process_tree(pid, Duration::from_secs(5)))
                    .await
                    .unwrap_or(false)
            }
            None => false,
        };
        if !tree_killed {
            let mut slot = self.child.lock().unwrap();
            if let Some((id, child)) = slot.as_mut() {
                if *id == child_id {
                    let _ = child.start_kill();
                }
            }
        }
        // Reap (the exit watcher may take it first; either is fine).
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let reaped = {
                let mut slot = self.child.lock().unwrap();
                match slot.as_mut() {
                    Some((id, child)) if *id == child_id => match child.try_wait() {
                        Ok(Some(_)) | Err(_) => {
                            *slot = None;
                            true
                        }
                        Ok(None) => false,
                    },
                    _ => true,
                }
            };
            if reaped || Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.clear_lifecycle(child_id, pid);
    }

    /// Synchronous, bounded engine termination for app-quit paths
    /// (tray Exit, window close, `/admin/shutdown`, Ctrl-C) that
    /// cannot await: cancel any download/start, tree-kill the child,
    /// wait for it to be reaped, and refuse later starts. Returns
    /// whether no engine child remains. Idempotent; a no-child call
    /// returns immediately. This is the call every quit path was
    /// missing — `stop()`/`shutdown()` existed but nothing on the
    /// desktop exit path ever invoked them.
    pub fn terminate_blocking(&self, timeout: Duration) -> bool {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.cancel_install();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.wanted = false;
            inner.epoch += 1;
            inner.connection = None;
        }
        let deadline = Instant::now() + timeout;
        loop {
            // Kill whatever child is currently registered (a launch
            // in flight may register one after we first look; the
            // epoch bump makes it abort, this makes it die now).
            let current = {
                let slot = self.child.lock().unwrap();
                slot.as_ref().map(|(id, child)| (*id, child.id()))
            };
            if let Some((child_id, pid)) = current {
                {
                    let mut inner = self.inner.lock().unwrap();
                    if inner.child_id == child_id {
                        inner.child_id += 1; // exit watcher: not a crash
                    }
                    inner.state = EngineState::Stopping;
                }
                if let Some(pid) = pid {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    kill_process_tree(pid, remaining.min(Duration::from_secs(5)));
                }
                // Reap, bounded by the overall deadline.
                loop {
                    let reaped = {
                        let mut slot = self.child.lock().unwrap();
                        match slot.as_mut() {
                            Some((id, child)) if *id == child_id => match child.try_wait() {
                                Ok(Some(_)) | Err(_) => {
                                    *slot = None;
                                    true
                                }
                                Ok(None) => {
                                    let _ = child.start_kill();
                                    false
                                }
                            },
                            _ => true,
                        }
                    };
                    if reaped || Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                self.clear_lifecycle(child_id, pid);
            }
            // Done only when no launch is in flight either: it holds
            // start_lock for the whole spawn+health sequence, and
            // shutting_down/epoch make it abort without respawning.
            if self.start_lock.try_lock().is_ok() {
                let mut inner = self.inner.lock().unwrap();
                inner.state = EngineState::Idle;
                inner.message = String::new();
                inner.port = None;
                inner.pid = None;
                return self.child.lock().unwrap().is_none();
            }
            if Instant::now() >= deadline {
                return self.child.lock().unwrap().is_none();
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// Stop the engine (idempotent): cancels an in-flight start and any
    /// pending crash restart, tree-kills the child, state back to
    /// idle/installed. A `failed` state with no child is kept, so the
    /// reason stays on the dashboard.
    pub async fn stop(&self) -> Value {
        let _stop_guard = self.stop_lock.lock().await;
        let child_id = {
            let mut inner = self.inner.lock().unwrap();
            inner.wanted = false;
            inner.epoch += 1;
            inner.child_id
        };
        // Wait for an in-flight start to notice the cancellation (it holds
        // the launch lock), as the original awaits `starting`.
        let _launch_guard = self.start_lock.lock().await;
        let has_child = {
            let slot = self.child.lock().unwrap();
            matches!(slot.as_ref(), Some((id, _)) if *id == child_id)
        };
        if !has_child {
            let mut inner = self.inner.lock().unwrap();
            inner.connection = None;
            if inner.state != EngineState::Failed {
                inner.state = EngineState::Idle;
                inner.message = String::new();
                inner.port = None;
                inner.pid = None;
            }
            drop(inner);
            return self.status();
        }
        {
            let mut inner = self.inner.lock().unwrap();
            inner.state = EngineState::Stopping;
            inner.message = String::new();
            inner.connection = None;
            // Forget it before killing, so the exit watcher does not take
            // this for a crash.
            inner.child_id += 1;
        }
        self.kill_and_reap(child_id).await;
        {
            let mut inner = self.inner.lock().unwrap();
            inner.state = EngineState::Idle;
            inner.message = String::new();
            inner.port = None;
            inner.pid = None;
        }
        self.status()
    }

    /// App shutdown: cancel any download and stop the engine.
    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.cancel_install();
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.inner.lock().unwrap().installing && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.stop().await;
    }
}

fn exit_description(status: &std::process::ExitStatus) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return format!("signal {signal}");
        }
    }
    match status.code() {
        Some(code) => format!("exit code {code}"),
        None => "unknown".to_string(),
    }
}
