//! Supervision of the bundled official `psiphon-tunnel-core` sidecar
//! (ADR-018, Bob-approved 2026-12-19): the Rust port of the process
//! management half of `original/backend/psiphon.ts` — `launch`,
//! `startInstance`, `onNotice`, `onExit`, `psiphonConnect/Disconnect`,
//! `renewRegion`, `psiphonUpdateNodes`, `setPsiphonSettings`,
//! `stopAll`. The tunnel itself is Psiphon's own client; this module
//! never reports a region ready until the client reports
//! `Tunnels count > 0`, and every failure is explicit (fail closed,
//! never a direct fallback).
//!
//! Exit-IP learning (`learnExit`/`traceVia`) and the provider check
//! (`checkExit`) are caller callbacks, as in the original split:
//! the backend supplies a learner that traces through the region's
//! SOCKS port and, optionally, a checker.

use crate::{
    aether_binary_pin, aether_overlay_config, aether_pt_core_pin, aether_spawn_args,
    aether_warp_psiphon_spawn_args,
    client_config, core_name, find_aether_psiphon, find_psiphon, nodes_dir,
    parse_aether_log_line, parse_notice_line, psiphon_missing, region_dir, spawn_args, store_of,
    Backend, FoundAether, FoundClient, Instance, InstanceState, Manager, Notice, PsiphonError,
    PsiphonSettings, PsiphonStatus, Result, RouteStatus, Scope, SettingsPatch, BASE_PORT,
    UPDATE_NODES_CONNECTED_WAIT_SECS, UPDATE_NODES_PORT_OFFSET, UPDATE_NODES_TIMEOUT_SECS,
};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `freePort(from, avoid)` from `original/backend/warp.ts`: first
/// bindable loopback port in `[from, from+300)`.
pub fn free_port(from: u16, avoid: &HashSet<u16>) -> Result<u16> {
    let end = from.saturating_add(300);
    for port in from..end {
        if avoid.contains(&port) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(PsiphonError::Failed(format!(
        "No free local port was found from {from} up. Free one or choose another SOCKS port."
    )))
}

/// Search folders for the bundled client. The first four are the
/// original's `folders()` order (`POLYGATE_PSIPHON_DIR`,
/// `<appDir>/psiphon`, `<appDir>/resources/psiphon`, `<exeDir>/psiphon`);
/// the rest cover the Rust/Tauri layouts: Tauri resource dir
/// (`POLYGATE_RESOURCE_DIR`, set by the desktop shell when known),
/// `<exeDir>/resources/psiphon` (NSIS/portable variants),
/// `<exeDir>/../resources/psiphon`, and `<exeDir>/../lib/Polygate/psiphon`
/// (Linux deb/AppImage: exe in `usr/bin`, resources in `usr/lib/Polygate`).
pub fn default_folders(
    env_dir: Option<&str>,
    app_dir: &Path,
    exe_dir: Option<&Path>,
    resource_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(d) = env_dir.filter(|d| !d.is_empty()) {
        push(PathBuf::from(d));
    }
    push(app_dir.join("psiphon"));
    push(app_dir.join("resources").join("psiphon"));
    if let Some(exe) = exe_dir {
        push(exe.join("psiphon"));
    }
    if let Some(resource) = resource_dir {
        push(resource.join("psiphon"));
    }
    if let Some(exe) = exe_dir {
        push(exe.join("resources").join("psiphon"));
        if let Some(parent) = exe.parent() {
            push(parent.join("resources").join("psiphon"));
            push(parent.join("lib").join("Polygate").join("psiphon"));
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Vault/state dir; per-region data lives in `<state>/psiphon/<region>`.
    pub state_dir: PathBuf,
    pub folders: Vec<PathBuf>,
    pub platform: String,
    pub arch: String,
    pub update_timeout: Duration,
    pub update_connected_wait: Duration,
    /// First restart wait after a crash (doubles, cap 120 s, 5 restarts).
    pub restart_base: Duration,
    /// Delay before an automatic new-address reconnect.
    pub renew_delay: Duration,
}

impl SupervisorConfig {
    pub fn new(state_dir: PathBuf, folders: Vec<PathBuf>) -> Self {
        let (platform, arch) = crate::host_platform_arch();
        Self {
            state_dir,
            folders,
            platform: platform.to_string(),
            arch: arch.to_string(),
            update_timeout: Duration::from_secs(UPDATE_NODES_TIMEOUT_SECS),
            update_connected_wait: Duration::from_secs(UPDATE_NODES_CONNECTED_WAIT_SECS),
            restart_base: Duration::from_millis(5000),
            renew_delay: Duration::from_millis(3000),
        }
    }

    /// Environment-anchored config, mirroring the original:
    /// `POLYGATE_PSIPHON_DIR` override, `POLYGATE_APP_DIR` (default
    /// cwd) as app dir, exe-anchored folders, and
    /// `POLYGATE_RESOURCE_DIR` when the desktop shell provides it.
    pub fn from_env(state_dir: PathBuf) -> Self {
        let app_dir = std::env::var("POLYGATE_APP_DIR")
            .ok()
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        let resource_dir = std::env::var("POLYGATE_RESOURCE_DIR")
            .ok()
            .filter(|d| !d.is_empty())
            .map(PathBuf::from);
        let folders = default_folders(
            std::env::var("POLYGATE_PSIPHON_DIR").ok().as_deref(),
            &app_dir,
            exe_dir.as_deref(),
            resource_dir.as_deref(),
        );
        Self::new(state_dir, folders)
    }
}

/// Result of the provider check of a region's new exit (`checkExit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitCheck {
    Ok,
    UsedUp { until_ms: u64 },
    Unknown,
}

type Learner = Arc<dyn Fn(&str, u16) -> Option<(String, String)> + Send + Sync>;
type Checker = Arc<dyn Fn(&str, Scope) -> ExitCheck + Send + Sync>;

struct Running {
    child: Arc<Mutex<Child>>,
    generation: u64,
    stopping: Arc<AtomicBool>,
}

struct Inner {
    manager: Manager,
    children: HashMap<String, Running>,
    epoch: u64,
    next_generation: u64,
    updating: bool,
    learning: HashSet<String>,
}

pub struct Supervisor {
    config: SupervisorConfig,
    inner: Arc<Mutex<Inner>>,
    learner: Mutex<Option<Learner>>,
    checker: Mutex<Option<Checker>>,
}

impl Supervisor {
    pub fn new(config: SupervisorConfig, settings: PsiphonSettings, route: RouteStatus) -> Self {
        let found = find_psiphon(&config.platform, &config.arch, &config.folders);
        let problem = if found.is_some() {
            String::new()
        } else {
            psiphon_missing(&config.platform, &config.arch, &config.folders)
        };
        let manager = Manager::new(
            settings,
            found.is_some(),
            problem,
            format!("{}-{}", config.platform, config.arch),
            route,
        );
        Self {
            config,
            inner: Arc::new(Mutex::new(Inner {
                manager,
                children: HashMap::new(),
                epoch: 0,
                next_generation: 0,
                updating: false,
                learning: HashSet::new(),
            })),
            learner: Mutex::new(None),
            checker: Mutex::new(None),
        }
    }

    pub fn set_learner(&self, learner: Learner) {
        *self.learner.lock().unwrap() = Some(learner);
    }
    pub fn set_checker(&self, checker: Checker) {
        *self.checker.lock().unwrap() = Some(checker);
    }

    pub fn find_client(&self) -> Option<FoundClient> {
        find_psiphon(
            &self.config.platform,
            &self.config.arch,
            &self.config.folders,
        )
    }
    pub fn missing_message(&self) -> String {
        psiphon_missing(
            &self.config.platform,
            &self.config.arch,
            &self.config.folders,
        )
    }
    pub fn installed(&self) -> bool {
        match self.effective_backend() {
            Backend::Official => self.find_client().is_some(),
            Backend::Aether | Backend::AetherWarp => self.find_aether().is_some(),
        }
    }

    pub fn find_aether(&self) -> Option<FoundAether> {
        find_aether_psiphon(&self.config.platform, &self.config.arch, &self.config.folders)
    }

    /// Selected backend, with the documented fallback: official
    /// selected but no official build for this platform (Linux
    /// arm64) and the Aether helper present -> Aether. Never a
    /// silent mid-connection switch: this only decides launches,
    /// and status reports the effective backend.
    pub fn effective_backend(&self) -> Backend {
        match self.settings().backend {
            Backend::Aether => Backend::Aether,
            Backend::AetherWarp => Backend::AetherWarp,
            Backend::Official => {
                if self.find_client().is_none() && self.find_aether().is_some() {
                    Backend::Aether
                } else {
                    Backend::Official
                }
            }
        }
    }

    fn backend_problem(&self) -> String {
        match self.effective_backend() {
            Backend::Official => self.missing_message(),
            Backend::Aether | Backend::AetherWarp => format!(
                "The Aether Psiphon backend is not in this build for {} {} \
                 (needs aether/<platform>/aether with pt/psiphon-tunnel-core beside it). \
                 Re-extract the full portable package, or switch the Psiphon backend to Official.",
                self.config.platform, self.config.arch
            ),
        }
    }

    /// Sync settings/route from the vault. Learned regions, the
    /// update timestamp and used-up marks merge instead of being
    /// overwritten by a stale vault copy (the original's
    /// `saveRegions` only ever adds; spent marks only grow until
    /// expiry/prune).
    pub fn sync_settings(&self, settings: PsiphonSettings, route: RouteStatus) {
        let mut inner = self.inner.lock().unwrap();
        let current = inner.manager.settings().clone();
        let mut next = settings.normalized();
        let mut available: Vec<String> = next.available.clone().unwrap_or_default();
        for region in current.available.clone().unwrap_or_default() {
            if !available.contains(&region) {
                available.push(region);
            }
        }
        available.sort();
        next.available = if available.is_empty() {
            None
        } else {
            Some(available)
        };
        next.updated_at = match (next.updated_at, current.updated_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if let Some(spent) = current.spent {
            let merged = next.spent.get_or_insert_with(Default::default);
            for (ip, until) in spent {
                let entry = merged.entry(ip).or_insert(0);
                *entry = (*entry).max(until);
            }
        }
        inner.manager.sync_settings(next);
        inner.manager.set_route(route);
    }

    pub fn settings(&self) -> PsiphonSettings {
        self.inner.lock().unwrap().manager.settings().clone()
    }

    pub fn status(&self) -> PsiphonStatus {
        let installed = self.installed();
        let problem = if installed {
            String::new()
        } else {
            self.backend_problem()
        };
        let backend = self.effective_backend();
        let mut inner = self.inner.lock().unwrap();
        inner.manager.set_installed(installed, problem);
        let mut status = inner.manager.status(now_ms());
        status.backend = backend.as_str().to_string();
        status
    }

    fn guard<T>(
        self: &Arc<Self>,
        name: &str,
        f: impl FnOnce(&Arc<Self>) -> Result<T>,
    ) -> Result<T> {
        {
            let mut inner = self.inner.lock().unwrap();
            if !inner.manager.busy().is_empty() {
                return Err(PsiphonError::Busy(format!(
                    "Psiphon is busy ({}). Try again in a moment.",
                    inner.manager.busy()
                )));
            }
            inner.manager.set_busy(name);
            inner.manager.set_last_error(String::new());
        }
        let result = f(self);
        let mut inner = self.inner.lock().unwrap();
        if let Err(e) = &result {
            inner.manager.set_last_error(e.to_string());
        }
        inner.manager.set_busy("");
        result
    }

    /// `psiphonConnect`: start the chosen regions, stop the others.
    /// Resolves once every region's client is running (not yet
    /// connected; readiness follows via `Tunnels` notices).
    pub fn connect(self: &Arc<Self>) -> Result<PsiphonStatus> {
        self.guard("connecting", |sup| {
            let settings = sup.settings();
            if !settings.enabled {
                return Err(PsiphonError::Invalid(
                    "Psiphon is turned off. Turn it on first.".into(),
                ));
            }
            if !sup.installed() {
                return Err(PsiphonError::NotInstalled(sup.backend_problem()));
            }
            if settings.regions.is_empty() {
                return Err(PsiphonError::Invalid("Choose at least one region.".into()));
            }
            let running_regions = sup.inner.lock().unwrap().manager.instance_regions();
            for region in running_regions {
                if !settings.regions.contains(&region) {
                    sup.stop_region(&region);
                }
            }
            for region in &settings.regions {
                let needs_start = {
                    let inner = sup.inner.lock().unwrap();
                    match inner.manager.instance(region) {
                        None => true,
                        Some(i) => i.state == InstanceState::Failed,
                    }
                };
                if needs_start {
                    if let Some(i) = sup.inner.lock().unwrap().manager.instance_mut(region) {
                        i.restarts = 0;
                    }
                    sup.start_instance(region, false)?;
                }
            }
            let in_use = sup.status_route_in_use();
            sup.inner.lock().unwrap().manager.set_route(RouteStatus {
                exists: true,
                enabled: true,
                in_use,
            });
            Ok(sup.status())
        })
    }

    fn status_route_in_use(&self) -> bool {
        // Route selection persistence is the caller's (vault); the
        // supervisor only tracks exists/enabled. Preserve in_use.
        self.inner
            .lock()
            .unwrap()
            .manager
            .status(now_ms())
            .route
            .in_use
    }

    /// `psiphonDisconnect` (explicit stop; caller restores the
    /// previous route selection in the vault).
    pub fn disconnect(self: &Arc<Self>) -> Result<PsiphonStatus> {
        self.guard("disconnecting", |sup| {
            sup.stop_all();
            let mut inner = sup.inner.lock().unwrap();
            let route = inner.manager.status(now_ms()).route;
            inner.manager.set_route(RouteStatus {
                exists: route.exists,
                enabled: false,
                in_use: false,
            });
            drop(inner);
            Ok(sup.status())
        })
    }

    /// `renewRegion`: reconnect one region fresh (usually a new exit).
    pub fn renew(self: &Arc<Self>, region: &str) -> Result<PsiphonStatus> {
        self.renew_inner(region, false)
    }

    fn renew_inner(self: &Arc<Self>, region: &str, auto: bool) -> Result<PsiphonStatus> {
        let region = region.to_ascii_uppercase();
        {
            let inner = self.inner.lock().unwrap();
            if !inner.manager.settings().regions.contains(&region) {
                return Err(PsiphonError::Invalid(format!(
                    "{region} is not one of the chosen regions"
                )));
            }
            if !auto && !inner.manager.busy().is_empty() {
                return Err(PsiphonError::Busy(format!(
                    "Psiphon is busy ({}). Try again in a moment.",
                    inner.manager.busy()
                )));
            }
            if inner.manager.instance(&region).is_none() {
                return Err(PsiphonError::NotRunning(format!(
                    "Psiphon {region} is not running. Connect Psiphon first."
                )));
            }
        }
        self.start_instance(&region, true)?;
        Ok(self.status())
    }

    /// `psiphonUpdateNodes`: one region-less client for up to the
    /// update timeout; its handshake brings current servers/regions.
    pub fn update_nodes(self: &Arc<Self>) -> Result<PsiphonStatus> {
        if matches!(self.effective_backend(), Backend::Aether | Backend::AetherWarp) {
            return Err(PsiphonError::Unsupported(
                "Update servers is not available on the Aether Psiphon backends yet: \
                 Aether has no region-less node-update run, so Polygate cannot refresh \
                 the server list through it. Switch the Psiphon backend to Official, \
                 run Update servers there, then switch back — the refreshed list is shared."
                    .into(),
            ));
        }
        self.guard("updating nodes", |sup| {
            let found = sup
                .find_client()
                .ok_or_else(|| PsiphonError::NotInstalled(sup.missing_message()))?;
            let dir = nodes_dir(&sup.config.state_dir);
            let _ = std::fs::remove_dir_all(store_of(&dir));
            let used: HashSet<u16> = sup.used_ports();
            let port = free_port(BASE_PORT + UPDATE_NODES_PORT_OFFSET, &used)?;
            let collected = Arc::new(Mutex::new((Vec::<String>::new(), false)));
            {
                sup.inner.lock().unwrap().updating = true;
            }
            let launch = sup.launch(&found, None, &dir, port, {
                let collected = Arc::clone(&collected);
                move |notice| {
                    let mut guard = collected.lock().unwrap();
                    match notice {
                        Notice::AvailableEgressRegions(regions) => guard.0 = regions.clone(),
                        Notice::Tunnels(count) if *count > 0 => guard.1 = true,
                        _ => {}
                    }
                }
            });
            let result = (|| -> Result<()> {
                let child = launch?;
                let deadline = Instant::now() + sup.config.update_timeout;
                let mut connected_at: Option<Instant> = None;
                loop {
                    let (regions, connected) = collected.lock().unwrap().clone();
                    let _ = regions;
                    if connected && connected_at.is_none() {
                        connected_at = Some(Instant::now());
                    }
                    let settled = connected_at
                        .is_some_and(|t| t.elapsed() >= sup.config.update_connected_wait);
                    let exited = child
                        .lock()
                        .unwrap()
                        .try_wait()
                        .map(|s| s.is_some())
                        .unwrap_or(true);
                    if settled || exited || Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                stop_child(&child);
                wait_child(&child, Duration::from_secs(5));
                Ok(())
            })();
            sup.inner.lock().unwrap().updating = false;
            result?;
            let (regions, connected) = collected.lock().unwrap().clone();
            if !connected && regions.is_empty() {
                return Err(PsiphonError::Failed(
                    "Psiphon could not connect to update its servers. Check this computer's connection and try again.".into(),
                ));
            }
            {
                let mut inner = sup.inner.lock().unwrap();
                inner.manager.save_regions(&regions, true);
                let mut settings = inner.manager.settings().clone();
                settings.updated_at = Some(now_ms());
                let chosen = settings.regions.clone();
                inner.manager.sync_settings(settings);
                drop(inner);
                // Regions not running pick up the new list next start.
                for region in chosen {
                    let running = sup
                        .inner
                        .lock()
                        .unwrap()
                        .manager
                        .instance(&region)
                        .is_some();
                    if !running {
                        let _ = std::fs::remove_dir_all(store_of(&region_dir(
                            &sup.config.state_dir,
                            &region,
                        )));
                    }
                }
            }
            Ok(sup.status())
        })
    }

    /// `setPsiphonSettings`: validate, persist via caller, reconcile
    /// running clients with the new region list.
    pub fn set_settings(self: &Arc<Self>, patch: &SettingsPatch) -> Result<PsiphonStatus> {
        let previous_backend = self.effective_backend();
        let next = crate::apply_settings_patch(&self.settings(), patch)?;
        let renew_off = patch.renew == Some(false);
        {
            let mut inner = self.inner.lock().unwrap();
            inner.manager.sync_settings(next.clone());
            if renew_off {
                for region in inner.manager.instance_regions() {
                    inner.manager.clear_recheck(&region);
                }
            }
        }
        if !next.enabled {
            self.stop_all();
        } else if self.effective_backend() != previous_backend
            && !self.inner.lock().unwrap().manager.instances_empty()
        {
            // Backend switched under running regions: restart each
            // region on the new backend, same ports/regions.
            for region in next.regions.clone() {
                let running = self
                    .inner
                    .lock()
                    .unwrap()
                    .manager
                    .instance(&region)
                    .is_some();
                if running {
                    let _ = self.start_instance(&region, false);
                }
            }
        } else if !self.inner.lock().unwrap().manager.instances_empty() {
            let running_regions = self.inner.lock().unwrap().manager.instance_regions();
            for region in running_regions {
                if !next.regions.contains(&region) {
                    self.stop_region(&region);
                }
            }
            for region in &next.regions {
                let running = self
                    .inner
                    .lock()
                    .unwrap()
                    .manager
                    .instance(region)
                    .is_some();
                if !running {
                    let _ = self.start_instance(region, false);
                }
            }
        }
        let running = !self.inner.lock().unwrap().manager.instances_empty() && next.enabled;
        let mut inner = self.inner.lock().unwrap();
        let route = inner.manager.status(now_ms()).route;
        inner.manager.set_route(RouteStatus {
            exists: route.exists || running,
            enabled: running,
            in_use: if patch.enabled == Some(false)
                || patch.regions.as_ref().is_some_and(|r| r.is_empty())
            {
                false
            } else {
                route.in_use
            },
        });
        drop(inner);
        Ok(self.status())
    }

    /// `stopAll`/`stopPsiphon`: kill every client, wait for exits.
    pub fn stop_all(&self) {
        let children: Vec<Arc<Mutex<Child>>> = {
            let mut inner = self.inner.lock().unwrap();
            inner.epoch += 1;
            let children = inner
                .children
                .drain()
                .map(|(_, running)| {
                    running.stopping.store(true, Ordering::SeqCst);
                    running.child
                })
                .collect();
            for region in inner.manager.instance_regions() {
                inner.manager.remove_instance(&region);
            }
            children
        };
        for child in &children {
            stop_child(child);
        }
        for child in &children {
            wait_child(child, Duration::from_secs(5));
        }
    }

    fn stop_region(&self, region: &str) {
        let child = {
            let mut inner = self.inner.lock().unwrap();
            inner.manager.remove_instance(region);
            inner.children.remove(region).map(|running| {
                running.stopping.store(true, Ordering::SeqCst);
                running.child
            })
        };
        if let Some(child) = child {
            stop_child(&child);
            wait_child(&child, Duration::from_secs(5));
        }
    }

    fn used_ports(&self) -> HashSet<u16> {
        let inner = self.inner.lock().unwrap();
        inner
            .manager
            .instance_regions()
            .iter()
            .filter_map(|r| inner.manager.instance(r).map(|i| i.port))
            .collect()
    }

    fn psiphon_assets(&self, aether: &FoundAether) -> Result<(String, Option<PathBuf>)> {
        let mut candidates: Vec<PathBuf> = self.config.folders.clone();
        if let Some(dir) = aether.aether.parent() {
            candidates.push(dir.to_path_buf());
        }
        for folder in &candidates {
            let json = folder.join("psiphon.json");
            if json.is_file() {
                let text = std::fs::read_to_string(&json)?;
                let list = folder.join("server-list.dat");
                return Ok((text, list.is_file().then_some(list)));
            }
        }
        Err(PsiphonError::NotInstalled(
            "psiphon.json (issued sponsor/channel IDs) was not found beside the \
             Psiphon or Aether folders. Re-extract the full portable package."
                .into(),
        ))
    }

    /// `launch`: emit config, spawn the client, wire notice readers.
    /// Returns the child handle; readiness arrives via notices.
    fn launch(
        &self,
        found: &FoundClient,
        region: Option<&str>,
        dir: &Path,
        port: u16,
        on_notice: impl Fn(&Notice) + Send + Sync + 'static,
    ) -> Result<Arc<Mutex<Child>>> {
        std::fs::create_dir_all(dir)?;
        let args = if matches!(self.effective_backend(), Backend::Aether | Backend::AetherWarp) {
            let region = region.ok_or_else(|| {
                PsiphonError::Unsupported(
                    "The Aether Psiphon backend runs one region per process; \
                     a region-less run is not available."
                        .into(),
                )
            })?;
            let aether = self
                .find_aether()
                .ok_or_else(|| PsiphonError::NotInstalled(self.backend_problem()))?;
            verify_pin(&aether.aether, aether_binary_pin(&self.config.platform, &self.config.arch), "Aether helper")?;
            verify_pin(&aether.pt_core, aether_pt_core_pin(&self.config.platform, &self.config.arch), "Aether pt/psiphon-tunnel-core")?;
            // Issued IDs/list: official folder when present, else
            // the copies shipped beside the Aether helper.
            let (base_text, server_list) = self.psiphon_assets(&aether)?;
            let base: serde_json::Value = serde_json::from_str(&base_text)?;
            let overlay = aether_overlay_config(&base, &self.config.platform)?;
            let overlay_file = dir.join("aether-overlay.json");
            std::fs::write(&overlay_file, overlay.to_string())?;
            let state = dir.join("aether");
            std::fs::create_dir_all(&state)?;
            if self.effective_backend() == Backend::AetherWarp {
                // Bob's exact set: DK, Psiphon bind = allocated
                // instance port (10819 was Bob's example). Own WARP
                // identity beside the region state, never shared
                // with the WARP route slots.
                let warp_bind = free_port(BASE_PORT + 50, &HashSet::from([port]))?;
                aether_warp_psiphon_spawn_args(
                    &aether.aether,
                    port,
                    warp_bind,
                    &dir.join("aether-warp.toml"),
                    &dir.join("aether-warp-masque.toml"),
                    &overlay_file,
                    &aether.pt_core,
                    &state,
                    server_list.as_deref(),
                )
            } else {
                aether_spawn_args(
                    &aether.aether,
                    port,
                    region,
                    &state,
                    &overlay_file,
                    &aether.pt_core,
                    server_list.as_deref(),
                )
            }
        } else {
            let base_text = std::fs::read_to_string(found.folder.join("psiphon.json"))?;
            let base: serde_json::Value = serde_json::from_str(&base_text)?;
            let config = client_config(&base, dir, port, region)?;
            let config_file = dir.join("polygate.config");
            std::fs::write(&config_file, config.to_string())?;
            spawn_args(
                &found.core,
                &config_file,
                &found.folder.join("server-list.dat"),
            )
        };
        let mut command = Command::new(&args[0]);
        command
            .args(&args[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|e| {
            PsiphonError::Failed(format!("The Psiphon client could not start: {e}"))
        })?;
        let on_notice = Arc::new(on_notice);
        fn spawn_reader(
            stream: impl std::io::Read + Send + 'static,
            on_notice: Arc<impl Fn(&Notice) + Send + Sync + 'static>,
        ) {
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    if let Some(notice) =
                        parse_notice_line(&line).or_else(|| parse_aether_log_line(&line))
                    {
                        on_notice(&notice);
                    }
                }
            });
        }
        if let Some(stream) = child.stdout.take() {
            spawn_reader(stream, Arc::clone(&on_notice));
        }
        if let Some(stream) = child.stderr.take() {
            spawn_reader(stream, Arc::clone(&on_notice));
        }
        Ok(Arc::new(Mutex::new(child)))
    }

    /// `startInstance`/`startOnce` for one region.
    fn start_instance(self: &Arc<Self>, region: &str, fresh: bool) -> Result<()> {
        let epoch = self.inner.lock().unwrap().epoch;
        // Stop the previous client for this region first.
        let (old_port, old_restarts, old_renewed) = {
            let inner = self.inner.lock().unwrap();
            match inner.manager.instance(region) {
                Some(i) => (Some(i.port), i.restarts, i.renewed_at.clone()),
                None => (None, 0, Vec::new()),
            }
        };
        if let Some(child) = {
            let mut inner = self.inner.lock().unwrap();
            inner.children.remove(region).map(|running| {
                running.stopping.store(true, Ordering::SeqCst);
                running.child
            })
        } {
            stop_child(&child);
            wait_child(&child, Duration::from_secs(5));
        }
        if self.inner.lock().unwrap().epoch != epoch {
            return Err(PsiphonError::Stopped);
        }
        let dir = region_dir(&self.config.state_dir, region);
        if fresh {
            // Renew = restart + wipe, both backends.
            let _ = std::fs::remove_dir_all(store_of(&dir));
            let _ = std::fs::remove_dir_all(dir.join("aether"));
        }
        {
            let updating = self.inner.lock().unwrap().updating;
            let nodes_store = store_of(&nodes_dir(&self.config.state_dir));
            if !updating && nodes_store.exists() && !store_of(&dir).exists() {
                let _ = copy_dir(&nodes_store, &store_of(&dir));
            }
        }
        let port = match old_port {
            Some(port) if !fresh => port,
            _ => {
                let mut avoid = self.used_ports();
                if let Some(old) = old_port {
                    avoid.remove(&old);
                }
                free_port(BASE_PORT, &avoid)?
            }
        };
        if self.inner.lock().unwrap().epoch != epoch {
            return Err(PsiphonError::Stopped);
        }
        let found = match self.find_client() {
            Some(found) => found,
            None if matches!(self.effective_backend(), Backend::Aether | Backend::AetherWarp) && self.find_aether().is_some() => {
                // Placeholder; launch() takes the Aether branch and
                // never touches the official core path.
                FoundClient {
                    core: PathBuf::new(),
                    folder: PathBuf::new(),
                }
            }
            None => {
                return Err(PsiphonError::NotInstalled(self.backend_problem()));
            }
        };
        let generation = {
            let mut inner = self.inner.lock().unwrap();
            inner.next_generation += 1;
            let mut instance = Instance::new(region, port);
            instance.started_at = now_ms();
            instance.restarts = old_restarts;
            instance.renewed_at = old_renewed;
            inner.manager.insert_instance(instance);
            inner.next_generation
        };
        let region_owned = region.to_string();
        let sup = Arc::clone(self);
        let launch = self.launch(&found, Some(region), &dir, port, move |notice| {
            sup.on_notice(&region_owned, generation, notice);
        });
        let child = match launch {
            Ok(child) => child,
            Err(e) => {
                let mut inner = self.inner.lock().unwrap();
                if let Some(instance) = inner.manager.instance_mut(region) {
                    instance.state = InstanceState::Failed;
                    instance.error = e.to_string();
                }
                inner.manager.remove_instance(region);
                return Err(e);
            }
        };
        let stopping = Arc::new(AtomicBool::new(false));
        {
            let mut inner = self.inner.lock().unwrap();
            // Stopped (or region unchosen) while spawning: don't revive.
            let still_wanted = inner.epoch == epoch
                && inner.manager.instance(region).is_some()
                && inner
                    .manager
                    .settings()
                    .regions
                    .contains(&region.to_string());
            if !still_wanted {
                inner.manager.remove_instance(region);
                drop(inner);
                stop_child(&child);
                return Err(PsiphonError::Stopped);
            }
            inner.children.insert(
                region.to_string(),
                Running {
                    child: Arc::clone(&child),
                    generation,
                    stopping: Arc::clone(&stopping),
                },
            );
        }
        // Exit watcher (`onExit` + restart backoff).
        let sup = Arc::clone(self);
        let region_owned = region.to_string();
        std::thread::spawn(move || {
            let code = loop {
                match child.lock().unwrap().try_wait() {
                    Ok(Some(status)) => break status.code(),
                    Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                    Err(_) => break None,
                }
            };
            sup.on_exit(&region_owned, generation, &stopping, code);
        });
        Ok(())
    }

    fn on_notice(self: &Arc<Self>, region: &str, generation: u64, notice: &Notice) {
        let became_ready = {
            let mut inner = self.inner.lock().unwrap();
            let current = inner
                .children
                .get(region)
                .is_some_and(|running| running.generation == generation);
            if !current && inner.manager.instance(region).is_none() {
                return;
            }
            inner.manager.apply_notice(region, notice, now_ms())
        };
        if became_ready {
            self.learn_exit(region);
        }
    }

    fn on_exit(
        self: &Arc<Self>,
        region: &str,
        generation: u64,
        stopping: &AtomicBool,
        code: Option<i32>,
    ) {
        if stopping.load(Ordering::SeqCst) {
            return;
        }
        let restart_wait = {
            let mut inner = self.inner.lock().unwrap();
            let current = inner
                .children
                .get(region)
                .is_some_and(|running| running.generation == generation);
            if !current {
                return;
            }
            inner.children.remove(region);
            let enabled = inner.manager.settings().enabled;
            let Some(instance) = inner.manager.instance_mut(region) else {
                return;
            };
            instance.state = InstanceState::Failed;
            instance.error = if instance.output.is_empty() {
                format!(
                    "The Psiphon client stopped (code {})",
                    code.map(|c| c.to_string()).unwrap_or_else(|| "?".into())
                )
            } else {
                instance.output.clone()
            };
            if !enabled || instance.restarts >= 5 {
                None
            } else {
                let wait = self
                    .config
                    .restart_base
                    .saturating_mul(1u32 << instance.restarts.min(10))
                    .min(Duration::from_secs(120));
                instance.restarts += 1;
                Some(wait)
            }
        };
        if let Some(wait) = restart_wait {
            let sup = Arc::clone(self);
            let region = region.to_string();
            std::thread::spawn(move || {
                std::thread::sleep(wait);
                let still_failed = sup
                    .inner
                    .lock()
                    .unwrap()
                    .manager
                    .instance(&region)
                    .is_some_and(|i| i.state == InstanceState::Failed);
                if still_failed {
                    let _ = sup.start_instance(&region, false);
                }
            });
        }
    }

    fn learn_exit(self: &Arc<Self>, region: &str) {
        let learner = self.learner.lock().unwrap().clone();
        let Some(learner) = learner else { return };
        let port = {
            let mut inner = self.inner.lock().unwrap();
            if !inner.learning.insert(region.to_string()) {
                return;
            }
            match inner.manager.instance(region) {
                Some(i) => i.port,
                None => {
                    inner.learning.remove(region);
                    return;
                }
            }
        };
        let region = region.to_string();
        // Runs on its own thread: keep it off the notice reader so
        // notices keep flowing while the trace runs.
        let sup = Arc::clone(self);
        let inner = Arc::clone(&self.inner);
        let checker = self.checker.lock().unwrap().clone();
        let renew_delay = self.config.renew_delay;
        std::thread::spawn(move || {
            let learned = learner(&region, port);
            let mut scope_to_check: Option<Scope> = None;
            let mut renew_scope: Option<Scope> = None;
            {
                let mut guard = inner.lock().unwrap();
                guard.learning.remove(&region);
                if let Some((ip, location)) = learned {
                    if guard.manager.instance(&region).is_some() {
                        guard.manager.set_exit(&region, &ip, &location);
                        if let Some(scope) = guard.manager.recheck_scope(&region) {
                            if !guard.manager.settings().renew {
                                guard.manager.clear_recheck(&region);
                            } else {
                                let spent = match scope {
                                    Scope::OpenCode => guard.manager.spent_until(&ip, now_ms()) > 0,
                                    Scope::Kilo => guard.manager.kilo_until(&ip, now_ms()) > 0,
                                    Scope::Other => false,
                                };
                                if spent {
                                    if guard.manager.note_renew_attempt(&region, scope, now_ms()) {
                                        renew_scope = Some(scope);
                                    } else {
                                        guard.manager.clear_recheck(&region);
                                    }
                                } else {
                                    scope_to_check = Some(scope);
                                }
                            }
                        }
                    }
                }
            }
            if renew_scope.is_some() {
                std::thread::sleep(renew_delay);
                let _ = sup.renew_inner(&region, true);
            }
            if let (Some(scope), Some(checker)) = (scope_to_check, checker) {
                let result = checker(&region, scope);
                let mut guard = inner.lock().unwrap();
                if guard.manager.instance(&region).is_none() {
                    return;
                }
                match result {
                    ExitCheck::UsedUp { until_ms } => {
                        guard.manager.clear_recheck(&region);
                        match scope {
                            Scope::Kilo => {
                                guard.manager.mark_kilo_limited(&region, until_ms, now_ms());
                            }
                            _ => {
                                guard.manager.mark_spent(&region, until_ms, now_ms());
                            }
                        }
                    }
                    ExitCheck::Ok => {
                        guard.manager.clear_recheck(&region);
                        if scope == Scope::OpenCode {
                            guard.manager.mark_clean(&region);
                        }
                    }
                    ExitCheck::Unknown => {
                        guard.manager.clear_recheck(&region);
                    }
                }
            } else if scope_to_check.is_some() {
                inner.lock().unwrap().manager.clear_recheck(&region);
            }
        });
    }

    // --- picking / exit-group surface (delegates to Manager) ---

    pub fn pick(&self, tried: &HashSet<String>, scope: Scope) -> Option<crate::Pick> {
        self.inner
            .lock()
            .unwrap()
            .manager
            .pick(tried, scope, now_ms())
    }
    pub fn ready(&self, scope: Scope) -> usize {
        self.inner.lock().unwrap().manager.ready(scope, now_ms())
    }
    pub fn live(&self) -> usize {
        self.inner.lock().unwrap().manager.live()
    }
    pub fn unavailable(&self, scope: Scope) -> String {
        self.inner
            .lock()
            .unwrap()
            .manager
            .unavailable(scope, now_ms())
    }
    pub fn virtual_route(&self, region: &str) -> Option<crate::VirtualRoute> {
        self.inner.lock().unwrap().manager.virtual_route(region)
    }
    pub fn regions_ready(&self) -> Vec<(String, String)> {
        self.inner.lock().unwrap().manager.regions_ready()
    }
    pub fn running(&self) -> bool {
        !self.inner.lock().unwrap().manager.instances_empty()
    }

    /// `psiphonSpent`: mark + automatic new address when allowed.
    /// Returns whether a renew was scheduled (caller/monitor drives
    /// it after `renew_delay`; see backend monitor).
    pub fn mark_spent(&self, region: &str, until_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .manager
            .mark_spent(region, until_ms, now_ms())
    }
    pub fn mark_kilo_limited(&self, region: &str, until_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .manager
            .mark_kilo_limited(region, until_ms, now_ms())
    }
    pub fn mark_clean(&self, region: &str) {
        self.inner.lock().unwrap().manager.mark_clean(region);
    }
    /// `psiphonFailed`: true when the region should be renewed.
    pub fn note_failure(&self, region: &str) -> bool {
        self.inner.lock().unwrap().manager.note_failure(region)
    }
    pub fn note_ok(&self, region: &str) {
        self.inner.lock().unwrap().manager.note_ok(region);
    }
    pub fn prune_spent(&self) {
        self.inner.lock().unwrap().manager.prune_spent(now_ms());
    }
    /// Regions whose exit IP is still unknown (monitor re-learns).
    pub fn ready_without_exit(&self) -> Vec<String> {
        let inner = self.inner.lock().unwrap();
        inner
            .manager
            .instance_regions()
            .into_iter()
            .filter(|region| {
                inner
                    .manager
                    .instance(region)
                    .is_some_and(|i| i.state == InstanceState::Ready && i.exit_ip.is_empty())
            })
            .collect()
    }
    pub fn relearn_exit(self: &Arc<Self>, region: &str) {
        self.learn_exit(region);
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if let Ok(inner) = self.inner.lock() {
            for running in inner.children.values() {
                running.stopping.store(true, Ordering::SeqCst);
                stop_child(&running.child);
            }
        }
    }
}

fn verify_pin(path: &Path, pin: Option<&str>, what: &str) -> Result<()> {
    let Some(pin) = pin else { return Ok(()) };
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if digest != pin {
        return Err(PsiphonError::Failed(format!(
            "The {what} at {} does not match its pinned SHA-256; refusing to run it. \
             Re-extract the full portable package.",
            path.display()
        )));
    }
    Ok(())
}

fn stop_child(child: &Arc<Mutex<Child>>) {
    if let Ok(mut child) = child.lock() {
        let _ = child.kill();
    }
}

fn wait_child(child: &Arc<Mutex<Child>>, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        match child.lock().unwrap().try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Platform gate wording check helper for tests/callers.
pub fn platform_supported(platform: &str, arch: &str) -> bool {
    !core_name(platform, arch).is_empty()
}

/// `traceVia` (warp.ts) for a Psiphon region: fetch Cloudflare's
/// trace endpoint through the region's local SOCKS port and return
/// `(exit_ip, location)`. The original fetches
/// `https://1.1.1.1/cdn-cgi/trace` (or `POLYGATE_WARP_TRACE_URL`);
/// this synchronous helper uses plain HTTP to `cloudflare.com`
/// because the crate has no TLS client — the trace body is the same
/// `ip=`/`loc=` lines either way, and it only ever travels inside
/// the Psiphon tunnel. `POLYGATE_WARP_TRACE_URL` with an `http://`
/// URL overrides host/path. Any failure returns `None` (the exit
/// stays unknown; picking does not depend on it).
pub fn learn_exit_via_socks(socks_port: u16) -> Option<(String, String)> {
    let (host, port, path) = match std::env::var("POLYGATE_WARP_TRACE_URL") {
        Ok(url) if url.starts_with("http://") => {
            let rest = &url["http://".len()..];
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/cdn-cgi/trace"),
            };
            let (host, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()?),
                None => (authority.to_string(), 80),
            };
            (host, port, path.to_string())
        }
        _ => (
            "cloudflare.com".to_string(),
            80,
            "/cdn-cgi/trace".to_string(),
        ),
    };
    trace_via_socks(socks_port, &host, port, &path)
}

pub fn trace_via_socks(
    socks_port: u16,
    host: &str,
    port: u16,
    path: &str,
) -> Option<(String, String)> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", socks_port)).ok()?;
    let timeout = Some(Duration::from_secs(20));
    stream.set_read_timeout(timeout).ok()?;
    stream.set_write_timeout(timeout).ok()?;
    // SOCKS5 no-auth greeting + CONNECT by domain name.
    stream.write_all(&[5, 1, 0]).ok()?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).ok()?;
    if greeting != [5, 0] {
        return None;
    }
    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        return None;
    }
    let mut request = vec![5, 1, 0, 3, host_bytes.len() as u8];
    request.extend_from_slice(host_bytes);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).ok()?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).ok()?;
    if head[0] != 5 || head[1] != 0 {
        return None;
    }
    let skip = match head[3] {
        1 => 4,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).ok()?;
            len[0] as usize
        }
        4 => 16,
        _ => return None,
    };
    let mut rest = vec![0u8; skip + 2];
    stream.read_exact(&mut rest).ok()?;
    let http = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\n\r\n");
    stream.write_all(http.as_bytes()).ok()?;
    let mut body = String::new();
    stream.read_to_string(&mut body).ok()?;
    let pick = |key: &str| {
        body.lines()
            .find_map(|line| line.trim().strip_prefix(key).map(str::to_string))
            .unwrap_or_default()
    };
    let ip = pick("ip=");
    if ip.is_empty() {
        return None;
    }
    Some((ip, pick("loc=")))
}
