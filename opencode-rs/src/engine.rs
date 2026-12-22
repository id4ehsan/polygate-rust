//! Engine lifecycle replacement logic (`agent-engine.ts` run path):
//! status, spawn arguments, crash/restart policy, config-file writing and
//! tamper detection. Process ownership itself (async supervision, timers,
//! file watching) belongs to the backend core; the decisions it must make
//! are modelled here so they can be tested offline.

use crate::config::{engine_config, EngineConfigOptions, EnginePaths, PLUGIN_NAME, PLUGIN_SOURCE};
use crate::install::sha256_hex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const HEALTH_TIMEOUT_MS: u64 = 30_000;
pub const RESTART_DELAYS_MS: [u64; 5] = [1_000, 2_000, 5_000, 10_000, 30_000];
pub const CRASH_WINDOW_MS: u64 = 10 * 60_000;
pub const MAX_CRASHES: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineState {
    NotInstalled,
    Installing,
    Installed,
    Starting,
    Running,
    Restarting,
    Stopping,
    Failed,
    /// Internal idle; presented as installed/not_installed.
    Idle,
}

impl EngineState {
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineState::NotInstalled => "not_installed",
            EngineState::Installing => "installing",
            EngineState::Installed => "installed",
            EngineState::Starting => "starting",
            EngineState::Running => "running",
            EngineState::Restarting => "restarting",
            EngineState::Stopping => "stopping",
            EngineState::Failed => "failed",
            EngineState::Idle => "idle",
        }
    }
    /// `engineStatus()`: idle is presented by whether an engine is installed.
    pub fn presented(&self, installed: bool) -> EngineState {
        if *self == EngineState::Idle {
            if installed {
                EngineState::Installed
            } else {
                EngineState::NotInstalled
            }
        } else {
            *self
        }
    }
}

/// Spawn arguments: `opencode serve --hostname 127.0.0.1 --port <port>`,
/// cwd = engine home, stdout/stderr appended to `engine.log` (rotated at
/// 5 MiB by the caller), stdin ignored, window hidden on Windows.
pub fn serve_args(port: u16) -> Vec<String> {
    vec![
        "serve".to_string(),
        "--hostname".to_string(),
        "127.0.0.1".to_string(),
        "--port".to_string(),
        port.to_string(),
    ]
}

pub fn serve_command(exe: &Path, port: u16, paths: &EnginePaths) -> Command {
    let mut cmd = Command::new(exe);
    cmd.args(serve_args(port)).current_dir(&paths.home);
    cmd
}

/// Kill the engine tree: `taskkill /pid <pid> /T /F` on Windows (the
/// engine spawns shell children), plain kill elsewhere. Returns whether
/// the tree-kill command succeeded; the caller falls back to killing the
/// direct child, as `killTree` does.
#[cfg(windows)]
pub fn kill_tree(pid: u32, system_root: &str) -> bool {
    let taskkill = Path::new(system_root).join("System32").join("taskkill.exe");
    let mut cmd = Command::new(taskkill);
    cmd.args(["/pid", &pid.to_string(), "/T", "/F"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.status().map(|s| s.success()).unwrap_or(false)
}

#[cfg(not(windows))]
pub fn kill_tree(_pid: u32, _system_root: &str) -> bool {
    false
}

/// Crash/restart policy (`onExit`): restart after a growing delay, give up
/// after more than [`MAX_CRASHES`] crashes inside [`CRASH_WINDOW_MS`].
#[derive(Debug, Default, Clone)]
pub struct CrashPolicy {
    crashes: Vec<u64>,
    pub restarts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartDecision {
    Restart { delay_ms: u64, restarts: u64 },
    GiveUp { crashes: usize },
}

impl CrashPolicy {
    pub fn new() -> Self {
        Self::default()
    }
    /// A user-requested start begins a fresh count.
    pub fn reset(&mut self) {
        self.crashes.clear();
        self.restarts = 0;
    }
    pub fn on_crash(&mut self, now_ms: u64) -> RestartDecision {
        self.crashes
            .retain(|t| now_ms.saturating_sub(*t) < CRASH_WINDOW_MS);
        self.crashes.push(now_ms);
        if self.crashes.len() > MAX_CRASHES {
            return RestartDecision::GiveUp {
                crashes: self.crashes.len(),
            };
        }
        self.restarts += 1;
        let idx = (self.crashes.len() - 1).min(RESTART_DELAYS_MS.len() - 1);
        RestartDecision::Restart {
            delay_ms: RESTART_DELAYS_MS[idx],
            restarts: self.restarts,
        }
    }
}

/// The three files Polygate writes into the config dir, with the SHA-256
/// of each (the config watch compares against these; OpenCode reloads its
/// config the moment it changes, so any other change stops the engine).
pub struct WrittenConfig {
    pub cfg: Value,
    pub hashes: BTreeMap<PathBuf, String>,
    pub files: Vec<(PathBuf, String)>,
}

fn stringify_one_space(value: &Value) -> String {
    // JSON.stringify(value, null, 1) in the original.
    let mut out = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
    serde::Serialize::serialize(value, &mut ser).unwrap_or_default();
    String::from_utf8(out).unwrap_or_default()
}

pub fn config_files(paths: &EnginePaths, cfg: &Value) -> Vec<(PathBuf, String)> {
    let plugin_dir = paths.config_dir.join(PLUGIN_NAME);
    vec![
        (
            paths.config_dir.join("opencode.json"),
            stringify_one_space(cfg),
        ),
        (
            plugin_dir.join("package.json"),
            stringify_one_space(&serde_json::json!({
                "name": PLUGIN_NAME,
                "version": "1.0.0",
                "type": "module",
                "main": "index.js",
                "exports": { ".": "./index.js" },
            })),
        ),
        (plugin_dir.join("index.js"), PLUGIN_SOURCE.to_string()),
    ]
}

/// Build the config and its file set without touching disk. The caller
/// creates the directories, removes anything else in the config folders
/// (the engine would read it too), writes atomically, then watches.
pub fn prepare_config(paths: &EnginePaths, options: &EngineConfigOptions) -> WrittenConfig {
    let cfg = engine_config(options);
    let files = config_files(paths, &cfg);
    let hashes = files
        .iter()
        .map(|(path, text)| (path.clone(), sha256_hex(text.as_bytes())))
        .collect();
    WrittenConfig { cfg, hashes, files }
}

/// `configChanges`: files in the config folders that are not exactly what
/// Polygate wrote — changed, removed, or added. Non-empty means tampered:
/// stop the engine.
pub fn config_changes(paths: &EnginePaths, written: &BTreeMap<PathBuf, String>) -> Vec<String> {
    let mut out = Vec::new();
    for dir in [paths.config_dir.clone(), paths.config_dir.join(PLUGIN_NAME)] {
        match std::fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let file = entry.path();
                    let is_plugin_dir = dir == paths.config_dir && entry.file_name() == PLUGIN_NAME;
                    if !is_plugin_dir && !written.contains_key(&file) {
                        out.push(format!("{} was added", file.display()));
                    }
                }
            }
            Err(_) => out.push(format!("{} was removed", dir.display())),
        }
    }
    for (file, hash) in written {
        let now = std::fs::read(file)
            .map(|b| sha256_hex(&b))
            .unwrap_or_default();
        if now != *hash {
            out.push(format!(
                "{} was {}",
                file.display(),
                if now.is_empty() { "removed" } else { "changed" }
            ));
        }
    }
    out
}

/// Snapshot/undo availability wording (`snapshotCheck`): checked at each
/// start with a bare Git repo at snapshot depth; failure hides Undo rather
/// than offering one that silently does nothing.
pub fn snapshot_problem(
    git_error: Option<&str>,
    rev_ok: bool,
    stderr_first_line: &str,
) -> Option<String> {
    if let Some(err) = git_error {
        let _ = err;
        return Some("Git is not installed, so the agent cannot undo its changes.".to_string());
    }
    if rev_ok {
        None
    } else {
        Some(format!(
            "Git cannot use the snapshot folder: {stderr_first_line}"
        ))
    }
}
