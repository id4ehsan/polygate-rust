//! OpenCode sidecar lifecycle: making sure the bundled engine dies
//! with Polygate (Bob, 2026-12-20: "It doesn't close opencode.exe on
//! program close").
//!
//! The original Electron app awaited `stopEngine()` (a `taskkill /T
//! /F` tree-kill) inside `before-quit` before `app.exit(0)`, with a
//! 12 s force-kill of the gateway child as backstop. The Rust port
//! runs the gateway in-process and every quit path (tray Exit,
//! window close, `/admin/shutdown`, Ctrl-C) exited without ever
//! calling the engine supervisor's `stop()`/`shutdown()`, and the
//! child was in no Windows Job Object, so it simply survived.
//!
//! Three layers now, in order of strength:
//!
//! 1. Explicit termination on every quit path
//!    ([`crate::agent_engine::EngineManager::terminate_blocking`],
//!    wired from the desktop shell, the `/admin/shutdown` hook
//!    wrapper and the backend binary's signal path). Bounded wait.
//! 2. A Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
//!    assigned at spawn ([`KillOnCloseJob`]): the kernel kills the
//!    engine tree when Polygate's process dies for *any* reason,
//!    including Task Manager "End task", because the last job handle
//!    closes with the process. On Unix the engine is spawned as its
//!    own process-group leader so the whole tree can be signalled.
//! 3. A pid file in the agent root (`engine.pid.json`, written at
//!    spawn, removed on clean stop) plus startup orphan cleanup
//!    ([`cleanup_orphaned_engine`]) for the cases layers 1-2 cannot
//!    cover (job assignment failed, pre-fix orphan, power loss with
//!    the engine somehow surviving). Cleanup only ever kills a
//!    process whose exe path *and* creation identity match the
//!    record this Polygate wrote, whose recorded parent is gone, and
//!    which is not owned by another still-running Polygate instance.
//!    A user's own independent `opencode` (different exe path, or no
//!    pid file at all) is never touched. The engine password is
//!    deliberately NOT stored in the pid file, so no password check
//!    is possible at cleanup time; exe path + creation time + port
//!    is the identity instead (port listening is required as a
//!    fallback when no creation identity was recorded).
//!
//! Residual: if Polygate is killed *and* job assignment had failed
//! *and* the pid file was deleted/corrupted, the orphan survives
//! until manually closed. Nothing can distinguish it from a user's
//! own engine then, and killing by name would be worse.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What Polygate records about the engine it spawned. Written at
/// spawn (before the health check, so a crash during start is still
/// covered), removed when the child is reaped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnginePidRecord {
    pub pid: u32,
    /// Absolute path of the exe Polygate spawned (bundled or
    /// user-installed engine, never a PATH lookup).
    pub exe: String,
    pub port: u16,
    /// The Polygate process that spawned it.
    pub parent_pid: u32,
    pub started_at_ms: u64,
    /// OS creation identity of the child at spawn (Windows FILETIME,
    /// Linux boot-id + /proc starttime). The pid-reuse guard: a
    /// later process reusing the pid has a different creation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation: Option<String>,
}

pub fn pid_file_path(agent_root: &Path) -> PathBuf {
    agent_root.join("engine.pid.json")
}

/// Atomic write (temp + rename), owner-only on Unix. Best effort:
/// a failed pid file must not stop the engine starting (the job
/// object and explicit quit paths still apply).
pub fn write_pid_record(agent_root: &Path, record: &EnginePidRecord) -> std::io::Result<()> {
    write_pid_record_file(&pid_file_path(agent_root), record)
}

/// Same atomic record at an explicit path (Aether slots reuse the
/// OpenCode orphan machinery: `warp/aether-<n>.pid.json`).
pub fn write_pid_record_file(file: &Path, record: &EnginePidRecord) -> std::io::Result<()> {
    let agent_root = file.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(agent_root)?;
    let file = file.to_path_buf();
    let tmp = agent_root.join(format!(
        ".{}.tmp-{}",
        file.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let body = serde_json::to_string(record).unwrap_or_default();
    let write = (|| -> std::io::Result<()> {
        std::fs::write(&tmp, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &file)
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

pub fn read_pid_record(agent_root: &Path) -> Option<EnginePidRecord> {
    read_pid_record_file(&pid_file_path(agent_root))
}

pub fn read_pid_record_file(file: &Path) -> Option<EnginePidRecord> {
    let bytes = std::fs::read(file).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Remove the pid file. With `expected_pid`, only when the record on
/// disk still names that pid — a newer engine's record must never be
/// deleted by an older child's teardown.
pub fn remove_pid_record(agent_root: &Path, expected_pid: Option<u32>) {
    remove_pid_record_file(&pid_file_path(agent_root), expected_pid);
}

pub fn remove_pid_record_file(file: &Path, expected_pid: Option<u32>) {
    if let Some(expected) = expected_pid {
        match read_pid_record_file(file) {
            Some(record) if record.pid == expected => {}
            _ => return,
        }
    }
    let _ = std::fs::remove_file(file);
}

// --- Process identity ------------------------------------------------------

/// What the OS says about a pid right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessProbe {
    /// No such process (or it has exited).
    Dead,
    /// Alive; fields are `None` when the OS would not disclose them.
    Alive {
        exe: Option<PathBuf>,
        creation: Option<String>,
    },
    /// Could not determine (access denied, no /proc, …). Never kill
    /// on this evidence.
    Unknown,
}

pub fn probe_process(pid: u32) -> ProcessProbe {
    if pid == 0 {
        return ProcessProbe::Dead;
    }
    #[cfg(windows)]
    {
        windows_probe(pid)
    }
    #[cfg(unix)]
    {
        unix_probe(pid)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        ProcessProbe::Unknown
    }
}

/// Creation identity of a live process, for the pid record.
pub fn process_creation(pid: u32) -> Option<String> {
    match probe_process(pid) {
        ProcessProbe::Alive { creation, .. } => creation,
        _ => None,
    }
}

#[cfg(unix)]
fn unix_probe(pid: u32) -> ProcessProbe {
    // Linux /proc is the only Unix source of exe + start time we
    // have without new deps; elsewhere fall back to kill(pid, 0).
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if proc_dir.exists() {
        if let Ok(stat) = std::fs::read_to_string(proc_dir.join("stat")) {
            // comm is parenthesised and may contain spaces/parens;
            // fields after the last ')' start at field 3 (state).
            if let Some(rest) = stat.rsplit(')').next() {
                let fields: Vec<&str> = rest.split_whitespace().collect();
                if fields.first() == Some(&"Z") {
                    return ProcessProbe::Dead; // zombie: already exited
                }
                // starttime is field 22 => index 19 after comm.
                let creation = fields.get(19).map(|start| {
                    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                        .map(|b| b.trim().to_string())
                        .unwrap_or_default();
                    format!("{boot}:{start}")
                });
                let exe = std::fs::read_link(proc_dir.join("exe")).ok().map(|p| {
                    // A deleted-but-running exe reads "… (deleted)".
                    let text = p.to_string_lossy();
                    PathBuf::from(text.strip_suffix(" (deleted)").unwrap_or(&text))
                });
                return ProcessProbe::Alive { exe, creation };
            }
        }
        // /proc entry exists but unreadable: alive, identity unknown.
        return ProcessProbe::Alive {
            exe: None,
            creation: None,
        };
    }
    // No /proc entry: either dead, or a Unix without /proc.
    match unix_kill(pid as i32, 0) {
        Ok(()) => ProcessProbe::Alive {
            exe: None,
            creation: None,
        },
        Err(1) => ProcessProbe::Alive {
            // EPERM: exists, owned by someone else.
            exe: None,
            creation: None,
        },
        Err(_) => ProcessProbe::Dead, // ESRCH and friends
    }
}

/// `kill(2)` via the same extern pattern the rest of the backend
/// uses (no libc dep). `Err(errno)`.
#[cfg(unix)]
fn unix_kill(pid: i32, signal: i32) -> Result<(), i32> {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if unsafe { kill(pid, signal) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
    }
}

/// Process-group id from /proc, when available. Group-kill is only
/// safe when the engine leads its own group (see module docs).
#[cfg(unix)]
fn unix_pgrp(pid: u32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit(')').next()?;
    // pgrp is field 5 => index 2 after comm.
    rest.split_whitespace().nth(2)?.parse().ok()
}

#[cfg(windows)]
fn windows_probe(pid: u32) -> ProcessProbe {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        );
        if handle.is_null() {
            return match GetLastError() {
                ERROR_INVALID_PARAMETER => ProcessProbe::Dead,
                ERROR_ACCESS_DENIED => ProcessProbe::Alive {
                    exe: None,
                    creation: None,
                },
                _ => ProcessProbe::Unknown,
            };
        }
        // Signalled handle = process has exited (pid not yet reused,
        // or the handle would name the new process — creation/exe
        // checks below then decide).
        if WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 {
            CloseHandle(handle);
            return ProcessProbe::Dead;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let exe =
            if QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
                != 0
            {
                Some(PathBuf::from(String::from_utf16_lossy(
                    &buf[..len as usize],
                )))
            } else {
                None
            };
        let mut creation = windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        let creation = if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
            != 0
        {
            let ticks = ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
            Some(ticks.to_string())
        } else {
            None
        };
        CloseHandle(handle);
        ProcessProbe::Alive { exe, creation }
    }
}

// --- Windows Job Object (kill-on-close) ------------------------------------

/// A job object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assigned
/// to the engine child at spawn. The handle is held by the
/// supervisor for exactly the child's lifetime; when Polygate's
/// process dies — clean exit, crash, Task Manager kill — the last
/// handle closes and the kernel terminates every process in the job
/// (the engine and the shell children it spawned, unless one
/// explicitly breaks away from the job, which OpenCode does not).
#[cfg(windows)]
pub struct KillOnCloseJob {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// The handle is owned exclusively (the supervisor keeps it behind a
// Mutex); moving it between threads is fine.
#[cfg(windows)]
unsafe impl Send for KillOnCloseJob {}

#[cfg(windows)]
impl KillOnCloseJob {
    /// Create the job and assign the child process handle to it.
    /// `None` on any failure — the caller falls back to explicit
    /// termination + pid-file cleanup, never to not starting.
    ///
    /// Note the small race: assignment happens just after spawn, so
    /// a grandchild spawned in the first milliseconds could escape
    /// the job. OpenCode spawns shell children only for agent tool
    /// calls, long after start; the explicit tree-kill on quit
    /// covers the rest. (CREATE_SUSPENDED + ResumeThread would
    /// close it but tokio does not expose the thread handle.)
    pub fn assign(child: std::os::windows::io::RawHandle) -> Option<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let configured = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) != 0;
            let assigned = configured && AssignProcessToJobObject(job, child as _) != 0;
            if !assigned {
                CloseHandle(job);
                return None;
            }
            Some(KillOnCloseJob { handle: job })
        }
    }
}

#[cfg(windows)]
impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

// --- Tree kill ---------------------------------------------------------------

/// Terminate a process and its descendants, bounded by `timeout`
/// (Windows `taskkill /T /F`, as the original; Unix SIGKILL to the
/// process group when the target leads it, else to the pid alone).
/// Returns whether the kill was issued/confirmed — callers poll
/// [`probe_process`] for actual death where they own no child handle.
pub fn kill_process_tree(pid: u32, timeout: Duration) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        // taskkill has no timeout of its own; bound it on a thread
        // so a hung taskkill cannot hang Polygate's exit.
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(opencode_rs::engine::kill_tree(pid, &root));
        });
        rx.recv_timeout(timeout).unwrap_or(false)
    }
    #[cfg(unix)]
    {
        let _ = timeout;
        // Group-kill only when the target leads its group (our
        // spawn sets process_group(0)). A pre-fix orphan sat in
        // Polygate's old group; kill(-pid) there could name an
        // unrelated group whose leader died and whose pgid the
        // engine's pid later reused.
        let group = unix_pgrp(pid) == Some(pid as i32);
        let mut ok = false;
        if group {
            ok = unix_kill(-(pid as i32), 9).is_ok();
        }
        // Always signal the pid itself too (group kill may have
        // raced a reparented descendant; the root must die).
        ok = unix_kill(pid as i32, 9).is_ok() || ok;
        ok
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pid, timeout);
        false
    }
}

/// Poll until the pid is dead or `timeout` passes.
pub fn wait_process_dead(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if probe_process(pid) == ProcessProbe::Dead {
            return true;
        }
        if Instant::now() >= deadline {
            return probe_process(pid) == ProcessProbe::Dead;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn port_listening(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(250),
    )
    .is_ok()
}

// --- Orphan decision (pure) --------------------------------------------------

/// Exe-path comparison. Windows: case-insensitive, `/` == `\`,
/// `\\?\` verbatim prefix ignored. Unix: exact (after the same
/// prefix trim, which never occurs there).
pub fn exe_paths_match(a: &str, b: &str, windows: bool) -> bool {
    fn normalise(path: &str, windows: bool) -> String {
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        if windows {
            path.replace('/', "\\").to_lowercase()
        } else {
            path.to_string()
        }
    }
    !a.is_empty() && normalise(a, windows) == normalise(b, windows)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrphanDecision {
    /// Verified as our orphaned engine: terminate its tree.
    Kill,
    /// Record is stale (dead pid, pid reused, someone else's
    /// process): delete the record, kill nothing.
    RemoveStale(&'static str),
    /// Cannot verify, or owned by a live Polygate: kill nothing,
    /// keep the record for a later startup.
    Keep(&'static str),
}

/// Everything the decision needs, gathered by the caller so this
/// stays pure and unit-testable.
pub struct OrphanObservation {
    pub engine: ProcessProbe,
    /// The recorded parent is alive and is a Polygate exe (another
    /// instance owns this engine), or its identity could not be
    /// checked while it is alive.
    pub parent_alive: bool,
    /// Only consulted when no creation identity is available.
    pub port_listening: Option<bool>,
}

pub fn decide_orphan(
    record: &EnginePidRecord,
    current_pid: u32,
    observation: &OrphanObservation,
) -> OrphanDecision {
    if record.pid == current_pid || record.parent_pid == current_pid {
        return OrphanDecision::Keep("engine belongs to this Polygate process");
    }
    if observation.parent_alive {
        return OrphanDecision::Keep("engine belongs to a running Polygate instance");
    }
    let (exe, creation) = match &observation.engine {
        ProcessProbe::Dead => return OrphanDecision::RemoveStale("engine already exited"),
        ProcessProbe::Unknown => {
            return OrphanDecision::Keep("engine process could not be identified")
        }
        ProcessProbe::Alive { exe, creation } => (exe, creation),
    };
    let Some(exe) = exe else {
        return OrphanDecision::Keep("engine exe path could not be read");
    };
    if !exe_paths_match(&record.exe, &exe.to_string_lossy(), cfg!(windows)) {
        // Pid reused, or the user's own opencode from another
        // install: not ours to kill.
        return OrphanDecision::RemoveStale("pid now belongs to a different program");
    }
    match (&record.creation, creation) {
        (Some(recorded), Some(observed)) => {
            if recorded != observed {
                // Same exe, different process: pid was reused by a
                // later engine (possibly the user's own run of the
                // bundled exe). Not the one we spawned.
                return OrphanDecision::RemoveStale("pid was reused by a newer process");
            }
        }
        _ => {
            // No creation identity to compare (record written before
            // it was captured, or OS would not disclose it): require
            // the recorded loopback port to still be serving as the
            // second identity factor, else leave it alone.
            if observation.port_listening != Some(true) {
                return OrphanDecision::Keep(
                    "no creation identity and recorded port is not listening",
                );
            }
        }
    }
    OrphanDecision::Kill
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupOutcome {
    NoRecord,
    Killed(u32),
    KillFailed(u32),
    RemovedStale(&'static str),
    Kept(&'static str),
}

/// Startup orphan cleanup: if a previous Polygate instance left its
/// engine running (crash, kill, pre-fix build), terminate exactly
/// that process tree. See module docs for the identity rules.
pub fn cleanup_orphaned_engine(agent_root: &Path, current_exe: Option<&Path>) -> CleanupOutcome {
    cleanup_orphaned_record(&pid_file_path(agent_root), current_exe)
}

/// Orphan cleanup for an explicit pid-record path (Aether slots).
/// Identity rules identical to the engine's: exe + creation match,
/// recorded parent gone, never a user's own same-name process.
pub fn cleanup_orphaned_record(file: &Path, current_exe: Option<&Path>) -> CleanupOutcome {
    let file = file.to_path_buf();
    if !file.exists() {
        return CleanupOutcome::NoRecord;
    }
    let Some(record) = read_pid_record_file(&file) else {
        // Unreadable record identifies nothing; it can only mislead.
        let _ = std::fs::remove_file(&file);
        return CleanupOutcome::RemovedStale("unreadable pid record");
    };
    let engine = probe_process(record.pid);
    let parent_alive = record.parent_pid != std::process::id()
        && match probe_process(record.parent_pid) {
            ProcessProbe::Dead => false,
            ProcessProbe::Unknown => true, // cannot prove it is gone
            ProcessProbe::Alive { exe, .. } => match (exe, current_exe) {
                (Some(exe), Some(current)) => {
                    exe_paths_match(
                        &exe.to_string_lossy(),
                        &current.to_string_lossy(),
                        cfg!(windows),
                    ) || exe
                        .file_name()
                        .map(|name| name.to_string_lossy().to_lowercase().contains("polygate"))
                        .unwrap_or(false)
                    // ^ Another Polygate install/version (different
                    // path, same product) still running owns it.
                }
                // Parent alive but identity unverifiable: assume a
                // running Polygate owns the engine.
                _ => true,
            },
        };
    let needs_port = matches!(
        (&record.creation, &engine),
        (None, ProcessProbe::Alive { .. }) | (Some(_), ProcessProbe::Alive { creation: None, .. })
    );
    let observation = OrphanObservation {
        engine,
        parent_alive,
        port_listening: needs_port.then(|| port_listening(record.port)),
    };
    match decide_orphan(&record, std::process::id(), &observation) {
        OrphanDecision::Kill => {
            kill_process_tree(record.pid, Duration::from_secs(5));
            if wait_process_dead(record.pid, Duration::from_secs(5)) {
                remove_pid_record_file(&file, Some(record.pid));
                CleanupOutcome::Killed(record.pid)
            } else {
                // Keep the record: next startup retries.
                CleanupOutcome::KillFailed(record.pid)
            }
        }
        OrphanDecision::RemoveStale(reason) => {
            remove_pid_record_file(&file, Some(record.pid));
            CleanupOutcome::RemovedStale(reason)
        }
        OrphanDecision::Keep(reason) => CleanupOutcome::Kept(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> EnginePidRecord {
        EnginePidRecord {
            pid: 4242,
            exe: "/opt/polygate/agent/2.6.6/opencode.exe".into(),
            port: 51234,
            parent_pid: 1111,
            started_at_ms: 1_700_000_000_000,
            creation: Some("boot:12345".into()),
        }
    }

    fn alive(exe: &str, creation: Option<&str>) -> OrphanObservation {
        OrphanObservation {
            engine: ProcessProbe::Alive {
                exe: Some(PathBuf::from(exe)),
                creation: creation.map(str::to_string),
            },
            parent_alive: false,
            port_listening: None,
        }
    }

    #[test]
    fn verified_orphan_is_killed() {
        let obs = alive("/opt/polygate/agent/2.6.6/opencode.exe", Some("boot:12345"));
        assert_eq!(decide_orphan(&record(), 9999, &obs), OrphanDecision::Kill);
    }

    #[test]
    fn different_exe_is_never_killed() {
        // The user's own opencode install reusing the pid.
        let obs = alive("/home/bob/.opencode/bin/opencode.exe", Some("boot:12345"));
        assert!(matches!(
            decide_orphan(&record(), 9999, &obs),
            OrphanDecision::RemoveStale(_)
        ));
    }

    #[test]
    fn dead_pid_is_stale() {
        let obs = OrphanObservation {
            engine: ProcessProbe::Dead,
            parent_alive: false,
            port_listening: None,
        };
        assert!(matches!(
            decide_orphan(&record(), 9999, &obs),
            OrphanDecision::RemoveStale(_)
        ));
    }

    #[test]
    fn pid_reuse_same_exe_is_never_killed() {
        let obs = alive("/opt/polygate/agent/2.6.6/opencode.exe", Some("boot:99999"));
        assert!(matches!(
            decide_orphan(&record(), 9999, &obs),
            OrphanDecision::RemoveStale(_)
        ));
    }

    #[test]
    fn live_parent_or_own_process_keeps_engine() {
        let mut obs = alive("/opt/polygate/agent/2.6.6/opencode.exe", Some("boot:12345"));
        obs.parent_alive = true;
        assert!(matches!(
            decide_orphan(&record(), 9999, &obs),
            OrphanDecision::Keep(_)
        ));
        // Record written by this very process (manager recreated).
        let obs = alive("/opt/polygate/agent/2.6.6/opencode.exe", Some("boot:12345"));
        assert!(matches!(
            decide_orphan(&record(), 1111, &obs),
            OrphanDecision::Keep(_)
        ));
    }

    #[test]
    fn unknown_identity_is_never_killed() {
        for engine in [
            ProcessProbe::Unknown,
            ProcessProbe::Alive {
                exe: None,
                creation: None,
            },
        ] {
            let obs = OrphanObservation {
                engine,
                parent_alive: false,
                port_listening: Some(true),
            };
            assert!(matches!(
                decide_orphan(&record(), 9999, &obs),
                OrphanDecision::Keep(_)
            ));
        }
    }

    #[test]
    fn missing_creation_needs_listening_port() {
        let mut rec = record();
        rec.creation = None;
        let mut obs = alive("/opt/polygate/agent/2.6.6/opencode.exe", None);
        obs.port_listening = Some(true);
        assert_eq!(decide_orphan(&rec, 9999, &obs), OrphanDecision::Kill);
        obs.port_listening = Some(false);
        assert!(matches!(
            decide_orphan(&rec, 9999, &obs),
            OrphanDecision::Keep(_)
        ));
        obs.port_listening = None;
        assert!(matches!(
            decide_orphan(&rec, 9999, &obs),
            OrphanDecision::Keep(_)
        ));
    }

    #[test]
    fn exe_path_matching_rules() {
        assert!(exe_paths_match(
            r"C:\Polygate\agent\opencode.exe",
            r"c:/polygate/agent/opencode.exe",
            true
        ));
        assert!(exe_paths_match(
            r"\\?\C:\Polygate\opencode.exe",
            r"C:\Polygate\opencode.exe",
            true
        ));
        assert!(!exe_paths_match(
            r"C:\Polygate\opencode.exe",
            r"C:\Other\opencode.exe",
            true
        ));
        // Unix is case-sensitive.
        assert!(!exe_paths_match("/opt/OpenCode", "/opt/opencode", false));
        assert!(exe_paths_match("/opt/opencode", "/opt/opencode", false));
        assert!(!exe_paths_match("", "", false));
    }

    #[test]
    fn pid_record_roundtrip_and_guarded_remove() {
        let dir =
            std::env::temp_dir().join(format!("polygate-lifecycle-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rec = record();
        write_pid_record(&dir, &rec).unwrap();
        assert_eq!(read_pid_record(&dir), Some(rec));
        // A teardown for a different (older) pid must not delete it.
        remove_pid_record(&dir, Some(7777));
        assert!(pid_file_path(&dir).exists());
        remove_pid_record(&dir, Some(4242));
        assert!(!pid_file_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Real-process orphan cleanup (Unix) ---

    #[cfg(unix)]
    fn spawn_sleep() -> std::process::Child {
        use std::os::unix::process::CommandExt;
        std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .expect("sleep")
    }

    #[cfg(unix)]
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    #[cfg(unix)]
    fn record_for(child: &std::process::Child, exe_override: Option<&str>) -> EnginePidRecord {
        let (exe, creation) = match probe_process(child.id()) {
            ProcessProbe::Alive { exe, creation } => (exe, creation),
            other => panic!("sleep not alive: {other:?}"),
        };
        EnginePidRecord {
            pid: child.id(),
            exe: exe_override
                .map(str::to_string)
                .unwrap_or_else(|| exe.unwrap().to_string_lossy().into_owned()),
            port: 0,
            parent_pid: dead_pid(),
            started_at_ms: 0,
            creation,
        }
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_kills_verified_orphan_only() {
        let dir =
            std::env::temp_dir().join(format!("polygate-lifecycle-orphan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let current = Path::new("/nonexistent/polygate");

        // No record: nothing happens.
        assert_eq!(
            cleanup_orphaned_engine(&dir, Some(current)),
            CleanupOutcome::NoRecord
        );

        // Verified orphan (exe + creation match, parent gone): killed.
        let mut orphan = spawn_sleep();
        write_pid_record(&dir, &record_for(&orphan, None)).unwrap();
        assert_eq!(
            cleanup_orphaned_engine(&dir, Some(current)),
            CleanupOutcome::Killed(orphan.id())
        );
        assert!(!pid_file_path(&dir).exists());
        let _ = orphan.wait();

        // Different exe (user's own program): survives, record removed.
        let mut bystander = spawn_sleep();
        write_pid_record(&dir, &record_for(&bystander, Some("/bin/false"))).unwrap();
        assert!(matches!(
            cleanup_orphaned_engine(&dir, Some(current)),
            CleanupOutcome::RemovedStale(_)
        ));
        assert!(matches!(
            probe_process(bystander.id()),
            ProcessProbe::Alive { .. }
        ));
        bystander.kill().unwrap();
        let _ = bystander.wait();

        // Pid reuse: same exe, wrong creation identity: survives.
        let mut reused = spawn_sleep();
        let mut rec = record_for(&reused, None);
        rec.creation = Some("boot:1".into());
        write_pid_record(&dir, &rec).unwrap();
        assert!(matches!(
            cleanup_orphaned_engine(&dir, Some(current)),
            CleanupOutcome::RemovedStale(_)
        ));
        assert!(matches!(
            probe_process(reused.id()),
            ProcessProbe::Alive { .. }
        ));
        reused.kill().unwrap();
        let _ = reused.wait();

        // Dead pid: stale record removed.
        let mut rec = record();
        rec.pid = dead_pid();
        rec.parent_pid = dead_pid();
        write_pid_record(&dir, &rec).unwrap();
        assert!(matches!(
            cleanup_orphaned_engine(&dir, Some(current)),
            CleanupOutcome::RemovedStale(_)
        ));
        assert!(!pid_file_path(&dir).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
