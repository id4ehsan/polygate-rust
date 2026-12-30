//! In-process axum gateway (ADR-002: one Tauri binary, gateway inside).
//!
//! The listener Electron used to spawn Bun for is now the Rust backend
//! (`rust/backend-rs`) running in this process: vault/settings merge,
//! activity.sqlite, admin/provider/MCP/agent routes, with the React
//! dashboard (`frontend/dist`) served by the backend's static UI route
//! so the window loads http://127.0.0.1:<port>/ exactly as under
//! Electron. Gaps inside the backend (agent execution 501, unported
//! subsystems 501) are documented in `rust/backend-rs/README.md`;
//! nothing here fakes them.
//!
//! HTTPS attach (2026-12-13): the gateway listener is owned by the
//! backend's acme-rs `ListenerController`
//! (`state.integration.listener`), exactly as in the backend binary:
//! the host pre-binds (saved/free-port fallback, below), then
//! [`serve`] hands that socket + a router factory to
//! `serve_initial_listener`, so plain<->TLS rebinding with
//! candidate-bind/rollback is wired in this host too. Attaching does
//! NOT enable HTTPS in the desktop app: the original is explicit
//! that "the desktop app never serves HTTPS" (main.ts) and
//! `/admin/https/*` is a truthful 404 ("HTTPS is configured on a
//! server install, not in the desktop app", admin.ts) because HTTPS
//! would bind every interface on 443/80 and break the loopback
//! `#token=` origin. A saved HTTPS setting is ignored here, the
//! port-80 challenge listener and renewal scheduler are not started
//! in desktop mode (the integration background work returns early;
//! automatic catalog discovery in `start_background` still runs, as
//! in the original), and no live
//! ACME runs from this host — issuance/staging remains a server
//! install concern (pending live staging test, acme-rs README).
//!
//! Electron parity (original/desktop/main.cjs):
//! - binds 127.0.0.1 on the saved port (default 4317), falling back to
//!   a free port when another program holds it (the caller persists
//!   the actual port in desktop.json, as main.cjs did),
//! - state in the ONE unified location the standalone backend also
//!   uses (`POLYGATE_STATE`, else Windows
//!   `%LOCALAPPDATA%\Polygate\state`, Linux
//!   `$XDG_STATE_HOME/polygate` or `~/.local/state/polygate`);
//!   `POLYGATE_USER_DATA` keeps the original Electron behaviour
//!   (`<userData>/state`). Legacy desktop state folders (port:
//!   `<app_config_dir>/state`, original Electron:
//!   `%APPDATA%\Polygate\state` / `~/.config/Polygate/state`) are
//!   migrated copy-if-absent on first run, never overwritten.
//!   Admin token generated per launch
//!   (or `POLYGATE_ADMIN_TOKEN`) and handed to the dashboard via
//!   `#token=`,
//! - server-only env is stripped before the gateway sees it
//!   (`POLYGATE_HOST`, `POLYGATE_ALLOWED_HOSTS`, `POLYGATE_TRUST_PROXY`,
//!   `POLYGATE_COOKIE_SECURE`, `POLYGATE_DEV`, `POLYGATE_ADMIN_PASSWORD`,
//!   `POLYGATE_PUBLIC_IP`, `POLYGATE_ACME_INSECURE`,
//!   `POLYGATE_ACME_DIRECTORY`), and `POLYGATE_DESKTOP=1` /
//!   `POLYGATE_HOST=127.0.0.1` / `POLYGATE_STATE` / `POLYGATE_UI_DIST`
//!   are forced, exactly as the child-process env was built.

use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use acme_rs::listener::RouterFactory;
use backend_rs::activity::Activity;
use backend_rs::config::Config;
use backend_rs::gateway::{now_ms, router, AppState};
use backend_rs::integration::{shutdown_hook_from, HostShutdownHook, ShutdownHook};
use backend_rs::settings::{initial_settings, merge_loaded};
use backend_rs::vault::Vault;

/// Bind the preferred port, or a free one when it is taken (desktop only;
/// a server refuses, per desktop-port.test.ts — that path is not here).
pub fn bind(preferred: u16) -> std::io::Result<(StdListener, u16)> {
    match StdListener::bind(("127.0.0.1", preferred)) {
        Ok(l) => Ok((l, preferred)),
        Err(_) => {
            let l = StdListener::bind(("127.0.0.1", 0))?;
            let port = l.local_addr()?.port();
            Ok((l, port))
        }
    }
}

/// Env keys Electron stripped from the gateway child's environment.
const STRIPPED_ENV: &[&str] = &[
    "POLYGATE_HOST",
    "POLYGATE_ALLOWED_HOSTS",
    "POLYGATE_TRUST_PROXY",
    "POLYGATE_COOKIE_SECURE",
    "POLYGATE_DEV",
    "POLYGATE_ADMIN_PASSWORD",
    "POLYGATE_PUBLIC_IP",
    "POLYGATE_ACME_INSECURE",
    "POLYGATE_ACME_DIRECTORY",
];

/// Original-app state directory (2026-12-21): desktop and standalone
/// backend must read the same settings. Original Electron split
/// them (desktop `%APPDATA%\Polygate\state` via userData, backend
/// `%LOCALAPPDATA%\Polygate\state` via state.ts) and the port
/// added a third (`<app_config_dir>/state`). Now: POLYGATE_STATE
/// wins, then POLYGATE_USER_DATA/state (original behaviour), else
/// the backend default from `state_dir_from_env`.
pub fn unified_state_dir(config_dir: &Path, get: impl Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(d) = get("POLYGATE_STATE").filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(d) = get("POLYGATE_USER_DATA").filter(|s| !s.is_empty()) {
        return PathBuf::from(d).join("state");
    }
    let _ = config_dir;
    backend_rs::vault::state_dir_from_env(get)
}

/// Legacy desktop state folders to migrate from, in priority order:
/// the port's `<app_config_dir>/state`, then original Electron
/// userData/state (Windows `%APPDATA%\Polygate\state`, Linux
/// `~/.config/Polygate/state`).
pub fn legacy_state_dirs(config_dir: &Path, get: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let mut dirs = vec![config_dir.join("state")];
    dirs.extend(backend_rs::vault::legacy_state_candidates(get));
    dirs
}

/// Copy newest legacy state into the original-app location,
/// copy-if-absent, never overwrite/delete (backend implementation).
pub fn migrate_legacy_state(target: &Path, legacies: &[PathBuf]) -> std::io::Result<usize> {
    backend_rs::vault::migrate_legacy_state_to(target, legacies)
}

pub struct DesktopGateway {
    pub state: AppState,
}

/// Build the in-process backend: open vault + activity under
/// `<config_dir>/state`, merge settings, persist at startup (unless
/// read-only), and hand back the state. The caller then calls
/// [`serve`] inside the runtime with the pre-bound listener.
pub fn build(
    config_dir: &Path,
    port: u16,
    token: &str,
    ui_dist: Option<PathBuf>,
    shutdown: ShutdownHook,
) -> Result<DesktopGateway, String> {
    let mut config = Config::from_lookup(|k| {
        if STRIPPED_ENV.contains(&k) {
            None
        } else {
            std::env::var(k).ok()
        }
    });
    // Forced child-env values from main.cjs. Desktop on every OS
    // (Windows/Linux/macOS): this flag is what enables the Agent
    // engine, bundled per platform under agent/2.7.0/.
    config.desktop = true;
    config.host = "127.0.0.1".into();
    config.port = port;
    config.admin_token = Some(token.to_string());
    config.admin_password = None;
    config.state_dir = unified_state_dir(config_dir, |k| std::env::var(k).ok());
    // First run after unification: bring legacy desktop settings
    // over (copy-if-absent, legacy folder left intact).
    match migrate_legacy_state(
        &config.state_dir,
        &legacy_state_dirs(config_dir, |k| std::env::var(k).ok()),
    ) {
        Ok(n) if n > 0 => diag_log(
            config_dir,
            &format!(
                "migrated {n} state file(s) to unified state dir {}",
                config.state_dir.display()
            ),
        ),
        Ok(_) => {}
        Err(e) => diag_log(config_dir, &format!("state migration failed: {e}")),
    }
    config.ui_dist = ui_dist.unwrap_or_else(|| PathBuf::from("polygate-ui-not-built"));

    let vault = Vault::open(config.state_dir.clone(), config.read_only_state)
        .map_err(|e| format!("could not open gateway state: {e}"))?;
    let settings = match vault.load_settings() {
        Ok(Some(parsed)) => merge_loaded(initial_settings(), parsed),
        Ok(None) => initial_settings(),
        Err(e) => return Err(format!("could not load gateway settings: {e}")),
    };
    if !config.read_only_state {
        vault
            .write_settings(&settings)
            .map_err(|e| format!("could not persist gateway settings: {e}"))?;
    }
    let db_path = config.state_dir.join("activity.sqlite");
    let activity = if config.read_only_state {
        Activity::open_read_only_snapshot(&db_path, now_ms())
    } else {
        Activity::open(&db_path, now_ms()).map(|(a, _)| a)
    }
    .map_err(|e| format!("could not open activity database: {e}"))?;

    let master = vault.master;
    let state = AppState::new(config, master, token.to_string(), settings)
        .with_vault(vault)
        .with_activity(activity)
        .with_shutdown_hook(shutdown);
    Ok(DesktopGateway { state })
}

/// Serve the gateway on the host's pre-bound loopback listener,
/// attaching the backend's acme-rs `ListenerController` as the
/// listener owner (router factory + adopted socket). Returns the
/// serving address, which is the pre-bound one — the port already
/// persisted in desktop.json and used in the window URL. Rebinding
/// (plain<->TLS, candidate-bind failure keeps the old listener,
/// same-address rollback) is then available through
/// `state.integration.listener` / the HTTPS deps, even though
/// desktop mode never triggers it (see module docs). Must be called
/// inside a tokio runtime; also runs `start_background` (MCP hub
/// sync + automatic catalog discovery; HTTPS renewal/challenge stay
/// off in desktop mode).
pub async fn serve(gateway: DesktopGateway, listener: StdListener) -> Result<SocketAddr, String> {
    let state = gateway.state;
    state.start_background();
    let factory_state = state.clone();
    let factory: RouterFactory = Arc::new(move || router(factory_state.clone()));
    state
        .integration
        .listener
        .serve_initial_listener(factory, listener)
        .await
}

include!(concat!(env!("OUT_DIR"), "/embedded_ui.rs"));

/// Append one diagnostic line to polygate-desktop.log in the config
/// dir and (best effort) beside the exe, so a failed portable launch
/// leaves a log Bob can send instead of a silent black window.
/// Never logs the admin token.
pub fn diag_log(config_dir: &Path, message: &str) {
    use std::io::Write as _;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[{secs}] {message}\n");
    eprintln!("[desktop] {message}");
    let mut targets = vec![config_dir.join("polygate-desktop.log")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside = dir.join("polygate-desktop.log");
            if !targets.contains(&beside) {
                targets.push(beside);
            }
        }
    }
    for target in targets {
        if let Some(parent) = target.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target)
        {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

fn embedded_ui_fingerprint() -> u64 {
    // FNV-1a over paths + contents; identifies the exact dist build.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (rel, bytes) in EMBEDDED_UI {
        for b in rel.bytes().chain(bytes.iter().copied()) {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

/// Extract the embedded dashboard to `<config>/ui-embedded-<fp>` and
/// return that dir. This is what makes the portable exe work from
/// any working directory with no sibling `ui/` folder: the UI it
/// serves is the one compiled into this binary, never a stale copy.
pub fn extract_embedded_ui(config_dir: &Path) -> Option<PathBuf> {
    if EMBEDDED_UI.is_empty() {
        return None;
    }
    let fp = format!("{:016x}", embedded_ui_fingerprint());
    let dir = config_dir.join(format!("ui-embedded-{fp}"));
    let marker = dir.join(".polygate-ui-fingerprint");
    if dir.join("index.html").is_file()
        && std::fs::read_to_string(&marker).is_ok_and(|s| s.trim() == fp)
    {
        return Some(dir);
    }
    for (rel, bytes) in EMBEDDED_UI {
        // Generated paths are plain relative file paths; refuse
        // anything else rather than writing outside the UI dir.
        if rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
            return None;
        }
        let target = dir.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).ok()?;
        }
        std::fs::write(&target, bytes).ok()?;
    }
    std::fs::write(&marker, &fp).ok()?;
    dir.join("index.html").is_file().then_some(dir)
}

/// Candidate UI dirs in priority order. All filesystem candidates
/// are anchored to the exe / resource / config locations — never
/// the process working directory, which is arbitrary for a portable
/// exe launched from a shortcut or another folder.
pub fn ui_candidates(
    env_override: Option<PathBuf>,
    embedded: Option<PathBuf>,
    resource_dir: Option<PathBuf>,
    exe_dir: Option<PathBuf>,
    dev_dist: PathBuf,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(p) = env_override {
        push(p);
    }
    if let Some(p) = embedded {
        push(p);
    }
    if let Some(r) = resource_dir {
        push(r.join("ui"));
        push(r);
    }
    if let Some(e) = exe_dir {
        push(e.join("ui"));
        push(e.join("../ui"));
    }
    push(dev_dist);
    out
}

/// Where the Vite build is: POLYGATE_UI_DIST override, then the UI
/// embedded in this binary (extracted under the config dir), then
/// bundled/portable `ui/` folders relative to the resource/exe
/// dirs, then the dev copy next to this crate.
pub fn find_ui_dist(
    resource_dir: Option<PathBuf>,
    exe_dir: Option<PathBuf>,
    config_dir: &Path,
) -> Option<PathBuf> {
    let env_override = std::env::var_os("POLYGATE_UI_DIST")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    let embedded = extract_embedded_ui(config_dir);
    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../frontend/dist");
    let candidates = ui_candidates(env_override, embedded, resource_dir, exe_dir, dev);
    let found = candidates
        .iter()
        .find(|p| p.join("index.html").is_file())
        .cloned();
    diag_log(
        config_dir,
        &format!(
            "ui_dist candidates={candidates:?} chosen={found:?} embedded_files={}",
            EMBEDDED_UI.len()
        ),
    );
    found
}

/// Desktop host shutdown: exit the app. Implements the backend
/// `HostShutdownHook` contract; settings are flushed and the
/// OpenCode engine tree is terminated (bounded) by the integration
/// wrapper before this runs, and the shell's ExitRequested handler
/// re-checks before the process actually exits — opencode.exe must
/// not survive program close.
pub struct ExitHook(pub tauri::AppHandle);
impl HostShutdownHook for ExitHook {
    fn request_shutdown(&self) {
        self.0.exit(0);
    }
}

/// Shutdown hook for `POST /admin/shutdown`.
pub fn exit_hook(handle: tauri::AppHandle) -> ShutdownHook {
    shutdown_hook_from(Arc::new(ExitHook(handle)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use acme_rs::config::ListenerPlan;
    use acme_rs::listener::ListenerKind;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(port: u16, path: &str, token: Option<&str>) -> String {
        let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let auth = token
            .map(|t| format!("authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        sock.write_all(
            format!(
                "GET {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n{auth}connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = String::new();
        tokio::time::timeout(Duration::from_secs(5), sock.read_to_string(&mut buf))
            .await
            .expect("response")
            .unwrap();
        buf
    }

    #[test]
    fn ui_candidates_are_exe_anchored_not_cwd() {
        // Portable layout: ui/ beside the exe must be a candidate
        // even when cwd is somewhere else entirely, and the embedded
        // UI outranks a possibly stale sibling copy.
        let c = ui_candidates(
            None,
            Some(PathBuf::from("/cfg/ui-embedded-x")),
            Some(PathBuf::from("/install")),
            Some(PathBuf::from("/portable")),
            PathBuf::from("/dev/dist"),
        );
        assert_eq!(c[0], PathBuf::from("/cfg/ui-embedded-x"));
        assert!(c.contains(&PathBuf::from("/install/ui")));
        assert!(c.contains(&PathBuf::from("/portable/ui")));
        assert!(
            c.iter().all(|p| p.is_absolute()),
            "no cwd-relative candidate: {c:?}"
        );
        // Env override wins for development.
        let c = ui_candidates(
            Some(PathBuf::from("/override")),
            Some(PathBuf::from("/cfg/ui-embedded-x")),
            None,
            None,
            PathBuf::from("/dev/dist"),
        );
        assert_eq!(c[0], PathBuf::from("/override"));
    }

    #[test]
    fn embedded_ui_extracts_and_is_reused() {
        assert!(
            !EMBEDDED_UI.is_empty(),
            "frontend/dist must be embedded at build time"
        );
        assert!(EMBEDDED_UI.iter().any(|(rel, _)| *rel == "index.html"));
        let dir = std::env::temp_dir().join(format!(
            "polygate-embedded-ui-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let first = extract_embedded_ui(&dir).expect("extract embedded ui");
        assert!(first.join("index.html").is_file());
        let html = std::fs::read_to_string(first.join("index.html")).unwrap();
        assert!(html.contains("Polygate"), "{html}");
        // Second call reuses the fingerprinted extraction.
        let second = extract_embedded_ui(&dir).expect("reuse embedded ui");
        assert_eq!(first, second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn self_signed() -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["panel.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// Desktop HTTPS attach, offline: the pre-bound loopback listener
    /// (saved port taken -> free-port fallback) is adopted by the
    /// backend's ListenerController, the dashboard gateway serves on
    /// exactly that port, /admin/https stays the truthful desktop
    /// 404, and plain<->TLS rebinding with rollback works in-host.
    /// No ACME, no challenge listener, no renewal scheduler.
    #[tokio::test]
    async fn listener_controller_owns_desktop_gateway() {
        // serve() starts automatic catalog discovery (as in the
        // original); keep this offline test from dialing real
        // provider catalogs. build() captures the flag into Config.
        std::env::set_var("POLYGATE_NO_DISCOVERY", "1");
        // Occupy the "saved" port so bind() must fall back, as main.cjs did.
        let blocker = StdListener::bind(("127.0.0.1", 0)).unwrap();
        let saved = blocker.local_addr().unwrap().port();
        let (listener, port) = bind(saved).unwrap();
        assert_ne!(port, saved, "taken saved port must fall back to a free one");

        let dir = std::env::temp_dir().join(format!(
            "polygate-desktop-https-attach-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let gateway = build(&dir, port, "test-admin-token", None, Arc::new(|| {}))
            .expect("build desktop gateway");
        std::env::remove_var("POLYGATE_NO_DISCOVERY");
        let ctl = gateway.state.integration.listener.clone();
        assert!(!ctl.is_attached(), "not attached before serve()");
        let addr = serve(gateway, listener).await.expect("serve");
        assert_eq!(addr.port(), port, "adopted socket keeps the persisted port");
        assert!(addr.ip().is_loopback());
        assert!(ctl.is_attached());
        assert_eq!(ctl.current(), Some((addr, ListenerKind::Plain)));
        assert!(
            http_get(port, "/healthz", None).await.contains("200"),
            "gateway serves on the adopted listener"
        );

        // HTTPS admin in desktop mode: truthful original 404, not faked.
        let https = http_get(port, "/admin/https", Some("test-admin-token")).await;
        assert!(https.contains("404"), "{https}");
        assert!(
            https.contains("HTTPS is configured on a server install, not in the desktop app"),
            "{https}"
        );

        // Candidate-bind failure (occupied other port) keeps the old
        // plain listener serving — rollback rule, in this host.
        let (cert, key) = self_signed();
        let err = ctl
            .rebind(
                &ListenerPlan::Tls {
                    port: saved,
                    host: "127.0.0.1".into(),
                },
                Some((cert.clone(), key.clone())),
            )
            .await
            .unwrap_err();
        assert!(err.contains("Could not listen"), "{err}");
        assert_eq!(ctl.current(), Some((addr, ListenerKind::Plain)));
        assert!(http_get(port, "/healthz", None).await.contains("200"));

        // Same-port plain -> TLS -> plain (disable path) on the
        // desktop port, self-signed offline cert.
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
        assert_eq!(ctl.current(), Some((addr, ListenerKind::Plain)));
        assert!(http_get(port, "/healthz", None).await.contains("200"));

        ctl.shutdown();
        drop(blocker);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod state_dir_tests {
    use super::*;

    fn get<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn unified_state_dir_precedence() {
        let cfg = Path::new("/cfg");
        assert_eq!(
            unified_state_dir(
                cfg,
                get(&[("POLYGATE_STATE", "/s"), ("POLYGATE_USER_DATA", "/u")])
            ),
            PathBuf::from("/s")
        );
        assert_eq!(
            unified_state_dir(cfg, get(&[("POLYGATE_USER_DATA", "/u")])),
            PathBuf::from("/u/state")
        );
        // Default = backend default, NOT <config_dir>/state.
        let d = unified_state_dir(cfg, get(&[("LOCALAPPDATA", "/local"), ("HOME", "/home/x")]));
        assert_ne!(d, PathBuf::from("/cfg/state"));
        #[cfg(windows)]
        assert_eq!(d, PathBuf::from("/local/Polygate/state"));
        #[cfg(not(windows))]
        assert_eq!(d, PathBuf::from("/home/x/.local/state/polygate"));
    }

    #[test]
    fn migration_copies_legacy_never_overwrites() {
        let base =
            std::env::temp_dir().join(format!("polygate-state-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let legacy = base.join("legacy/state");
        std::fs::create_dir_all(legacy.join("agent")).unwrap();
        std::fs::write(legacy.join("settings.vault"), b"legacy-vault").unwrap();
        std::fs::write(legacy.join("vault.key"), b"legacy-key").unwrap();
        std::fs::write(legacy.join("agent/engine.txt"), b"e").unwrap();
        let target = base.join("unified/state");
        let n = migrate_legacy_state(&target, &[legacy.clone()]).unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            std::fs::read(target.join("settings.vault")).unwrap(),
            b"legacy-vault"
        );
        assert!(target.join("agent/engine.txt").exists());
        // Legacy intact; second run no-op (target vault exists).
        assert!(legacy.join("settings.vault").exists());
        std::fs::write(legacy.join("settings.vault"), b"changed").unwrap();
        assert_eq!(migrate_legacy_state(&target, &[legacy]).unwrap(), 0);
        assert_eq!(
            std::fs::read(target.join("settings.vault")).unwrap(),
            b"legacy-vault"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
