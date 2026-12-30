//! Polygate desktop shell in Tauri 2 — replacement for
//! `original/desktop/main.cjs` + `preload.cjs` (Electron).
//!
//! Reproduced: single instance (+ second launch shows the window), saved
//! gateway port with free-port fallback, window at
//! http://127.0.0.1:<port>/#token=…, origin-scoped IPC (capability remote
//! URL), close-to-tray (default on), tray menu Gateway health / Open / Pause↔Resume gateway /
//! Compact↔Full / Exit (upstream main.cjs refreshTray, health polled
//! from in-process readiness every 5 s),
//! compact portrait view with remembered bounds + pin (always-on-top),
//! full-view remembered bounds/maximized, Ctrl+Shift+M (in the bridge JS),
//! appearance mode/background persisted, folder picker, login autostart
//! ("Start with Windows" Run key / Linux .desktop, start-minimized),
//! update *check*,
//! desktop.json prefs (same field names as Electron), https window-open
//! requests handed to the system browser (Electron `shell.openExternal`).
//!
//! The gateway is the Rust backend (`rust/backend-rs`) in-process
//! (see gateway.rs). Stubbed / not ported (see ../README.md): update install
//! (Windows portable + PowerShell swap has no Tauri equivalent; needs
//! tauri-plugin-updater + signing decision), Windows portable relocation
//! (does not exist in Tauri — deliberately not ported), tray balloon hint,
//! renderer-crash reload, gateway log file. Quit paths (tray Exit,
//! window close with close-to-tray off, `/admin/shutdown`,
//! ExitRequested) terminate the bundled OpenCode engine tree before
//! exit, bounded — the original awaited `stopEngine()` in
//! `before-quit`; close-to-tray leaves it running.

mod gateway;
mod startup;
mod updater;
mod window_mode;

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, Theme, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};
use window_mode::Bounds;

const DEFAULT_PORT: u16 = 4317;

struct Inner {
    prefs_file: PathBuf,
    prefs: Value,
    #[allow(dead_code)] // persisted in prefs; the bound gateway port
    port: u16,
    #[allow(dead_code)] // handed to the dashboard via #token= for session exchange
    token: String,
    compact: bool,
    pinned: bool,
    quitting: bool,
    /// In-process gateway state, for quit-time engine termination.
    /// Set once the gateway is built in setup.
    gateway_state: Option<backend_rs::gateway::AppState>,
    /// Engine termination on quit runs at most once (tray Exit,
    /// window close and ExitRequested can all fire for one quit).
    quit_cleanup_done: bool,
    config_dir: PathBuf,
    updater: updater::Updater,
    tray_toggle: Option<MenuItem<tauri::Wry>>,
    tray_status: Option<MenuItem<tauri::Wry>>,
    tray_pause: Option<MenuItem<tauri::Wry>>,
    tray_icon: Option<TrayIcon<tauri::Wry>>,
    last_remember: Option<Instant>,
}

struct AppState(Mutex<Inner>);

#[derive(Clone, Copy, Serialize)]
struct ViewState {
    compact: bool,
    pinned: bool,
}

fn load_prefs(file: &PathBuf) -> Value {
    std::fs::read_to_string(file)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| json!({}))
}

impl Inner {
    /// main.cjs savePrefs: merge into the in-memory prefs, write the file,
    /// never fail the caller over a prefs write.
    fn save_prefs(&mut self, patch: Value) {
        if let (Some(dst), Some(src)) = (self.prefs.as_object_mut(), patch.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        if let Some(dir) = self.prefs_file.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&self.prefs_file, self.prefs.to_string()) {
            eprintln!("[desktop] could not save preferences: {e}");
        }
    }
    fn close_to_tray(&self) -> bool {
        self.prefs.get("closeToTray") != Some(&Value::Bool(false))
    }
    fn bounds_pref(&self, key: &str) -> Option<Bounds> {
        serde_json::from_value(self.prefs.get(key)?.clone()).ok()
    }
    fn view(&self) -> ViewState {
        ViewState {
            compact: self.compact,
            pinned: self.pinned,
        }
    }
}

fn clean_look(value: &Value) -> Option<(String, String)> {
    let mode = value.get("mode")?.as_str()?;
    let background = value.get("background")?.as_str()?;
    let hex = background.len() == 7
        && background.starts_with('#')
        && background[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if ["system", "light", "dark"].contains(&mode) && hex {
        Some((mode.to_string(), background.to_string()))
    } else {
        None
    }
}

fn areas(win: &WebviewWindow) -> (Vec<Bounds>, Bounds) {
    let to_bounds = |m: &tauri::Monitor| {
        let scale = m.scale_factor();
        let wa = m.work_area();
        Bounds {
            x: wa.position.x as f64 / scale,
            y: wa.position.y as f64 / scale,
            width: wa.size.width as f64 / scale,
            height: wa.size.height as f64 / scale,
        }
    };
    let all: Vec<Bounds> = win
        .available_monitors()
        .map(|ms| ms.iter().map(to_bounds).collect())
        .unwrap_or_default();
    let primary = win
        .primary_monitor()
        .ok()
        .flatten()
        .map(|m| to_bounds(&m))
        .or_else(|| all.first().copied())
        .unwrap_or(Bounds {
            x: 0.0,
            y: 0.0,
            width: 1430.0,
            height: 970.0,
        });
    if all.is_empty() {
        (vec![primary], primary)
    } else {
        (all, primary)
    }
}

fn apply_bounds(win: &WebviewWindow, b: Bounds) {
    let _ = win.set_position(LogicalPosition::new(b.x, b.y));
    let _ = win.set_size(LogicalSize::new(b.width, b.height));
}

fn place_window(app: &AppHandle, win: &WebviewWindow) {
    let (compact, pinned, compact_bounds, full_bounds, full_maximized) = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        (
            inner.compact,
            inner.pinned,
            inner.bounds_pref("compactBounds"),
            inner.bounds_pref("fullBounds"),
            inner.prefs.get("fullMaximized") == Some(&Value::Bool(true)),
        )
    };
    let (all, primary) = areas(win);
    if compact {
        if win.is_maximized().unwrap_or(false) {
            let _ = win.unmaximize();
        }
        let _ = win.set_resizable(true);
        let _ = win.set_maximizable(false);
        let _ = win.set_min_size(Some(LogicalSize::new(
            window_mode::COMPACT_MIN_WIDTH,
            window_mode::COMPACT_MIN_HEIGHT,
        )));
        let _ = win.set_max_size(Some(LogicalSize::new(
            window_mode::COMPACT_MAX_WIDTH,
            10000.0,
        )));
        apply_bounds(
            win,
            window_mode::place_compact(compact_bounds, &all, primary),
        );
        let _ = win.set_always_on_top(pinned);
    } else {
        let _ = win.set_resizable(true);
        let _ = win.set_maximizable(true);
        let _ = win.set_always_on_top(false);
        let _ = win.set_max_size::<LogicalSize<f64>>(None);
        let _ = win.set_min_size(Some(LogicalSize::new(
            window_mode::FULL_MIN_WIDTH.min(primary.width),
            window_mode::FULL_MIN_HEIGHT.min(primary.height),
        )));
        let b = window_mode::place_full(full_bounds, &all)
            .unwrap_or_else(|| window_mode::default_full(primary));
        apply_bounds(win, b);
        if full_maximized {
            let _ = win.maximize();
        }
    }
}

fn remember_bounds(app: &AppHandle, win: &WebviewWindow) {
    if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(false) {
        return;
    }
    let scale = win.scale_factor().unwrap_or(1.0);
    let Ok(pos) = win.outer_position() else {
        return;
    };
    let Ok(size) = win.inner_size() else { return };
    let bounds = json!({
        "x": pos.x as f64 / scale,
        "y": pos.y as f64 / scale,
        "width": size.width as f64 / scale,
        "height": size.height as f64 / scale,
    });
    let state = app.state::<AppState>();
    let mut inner = state.0.lock().unwrap();
    if inner.compact {
        inner.save_prefs(json!({ "compactBounds": bounds }));
    } else if !win.is_fullscreen().unwrap_or(false) {
        let maximized = win.is_maximized().unwrap_or(false);
        inner.save_prefs(json!({ "fullMaximized": maximized, "fullBounds": bounds }));
    }
}

/// Tray health label (main.cjs readHealth mapping of /readyz state).
fn tray_health_label(state: &str) -> &'static str {
    match state {
        "ready" => "Ready",
        "starting" => "Starting",
        "attention" => "Needs attention",
        "paused" => "Paused",
        _ => "Unavailable",
    }
}

fn tray_pause_label(enabled: bool) -> &'static str {
    if enabled {
        "Pause gateway"
    } else {
        "Resume gateway"
    }
}

/// refreshTray(): tooltip + status/pause labels from the in-process
/// gateway readiness (the original fetched /readyz every 5 s; the
/// desktop embeds the same state, so no HTTP round-trip is needed).
fn refresh_tray(app: &AppHandle) {
    let (gateway, port) = {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        (inner.gateway_state.clone(), inner.port)
    };
    let (health, enabled) = match &gateway {
        Some(g) => {
            let readiness = g.readiness();
            (
                tray_health_label(readiness.get("state").and_then(Value::as_str).unwrap_or("")),
                readiness
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            )
        }
        None => ("Connecting", true),
    };
    let state = app.state::<AppState>();
    let inner = state.0.lock().unwrap();
    if let Some(item) = &inner.tray_status {
        let _ = item.set_text(format!("Gateway · {health}"));
    }
    if let Some(item) = &inner.tray_pause {
        let _ = item.set_text(tray_pause_label(enabled));
        let _ = item.set_enabled(gateway.is_some());
    }
    if let Some(icon) = &inner.tray_icon {
        let _ = icon.set_tooltip(Some(format!("Polygate · {health} · 127.0.0.1:{port}")));
    }
}

fn show_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_minimized().unwrap_or(false) {
            let _ = win.unminimize();
        }
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// What a window close request means. Close-to-tray hides the
/// window and keeps everything (gateway + OpenCode engine) running;
/// only a real quit terminates the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseAction {
    HideToTray,
    Quit,
}

fn close_action(quitting: bool, close_to_tray: bool) -> CloseAction {
    if !quitting && close_to_tray {
        CloseAction::HideToTray
    } else {
        CloseAction::Quit
    }
}

/// Terminate the bundled OpenCode engine tree before exit, bounded
/// (5 s; immediate when not running), at most once per quit. Every
/// desktop quit path calls this: tray Exit, window close when
/// close-to-tray is off, and `RunEvent::ExitRequested` (which also
/// covers `/admin/shutdown`'s ExitHook — the backend hook wrapper
/// terminates the engine before that hook even runs). The original
/// Electron app awaited `stopEngine()` in `before-quit`; without
/// this, opencode.exe survived program close. Never called on
/// close-to-tray: the app is still running then.
fn terminate_engine_once(app: &AppHandle) {
    let (state, config_dir) = {
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        if inner.quit_cleanup_done || inner.gateway_state.is_none() {
            // Already done, or quit before the gateway (and thus any
            // engine) existed; a later ExitRequested can still run it.
            return;
        }
        inner.quit_cleanup_done = true;
        inner.quitting = true;
        (inner.gateway_state.clone(), inner.config_dir.clone())
    };
    if let Some(state) = state {
        let stopped = state
            .integration
            .terminate_sidecars_blocking(std::time::Duration::from_secs(5));
        gateway::diag_log(
            &config_dir,
            &format!("quit: sidecars terminated={stopped}"),
        );
    }
}

fn send_view(app: &AppHandle) {
    let view = app.state::<AppState>().0.lock().unwrap().view();
    let _ = app.emit_to("main", "polygate:desktop:view", view);
}

fn set_compact(app: &AppHandle, value: bool) -> ViewState {
    let Some(win) = app.get_webview_window("main") else {
        return app.state::<AppState>().0.lock().unwrap().view();
    };
    {
        let state = app.state::<AppState>();
        let inner = state.0.lock().unwrap();
        if value == inner.compact {
            return inner.view();
        }
    }
    if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(false) {
        show_window(app);
    }
    remember_bounds(app, &win);
    let view = {
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        inner.compact = value;
        inner.save_prefs(json!({ "compact": value }));
        if let Some(item) = &inner.tray_toggle {
            let _ = item.set_text(if value { "Full view" } else { "Compact view" });
        }
        inner.view()
    };
    place_window(app, &win);
    send_view(app);
    view
}

// --- Commands (preload.cjs surface; see frontend/src/tauri-bridge.ts) ---

fn prefs_value(inner: &Inner) -> Value {
    // desktopPrefs() in main.cjs: closeToTray + login.read().
    json!({
        "closeToTray": inner.close_to_tray(),
        "startup": startup::read(),
    })
}

#[tauri::command]
fn desktop_prefs(state: tauri::State<'_, AppState>) -> Value {
    prefs_value(&state.0.lock().unwrap())
}

/// `polygate:desktop:startup` (main.cjs + login.cjs): enabling
/// from off asks first (native confirm, Cancel default in the
/// original); a cancelled confirm returns the unchanged prefs.
#[tauri::command]
async fn desktop_set_startup(
    app: AppHandle,
    enabled: Value,
    minimized: Value,
) -> Result<Value, String> {
    let (Some(enabled), Some(minimized)) = (enabled.as_bool(), minimized.as_bool()) else {
        return Err("Invalid startup preference".to_string());
    };
    let before = startup::read();
    if !before.available {
        return Err("Invalid startup preference".to_string());
    }
    if enabled && !before.enabled {
        let dialog_app = app.clone();
        let confirmed = tauri::async_runtime::spawn_blocking(move || {
            use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
            dialog_app
                .dialog()
                .message(
                    "Start Polygate when you sign in?\n\nThe gateway will run with your saved settings. You can turn this off in Settings at any time.",
                )
                .title("Windows startup")
                .kind(MessageDialogKind::Info)
                .buttons(MessageDialogButtons::OkCancelCustom(
                    "Start with Windows".to_string(),
                    "Cancel".to_string(),
                ))
                .blocking_show()
        })
        .await
        .unwrap_or(false);
        if !confirmed {
            let state = app.state::<AppState>();
            let prefs = prefs_value(&state.0.lock().unwrap());
            return Ok(prefs);
        }
    }
    startup::change(enabled, minimized)?;
    let state = app.state::<AppState>();
    let prefs = prefs_value(&state.0.lock().unwrap());
    Ok(prefs)
}

#[tauri::command]
fn desktop_set_close_to_tray(
    state: tauri::State<'_, AppState>,
    value: Value,
) -> Result<Value, String> {
    let Some(value) = value.as_bool() else {
        return Err("Expected true or false".to_string());
    };
    let mut inner = state.0.lock().unwrap();
    inner.save_prefs(json!({ "closeToTray": value }));
    Ok(prefs_value(&inner))
}

#[tauri::command]
fn desktop_set_appearance(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
    value: Value,
) -> Result<Value, String> {
    let Some((mode, background)) = clean_look(&value) else {
        return Err("Expected a mode and a background colour".to_string());
    };
    if let Some(win) = app.get_webview_window("main") {
        let theme = match mode.as_str() {
            "light" => Some(Theme::Light),
            "dark" => Some(Theme::Dark),
            _ => None,
        };
        let _ = win.set_theme(theme);
    }
    let look = json!({ "mode": mode, "background": background });
    state
        .0
        .lock()
        .unwrap()
        .save_prefs(json!({ "appearance": look.clone() }));
    Ok(look)
}

#[tauri::command]
fn desktop_view(state: tauri::State<'_, AppState>) -> ViewState {
    state.0.lock().unwrap().view()
}

#[tauri::command]
fn desktop_set_compact(app: AppHandle, value: Value) -> Result<ViewState, String> {
    let Some(value) = value.as_bool() else {
        return Err("Expected true or false".to_string());
    };
    Ok(set_compact(&app, value))
}

#[tauri::command]
fn desktop_set_pinned(
    app: AppHandle,
    state: tauri::State<'_, AppState>,
    value: Value,
) -> Result<ViewState, String> {
    let Some(value) = value.as_bool() else {
        return Err("Expected true or false".to_string());
    };
    let view = {
        let mut inner = state.0.lock().unwrap();
        inner.pinned = value;
        inner.save_prefs(json!({ "pinned": value }));
        inner.view()
    };
    if view.compact {
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.set_always_on_top(value);
        }
    }
    send_view(&app);
    Ok(view)
}

#[tauri::command]
async fn desktop_pick_folder(app: AppHandle) -> String {
    use tauri_plugin_dialog::DialogExt;
    let picked = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title("Choose the agent's working folder")
            .blocking_pick_folder()
    })
    .await
    .ok()
    .flatten();
    picked
        .and_then(|p| p.into_path().ok())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[tauri::command]
fn updates_state(state: tauri::State<'_, AppState>) -> updater::UpdateState {
    state.0.lock().unwrap().updater.state.clone()
}

#[tauri::command]
async fn updates_check(app: AppHandle) -> updater::UpdateState {
    let should_run = {
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        let run = inner.updater.begin_check(true);
        if run {
            let _ = app.emit_to(
                "main",
                "polygate:updates:changed",
                inner.updater.state.clone(),
            );
        }
        run
    };
    if should_run {
        let result = updater::fetch_latest().await;
        let state = app.state::<AppState>();
        let mut inner = state.0.lock().unwrap();
        match result {
            Ok((version, url)) => inner.updater.finish_ok(version, url),
            Err(message) => inner.updater.finish_err(message),
        }
        let _ = app.emit_to(
            "main",
            "polygate:updates:changed",
            inner.updater.state.clone(),
        );
    }
    app.state::<AppState>()
        .0
        .lock()
        .unwrap()
        .updater
        .state
        .clone()
}

#[tauri::command]
fn updates_install(state: tauri::State<'_, AppState>) -> updater::UpdateState {
    // No Tauri equivalent of the portable-exe PowerShell swap yet; report
    // Electron's own not-installable state instead of pretending.
    let mut inner = state.0.lock().unwrap();
    inner.updater.state.status = "error".to_string();
    inner.updater.state.error =
        "One-click updates are available in the packaged Windows portable app. Download the release to update this copy."
            .to_string();
    inner.updater.state.clone()
}

#[tauri::command]
fn updates_cancel(state: tauri::State<'_, AppState>) -> updater::UpdateState {
    state.0.lock().unwrap().updater.state.clone()
}

/// Classify a window-open request the way Electron's
/// `setWindowOpenHandler` did (`original/desktop/main.cjs`):
/// `https://` URLs and the Freebuff CLI-login loopback launch URL
/// (`http://127.0.0.1:<port>/auth/login/launch/<token>`) go to the
/// system browser, everything else is denied in-app. Returns the
/// normalized URL plus its host (for
/// logging — never the query string) when the URL may be opened
/// externally.
///
/// The raw string is rejected outright when it contains whitespace,
/// control characters, or quotes, so nothing ambiguous ever reaches
/// an OS opener command line; the opener receives the re-serialized
/// parsed URL, not the raw input.
fn external_https_url(raw: &str) -> Option<(String, String)> {
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\'')
    {
        return None;
    }
    let url: tauri::Url = raw.parse().ok()?;
    let host = url.host_str().filter(|h| !h.is_empty())?.to_string();
    if url.scheme() == "https" {
        return Some((url.to_string(), host));
    }
    // Freebuff loopback launch (original regex
    // `^http://127\.0\.0\.1:\d+/auth/login/launch/[A-Za-z0-9_-]+$`):
    // without this the sign-in button silently did nothing on
    // Windows/macOS where the loopback server is active.
    let launch_token = url.path().strip_prefix("/auth/login/launch/");
    if url.scheme() == "http"
        && host == "127.0.0.1"
        && url.port().is_some()
        && url.query().is_none()
        && url.fragment().is_none()
        && launch_token.is_some_and(|token| {
            !token.is_empty()
                && token
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    {
        return Some((url.to_string(), host));
    }
    None
}

/// Hand an already-validated https URL to the OS default browser,
/// dependency-free (no opener plugin/crate). Windows uses
/// `rundll32 url.dll,FileProtocolHandler` rather than `cmd /c start`
/// so the URL is a plain argv entry — no shell quoting/injection
/// surface for `&`, `^`, etc. in query strings. Logs spawn outcome
/// with the host only.
fn open_external_https(config_dir: &std::path::Path, url: &str, host: &str) {
    let mut cmd = if cfg!(target_os = "windows") {
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            c.creation_flags(CREATE_NO_WINDOW);
        }
        c
    } else if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    match cmd.spawn() {
        Ok(mut child) => {
            gateway::diag_log(config_dir, &format!("external_link opened host={host}"));
            // Reap the opener so it cannot linger as a zombie; report
            // a non-zero exit (host only) if it fails after spawning.
            let config_dir = config_dir.to_path_buf();
            let host = host.to_string();
            std::thread::spawn(move || match child.wait() {
                Ok(status) if !status.success() => gateway::diag_log(
                    &config_dir,
                    &format!("external_link opener exited {status} host={host}"),
                ),
                _ => {}
            });
        }
        Err(e) => gateway::diag_log(
            config_dir,
            &format!("external_link opener failed host={host}: {e}"),
        ),
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::fill(&mut bytes).is_err() {
        // CSPRNG failure: fall back to time+pid mixing rather than a
        // predictable constant; this path should never happen in practice.
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ (std::process::id() as u128) << 64;
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (seed >> ((i % 16) * 8)) as u8 ^ (i as u8).wrapping_mul(0x9e);
        }
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn run() {
    let app = tauri::Builder::default()
        // Electron requestSingleInstanceLock + second-instance show/focus.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            // main.cjs second-instance: a login-minimized relaunch
            // must not pop the window over the user's sign-in.
            if startup::login_minimized(&args) {
                return;
            }
            show_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            desktop_prefs,
            desktop_set_startup,
            desktop_set_close_to_tray,
            desktop_set_appearance,
            desktop_view,
            desktop_set_compact,
            desktop_set_pinned,
            desktop_pick_folder,
            updates_state,
            updates_check,
            updates_install,
            updates_cancel
        ])
        .setup(|app| {
            let handle = app.handle().clone();
            // Electron userData/desktop.json; Tauri app_config_dir differs
            // per platform (documented in README) but the file/fields match.
            let config_dir = std::env::var_os("POLYGATE_USER_DATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    handle
                        .path()
                        .app_config_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                });
            let prefs_file = config_dir.join("desktop.json");
            let prefs = load_prefs(&prefs_file);
            let saved_port = prefs.get("port").and_then(|p| p.as_u64());
            let preferred = match saved_port {
                Some(p) if (1024..=65535).contains(&p) => p as u16,
                _ => DEFAULT_PORT,
            };
            let (listener, port) = gateway::bind(preferred)?;
            let token = std::env::var("POLYGATE_ADMIN_TOKEN")
                .ok()
                .filter(|t| !t.is_empty())
                .unwrap_or_else(random_token);
            let compact = prefs.get("compact") == Some(&Value::Bool(true));
            let pinned = prefs.get("pinned") != Some(&Value::Bool(false));
            let look = prefs
                .get("appearance")
                .and_then(clean_look)
                .unwrap_or_else(|| ("system".to_string(), "#f4f4f4".to_string()));
            app.manage(AppState(Mutex::new(Inner {
                prefs_file,
                prefs,
                port,
                token: token.clone(),
                compact,
                pinned,
                quitting: false,
                gateway_state: None,
                quit_cleanup_done: false,
                config_dir: config_dir.clone(),
                updater: updater::Updater::new(env!("CARGO_PKG_VERSION")),
                tray_toggle: None,
                tray_status: None,
                tray_pause: None,
                tray_icon: None,
                last_remember: None,
            })));
            // When the saved port was taken, the fallback is kept from now on.
            app.state::<AppState>()
                .0
                .lock()
                .unwrap()
                .save_prefs(json!({ "port": port }));

            gateway::diag_log(
                &config_dir,
                &format!(
                    "startup version={} port={port} config_dir={config_dir:?} exe={:?} cwd={:?} resource_dir={:?}",
                    env!("CARGO_PKG_VERSION"),
                    std::env::current_exe().ok(),
                    std::env::current_dir().ok(),
                    handle.path().resource_dir().ok(),
                ),
            );
            // In-process Rust backend gateway (ADR-002; see gateway.rs).
            // UI resolution is anchored to exe/resource/config dirs,
            // never cwd: a portable exe launched from a shortcut or
            // another folder must still find (or extract) its UI.
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|p| p.to_path_buf()));
            // Anchor bundled-sidecar discovery (Psiphon, ADR-018) to
            // the exe/resource dirs, never cwd: portable zip and
            // NSIS ship `psiphon/` beside the exe; deb/AppImage ship
            // it under the Tauri resource dir.
            if std::env::var_os("POLYGATE_APP_DIR").is_none() {
                if let Some(dir) = &exe_dir {
                    std::env::set_var("POLYGATE_APP_DIR", dir);
                }
            }
            if std::env::var_os("POLYGATE_RESOURCE_DIR").is_none() {
                if let Ok(dir) = handle.path().resource_dir() {
                    std::env::set_var("POLYGATE_RESOURCE_DIR", dir);
                }
            }
            let ui_dist =
                gateway::find_ui_dist(handle.path().resource_dir().ok(), exe_dir, &config_dir);
            if ui_dist.is_none() {
                gateway::diag_log(
                    &config_dir,
                    "ERROR frontend/dist not found in any candidate; window will show the boot fallback",
                );
            }
            let gateway = gateway::build(
                &config_dir,
                port,
                &token,
                ui_dist,
                gateway::exit_hook(handle.clone()),
            )
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            // Quit paths terminate the OpenCode engine through this.
            app.state::<AppState>().0.lock().unwrap().gateway_state =
                Some(gateway.state.clone());
            // Attach the backend's acme-rs ListenerController as the
            // gateway listener owner (adopting the pre-bound socket,
            // so the persisted port/token origin is unchanged) and
            // fail setup rather than opening a window on a dead port.
            // Desktop mode still never serves HTTPS: /admin/https is
            // the original truthful 404 (see gateway.rs module docs).
            let serving = tauri::async_runtime::block_on(gateway::serve(gateway, listener))
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            debug_assert_eq!(serving.port(), port);
            gateway::diag_log(
                &config_dir,
                &format!("gateway serving on http://127.0.0.1:{port}/ (token not logged)"),
            );

            let url: tauri::Url = format!("http://127.0.0.1:{port}/#token={token}")
                .parse()
                .expect("gateway URL");
            let log_dir = config_dir.clone();
            let link_log_dir = config_dir.clone();
            let win = WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
                .on_page_load(move |_window, payload| {
                    // Strip the #token= fragment before logging.
                    let mut shown = payload.url().clone();
                    shown.set_fragment(None);
                    gateway::diag_log(
                        &log_dir,
                        &format!("page_load event={:?} url={shown}", payload.event()),
                    );
                })
                .title("Polygate")
                .inner_size(window_mode::FULL_WIDTH, window_mode::FULL_HEIGHT)
                .min_inner_size(window_mode::FULL_MIN_WIDTH, window_mode::FULL_MIN_HEIGHT)
                .visible(false)
                .on_navigation(move |target| {
                    // Electron will-navigate/will-redirect pin: only the
                    // dashboard origin may load in this window. External
                    // https links never navigate here; target=_blank /
                    // window.open requests go through on_new_window
                    // below, which hands https to the system browser.
                    target.scheme() == "http"
                        && target.host_str() == Some("127.0.0.1")
                        && target.port() == Some(port)
                })
                .on_new_window(move |target, _features| {
                    // Electron setWindowOpenHandler parity: https URLs
                    // open in the system browser, and the in-app window
                    // is always denied. Without this handler wry/WebView2
                    // marks the request handled with no window, so the
                    // dashboard's target=_blank links (relay token pages,
                    // GitHub, …) silently did nothing. Downloads are
                    // deliberately left alone: no on_download handler, so
                    // blob exports keep WebView2's default download UI.
                    match external_https_url(target.as_str()) {
                        Some((url, host)) => {
                            open_external_https(&link_log_dir, &url, &host)
                        }
                        None => gateway::diag_log(
                            &link_log_dir,
                            &format!(
                                "external_link denied scheme={}",
                                target.scheme()
                            ),
                        ),
                    }
                    tauri::webview::NewWindowResponse::Deny
                })
                .build()?;
            let theme = match look.0.as_str() {
                "light" => Some(Theme::Light),
                "dark" => Some(Theme::Dark),
                _ => None,
            };
            let _ = win.set_theme(theme);
            place_window(&handle, &win);

            // Tray: menu built once and mutated (Linux cannot replace it).
            // Upstream order: Gateway health (disabled), Open,
            // Pause/Resume gateway, Compact/Full view, separator, Exit.
            let status_item = MenuItem::with_id(
                app,
                "gateway-status",
                "Gateway · Connecting",
                false,
                None::<&str>,
            )?;
            let open = MenuItem::with_id(app, "open", "Open Polygate", true, None::<&str>)?;
            let pause = MenuItem::with_id(
                app,
                "toggle-gateway",
                "Pause gateway",
                true,
                None::<&str>,
            )?;
            let toggle = MenuItem::with_id(
                app,
                "toggle-view",
                if compact { "Full view" } else { "Compact view" },
                true,
                None::<&str>,
            )?;
            let exit = MenuItem::with_id(app, "exit", "Exit", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_item,
                    &open,
                    &pause,
                    &toggle,
                    &PredefinedMenuItem::separator(app)?,
                    &exit,
                ],
            )?;
            {
                let state = app.state::<AppState>();
                let mut inner = state.0.lock().unwrap();
                inner.tray_toggle = Some(toggle);
                inner.tray_status = Some(status_item);
                inner.tray_pause = Some(pause);
            }
            let mut tray = TrayIconBuilder::with_id("main")
                .menu(&menu)
                .tooltip(format!("Polygate · 127.0.0.1:{port}"))
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_window(app),
                    "toggle-gateway" => {
                        // toggleGateway(): flip settings.enabled via the
                        // in-process state (original POSTed /admin/settings).
                        let gateway = app
                            .state::<AppState>()
                            .0
                            .lock()
                            .unwrap()
                            .gateway_state
                            .clone();
                        if let Some(gateway) = gateway {
                            let next = !gateway.enabled();
                            let _ = gateway.update_settings(|settings| {
                                settings["enabled"] = json!(next);
                                Ok(())
                            });
                        }
                        refresh_tray(app);
                    }
                    "toggle-view" => {
                        let now = app.state::<AppState>().0.lock().unwrap().compact;
                        set_compact(app, !now);
                        show_window(app);
                    }
                    "exit" => {
                        // Kill opencode.exe tree before exiting (bounded).
                        terminate_engine_once(app);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    // Linux tray click events are unsupported upstream;
                    // the menu's Open item is the restore path there.
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            // A missing tray (no appindicator) must not crash the app.
            match tray.build(app) {
                Ok(icon) => {
                    app.state::<AppState>().0.lock().unwrap().tray_icon = Some(icon);
                }
                Err(e) => {
                    eprintln!("[desktop] tray unavailable: {e}");
                }
            }
            refresh_tray(app.handle());
            // readHealth(): poll every 5 s (in-process readiness).
            {
                let handle = app.handle().clone();
                std::thread::spawn(move || loop {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    let h = handle.clone();
                    if handle
                        .run_on_main_thread(move || refresh_tray(&h))
                        .is_err()
                    {
                        break;
                    }
                });
            }

            let win_events = win.clone();
            let handle_events = handle.clone();
            win.on_window_event(move |event| match event {
                WindowEvent::CloseRequested { api, .. } => {
                    remember_bounds(&handle_events, &win_events);
                    let (quitting, close_to_tray) = {
                        let state = handle_events.state::<AppState>();
                        let inner = state.0.lock().unwrap();
                        (inner.quitting, inner.close_to_tray())
                    };
                    match close_action(quitting, close_to_tray) {
                        CloseAction::HideToTray => {
                            // App keeps running: engine must NOT be killed.
                            api.prevent_close();
                            let _ = win_events.hide();
                            // Electron's one-time Windows balloon hint has no
                            // Tauri equivalent here (no notification plugin).
                        }
                        CloseAction::Quit => {
                            // Real quit: kill opencode.exe tree first.
                            terminate_engine_once(&handle_events);
                        }
                    }
                }
                WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
                    let due = {
                        let state = handle_events.state::<AppState>();
                        let mut inner = state.0.lock().unwrap();
                        let due = inner
                            .last_remember
                            .map(|t| t.elapsed().as_millis() >= 600)
                            .unwrap_or(true);
                        if due {
                            inner.last_remember = Some(Instant::now());
                        }
                        due
                    };
                    if due {
                        remember_bounds(&handle_events, &win_events);
                    }
                }
                _ => {}
            });

            let login_minimized =
                startup::login_minimized(&std::env::args().collect::<Vec<_>>());
            if login_minimized {
                gateway::diag_log(
                    &config_dir,
                    "login-minimized launch: window stays in the tray",
                );
            }
            if !login_minimized
                && std::env::var("POLYGATE_DESKTOP_SMOKE").as_deref() != Ok("1")
            {
                let _ = win.show();
                let _ = win.set_focus();
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Polygate desktop");
    app.run(|app, event| {
        // Last-chance quit path: covers app.exit(0) from tray Exit
        // and /admin/shutdown's ExitHook, and last-window-closed.
        // terminate_engine_once is once-guarded and bounded, and is
        // a no-op when an earlier quit path already ran it.
        if let tauri::RunEvent::ExitRequested { .. } = event {
            terminate_engine_once(app);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{
        close_action, external_https_url, tray_health_label, tray_pause_label, CloseAction,
    };

    #[test]
    fn close_to_tray_keeps_engine_running() {
        // Window close with close-to-tray on: hide only, the app
        // (and opencode.exe) keep running.
        assert_eq!(close_action(false, true), CloseAction::HideToTray);
        // Close-to-tray off: real quit, engine terminates.
        assert_eq!(close_action(false, false), CloseAction::Quit);
        // Already quitting (tray Exit / shutdown): quit regardless.
        assert_eq!(close_action(true, true), CloseAction::Quit);
        assert_eq!(close_action(true, false), CloseAction::Quit);
    }

    #[test]
    fn tray_labels_match_upstream() {
        assert_eq!(tray_health_label("ready"), "Ready");
        assert_eq!(tray_health_label("starting"), "Starting");
        assert_eq!(tray_health_label("attention"), "Needs attention");
        assert_eq!(tray_health_label("paused"), "Paused");
        assert_eq!(tray_health_label("bogus"), "Unavailable");
        assert_eq!(tray_pause_label(true), "Pause gateway");
        assert_eq!(tray_pause_label(false), "Resume gateway");
    }

    #[test]
    fn https_urls_open_externally() {
        let (url, host) = external_https_url("https://dash.cloudflare.com/profile/api-tokens")
            .expect("https relay token page");
        assert_eq!(host, "dash.cloudflare.com");
        assert_eq!(url, "https://dash.cloudflare.com/profile/api-tokens");
        // Query strings (with shell metacharacters) survive as data;
        // the opener receives them as a single argv entry.
        let (url, host) = external_https_url("https://github.com/B3hnamR/Polygate?a=1&b=2")
            .expect("https with query");
        assert_eq!(host, "github.com");
        assert_eq!(url, "https://github.com/B3hnamR/Polygate?a=1&b=2");
        assert!(external_https_url("https://example.com:8443/x").is_some());
    }

    #[test]
    fn freebuff_loopback_launch_opens_externally() {
        let (url, host) =
            external_https_url("http://127.0.0.1:54321/auth/login/launch/Abc-123_def")
                .expect("freebuff loopback launch");
        assert_eq!(host, "127.0.0.1");
        assert_eq!(url, "http://127.0.0.1:54321/auth/login/launch/Abc-123_def");
        for raw in [
            "http://127.0.0.1:54321/auth/login/launch/",
            "http://127.0.0.1:54321/auth/login/launch/a/b",
            "http://127.0.0.1:54321/auth/login/launch/abc?x=1",
            "http://127.0.0.1:54321/other",
            "http://localhost:54321/auth/login/launch/abc",
            "http://127.0.0.1/auth/login/launch/abc",
        ] {
            assert!(external_https_url(raw).is_none(), "must deny: {raw:?}");
        }
    }

    #[test]
    fn non_https_schemes_are_denied() {
        for raw in [
            "http://example.com/",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "file:///etc/passwd",
            "blob:http://127.0.0.1:4317/9f2c",
            "about:blank",
            "https://?no-host",
            "https://",
            "not a url",
            "",
        ] {
            assert!(external_https_url(raw).is_none(), "must deny: {raw:?}");
        }
    }

    #[test]
    fn https_with_whitespace_quotes_or_controls_is_denied() {
        for raw in [
            "https://example.com/a b",
            "https://example.com/\t",
            "https://example.com/\nhttps://evil.example/",
            "https://example.com/\u{0}",
            "https://example.com/\u{1b}[31m",
            "https://example.com/\"quoted\"",
            "https://example.com/'quoted'",
            " https://example.com/",
        ] {
            assert!(external_https_url(raw).is_none(), "must deny: {raw:?}");
        }
    }
}
