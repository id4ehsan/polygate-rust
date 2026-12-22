//! Chromium acquisition for the captcha backend: runtime download of a
//! pinned Chrome-for-Testing (CfT) `chrome-headless-shell` build.
//!
//! # Licence / why runtime download
//!
//! Chrome-for-Testing binaries are Google Chrome builds distributed under
//! Google's terms; no redistribution grant is published, so Polygate must
//! **not** bundle CfT in the portable zip / NSIS installer. Instead the
//! pinned build is downloaded by the user's own machine directly from
//! Google's CfT storage (`storage.googleapis.com/chrome-for-testing-public`)
//! when the user explicitly triggers the install action
//! (`POST /admin/zai/captcha/install`), verified against a SHA-256 pinned
//! in this file (Google publishes no checksums for CfT, so the pin is
//! ours, taken from the spike downloads of 2026-12-19), and cached under
//! the Polygate state directory. This is the Puppeteer model. The
//! extracted tree carries Google's own `LICENSE.headless_shell`.
//!
//! Nothing here ever falls back to a system browser, `/opt/meta-chromium`,
//! or PATH lookup. The only alternatives are explicit operator overrides:
//!
//! - `POLYGATE_CAPTCHA_CHROMIUM_EXE=/path/to/chrome-headless-shell`
//!   (use exactly this executable; install action becomes a no-op), and
//! - `POLYGATE_CAPTCHA_CHROMIUM_DIR=/path` (cache root instead of
//!   `<state>/captcha-chromium`).
//!
//! # Pin-bump process
//!
//! Monthly Chrome security releases mean this pin ages. To bump: download
//! the new CfT headless-shell zips for win64 + linux64 from Google, record
//! size + SHA-256 here, re-run the fingerprint probe + one live solve,
//! then ship. Old version directories under the cache root are left in
//! place (a running browser may be executing from one on Windows); they
//! can be deleted manually.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures::StreamExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Pinned Chrome-for-Testing version (spike-verified 2026-12-19:
/// `Google Chrome for Testing 159.0.8154.112`, Aliyun SDK loads offline).
pub const CFT_VERSION: &str = "159.0.8154.112";

/// Hard cap for any single download, regardless of the pinned size
/// (defence against a compromised/mirrored endpoint streaming forever).
pub const DOWNLOAD_SIZE_CAP: u64 = 400 * 1024 * 1024;
/// Cap on total extracted bytes (zip-bomb guard).
pub const EXTRACT_SIZE_CAP: u64 = 1024 * 1024 * 1024;
/// Overall download budget (125 MB on a slow link).
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// No bytes for this long = stalled download, abort.
pub const DOWNLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// One pinned CfT headless-shell build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedBuild {
    /// CfT platform slug (`linux64`, `win64`).
    pub platform: &'static str,
    /// Direct Google CfT storage URL.
    pub url: &'static str,
    /// SHA-256 of the zip, pinned by us (Google publishes none).
    pub sha256: &'static str,
    /// Exact zip size in bytes.
    pub size: u64,
    /// Top-level directory inside the zip.
    pub archive_dir: &'static str,
    /// Executable file name inside `archive_dir`.
    pub exe_name: &'static str,
}

/// Pinned builds. Only platforms whose zip was actually downloaded and
/// hashed during the 2026-12-19 spike are pinned. CfT also publishes
/// mac-arm64/mac-x64 and (since v153) linux-arm64 headless-shell builds,
/// but Polygate has no verified hash pin for them yet, so those platforms
/// report an explicit `unsupported` state rather than downloading an
/// unverified binary. Add a row here (with a locally verified hash) to
/// support another platform.
pub const PINNED_BUILDS: &[PinnedBuild] = &[
    PinnedBuild {
        platform: "linux64",
        url: "https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/linux64/chrome-headless-shell-linux64.zip",
        sha256: "698e182d4e1144476a76e1453057a7cd8b4a5532270ff8813942df620b02a802",
        size: 131_970_436,
        archive_dir: "chrome-headless-shell-linux64",
        exe_name: "chrome-headless-shell",
    },
    PinnedBuild {
        platform: "win64",
        url: "https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/win64/chrome-headless-shell-win64.zip",
        sha256: "7ad3b156ffc0c19e6cb6ecb2767c00b4d97496425d1792688e1a98bed58e8ccd",
        size: 130_120_919,
        archive_dir: "chrome-headless-shell-win64",
        exe_name: "chrome-headless-shell.exe",
    },
];

/// CfT platform slug for the running OS/arch, when a pinned build exists.
pub fn current_platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux64"),
        ("windows", "x86_64") => Some("win64"),
        _ => None,
    }
}

pub fn pinned_build_for(platform: &str) -> Option<&'static PinnedBuild> {
    PINNED_BUILDS.iter().find(|b| b.platform == platform)
}

pub fn current_pinned_build() -> Option<&'static PinnedBuild> {
    current_platform().and_then(pinned_build_for)
}

// ---------------------------------------------------------------------------
// Path resolution (consistent with backend-rs vault::state_dir_from_env)
// ---------------------------------------------------------------------------

/// State-dir resolution mirroring `backend-rs/src/vault.rs`
/// (`state_dir_from_env`): `POLYGATE_STATE`, else Windows
/// `%LOCALAPPDATA%\Polygate\state`, else `$XDG_STATE_HOME/polygate`,
/// else `~/.local/state/polygate`. `is_windows` is a parameter so the
/// Windows branch is unit-testable on Linux.
pub fn resolve_state_dir(get: &dyn Fn(&str) -> Option<String>, is_windows: bool) -> PathBuf {
    if let Some(d) = get("POLYGATE_STATE").filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    if is_windows {
        let base = get("LOCALAPPDATA").unwrap_or_default();
        return PathBuf::from(base).join("Polygate").join("state");
    }
    if let Some(x) = get("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(x).join("polygate");
    }
    let home = get("HOME").unwrap_or_default();
    PathBuf::from(home).join(".local/state/polygate")
}

pub fn state_dir() -> PathBuf {
    resolve_state_dir(&|k| std::env::var(k).ok(), cfg!(windows))
}

/// Chromium cache root: `POLYGATE_CAPTCHA_CHROMIUM_DIR` override, else
/// `<state>/captcha-chromium`.
pub fn chromium_dir_with(get: &dyn Fn(&str) -> Option<String>, is_windows: bool) -> PathBuf {
    if let Some(d) = get("POLYGATE_CAPTCHA_CHROMIUM_DIR").filter(|s| !s.trim().is_empty()) {
        return PathBuf::from(d.trim());
    }
    resolve_state_dir(get, is_windows).join("captcha-chromium")
}

pub fn chromium_dir() -> PathBuf {
    chromium_dir_with(&|k| std::env::var(k).ok(), cfg!(windows))
}

/// Explicit executable override (`POLYGATE_CAPTCHA_CHROMIUM_EXE`).
/// Documented operator escape hatch; never set implicitly.
pub fn exe_override_with(get: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    get("POLYGATE_CAPTCHA_CHROMIUM_EXE")
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s.trim()))
}

/// Where the pinned build's executable lives once installed:
/// `<cache>/<version>/<archive_dir>/<exe>`.
pub fn installed_exe_path(cache_dir: &Path, build: &PinnedBuild) -> PathBuf {
    cache_dir
        .join(CFT_VERSION)
        .join(build.archive_dir)
        .join(build.exe_name)
}

fn exe_looks_installed(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

// ---------------------------------------------------------------------------
// Install status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallState {
    NotInstalled,
    Installing,
    Ready,
    Error,
    Unsupported,
}

impl InstallState {
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallState::NotInstalled => "not_installed",
            InstallState::Installing => "installing",
            InstallState::Ready => "ready",
            InstallState::Error => "error",
            InstallState::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InstallStatus {
    pub state: InstallState,
    pub installed: bool,
    pub version: String,
    pub platform: Option<String>,
    /// Executable path when ready (or the override path when configured).
    pub path: Option<PathBuf>,
    /// `download` | `env-override` | `none`.
    pub source: &'static str,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
}

impl InstallStatus {
    pub fn progress_percent(&self) -> f64 {
        if self.total_bytes == 0 {
            return if self.state == InstallState::Ready {
                100.0
            } else {
                0.0
            };
        }
        (self.downloaded_bytes as f64 / self.total_bytes as f64 * 100.0).min(100.0)
    }

    /// Dashboard JSON shape (additive; see admin_zai captcha status).
    pub fn to_json(&self) -> Value {
        json!({
            "installed": self.installed,
            "state": self.state.as_str(),
            "version": self.version,
            "platform": self.platform,
            "path": self.path.as_ref().map(|p| p.display().to_string()),
            "source": self.source,
            "progress": {
                "downloadedBytes": self.downloaded_bytes,
                "totalBytes": self.total_bytes,
                "percent": (self.progress_percent() * 10.0).round() / 10.0,
            },
            "error": self.error,
        })
    }

    /// Explicit, actionable error for mint attempts while not ready.
    /// Never a fake ticket, never a silent system-browser fallback.
    pub fn not_ready_error(&self) -> String {
        match self.state {
            InstallState::Ready => "chromium captcha backend is ready".to_string(),
            InstallState::Installing => format!(
                "chromium captcha backend is still installing ({:.0}% of {} {}); \
                 wait for GET /admin/zai/captcha/status to report state=ready, then retry",
                self.progress_percent(),
                self.version,
                self.platform.as_deref().unwrap_or("?")
            ),
            InstallState::Unsupported => format!(
                "chromium captcha backend is unsupported on this platform ({}/{}): \
                 no pinned Chrome-for-Testing build; set POLYGATE_CAPTCHA_CHROMIUM_EXE \
                 to a chrome-headless-shell executable to override explicitly",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            InstallState::Error => format!(
                "chromium captcha backend install failed: {}; \
                 retry with POST /admin/zai/captcha/install",
                self.error.as_deref().unwrap_or("unknown error")
            ),
            InstallState::NotInstalled => format!(
                "chromium captcha backend is not installed: POST /admin/zai/captcha/install \
                 downloads pinned Chrome-for-Testing {} headless-shell (~{} MB) from Google \
                 into {}; or set POLYGATE_CAPTCHA_CHROMIUM_EXE explicitly",
                self.version,
                self.total_bytes / (1024 * 1024),
                chromium_dir().display()
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Install manager (process-global, one download at a time)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ManagerInner {
    installing: bool,
    downloaded: u64,
    total: u64,
    last_error: Option<String>,
    cancel: Option<Arc<AtomicBool>>,
}

fn manager() -> &'static Mutex<ManagerInner> {
    static MANAGER: OnceLock<Mutex<ManagerInner>> = OnceLock::new();
    MANAGER.get_or_init(|| Mutex::new(ManagerInner::default()))
}

/// Current install status, checking the disk + any in-flight download.
pub fn chromium_status() -> InstallStatus {
    status_with(
        &|k| std::env::var(k).ok(),
        cfg!(windows),
        current_pinned_build(),
    )
}

fn status_with(
    get: &dyn Fn(&str) -> Option<String>,
    is_windows: bool,
    build: Option<&PinnedBuild>,
) -> InstallStatus {
    // Explicit operator override wins over the downloaded cache.
    if let Some(exe) = exe_override_with(get) {
        let installed = exe_looks_installed(&exe);
        return InstallStatus {
            state: if installed {
                InstallState::Ready
            } else {
                InstallState::Error
            },
            installed,
            version: CFT_VERSION.to_string(),
            platform: current_platform().map(str::to_string),
            path: Some(exe.clone()),
            source: "env-override",
            downloaded_bytes: 0,
            total_bytes: 0,
            error: if installed {
                None
            } else {
                Some(format!(
                    "POLYGATE_CAPTCHA_CHROMIUM_EXE={} does not exist or is empty",
                    exe.display()
                ))
            },
        };
    }
    let Some(build) = build else {
        return InstallStatus {
            state: InstallState::Unsupported,
            installed: false,
            version: CFT_VERSION.to_string(),
            platform: None,
            path: None,
            source: "none",
            downloaded_bytes: 0,
            total_bytes: 0,
            error: Some(format!(
                "no pinned Chrome-for-Testing build for {}/{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )),
        };
    };
    let exe = installed_exe_path(&chromium_dir_with(get, is_windows), build);
    let installed = exe_looks_installed(&exe);
    let (installing, downloaded, total, last_error) = {
        let inner = manager().lock().unwrap();
        (
            inner.installing,
            inner.downloaded,
            inner.total,
            inner.last_error.clone(),
        )
    };
    if installed && !installing {
        return InstallStatus {
            state: InstallState::Ready,
            installed: true,
            version: CFT_VERSION.to_string(),
            platform: Some(build.platform.to_string()),
            path: Some(exe),
            source: "download",
            downloaded_bytes: build.size,
            total_bytes: build.size,
            error: None,
        };
    }
    if installing {
        return InstallStatus {
            state: InstallState::Installing,
            installed,
            version: CFT_VERSION.to_string(),
            platform: Some(build.platform.to_string()),
            path: if installed { Some(exe) } else { None },
            source: "download",
            downloaded_bytes: downloaded,
            total_bytes: if total > 0 { total } else { build.size },
            error: None,
        };
    }
    InstallStatus {
        state: if last_error.is_some() {
            InstallState::Error
        } else {
            InstallState::NotInstalled
        },
        installed: false,
        version: CFT_VERSION.to_string(),
        platform: Some(build.platform.to_string()),
        path: None,
        source: "none",
        downloaded_bytes: 0,
        total_bytes: build.size,
        error: last_error,
    }
}

/// The executable to launch, or the explicit not-ready error.
pub fn ready_exe() -> Result<PathBuf, String> {
    let status = chromium_status();
    if status.installed {
        if let Some(path) = status.path {
            return Ok(path);
        }
    }
    Err(status.not_ready_error())
}

/// Start (or join) the async install. Idempotent: ready/installing
/// returns the current status without starting a second download.
/// The download itself runs on a spawned tokio task; poll
/// [`chromium_status`] for progress.
pub fn start_install() -> Result<InstallStatus, String> {
    let status = chromium_status();
    match status.state {
        InstallState::Ready | InstallState::Installing => return Ok(status),
        InstallState::Unsupported => return Err(status.not_ready_error()),
        _ => {}
    }
    if exe_override_with(&|k| std::env::var(k).ok()).is_some() {
        // Override configured but broken: downloading would not be used.
        return Err(status.not_ready_error());
    }
    let build = current_pinned_build().ok_or_else(|| status.not_ready_error())?;
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut inner = manager().lock().unwrap();
        if inner.installing {
            return Ok(chromium_status());
        }
        inner.installing = true;
        inner.downloaded = 0;
        inner.total = build.size;
        inner.last_error = None;
        inner.cancel = Some(cancel.clone());
    }
    let cache_dir = chromium_dir();
    let spec = DownloadSpec::from_pinned(build);
    let spawn_result = tokio::runtime::Handle::try_current().map(|handle| {
        handle.spawn(async move {
            let progress = |downloaded: u64, total: u64| {
                if let Ok(mut inner) = manager().lock() {
                    inner.downloaded = downloaded;
                    if total > 0 {
                        inner.total = total;
                    }
                }
            };
            let outcome = download_and_install(&spec, &cache_dir, &cancel, &progress).await;
            let mut inner = manager().lock().unwrap();
            inner.installing = false;
            inner.cancel = None;
            match outcome {
                Ok(_) => {
                    inner.downloaded = spec.size;
                    inner.total = spec.size;
                    inner.last_error = None;
                }
                Err(message) => {
                    inner.last_error = Some(message);
                }
            }
        })
    });
    if spawn_result.is_err() {
        let mut inner = manager().lock().unwrap();
        inner.installing = false;
        inner.cancel = None;
        return Err(
            "chromium install requires a tokio runtime (called outside async context)".to_string(),
        );
    }
    Ok(chromium_status())
}

/// Cancel an in-flight install. Returns true when a download was running.
pub fn cancel_install() -> bool {
    let inner = manager().lock().unwrap();
    match &inner.cancel {
        Some(flag) if inner.installing => {
            flag.store(true, Ordering::SeqCst);
            true
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Download + verify + extract (spec-driven so tests can use a local server)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DownloadSpec {
    pub url: String,
    pub sha256: String,
    /// Exact expected size; 0 = unknown (cap still applies).
    pub size: u64,
    pub version: String,
    pub archive_dir: String,
    pub exe_name: String,
}

impl DownloadSpec {
    pub fn from_pinned(build: &PinnedBuild) -> Self {
        Self {
            url: build.url.to_string(),
            sha256: build.sha256.to_string(),
            size: build.size,
            version: CFT_VERSION.to_string(),
            archive_dir: build.archive_dir.to_string(),
            exe_name: build.exe_name.to_string(),
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{:x}", std::process::id(), nanos)
}

/// Download `spec.url`, verify size + SHA-256, extract, and atomically
/// stage into `<cache_dir>/<version>/<archive_dir>/`. Returns the exe
/// path. On any failure the staging area is removed and a previously
/// installed build is left untouched.
///
/// The HTTP client is a plain reqwest client: **environment proxies are
/// honoured** (reqwest's default system-proxy behaviour — deliberately
/// NOT `no_proxy()`; the catalog-discovery bug of 2026-12-19 came from
/// bypassing the env proxy). This download is operator-triggered
/// infrastructure traffic, unlike solve egress which follows the
/// original explicit-route semantics (see `funnel`).
pub async fn download_and_install(
    spec: &DownloadSpec,
    cache_dir: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, u64) + Send + Sync),
) -> Result<PathBuf, String> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .user_agent(concat!(
            "Polygate/",
            env!("CARGO_PKG_VERSION"),
            " captcha-chromium-install"
        ))
        .build()
        .map_err(|e| format!("chromium download client: {e}"))?;
    download_and_install_with_client(spec, cache_dir, cancel, progress, &client).await
}

pub async fn download_and_install_with_client(
    spec: &DownloadSpec,
    cache_dir: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, u64) + Send + Sync),
    client: &reqwest::Client,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(cache_dir)
        .map_err(|e| format!("create chromium cache dir {}: {e}", cache_dir.display()))?;
    let stage = cache_dir.join(format!(".staging-{}", unique_suffix()));
    let outcome =
        download_and_install_staged(spec, cache_dir, &stage, cancel, progress, client).await;
    let _ = std::fs::remove_dir_all(&stage);
    outcome
}

async fn download_and_install_staged(
    spec: &DownloadSpec,
    cache_dir: &Path,
    stage: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, u64) + Send + Sync),
    client: &reqwest::Client,
) -> Result<PathBuf, String> {
    std::fs::create_dir_all(stage).map_err(|e| format!("create staging dir: {e}"))?;
    let zip_path = stage.join("archive.zip");

    // --- download (streaming, hashed, capped, cancellable) ---
    let download = async {
        let response = client
            .get(&spec.url)
            .send()
            .await
            .map_err(|e| format!("chromium download from {} failed: {e}", spec.url))?;
        if !response.status().is_success() {
            return Err(format!(
                "chromium download from {} failed: HTTP {}",
                spec.url,
                response.status()
            ));
        }
        let total = response.content_length().unwrap_or(spec.size);
        if spec.size > 0 && total > 0 && total != spec.size {
            return Err(format!(
                "chromium download size mismatch: server reports {total} bytes, \
                 pinned build is {} bytes (pin may need a bump)",
                spec.size
            ));
        }
        let cap = if spec.size > 0 {
            spec.size
        } else {
            DOWNLOAD_SIZE_CAP
        }
        .min(DOWNLOAD_SIZE_CAP);
        let mut file =
            std::fs::File::create(&zip_path).map_err(|e| format!("create staging zip: {e}"))?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut stream = response.bytes_stream();
        progress(0, total);
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("chromium install cancelled".to_string());
            }
            let chunk = tokio::time::timeout(DOWNLOAD_STALL_TIMEOUT, stream.next())
                .await
                .map_err(|_| {
                    format!(
                        "chromium download stalled (no bytes for {}s)",
                        DOWNLOAD_STALL_TIMEOUT.as_secs()
                    )
                })?;
            let Some(chunk) = chunk else { break };
            let chunk = chunk.map_err(|e| format!("chromium download read failed: {e}"))?;
            downloaded += chunk.len() as u64;
            if downloaded > cap {
                return Err(format!(
                    "chromium download exceeds size cap ({downloaded} > {cap} bytes)"
                ));
            }
            hasher.update(&chunk);
            use std::io::Write;
            file.write_all(&chunk)
                .map_err(|e| format!("write staging zip: {e}"))?;
            progress(downloaded, total);
        }
        file.sync_all().ok();
        drop(file);
        if spec.size > 0 && downloaded != spec.size {
            return Err(format!(
                "chromium download truncated: got {downloaded} of {} bytes",
                spec.size
            ));
        }
        let digest: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !digest.eq_ignore_ascii_case(&spec.sha256) {
            return Err(format!(
                "chromium download SHA-256 mismatch: got {digest}, pinned {} \
                 (refusing to install unverified binary)",
                spec.sha256
            ));
        }
        Ok::<(), String>(())
    };
    tokio::time::timeout(DOWNLOAD_TIMEOUT, download)
        .await
        .map_err(|_| {
            format!(
                "chromium download timed out after {}s",
                DOWNLOAD_TIMEOUT.as_secs()
            )
        })??;

    if cancel.load(Ordering::SeqCst) {
        return Err("chromium install cancelled".to_string());
    }

    // --- extract (blocking zip work off the async runtime) ---
    let extract_dir = stage.join("extract");
    {
        let zip_path = zip_path.clone();
        let extract_dir = extract_dir.clone();
        tokio::task::spawn_blocking(move || extract_zip(&zip_path, &extract_dir))
            .await
            .map_err(|e| format!("chromium extract task failed: {e}"))??;
    }
    let extracted_exe = extract_dir.join(&spec.archive_dir).join(&spec.exe_name);
    if !exe_looks_installed(&extracted_exe) {
        return Err(format!(
            "chromium archive did not contain expected executable {}/{}",
            spec.archive_dir, spec.exe_name
        ));
    }

    // --- atomic stage into <cache>/<version>/ ---
    let version_dir = cache_dir.join(&spec.version);
    let tmp_version_dir = cache_dir.join(format!(".{}-{}", spec.version, unique_suffix()));
    let staged_archive = tmp_version_dir.join(&spec.archive_dir);
    std::fs::create_dir_all(&tmp_version_dir)
        .map_err(|e| format!("create version staging dir: {e}"))?;
    let move_result = (|| -> Result<PathBuf, String> {
        rename_or_copy_dir(&extract_dir.join(&spec.archive_dir), &staged_archive)?;
        // Provenance marker (what was installed, from where, verified how).
        let marker = json!({
            "version": spec.version,
            "url": spec.url,
            "sha256": spec.sha256,
            "size": spec.size,
            "archiveDir": spec.archive_dir,
            "exe": spec.exe_name,
            "installedAtMs": crate::now_epoch_ms(),
            "licence": "Chrome for Testing, downloaded by this machine from Google; not redistributed by Polygate. See LICENSE.headless_shell in the install tree.",
        });
        std::fs::write(
            tmp_version_dir.join("install.json"),
            serde_json::to_string_pretty(&marker).unwrap_or_default(),
        )
        .map_err(|e| format!("write install marker: {e}"))?;
        if version_dir.exists() {
            // Reinstall/upgrade over an existing tree. On Windows this
            // fails while a browser is running from it — surface that
            // explicitly instead of half-replacing.
            std::fs::remove_dir_all(&version_dir).map_err(|e| {
                format!(
                    "replace existing chromium install at {}: {e} \
                     (is a captcha browser still running from it?)",
                    version_dir.display()
                )
            })?;
        }
        std::fs::rename(&tmp_version_dir, &version_dir)
            .map_err(|e| format!("stage chromium install into {}: {e}", version_dir.display()))?;
        Ok(version_dir.join(&spec.archive_dir).join(&spec.exe_name))
    })();
    if move_result.is_err() {
        let _ = std::fs::remove_dir_all(&tmp_version_dir);
    }
    move_result
}

fn rename_or_copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    // Cross-device fallback: recursive copy.
    copy_dir_recursive(from, to)
}

fn copy_dir_recursive(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::create_dir_all(to).map_err(|e| format!("create {}: {e}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("read {}: {e}", from.display()))? {
        let entry = entry.map_err(|e| format!("read dir entry: {e}"))?;
        let dest = to.join(entry.file_name());
        let kind = entry
            .file_type()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        if kind.is_dir() {
            copy_dir_recursive(&entry.path(), &dest)?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), &dest)
                .map_err(|e| format!("copy {}: {e}", entry.path().display()))?;
        }
        // Symlinks in a CfT archive: not expected; skip rather than follow.
    }
    Ok(())
}

/// Extract a zip with path-traversal and zip-bomb guards. Unix modes are
/// applied (masked to 0o777) so the headless-shell binary stays
/// executable on Linux.
pub fn extract_zip(zip_path: &Path, dest: &Path) -> Result<(), String> {
    let file =
        std::fs::File::open(zip_path).map_err(|e| format!("open {}: {e}", zip_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("read chromium zip: {e}"))?;
    if archive.len() > 10_000 {
        return Err(format!(
            "chromium zip has implausible entry count {}",
            archive.len()
        ));
    }
    std::fs::create_dir_all(dest).map_err(|e| format!("create extract dir: {e}"))?;
    let mut total_written: u64 = 0;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("read chromium zip entry {i}: {e}"))?;
        let Some(rel) = entry.enclosed_name() else {
            return Err(format!(
                "chromium zip entry has unsafe path: {}",
                entry.name().unwrap_or_default()
            ));
        };
        let out = dest.join(&rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        let mut outfile =
            std::fs::File::create(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
        let written = std::io::copy(&mut entry, &mut outfile)
            .map_err(|e| format!("extract {}: {e}", out.display()))?;
        total_written += written;
        if total_written > EXTRACT_SIZE_CAP {
            return Err("chromium zip extracted size exceeds cap".to_string());
        }
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode & 0o777));
        }
    }
    Ok(())
}
