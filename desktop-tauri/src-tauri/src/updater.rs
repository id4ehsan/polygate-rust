//! Port of the check half of `original/desktop/releases.cjs` +
//! `updater.cjs`: stable GitHub releases only, 6 h retry after a check,
//! 15 min after an error, same state shape and error wording.
//!
//! Install is deliberately NOT ported: Electron's install replaces the
//! Windows portable exe via apply-update.ps1, which has no Tauri
//! equivalent (rust/research/tauri-sidecars-updater.md). The Tauri
//! replacement is tauri-plugin-updater (signed NSIS/AppImage), which
//! needs a signing-key custody + flavour decision from Bob before any
//! code can honestly claim `canInstall`. Until then `canInstall` is
//! false and install returns Electron's own not-installable message.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

pub const RELEASES_URL: &str = "https://github.com/B3hnamR/Polygate/releases/latest";
const API_URL: &str = "https://api.github.com/repos/B3hnamR/Polygate/releases/latest";

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateState {
    pub current_version: String,
    pub latest_version: String,
    pub available: bool,
    pub release_url: String,
    pub checked_at: u64,
    pub status: String,
    pub error: String,
    pub kind: String,
    pub can_install: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<u8>,
}

pub struct Updater {
    pub state: UpdateState,
    retry_at_ms: u64,
    checking: bool,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `isNewer` from releases.cjs: numeric triple, then a stable release
/// beats a prerelease of the same triple. Invalid input is an error there;
/// here it simply is not newer (versions come from our own package and a
/// regex-validated tag).
pub fn is_newer(latest: &str, current: &str) -> bool {
    fn parts(v: &str) -> Option<([u64; 3], bool)> {
        let v = v.strip_prefix('v').unwrap_or(v);
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, !p.is_empty()),
            None => (v, false),
        };
        let core = core.split('+').next().unwrap_or(core);
        let mut nums = [0u64; 3];
        let mut it = core.split('.');
        for n in nums.iter_mut() {
            *n = it.next()?.parse().ok()?;
        }
        if it.next().is_some() {
            return None;
        }
        Some((nums, pre))
    }
    match (parts(latest), parts(current)) {
        (Some((a, a_pre)), Some((b, b_pre))) => {
            if a != b {
                a > b
            } else {
                !a_pre && b_pre
            }
        }
        _ => false,
    }
}

fn stable_tag(tag: &str) -> Option<String> {
    let v = tag.strip_prefix('v')?;
    let mut it = v.split('.');
    for _ in 0..3 {
        let part = it.next()?;
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
    }
    if it.next().is_some() {
        return None;
    }
    Some(v.to_string())
}

impl Updater {
    pub fn new(version: &str) -> Self {
        Self {
            state: UpdateState {
                current_version: version.to_string(),
                latest_version: String::new(),
                available: false,
                release_url: RELEASES_URL.to_string(),
                checked_at: 0,
                status: "idle".to_string(),
                error: String::new(),
                // Electron reports kind 'windows' even on Linux/dev, with
                // canInstall false; the dashboard keys its copy off this.
                kind: if cfg!(windows) { "windows" } else { "manual" }.to_string(),
                can_install: false,
                progress: None,
            },
            retry_at_ms: 0,
            checking: false,
        }
    }

    /// Returns true when a check should actually run (releases.cjs
    /// throttling: forced checks still respect a 60 s floor).
    pub fn begin_check(&mut self, force: bool) -> bool {
        let now = now_ms();
        if self.checking {
            return false;
        }
        if now < self.retry_at_ms && (!force || now.saturating_sub(self.state.checked_at) < 60_000)
        {
            return false;
        }
        self.checking = true;
        self.state.status = "checking".to_string();
        self.state.error = String::new();
        true
    }

    pub fn finish_ok(&mut self, latest: String, release_url: String) {
        self.checking = false;
        self.retry_at_ms = now_ms() + 6 * 60 * 60 * 1000;
        self.state.available = is_newer(&latest, &self.state.current_version);
        self.state.latest_version = latest;
        self.state.release_url = release_url;
        self.state.checked_at = now_ms();
        self.state.status = if self.state.available {
            "available"
        } else {
            "current"
        }
        .to_string();
        self.state.error = String::new();
    }

    pub fn finish_err(&mut self, message: String) {
        self.checking = false;
        self.retry_at_ms = now_ms() + 15 * 60 * 1000;
        self.state.status = "error".to_string();
        self.state.checked_at = now_ms();
        self.state.error = message;
    }
}

/// `fetchLatestRelease` from releases.cjs, same errors. Asset validation
/// (download URL prefix, size cap, digest) belongs to the install path,
/// which is not ported; the check only needs version + release URL, but
/// draft/prerelease/stable-tag rules are kept exactly.
pub async fn fetch_latest() -> Result<(String, String), String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| {
            "Could not reach GitHub to check for updates. Check your connection and try again."
                .to_string()
        })?;
    let resp = client
        .get(API_URL)
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "Polygate-update-check")
        .send()
        .await
        .map_err(|_| {
            "Could not reach GitHub to check for updates. Check your connection and try again."
                .to_string()
        })?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Err("No published stable release is available".to_string());
    }
    if status == 403 || status == 429 {
        return Err("GitHub is limiting update checks. Try again later.".to_string());
    }
    if !resp.status().is_success() {
        return Err("GitHub could not check for updates. Try again later.".to_string());
    }
    let bytes = resp.bytes().await.map_err(|_| {
        "Could not reach GitHub to check for updates. Check your connection and try again."
            .to_string()
    })?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("Release response is too large".to_string());
    }
    let data: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| {
        "Could not reach GitHub to check for updates. Check your connection and try again."
            .to_string()
    })?;
    if data.get("draft") != Some(&serde_json::Value::Bool(false))
        || data.get("prerelease") != Some(&serde_json::Value::Bool(false))
    {
        return Err("No published stable release is available".to_string());
    }
    let tag = data.get("tag_name").and_then(|t| t.as_str()).unwrap_or("");
    let version =
        stable_tag(tag).ok_or_else(|| "No published stable release is available".to_string())?;
    Ok((
        version,
        format!("https://github.com/B3hnamR/Polygate/releases/tag/{tag}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_rules() {
        assert!(is_newer("0.7.3", "0.7.2"));
        assert!(!is_newer("0.7.2", "0.7.2"));
        assert!(!is_newer("0.7.1", "0.7.2"));
        assert!(is_newer("v1.0.0", "0.9.9"));
        assert!(is_newer("1.0.0", "1.0.0-beta.1"));
        assert!(!is_newer("1.0.0-beta.1", "1.0.0"));
        assert!(!is_newer("junk", "0.7.2"));
    }

    #[test]
    fn stable_tags_only() {
        assert_eq!(stable_tag("v0.7.2").as_deref(), Some("0.7.2"));
        assert!(stable_tag("v0.7.2-beta").is_none());
        assert!(stable_tag("0.7.2").is_none());
        assert!(stable_tag("v01.7.2").is_none());
    }
}
