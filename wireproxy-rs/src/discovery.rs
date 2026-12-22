//! Bundled-client discovery, mirroring `binName`/`folders`/`findWireproxy`/
//! `wireproxyMissing` in `backend/surfshark.ts`. In the finished Rust port
//! this exists only for the fallback path (keep shipping the Go wireproxy
//! sidecar until the netstack dialer lands); the in-process tunnel needs
//! no binary discovery and `POLYGATE_SURFSHARK_DIR` becomes a no-op that
//! must be decided/documented at cutover, not silently dropped.

use std::path::{Path, PathBuf};

/// Binary name per platform/arch; empty when Polygate ships no build
/// (Windows x64, Linux x64/arm64 only).
pub fn bin_name(platform: &str, arch: &str) -> &'static str {
    match (platform, arch) {
        ("win32", "x64") => "wireproxy-windows-amd64.exe",
        ("linux", "x64") => "wireproxy-linux-amd64",
        ("linux", "arm64") => "wireproxy-linux-arm64",
        _ => "",
    }
}

/// Search folders in the original's order: `POLYGATE_SURFSHARK_DIR`,
/// `<appDir>/surfshark`, `<appDir>/resources/surfshark`, exe dir's
/// `surfshark`. Empty entries are dropped.
pub fn folders(env_dir: Option<&str>, app_dir: &Path, exe_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = env_dir.filter(|d| !d.is_empty()) {
        out.push(PathBuf::from(dir));
    }
    out.push(app_dir.join("surfshark"));
    out.push(app_dir.join("resources").join("surfshark"));
    out.push(exe_dir.join("surfshark"));
    out
}

fn runnable(file: &Path, is_windows: bool) -> bool {
    let Ok(meta) = std::fs::metadata(file) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if is_windows {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn find_wireproxy(
    platform: &str,
    arch: &str,
    env_dir: Option<&str>,
    app_dir: &Path,
    exe_dir: &Path,
) -> Option<PathBuf> {
    let name = bin_name(platform, arch);
    if name.is_empty() {
        return None;
    }
    folders(env_dir, app_dir, exe_dir)
        .into_iter()
        .map(|f| f.join(name))
        .find(|p| runnable(p, platform == "win32"))
}

/// User-facing reason, wording from `wireproxyMissing`.
pub fn wireproxy_missing(
    platform: &str,
    arch: &str,
    env_dir: Option<&str>,
    app_dir: &Path,
    exe_dir: &Path,
) -> String {
    let name = bin_name(platform, arch);
    if name.is_empty() {
        return format!(
            "Surfshark's WireGuard client has no build for this platform ({platform} {arch}). It runs on Windows x64 and Linux x64 and arm64."
        );
    }
    let present = folders(env_dir, app_dir, exe_dir)
        .into_iter()
        .map(|f| f.join(name))
        .find(|p| p.is_file() && !runnable(p, platform == "win32"));
    match present {
        Some(p) => format!(
            "The WireGuard client at {} cannot be run (it has no execute permission). Fix it with: chmod +x {}",
            p.display(),
            p.display()
        ),
        None => "The WireGuard client is not in this build. It belongs in the app's surfshark folder."
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_folder_order() {
        assert_eq!(bin_name("linux", "x64"), "wireproxy-linux-amd64");
        assert_eq!(bin_name("linux", "arm64"), "wireproxy-linux-arm64");
        assert_eq!(bin_name("win32", "x64"), "wireproxy-windows-amd64.exe");
        assert_eq!(bin_name("darwin", "arm64"), "");
        assert_eq!(bin_name("win32", "arm64"), "");
        let f = folders(Some("/env"), Path::new("/app"), Path::new("/exe"));
        assert_eq!(
            f,
            vec![
                PathBuf::from("/env"),
                PathBuf::from("/app/surfshark"),
                PathBuf::from("/app/resources/surfshark"),
                PathBuf::from("/exe/surfshark"),
            ]
        );
        assert_eq!(
            folders(Some(""), Path::new("/app"), Path::new("/exe")).len(),
            3
        );
        assert_eq!(folders(None, Path::new("/app"), Path::new("/exe")).len(), 3);
    }

    #[test]
    fn missing_messages() {
        let msg = wireproxy_missing(
            "darwin",
            "arm64",
            None,
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
        );
        assert!(msg.contains("no build for this platform (darwin arm64)"));
        let msg = wireproxy_missing(
            "linux",
            "x64",
            None,
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
        );
        assert!(msg.contains("not in this build"));
        assert_eq!(
            find_wireproxy(
                "linux",
                "x64",
                None,
                Path::new("/nonexistent"),
                Path::new("/nonexistent")
            ),
            None
        );
    }
}
