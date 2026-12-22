//! Helper discovery, mirroring `backend/warp.ts`: configured path, then
//! `POLYGATE_WARP_HELPER`, then bundled locations, then `which usque`.
//! A file without the execute bit is reported differently from a missing
//! one (it has a one-line fix).

use std::path::{Path, PathBuf};

/// Bundled helper file name for a platform, or empty where Polygate ships
/// none (a user-supplied path is still honoured there).
pub fn helper_name(os: &str, arch: &str) -> &'static str {
    match (os, arch) {
        ("windows", _) => "usque-windows-amd64.exe",
        ("linux", "aarch64") => "usque-linux-arm64",
        ("linux", "x86_64") => "usque-linux-amd64",
        _ => "",
    }
}

pub struct DiscoveryInputs<'a> {
    pub configured: &'a str,
    pub env_helper: Option<&'a str>,
    pub app_dir: &'a Path,
    pub bin_dir: &'a Path,
    pub exe_dir: Option<&'a Path>,
    pub which_usque: Option<&'a str>,
    pub os: &'a str,
    pub arch: &'a str,
}

pub fn candidates(inputs: &DiscoveryInputs) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    if !inputs.configured.is_empty() {
        out.push(PathBuf::from(inputs.configured));
    }
    if let Some(env) = inputs.env_helper.filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(env));
    }
    let name = helper_name(inputs.os, inputs.arch);
    if !name.is_empty() {
        out.push(inputs.app_dir.join("warp").join(name));
        out.push(inputs.bin_dir.join(name));
        out.push(inputs.app_dir.join("resources").join("warp").join(name));
        if let Some(exe_dir) = inputs.exe_dir {
            out.push(exe_dir.join(name));
        }
    }
    if let Some(which) = inputs.which_usque.filter(|s| !s.is_empty()) {
        out.push(PathBuf::from(which));
    }
    out
}

/// A directory, or a file without the execute bit (Unix), is not a helper.
pub fn runnable(path: &Path, is_windows: bool) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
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

pub fn find_helper(candidates: &[PathBuf], is_windows: bool) -> Option<PathBuf> {
    candidates.iter().find(|c| runnable(c, is_windows)).cloned()
}

pub const NOT_INSTALLED: &str = "WARP helper is not installed. Put the platform helper in the app's warp folder, set its path in WARP settings, or run scripts/build-warp-helper.sh.";

/// Message for "no runnable helper": distinguishes present-but-not-executable.
pub fn missing_message(candidates: &[PathBuf], is_windows: bool) -> String {
    let present = candidates
        .iter()
        .find(|c| std::fs::metadata(c).is_ok_and(|m| m.is_file()) && !runnable(c, is_windows));
    match present {
        Some(p) => format!(
            "The WARP helper at {} cannot be run (it has no execute permission). Fix it with: chmod +x {}",
            p.display(),
            p.display()
        ),
        None => NOT_INSTALLED.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_per_platform() {
        assert_eq!(helper_name("windows", "x86_64"), "usque-windows-amd64.exe");
        assert_eq!(helper_name("linux", "x86_64"), "usque-linux-amd64");
        assert_eq!(helper_name("linux", "aarch64"), "usque-linux-arm64");
        assert_eq!(helper_name("macos", "aarch64"), "");
        assert_eq!(helper_name("linux", "riscv64"), "");
    }

    #[test]
    fn candidate_order() {
        let app = Path::new("/app");
        let bin = Path::new("/state/bin");
        let exe = Path::new("/usr/bin");
        let c = candidates(&DiscoveryInputs {
            configured: "/custom/usque",
            env_helper: Some("/env/usque"),
            app_dir: app,
            bin_dir: bin,
            exe_dir: Some(exe),
            which_usque: Some("/path/usque"),
            os: "linux",
            arch: "x86_64",
        });
        let shown: Vec<String> = c.iter().map(|p| p.display().to_string()).collect();
        assert_eq!(
            shown,
            [
                "/custom/usque",
                "/env/usque",
                "/app/warp/usque-linux-amd64",
                "/state/bin/usque-linux-amd64",
                "/app/resources/warp/usque-linux-amd64",
                "/usr/bin/usque-linux-amd64",
                "/path/usque",
            ]
        );
    }

    #[test]
    fn runnable_and_missing_message() {
        let dir = std::env::temp_dir().join(format!("usque-rs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("usque-linux-amd64");
        std::fs::write(&file, b"x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!runnable(&file, false));
            assert!(missing_message(std::slice::from_ref(&file), false).contains("chmod +x"));
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(runnable(&file, false));
            assert_eq!(
                find_helper(std::slice::from_ref(&file), false),
                Some(file.clone())
            );
        }
        assert_eq!(missing_message(&[dir.join("absent")], false), NOT_INSTALLED);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
