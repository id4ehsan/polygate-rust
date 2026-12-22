//! Self-update / repair registry (server.js:76-374) with the syntax gate
//! replaced by a hash-manifest gate (blocked-units.md §1.5, option 1).
//!
//! Original: download -> `new Function(text)` syntax check (discarded)
//! -> temp file -> rename -> exit. That proves only "parses".
//! Here: download -> SHA-256 must match the release manifest entry ->
//! temp file -> rename. Downloaded bytes are never executed or parsed
//! as code. `localRequires` self-scanning disappears: the file list is
//! the compile-time [`UPDATE_FILES`] constant, and a release naming a
//! file outside it is rejected rather than staged.
//!
//! Signature verification is a seam ([`SignatureVerifier`]) only: the
//! manifest may carry a signature, but key custody / signing process is
//! Bob's pending decision. If a manifest declares a signature and no
//! verifier is supplied, validation fails closed.

use crate::pure::is_newer_version;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Js,
    Json,
    Shell,
}
#[derive(Debug, Clone, Copy)]
pub struct UpdateFile {
    pub name: &'static str,
    pub kind: FileKind,
}
/// UPDATE_FILES verbatim (server.js:199-211).
pub const UPDATE_FILES: &[UpdateFile] = &[
    UpdateFile {
        name: "package.json",
        kind: FileKind::Json,
    },
    UpdateFile {
        name: "identity.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "token-budget.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "verify.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "gate-drill.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "transport-fingerprint.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "transport-baseline.json",
        kind: FileKind::Json,
    },
    UpdateFile {
        name: "tunnel-doctor.sh",
        kind: FileKind::Shell,
    },
    UpdateFile {
        name: "proxy.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "panel.js",
        kind: FileKind::Js,
    },
    UpdateFile {
        name: "server.js",
        kind: FileKind::Js,
    },
];
/// Modules repairMissingModules always ensures (server.js:109).
pub const REPAIR_MODULES: &[&str] = &["proxy.js", "panel.js"];

pub fn update_file(name: &str) -> Option<&'static UpdateFile> {
    UPDATE_FILES.iter().find(|f| f.name == name)
}

#[derive(Debug, Clone, Default)]
pub struct ReleaseManifest {
    pub version: String,
    /// file name -> lowercase hex SHA-256 of the published bytes.
    pub sha256: BTreeMap<String, String>,
    pub signature: Option<String>,
}
impl ReleaseManifest {
    pub fn from_json(text: &str) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| format!("invalid release manifest: {e}"))?;
        let version = v
            .get("version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut sha256 = BTreeMap::new();
        if let Some(files) = v.get("files").and_then(serde_json::Value::as_object) {
            for (name, entry) in files {
                let hash = match entry {
                    serde_json::Value::String(s) => Some(s.clone()),
                    other => other
                        .get("sha256")
                        .and_then(serde_json::Value::as_str)
                        .map(String::from),
                };
                if let Some(h) = hash {
                    sha256.insert(name.clone(), h.to_lowercase());
                }
            }
        }
        Ok(ReleaseManifest {
            version,
            sha256,
            signature: v
                .get("signature")
                .and_then(serde_json::Value::as_str)
                .map(String::from),
        })
    }
    /// Canonical bytes a signature would cover (sorted name:hash lines).
    pub fn canonical(&self) -> String {
        let mut out = format!("version:{}\n", self.version);
        for (name, hash) in &self.sha256 {
            out.push_str(&format!("{name}:{hash}\n"));
        }
        out
    }
}

pub trait SignatureVerifier {
    fn verify(&self, canonical_manifest: &str, signature: &str) -> Result<(), String>;
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Validate one downloaded file. Replaces all three `new Function`
/// sites plus the JSON/shebang checks: hash first (stronger), then the
/// cheap structural checks the original also did for json/sh.
pub fn validate_download(
    name: &str,
    bytes: &[u8],
    manifest: &ReleaseManifest,
    verifier: Option<&dyn SignatureVerifier>,
) -> Result<(), String> {
    let Some(file) = update_file(name) else {
        return Err(format!(
            "{name} is not in the update registry; refusing to stage an unlisted file"
        ));
    };
    if bytes.len() < 20 {
        return Err(format!("empty response for {name}"));
    }
    if let Some(sig) = &manifest.signature {
        match verifier {
            Some(v) => v.verify(&manifest.canonical(), sig)?,
            None => {
                return Err(
                    "release manifest is signed but no signature verifier is configured; \
                     signing/key custody is a pending decision"
                        .into(),
                );
            }
        }
    }
    let Some(expected) = manifest.sha256.get(name) else {
        return Err(format!(
            "no manifest hash for {name}; refusing download without a hash/signature check \
             (the JS syntax check it replaces proved only that bytes parse)"
        ));
    };
    let actual = sha256_hex(bytes);
    if &actual != expected {
        return Err(format!(
            "hash check failed for {name}: manifest {expected}, downloaded {actual}"
        ));
    }
    match file.kind {
        FileKind::Json => {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .map_err(|e| format!("invalid JSON in {name}: {e}"))?;
        }
        FileKind::Shell => {
            let text = String::from_utf8_lossy(bytes);
            let first = text.lines().next().unwrap_or("");
            if !(first.starts_with("#!") && (first.contains("bash") || first.contains("sh"))) {
                return Err(format!("{name} is not a shell script"));
            }
            // Original also ran `bash -n`; not reproduced (spawning a
            // shell to parse downloaded bytes). Hash check supersedes it.
        }
        FileKind::Js => {}
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateDecision {
    Disabled,
    Fresh,
    GitCheckout,
    InvalidRemoteVersion,
    UpToDate,
    Apply { version: String },
}

/// checkAndApplyUpdate's decision ladder (server.js:239-275), pure.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors original call-site inputs"
)]
pub fn update_decision(
    auto_update: bool,
    auto_update_raw: Option<&str>,
    update_base_env_set: bool,
    git_checkout: bool,
    now_ms: i64,
    last_check_ms: i64,
    current_version: &str,
    remote_version: &str,
) -> UpdateDecision {
    if !auto_update {
        return UpdateDecision::Disabled;
    }
    if now_ms - last_check_ms < crate::UPDATE_CHECK_TTL_MS && last_check_ms != 0 {
        return UpdateDecision::Fresh;
    }
    if auto_update_raw != Some("1")
        && auto_update_raw != Some("force")
        && !update_base_env_set
        && git_checkout
    {
        return UpdateDecision::GitCheckout;
    }
    let v = remote_version.trim();
    let valid = {
        let parts: Vec<&str> = v.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    };
    if !valid {
        return UpdateDecision::InvalidRemoteVersion;
    }
    if !is_newer_version(current_version, v) {
        return UpdateDecision::UpToDate;
    }
    UpdateDecision::Apply {
        version: v.to_string(),
    }
}

/// Stage validated downloads to temp files then rename into place.
/// Any failure leaves the install intact (temps removed), as original.
/// Does NOT exit/restart: the caller (service manager / Tauri updater)
/// owns restart; original `server.close(() => process.exit(0))` has no
/// equivalent assumed here.
pub fn apply_update_files(
    dir: &Path,
    files: &[(String, Vec<u8>)],
    manifest: &ReleaseManifest,
    verifier: Option<&dyn SignatureVerifier>,
) -> Result<Vec<String>, String> {
    for (name, bytes) in files {
        validate_download(name, bytes, manifest, verifier)?;
    }
    let pid = std::process::id();
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let cleanup = |staged: &[(PathBuf, PathBuf)]| {
        for (tmp, _) in staged {
            let _ = std::fs::remove_file(tmp);
        }
    };
    for (name, bytes) in files {
        let tmp = dir.join(format!(".{name}.tmp.{pid}"));
        if let Err(e) = std::fs::write(&tmp, bytes) {
            cleanup(&staged);
            return Err(format!("writing {}: {e}", tmp.display()));
        }
        #[cfg(unix)]
        if name.ends_with(".sh") {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755));
        }
        staged.push((tmp, dir.join(name)));
    }
    let mut applied = Vec::new();
    for (tmp, target) in &staged {
        if let Err(e) = std::fs::rename(tmp, target) {
            cleanup(&staged);
            return Err(format!("renaming into {}: {e}", target.display()));
        }
        applied.push(
            target
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
    }
    Ok(applied)
}

/// repairMissingModules planning: which registry modules are absent.
/// (Original derived the set by scanning server.js source; the registry
/// is the complete list by construction.)
pub fn missing_modules(dir: &Path) -> Vec<&'static str> {
    REPAIR_MODULES
        .iter()
        .copied()
        .filter(|name| !dir.join(name).exists())
        .collect()
}
