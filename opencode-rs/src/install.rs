//! Download/install verification for the pinned engine
//! (`agent-engine.ts` install path + `scripts/build-desktop-full.ts`).
//!
//! The network fetch itself is the caller's (backend core owns HTTP);
//! everything that decides whether downloaded bytes may become the engine
//! lives here: registry allow-list, SHA-512 integrity, tar picking (only
//! the two wanted entries, whatever the archive claims), `MZ` magic,
//! package name/version, and the install manifest.

use crate::config::ENGINE_VERSION;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const REGISTRY: &str = "registry.npmjs.org";
pub const MAX_DOWNLOAD: usize = 300 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnginePackage {
    pub arch: &'static str,
    pub name: &'static str,
    /// npm-published SHA-512 integrity for the exact pinned package.
    pub integrity: &'static str,
}

/// Windows-only today: x64 and arm64. No Linux/macOS package is pinned,
/// and install refuses non-Windows (`agent_desktop_only`).
pub const ENGINE_PACKAGES: [EnginePackage; 2] = [
    EnginePackage {
        arch: "x64",
        name: "@opencode/cli-windows-x64",
        integrity: "sha512-PGGyLji6i8ZIsHosbWNr0fTdqwNJ29O/R+H1Y0UZmev0aev/oc/l3YmFxTjT1RU7GH+haIrzBgc03Ag6eBn3GA==",
    },
    EnginePackage {
        arch: "arm64",
        name: "@opencode/cli-windows-arm64",
        integrity: "sha512-RItKExmmTQ8uwgEXUL4n5DO1qq+PAzYnNp4zL+6m7lH6Fj6KGsjVxI+cQF19woEp144zw0tKISxKl9LoA2G7aQ==",
    },
];

pub fn package_for_arch(arch: &str) -> Option<EnginePackage> {
    ENGINE_PACKAGES.into_iter().find(|p| p.arch == arch)
}

pub fn tarball_url(name: &str, version: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    format!("https://{REGISTRY}/{name}/-/{base}-{version}.tgz")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// Download source is not the npm registry over HTTPS.
    Source(String),
    /// Integrity value is not a usable sha512 pin.
    BadIntegrity,
    /// Downloaded bytes do not match the pinned SHA-512.
    IntegrityMismatch,
    TooLarge,
    Archive(String),
    WrongPackage {
        name: String,
        version: String,
    },
    NotWindowsProgram,
    Io(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InstallError::Source(m) => write!(f, "{m}"),
            InstallError::BadIntegrity => {
                f.write_str("The pinned engine checksum is not a sha512 integrity value.")
            }
            InstallError::IntegrityMismatch => f.write_str(
                "The engine download did not match the checksum npm published. Nothing was installed.",
            ),
            InstallError::TooLarge => {
                f.write_str("The engine download is larger than any engine package.")
            }
            InstallError::Archive(m) => write!(f, "{m}"),
            InstallError::WrongPackage { name, version } => write!(
                f,
                "The engine package is {name}@{version}, not the pinned {ENGINE_VERSION} package. Nothing was installed."
            ),
            InstallError::NotWindowsProgram => f.write_str(
                "The engine package does not hold a Windows program. Nothing was installed.",
            ),
            InstallError::Io(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for InstallError {}

/// `assertRegistry`: HTTPS, exactly `registry.npmjs.org`, no port or
/// credentials. Applied to the request URL and again to the final URL
/// (redirects are refused by the fetcher in the original).
pub fn assert_registry(raw: &str) -> Result<(), InstallError> {
    let reject = || {
        InstallError::Source(
            "The agent engine is downloaded from the npm registry only. Nothing was installed."
                .to_string(),
        )
    };
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(reject());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority != REGISTRY {
        return Err(reject());
    }
    Ok(())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha512_integrity(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    format!("sha512-{}", STANDARD.encode(h.finalize()))
}

/// Verify downloaded tarball bytes against the pin and extract exactly
/// `package/bin/opencode.exe` + `package/package.json`. Returns the exe
/// bytes and the manifest to write beside it. Nothing is written to disk
/// here; the caller stages, renames, and prunes (see [`prune_candidates`]).
pub fn verify_tarball(
    bytes: &[u8],
    pkg: &EnginePackage,
    installed_at_ms: u64,
) -> Result<(Vec<u8>, Manifest), InstallError> {
    if bytes.len() > MAX_DOWNLOAD {
        return Err(InstallError::TooLarge);
    }
    let Some(expected) = pkg.integrity.strip_prefix("sha512-") else {
        return Err(InstallError::BadIntegrity);
    };
    if expected.is_empty() {
        return Err(InstallError::BadIntegrity);
    }
    if sha512_integrity(bytes) != pkg.integrity {
        return Err(InstallError::IntegrityMismatch);
    }
    let mut decoder = flate2::read::GzDecoder::new(bytes);
    let mut tar = Vec::new();
    decoder
        .read_to_end(&mut tar)
        .map_err(|e| InstallError::Archive(format!("The engine archive is damaged: {e}")))?;
    let picked = pick_tar_entries(
        &tar,
        &[
            ("package/bin/opencode.exe", "opencode.exe"),
            ("package/package.json", "package.json"),
        ],
    )?;
    let exe = picked.get("opencode.exe").cloned().ok_or_else(|| {
        InstallError::Archive(
            "The engine package has no program in it. Nothing was installed.".to_string(),
        )
    })?;
    let meta = picked.get("package.json").cloned().ok_or_else(|| {
        InstallError::Archive(
            "The engine package has no program in it. Nothing was installed.".to_string(),
        )
    })?;
    if exe.len() < 2 || &exe[..2] != b"MZ" {
        return Err(InstallError::NotWindowsProgram);
    }
    let info: serde_json::Value = serde_json::from_slice(&meta)
        .map_err(|e| InstallError::Archive(format!("The engine archive is damaged: {e}")))?;
    let name = info.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let version = info.get("version").and_then(|v| v.as_str()).unwrap_or("");
    if name != pkg.name || version != ENGINE_VERSION {
        return Err(InstallError::WrongPackage {
            name: name.to_string(),
            version: version.to_string(),
        });
    }
    Ok((
        exe.clone(),
        Manifest {
            version: ENGINE_VERSION.to_string(),
            package: pkg.name.to_string(),
            integrity: pkg.integrity.to_string(),
            exe_sha256: sha256_hex(&exe),
            installed_at: installed_at_ms,
        },
    ))
}

/// Pick wanted entries out of a tar archive, mirroring `TarPicker`:
/// only the named entries are returned (under their target names), every
/// other entry is skipped whatever its name says, pax `path`/`size`
/// headers apply to the next entry, ustar prefixes are honoured, and a
/// truncated archive is an error.
pub fn pick_tar_entries(
    tar: &[u8],
    wanted: &[(&str, &str)],
) -> Result<BTreeMap<String, Vec<u8>>, InstallError> {
    let damaged = |m: &str| InstallError::Archive(m.to_string());
    let mut found: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut pax: BTreeMap<String, String> = BTreeMap::new();
    let mut offset = 0usize;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        offset += 512;
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let text = |a: usize, b: usize| -> String {
            let raw = &header[a..b];
            let end = raw.iter().position(|c| *c == 0).unwrap_or(raw.len());
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };
        if header[124] & 0x80 != 0 {
            return Err(damaged(
                "The engine archive has an entry too large to be the engine.",
            ));
        }
        // Tar sizes are octal.
        let size_text = text(124, 136);
        let size_digits = size_text.trim().trim_start_matches('0');
        let size = if size_digits.is_empty() {
            0
        } else {
            match usize::from_str_radix(size_digits, 8) {
                Ok(n) => n,
                Err(_) => return Err(damaged("The engine archive is damaged.")),
            }
        };
        let kind = header[156];
        let prefix = if text(257, 263).starts_with("ustar") {
            text(345, 500)
        } else {
            String::new()
        };
        let mut name = if prefix.is_empty() {
            text(0, 100)
        } else {
            format!("{prefix}/{}", text(0, 100))
        };
        if offset + size > tar.len() {
            return Err(damaged(
                "The engine download ended in the middle of a file.",
            ));
        }
        let body = &tar[offset..offset + size];
        offset += size.div_ceil(512) * 512;
        if kind == b'x' || kind == b'g' {
            if kind == b'x' {
                for line in String::from_utf8_lossy(body).lines() {
                    if let Some((_, rest)) = line.split_once(' ') {
                        if let Some((k, v)) = rest.split_once('=') {
                            if k == "path" || k == "size" {
                                pax.insert(k.to_string(), v.to_string());
                            }
                        }
                    }
                }
            }
            continue;
        }
        if let Some(path) = pax.remove("path") {
            name = path;
        }
        if let Some(pax_size) = pax.remove("size") {
            // The original trusts pax size for the entry length; the body
            // slice above used the header size, so a disagreeing pax size
            // is treated as damage rather than silently mis-sliced.
            if pax_size.parse::<usize>().ok() != Some(size) {
                return Err(damaged("The engine archive is damaged."));
            }
        }
        if kind == b'0' || kind == 0 {
            if let Some((_, target)) = wanted.iter().find(|(src, _)| *src == name) {
                found
                    .entry(target.to_string())
                    .or_insert_with(|| body.to_vec());
            }
        }
    }
    Ok(found)
}

/// `manifest.json` written beside the installed exe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: String,
    pub package: String,
    pub integrity: String,
    #[serde(rename = "exeSha256")]
    pub exe_sha256: String,
    #[serde(rename = "installedAt")]
    pub installed_at: u64,
}

impl Manifest {
    /// `validManifest`: pinned version, exe present (checked by caller via
    /// `exe_exists`), well-formed SHA-256; optionally package/integrity
    /// must match the pin for `arch` (bundled-engine check).
    pub fn is_valid(&self, exe_exists: bool, arch: Option<&str>) -> bool {
        if self.version != ENGINE_VERSION || !exe_exists {
            return false;
        }
        if self.exe_sha256.len() != 64 || !self.exe_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        if let Some(arch) = arch {
            match package_for_arch(arch) {
                Some(pkg) => self.package == pkg.name && self.integrity == pkg.integrity,
                None => false,
            }
        } else {
            true
        }
    }
}

/// The installed program is re-hashed before every start.
pub fn verify_exe_hash(exe: &Path, manifest: &Manifest) -> bool {
    match std::fs::read(exe) {
        Ok(bytes) => sha256_hex(&bytes) == manifest.exe_sha256.to_lowercase(),
        Err(_) => false,
    }
}

/// Which sibling folders `pruneOldEngines` removes: old version folders
/// and leftover `.download-*` staging dirs (the latter only after an
/// install or when no install is running). Anything else is left alone.
pub fn prune_candidates(names: &[String], after_install: bool, installing: bool) -> Vec<String> {
    names
        .iter()
        .filter(|name| {
            if name.as_str() == ENGINE_VERSION {
                return false;
            }
            let old_version = is_version_dir(name);
            let leftover = name.starts_with(".download-") && (after_install || !installing);
            old_version || leftover
        })
        .cloned()
        .collect()
}

fn is_version_dir(name: &str) -> bool {
    // ^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$
    let (core, suffix) = match name.find(['-', '+']) {
        Some(i) => (&name[..i], Some(&name[i + 1..])),
        None => (name, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    suffix.is_none_or(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    })
}

/// Bundled-engine search roots, in order (`findBundledEngine`): beside the
/// backend module, the working directory, then Electron resources.
pub fn bundled_candidates(
    module_dir: &Path,
    cwd: &Path,
    resources_path: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = vec![
        module_dir.join("agent").join(ENGINE_VERSION),
        cwd.join("agent").join(ENGINE_VERSION),
    ];
    if let Some(r) = resources_path {
        out.push(r.join("agent").join(ENGINE_VERSION));
    }
    out
}
