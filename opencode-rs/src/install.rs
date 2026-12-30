//! Download/install verification for the pinned engine
//! (`agent-engine.ts` install path + `scripts/build-desktop-full.ts`).
//!
//! The network fetch itself is the caller's (backend core owns HTTP);
//! everything that decides whether downloaded bytes may become the engine
//! lives here: registry allow-list, SHA-512 integrity, tar picking (only
//! the two wanted entries, whatever the archive claims), native-program
//! magic (MZ / ELF / Mach-O), package name/version, the pinned exe
//! SHA-256, and the install manifest.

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
    /// `std::env::consts::OS` value: "windows", "linux" or "macos".
    pub os: &'static str,
    /// npm cpu name: "x64" or "arm64".
    pub arch: &'static str,
    pub name: &'static str,
    /// npm-published SHA-512 integrity for the exact pinned package.
    pub integrity: &'static str,
    /// Program file name inside the package (`package/bin/<exe_name>`)
    /// and in the bundled/installed `agent/2.7.0/` folder.
    pub exe_name: &'static str,
    /// SHA-256 of the program inside the pinned tarball. Verified
    /// against the registry tarballs 2026-12-30 (all six); a bundled
    /// or downloaded engine whose manifest/program does not match
    /// this pin is not accepted, so a substituted exe+manifest pair
    /// cannot pass as the bundled engine.
    pub exe_sha256: &'static str,
}

/// Pinned packages for every desktop platform OpenCode 2.7.0 ships
/// (verified on registry.npmjs.org 2026-12-30): Windows, Linux and
/// macOS, x64 and arm64 each. Bundled in release packages:
/// windows-x64, linux-x64 and darwin-arm64 (see
/// `resources/opencode/README.md`); the other three install by the
/// same verified runtime download. The `-musl` Linux variants are
/// deliberately not pinned: the glibc build is what the deb/AppImage/
/// tarball targets run (Alpine/musl would need its own pin + bundle).
pub const ENGINE_PACKAGES: [EnginePackage; 6] = [
    EnginePackage {
        os: "windows",
        arch: "x64",
        name: "@opencode/cli-windows-x64",
        integrity: "sha512-FgPDdn2VLfbhiqDivk/nPnvr/a+Jq+nIZYs549b51lV1JJ9ts4iQROeeSQK3B0X7ak3/GU1kyvEU/bSn3ST1sA==",
        exe_name: "opencode.exe",
        exe_sha256: "c5b30f63511b44e04f3d1c4a5474ee03133e2549047032f932d9e7cb4f121522",
    },
    EnginePackage {
        os: "windows",
        arch: "arm64",
        name: "@opencode/cli-windows-arm64",
        integrity: "sha512-kO4QWuTeJ9TtpmDqRjwGepMu/Qz1hehFYJ1l8Q32VhwpooDFOUaQ6fIWC9r0jR47IhpD4Zl6y5zHH6frYGYxLQ==",
        exe_name: "opencode.exe",
        exe_sha256: "07ff87117e862b1fc8029a0856c1c4414b4eee0bee026e0716529ed42bd223a2",
    },
    EnginePackage {
        os: "linux",
        arch: "x64",
        name: "@opencode/cli-linux-x64",
        integrity: "sha512-BHQKQLSCXRDZwDoc1A1UpOoV/G1bvv8K0RZC9pOqJHyQ6P+O2qnbSdr7UyVRCDfpTS8MO8+KgfdbZYcgvjscZA==",
        exe_name: "opencode",
        exe_sha256: "bf3ddd8cf109662af4653847461b6e557dc3cf5b1595af72bfea8dbc837f9f6a",
    },
    EnginePackage {
        os: "linux",
        arch: "arm64",
        name: "@opencode/cli-linux-arm64",
        integrity: "sha512-eBvKcAnEAWRGr+ZSanx7tPklWrtmvP5qjhWLMGrUeLm3uh11WUHJyjyXf7m2CU2VS4WwH9zIRpyzyU46khqnJw==",
        exe_name: "opencode",
        exe_sha256: "e29b27b0ac43d013952c163ad1162c5fed9cf1f5155ecb4dfa66bc3d4321458e",
    },
    EnginePackage {
        os: "macos",
        arch: "arm64",
        name: "@opencode/cli-darwin-arm64",
        integrity: "sha512-KWjOvFcJLWEhCtnfD4IqbV2R7KuQiIw+4PY+MTz3itHddj9PuSQfuQpOLKbhCPf7N7IJnqr76wDFbjKC62B5kQ==",
        exe_name: "opencode",
        exe_sha256: "78c50eaf4820dfbd04fb4124aef1102abc80e794a6534ee14fec4a29e1f0c830",
    },
    EnginePackage {
        os: "macos",
        arch: "x64",
        name: "@opencode/cli-darwin-x64",
        integrity: "sha512-Ueypqt2MwhgSEs3rgK8WEsTOqIHbGL/d38UpWhXnvDfTKZPkS2hGvHWLSfChYca8HGRDGt4Gz+6NZkz3aMCK0g==",
        exe_name: "opencode",
        exe_sha256: "7e155f26d0e3878dd5e8c6936db25e50c433758b8ee04d090d310babfd75c5bb",
    },
];

/// The pinned package for an OS/arch pair (`os` as in
/// `std::env::consts::OS`, `arch` as npm names it: "x64"/"arm64").
pub fn package_for(os: &str, arch: &str) -> Option<EnginePackage> {
    ENGINE_PACKAGES
        .into_iter()
        .find(|p| p.os == os && p.arch == arch)
}

/// npm arch name for a Rust `std::env::consts::ARCH` value.
pub fn npm_arch(rust_arch: &str) -> Option<&'static str> {
    match rust_arch {
        "x86_64" => Some("x64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

/// The pinned package for the platform this build runs on, if any.
pub fn current_package() -> Option<EnginePackage> {
    package_for(std::env::consts::OS, npm_arch(std::env::consts::ARCH)?)
}

/// Program file name for an OS: `opencode.exe` on Windows, plain
/// `opencode` everywhere else.
pub fn exe_name_for_os(os: &str) -> &'static str {
    if os == "windows" {
        "opencode.exe"
    } else {
        "opencode"
    }
}

/// Does `bytes` start with the native-program magic for `os`
/// (MZ for Windows, ELF for Linux, Mach-O thin/fat for macOS)?
pub fn has_native_magic(os: &str, bytes: &[u8]) -> bool {
    match os {
        "windows" => bytes.len() >= 2 && &bytes[..2] == b"MZ",
        "linux" => bytes.len() >= 4 && &bytes[..4] == b"\x7fELF",
        "macos" => {
            bytes.len() >= 4
                && matches!(
                    &bytes[..4],
                    // Mach-O 32/64, both byte orders, and fat binaries.
                    b"\xfe\xed\xfa\xce"
                        | b"\xce\xfa\xed\xfe"
                        | b"\xfe\xed\xfa\xcf"
                        | b"\xcf\xfa\xed\xfe"
                        | b"\xca\xfe\xba\xbe"
                        | b"\xbe\xba\xfe\xca"
                )
        }
        _ => false,
    }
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
    NotNativeProgram,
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
            InstallError::NotNativeProgram => f.write_str(
                "The engine package does not hold a program for this platform. Nothing was installed.",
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
/// `package/bin/<exe_name>` + `package/package.json`. Returns the exe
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
    let bin_entry = format!("package/bin/{}", pkg.exe_name);
    let picked = pick_tar_entries(
        &tar,
        &[
            (bin_entry.as_str(), pkg.exe_name),
            ("package/package.json", "package.json"),
        ],
    )?;
    let exe = picked.get(pkg.exe_name).cloned().ok_or_else(|| {
        InstallError::Archive(
            "The engine package has no program in it. Nothing was installed.".to_string(),
        )
    })?;
    let meta = picked.get("package.json").cloned().ok_or_else(|| {
        InstallError::Archive(
            "The engine package has no program in it. Nothing was installed.".to_string(),
        )
    })?;
    if !has_native_magic(pkg.os, &exe) {
        return Err(InstallError::NotNativeProgram);
    }
    // The tarball SHA-512 already pins these bytes; the exe pin is
    // checked too so a wrong pin table cannot silently bless a
    // different program than the one recorded for the bundle.
    if !pkg.exe_sha256.is_empty() && sha256_hex(&exe) != pkg.exe_sha256 {
        return Err(InstallError::IntegrityMismatch);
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
    /// `validManifest`: pinned version, exe present (checked by caller
    /// via `exe_exists`), and package/integrity/exe-SHA-256 all equal
    /// to the pin for this platform. Applies to bundled and
    /// user-installed engines alike: an engine installed for another
    /// platform (e.g. state carried from Windows to Linux) is not
    /// accepted, it is replaced by the bundled/downloaded one.
    pub fn is_valid(&self, exe_exists: bool, pkg: &EnginePackage) -> bool {
        self.version == ENGINE_VERSION
            && exe_exists
            && self.package == pkg.name
            && self.integrity == pkg.integrity
            && self.exe_sha256.eq_ignore_ascii_case(pkg.exe_sha256)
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

/// Bundled-engine candidate folders (each may hold the program +
/// `manifest.json` directly), most explicit first: beside the exe
/// (Windows install dir / portable zip / AppImage mount root), one
/// level above it, the deb/AppImage resource layout
/// (`<exe>/../lib/Polygate/agent/<ver>`), the macOS bundle layout
/// (`Contents/MacOS/../Resources/agent/<ver>`), the Tauri resource
/// dir, then the working directory. Duplicates are dropped.
pub fn bundled_candidates(
    exe_dir: &Path,
    cwd: &Path,
    resources_path: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |dir: PathBuf| {
        if !out.contains(&dir) {
            out.push(dir);
        }
    };
    push(exe_dir.join("agent").join(ENGINE_VERSION));
    if let Some(parent) = exe_dir.parent() {
        push(parent.join("agent").join(ENGINE_VERSION));
        push(
            parent
                .join("lib")
                .join("Polygate")
                .join("agent")
                .join(ENGINE_VERSION),
        );
        push(parent.join("Resources").join("agent").join(ENGINE_VERSION));
    }
    if let Some(r) = resources_path {
        push(r.join("agent").join(ENGINE_VERSION));
    }
    push(cwd.join("agent").join(ENGINE_VERSION));
    out
}
