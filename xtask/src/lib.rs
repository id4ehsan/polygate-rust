//! Build/release/verify tooling ported from `original/scripts/*`
//! (1,280 lines) to `cargo xtask` subcommands. See README.md for the
//! script-by-script mapping and the documented gaps (UI webdriver
//! execution, dockerised ACME/installer harnesses, Bun/usque helper
//! builds that the Rust port obsoletes).
//!
//! Everything here is offline-testable: pure logic (arg parsing,
//! plans, report shaping, checksum/manifest verification) is split
//! from process execution, and every executor supports `--dry-run`.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Proc};

pub type XResult<T> = Result<T, String>;

// ------------------------------------------------------------------ CLI

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    BuildDesktop {
        debug: bool,
        no_bundle: bool,
        dry_run: bool,
    },
    BuildLinux {
        arch: String,
        dry_run: bool,
    },
    FetchWireproxy {
        target: String,
        offline: bool,
        root: Option<PathBuf>,
        from_dir: Option<PathBuf>,
    },
    VerifyWindowsReport,
    VerifyAcme {
        dry_run: bool,
    },
    VerifyInstaller {
        archive: Option<PathBuf>,
        checksum: Option<PathBuf>,
        dry_run: bool,
    },
    VerifyPool {
        report: Option<PathBuf>,
        dry_run: bool,
    },
    VerifyResources {
        resources: PathBuf,
        manifest: PathBuf,
    },
    UiPlan {
        page: Option<String>,
    },
    Dev {
        dry_run: bool,
    },
    /// Scripts the Rust port obsoletes (Bun runtime bundling, Go
    /// usque helper build): explicit refusal, never a fake build.
    Obsolete {
        script: String,
    },
}

pub const USAGE: &str = "\
cargo xtask <command>
  build-desktop [--debug] [--no-bundle] [--dry-run]   cargo tauri build (desktop-tauri)
  build-linux [amd64|arm64] [--dry-run]               backend-rs release tarball + sha256
  fetch-wireproxy [all|windows-amd64|linux-amd64|linux-arm64]
                  [--offline] [--root DIR] [--from-dir DIR]
  verify-windows-report                               stdin JSON testcase records
  verify-acme [--dry-run]                             Pebble plan + preflight
  verify-installer [--archive F --checksum F] [--dry-run]
  verify-pool [--report F] [--dry-run]
  verify-resources <resources-dir> <manifest.json>
  ui-plan [page]                                      navigation/crawl/scenario plan (JSON)
  dev [--dry-run]                                     backend + Vite dev servers
  fetch-bun|bundle-bun|build-warp-helper              obsolete in the Rust port (explicit error)";

pub fn parse_args(args: &[String]) -> XResult<Command> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.to_string());
    };
    let has = |flag: &str| rest.iter().any(|a| a == flag);
    let value_of = |flag: &str| -> XResult<Option<PathBuf>> {
        match rest.iter().position(|a| a == flag) {
            Some(i) => rest
                .get(i + 1)
                .map(|v| Some(PathBuf::from(v)))
                .ok_or_else(|| format!("{flag} needs a value")),
            None => Ok(None),
        }
    };
    const VALUE_FLAGS: [&str; 5] = [
        "--root",
        "--from-dir",
        "--archive",
        "--checksum",
        "--report",
    ];
    let mut positional: Vec<&String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if VALUE_FLAGS.contains(&rest[i].as_str()) {
            i += 2;
        } else if rest[i].starts_with("--") {
            i += 1;
        } else {
            positional.push(&rest[i]);
            i += 1;
        }
    }
    match cmd.as_str() {
        "build-desktop" => Ok(Command::BuildDesktop {
            debug: has("--debug"),
            no_bundle: has("--no-bundle"),
            dry_run: has("--dry-run"),
        }),
        "build-linux" => {
            let arch = positional
                .first()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "amd64".into());
            if arch != "amd64" && arch != "arm64" {
                return Err("Usage: cargo xtask build-linux amd64|arm64".into());
            }
            Ok(Command::BuildLinux {
                arch,
                dry_run: has("--dry-run"),
            })
        }
        "fetch-wireproxy" => {
            let target = positional
                .first()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "all".into());
            if target != "all" && !WIREPROXY_ARCHIVES.iter().any(|(t, _, _)| *t == target) {
                return Err(format!(
                    "Usage: cargo xtask fetch-wireproxy [all|{}]",
                    WIREPROXY_ARCHIVES
                        .iter()
                        .map(|(t, _, _)| *t)
                        .collect::<Vec<_>>()
                        .join("|")
                ));
            }
            Ok(Command::FetchWireproxy {
                target,
                offline: has("--offline"),
                root: value_of("--root")?,
                from_dir: value_of("--from-dir")?,
            })
        }
        "verify-windows-report" => Ok(Command::VerifyWindowsReport),
        "verify-acme" => Ok(Command::VerifyAcme {
            dry_run: has("--dry-run"),
        }),
        "verify-installer" => Ok(Command::VerifyInstaller {
            archive: value_of("--archive")?,
            checksum: value_of("--checksum")?,
            dry_run: has("--dry-run"),
        }),
        "verify-pool" => Ok(Command::VerifyPool {
            report: value_of("--report")?,
            dry_run: has("--dry-run"),
        }),
        "verify-resources" => {
            if positional.len() != 2 {
                return Err("Usage: cargo xtask verify-resources <dir> <manifest.json>".into());
            }
            Ok(Command::VerifyResources {
                resources: PathBuf::from(positional[0]),
                manifest: PathBuf::from(positional[1]),
            })
        }
        "ui-plan" => Ok(Command::UiPlan {
            page: positional.first().map(|s| s.to_string()),
        }),
        "dev" => Ok(Command::Dev {
            dry_run: has("--dry-run"),
        }),
        "fetch-bun" | "bundle-bun" | "build-warp-helper" => Ok(Command::Obsolete {
            script: cmd.clone(),
        }),
        other => Err(format!("unknown xtask command {other:?}\n{USAGE}")),
    }
}

/// Why a script has no Rust equivalent: the thing it built no longer
/// exists in the port. Returning an error (not success) keeps CI
/// from silently shipping a stale helper/runtime.
pub fn obsolete_reason(script: &str) -> String {
    match script {
        "fetch-bun" | "bundle-bun" => "the Rust port ships no Bun runtime: backend-rs is a native binary and desktop-tauri embeds it in-process, so there is no pinned Bun to fetch or bundle".into(),
        "build-warp-helper" => "the Go usque helper is replaced by rust/usque-rs; its MASQUE data plane is Unsupported pending Bob's funding decision, so there is no helper binary to rebuild or compare".into(),
        _ => format!("{script} has no xtask equivalent"),
    }
}

/// Locate the polygate-port root (the dir containing
/// `rust/desktop-tauri`) from `start` upward, or
/// `POLYGATE_PORT_ROOT`.
pub fn find_root(start: &Path) -> XResult<PathBuf> {
    if let Ok(root) = std::env::var("POLYGATE_PORT_ROOT") {
        return Ok(PathBuf::from(root));
    }
    let mut dir = Some(start);
    while let Some(d) = dir {
        if d.join("rust/desktop-tauri/src-tauri").is_dir() {
            return Ok(d.to_path_buf());
        }
        if d.file_name().map(|n| n == "xtask").unwrap_or(false)
            && d.join("../../desktop-tauri/src-tauri").is_dir()
        {
            return Ok(d.join("../.."));
        }
        dir = d.parent();
    }
    Err("could not locate polygate-port root (set POLYGATE_PORT_ROOT)".into())
}

// ---------------------------------------------------------------- plans

/// `build-desktop.ts` / `build-desktop-full.ts` (Electron + Bun
/// packaging) replaced by the Tauri build. The full variant also
/// fetched wireproxy and verified packaged resources; those are
/// `fetch-wireproxy` + `verify-resources` here.
pub fn build_desktop_plan(root: &Path, debug: bool, no_bundle: bool) -> Vec<Vec<String>> {
    let mut cmd = vec![
        "cargo".into(),
        "tauri".into(),
        "build".into(),
        "--manifest-path".into(),
        root.join("rust/desktop-tauri/src-tauri/Cargo.toml")
            .display()
            .to_string(),
    ];
    if debug {
        cmd.push("--debug".into());
    }
    if no_bundle {
        cmd.push("--no-bundle".into());
    }
    vec![cmd]
}

/// `build-linux.sh`: Bun gateway tarball replaced by the native
/// backend-rs binary tarball + sha256 (same release layout names).
pub fn build_linux_plan(root: &Path, arch: &str) -> Vec<Vec<String>> {
    let target = if arch == "arm64" {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    vec![
        vec![
            "cargo".into(),
            "build".into(),
            "--release".into(),
            "--offline".into(),
            "--manifest-path".into(),
            root.join("rust/backend-rs/Cargo.toml")
                .display()
                .to_string(),
            "--target".into(),
            target.into(),
        ],
        vec![
            "package".into(),
            format!("release/polygate-linux-{arch}.tar.gz"),
            format!("release/polygate-linux-{arch}.tar.gz.sha256"),
        ],
    ]
}

/// `dev.ts`: backend + Vite, killed together.
pub fn dev_plan(root: &Path) -> Vec<Vec<String>> {
    vec![
        vec![
            "cargo".into(),
            "run".into(),
            "--manifest-path".into(),
            root.join("rust/backend-rs/Cargo.toml")
                .display()
                .to_string(),
        ],
        vec![
            "bunx".into(),
            "vite".into(),
            "--root".into(),
            root.join("rust/desktop-tauri/frontend")
                .display()
                .to_string(),
        ],
    ]
}

fn run_plan(plan: &[Vec<String>], dry_run: bool) -> XResult<()> {
    for cmd in plan {
        println!("+ {}", cmd.join(" "));
        if dry_run || cmd.first().map(|c| c == "package").unwrap_or(false) {
            continue;
        }
        let status = Proc::new(&cmd[0])
            .args(&cmd[1..])
            .status()
            .map_err(|e| format!("could not run {}: {e}", cmd[0]))?;
        if !status.success() {
            return Err(format!("{} failed with {status}", cmd.join(" ")));
        }
    }
    Ok(())
}

// ------------------------------------------------------- windows report

/// `verify-windows-native-report.ts`, ported exactly.
pub const EXPECTED_WINDOWS_NATIVE_TESTS: [&str; 7] = [
    "atomically replaces an executable with spaces and apostrophes in its path",
    "rejects tampered bytes while preserving the original",
    "a portable executable named after its version is renamed to the new version, and any other name is left alone",
    "one click downloads, verifies, closes the old process, replaces the file, and launches the replacement",
    "the helper waits for the old app without failing when it has already gone",
    "alternate-case backup paths and exclusions never turn an existing Windows file into an addition",
    "Undo coalesces alternate-case identities across persisted Windows turns",
];

pub fn verify_windows_native_report(report: &Value) -> XResult<usize> {
    let Some(entries) = report.as_array() else {
        return Err("Native report must contain testcase records".into());
    };
    let mut seen: Vec<&str> = Vec::new();
    for entry in entries {
        let (Some(name), Some(blocked)) = (
            entry.get("name").and_then(Value::as_str),
            entry.get("blocked").and_then(Value::as_bool),
        ) else {
            return Err("Invalid native testcase record".into());
        };
        let Some(expected) = EXPECTED_WINDOWS_NATIVE_TESTS
            .iter()
            .find(|expected| **expected == name)
        else {
            if EXPECTED_WINDOWS_NATIVE_TESTS
                .iter()
                .any(|expected| name.contains(expected))
            {
                return Err(format!("Unexpected matching native testcase: {name}"));
            }
            continue;
        };
        if seen.contains(expected) {
            return Err(format!("Duplicate native testcase: {expected}"));
        }
        if blocked {
            return Err(format!(
                "Native testcase skipped, failed, or retried: {expected}"
            ));
        }
        seen.push(expected);
    }
    let missing: Vec<&str> = EXPECTED_WINDOWS_NATIVE_TESTS
        .iter()
        .filter(|name| !seen.contains(name))
        .copied()
        .collect();
    if !missing.is_empty() {
        return Err(format!("Missing native testcases: {}", missing.join("; ")));
    }
    Ok(seen.len())
}

// ------------------------------------------------------------ wireproxy

/// `fetch-wireproxy.py` pins (official release 1.1.3 digests; do not
/// replace with checksums fetched at build time).
pub const WIREPROXY_VERSION: &str = "1.1.3";
pub const WIREPROXY_BASE_URL: &str =
    "https://github.com/windtf/wireproxy/releases/download/v1.1.3/";
pub const WIREPROXY_ARCHIVES: [(&str, &str, &str); 3] = [
    (
        "windows-amd64",
        "wireproxy_windows_amd64.tar.gz",
        "bce041ea9fe0f8a3351301dcbe29cdf6a523bb25cf9c62f17ebb5699a8051d0f",
    ),
    (
        "linux-amd64",
        "wireproxy_linux_amd64.tar.gz",
        "e88c1d090740373fc606c1bafd81d9a5eadc642cce5667616e20e9d7a444f51c",
    ),
    (
        "linux-arm64",
        "wireproxy_linux_arm64.tar.gz",
        "370e00bd2167960d1ecd1c3c1439715bbaa94a0a110a2040468670c9af6021b6",
    ),
];
pub const WIREPROXY_BINARY_HASHES: [(&str, &str); 4] = [
    (
        "wireproxy-windows-amd64.exe",
        "b176b561fd8bf15d828fcab484cfd5b4fb941cb9f61807901ca64b955af27e1f",
    ),
    (
        "wireproxy-linux-amd64",
        "70ae5e52223dac7974af8d98a321f14a0e1689d2b14655ebc8dadfa1ec69466d",
    ),
    (
        "wireproxy-linux-arm64",
        "5852e32671afb8918c39c59330b85f833c187ed41b6b1f683c90b6bfd320f3fa",
    ),
    (
        "LICENSE",
        "12e05cf70e2876d0cfd1c649e1c0032f82a370b365dcccd7d5a03feee17f2625",
    ),
];
const MAX_ARCHIVE: usize = 8 * 1024 * 1024;
const MAX_TAR: usize = 32 * 1024 * 1024;
const MAX_BINARY: usize = 24 * 1024 * 1024;

/// Injectable pins so offline tests can provision a mock archive
/// through exactly the production code path.
#[derive(Debug, Clone)]
pub struct WireproxyPins {
    pub archives: BTreeMap<String, (String, String)>,
    pub binary_hashes: BTreeMap<String, String>,
}
impl Default for WireproxyPins {
    fn default() -> Self {
        WireproxyPins {
            archives: WIREPROXY_ARCHIVES
                .iter()
                .map(|(t, asset, hash)| (t.to_string(), (asset.to_string(), hash.to_string())))
                .collect(),
            binary_hashes: WIREPROXY_BINARY_HASHES
                .iter()
                .map(|(n, h)| (n.to_string(), h.to_string()))
                .collect(),
        }
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn verify(data: &[u8], expected: &str, label: &str) -> XResult<()> {
    if sha256_hex(data) != expected {
        return Err(format!(
            "SHA256 mismatch: {label}; remove the incorrect file explicitly before retrying"
        ));
    }
    Ok(())
}

fn bounded_read<R: Read>(reader: R, limit: usize) -> XResult<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > limit {
        return Err("Size limit exceeded".into());
    }
    Ok(data)
}

fn local_bytes(path: &Path, limit: usize) -> XResult<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("Refusing nonregular file: {}", path.display()));
    }
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    bounded_read(file, limit)
}

fn manifest_hashes(directory: &Path, pins: &WireproxyPins) -> XResult<BTreeMap<String, String>> {
    let text = String::from_utf8(local_bytes(&directory.join("sha256.txt"), 4096)?)
        .map_err(|_| "wireproxy manifest is not ASCII".to_string())?;
    let mut hashes = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err("Invalid or duplicate wireproxy manifest entry".into());
        };
        let name = name.trim_start_matches('*');
        let valid = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !valid || hashes.insert(name.to_string(), hash.to_string()).is_some() {
            return Err("Invalid or duplicate wireproxy manifest entry".into());
        }
    }
    if hashes != pins.binary_hashes {
        return Err("Wireproxy manifest does not match the pinned release".into());
    }
    verify(
        &local_bytes(&directory.join("LICENSE"), 4096)?,
        &hashes["LICENSE"],
        "ISC LICENSE",
    )?;
    Ok(hashes)
}

/// Extract the single plain member from a verified archive. No
/// archive-controlled path ever touches disk.
pub fn binary_from_archive(
    data: &[u8],
    expected_archive: &str,
    member_name: &str,
    expected_binary: &str,
) -> XResult<Vec<u8>> {
    verify(data, expected_archive, "release archive")?;
    if data.len() > MAX_ARCHIVE {
        return Err("Archive size limit exceeded".into());
    }
    let raw = bounded_read(flate2::read::GzDecoder::new(data), MAX_TAR)?;
    let mut archive = tar::Archive::new(&raw[..]);
    let mut result: Option<Vec<u8>> = None;
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let header = entry.header();
        let plain = header.entry_type() == tar::EntryType::Regular
            || header.entry_type() == tar::EntryType::Continuous;
        if result.is_some()
            || path != Path::new(member_name)
            || !plain
            || header.link_name().map_err(|e| e.to_string())?.is_some()
            || entry.size() == 0
            || entry.size() > MAX_BINARY as u64
        {
            return Err(
                "Expected exactly one plain wireproxy member; links and paths are forbidden".into(),
            );
        }
        let bytes = bounded_read(&mut entry, MAX_BINARY)?;
        if bytes.len() as u64 != entry.size() {
            return Err("Truncated wireproxy member".into());
        }
        result = Some(bytes);
    }
    let result = result.ok_or("Missing wireproxy member")?;
    verify(&result, expected_binary, member_name)?;
    Ok(result)
}

fn atomic_write(path: &Path, data: &[u8], executable: bool) -> XResult<()> {
    let parent = path.parent().ok_or("destination has no parent")?;
    let tmp = parent.join(format!(".wireproxy-{}", std::process::id()));
    let write = (|| -> XResult<()> {
        std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

/// Provision one wireproxy target under `<root>/resources/surfshark`
/// (never executes it). Archive source order: existing verified
/// binary, `--from-dir` (mock/local), verified cache
/// `build/wireproxy/<version>/`, then HTTPS download via curl
/// (refused under `--offline`). `root` must be a packaging tree the
/// caller owns — in this workspace that is never `original/`.
pub fn provision_wireproxy(
    root: &Path,
    target: &str,
    offline: bool,
    from_dir: Option<&Path>,
    pins: &WireproxyPins,
) -> XResult<PathBuf> {
    let directory = root.join("resources/surfshark");
    let hashes = manifest_hashes(&directory, pins)?;
    let name = format!(
        "wireproxy-{target}{}",
        if target.starts_with("windows-") {
            ".exe"
        } else {
            ""
        }
    );
    let output = directory.join(&name);
    if output.exists() || output.symlink_metadata().is_ok() {
        verify(&local_bytes(&output, MAX_BINARY)?, &hashes[&name], &name)?;
        #[cfg(unix)]
        if !target.starts_with("windows-") {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        return Ok(output);
    }
    let (asset, expected) = pins
        .archives
        .get(target)
        .ok_or_else(|| format!("unknown wireproxy target {target}"))?;
    let cache = root.join("build/wireproxy").join(WIREPROXY_VERSION);
    std::fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
    let archive_path = cache.join(asset);
    let data = if let Some(dir) = from_dir {
        local_bytes(&dir.join(asset), MAX_ARCHIVE)?
    } else if archive_path.exists() || archive_path.symlink_metadata().is_ok() {
        local_bytes(&archive_path, MAX_ARCHIVE)?
    } else if offline {
        return Err(format!("Offline cache miss: {asset}"));
    } else {
        // std has no HTTPS client; curl is the documented fetch tool
        // and the bytes are only trusted after both pin checks pass.
        let url = format!("{WIREPROXY_BASE_URL}{asset}");
        let tmp = cache.join(format!(".download-{}", std::process::id()));
        let status = Proc::new("curl")
            .args(["-fLsS", "--retry", "3", &url, "-o"])
            .arg(&tmp)
            .status()
            .map_err(|e| format!("fetch-wireproxy needs curl on PATH: {e}"))?;
        if !status.success() {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("wireproxy download failed for {asset}"));
        }
        let bytes = local_bytes(&tmp, MAX_ARCHIVE);
        let _ = std::fs::remove_file(&tmp);
        bytes?
    };
    let member = if target.starts_with("windows-") {
        "wireproxy.exe"
    } else {
        "wireproxy"
    };
    let binary = binary_from_archive(&data, expected, member, &hashes[&name])?;
    if !archive_path.exists() {
        atomic_write(&archive_path, &data, false)?;
    }
    atomic_write(&output, &binary, !target.starts_with("windows-"))?;
    Ok(output)
}

/// Build a one-member `.tar.gz` (mock archives for offline tests).
pub fn build_mock_archive(member: &str, bytes: &[u8]) -> XResult<Vec<u8>> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, member, bytes)
            .map_err(|e| e.to_string())?;
        builder.finish().map_err(|e| e.to_string())?;
    }
    let mut out = Vec::new();
    let mut encoder = flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
    encoder.write_all(&tar_bytes).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

// ------------------------------------------------- resource manifest

fn is_ignored_packaged(path: &str) -> bool {
    path.split('/')
        .any(|part| part == ".vercel" || part == "__pycache__")
        || path.ends_with(".pyc")
}

fn list_files(dir: &Path, prefix: &str) -> XResult<Vec<String>> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Untrusted resource entry: {}", dir.display()));
    }
    let mut out = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let file = entry.path();
        let meta = std::fs::symlink_metadata(&file).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
            return Err(format!("Untrusted resource entry: {}", file.display()));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.is_dir() {
            out.extend(list_files(&file, &format!("{prefix}{name}/"))?);
        } else {
            out.push(format!("{prefix}{name}"));
        }
    }
    out.sort();
    Ok(out)
}

/// `resourceManifest()` from build-desktop.ts.
pub fn resource_manifest(
    root: &Path,
    resources: &[(&str, &str)],
) -> XResult<BTreeMap<String, String>> {
    let mut manifest = BTreeMap::new();
    for (from, to) in resources {
        for p in [from, to] {
            if Path::new(p).is_absolute() || p.split(['\\', '/']).any(|part| part == "..") {
                return Err("Resource paths must remain inside the build".into());
            }
        }
        let source = root.join(from);
        let meta =
            std::fs::symlink_metadata(&source).map_err(|e| format!("{}: {e}", source.display()))?;
        if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
            return Err(format!("Untrusted resource entry: {}", source.display()));
        }
        let files = if meta.is_dir() {
            list_files(&source, "")?
        } else {
            vec![String::new()]
        };
        for file in files.into_iter().filter(|f| !is_ignored_packaged(f)) {
            let target = if file.is_empty() {
                to.replace('\\', "/")
            } else {
                format!("{}/{file}", to.replace('\\', "/"))
            };
            if manifest.contains_key(&target) {
                return Err(format!("Duplicate resource: {target}"));
            }
            let bytes = std::fs::read(if file.is_empty() {
                source.clone()
            } else {
                source.join(&file)
            })
            .map_err(|e| e.to_string())?;
            manifest.insert(target, sha256_hex(&bytes));
        }
    }
    Ok(manifest)
}

/// `verifyResources()` from build-desktop.ts. `app.asar` /
/// `elevate.exe` (Electron/NSIS-owned) are the only undeclared
/// files allowed; a Tauri bundle simply will not contain them.
pub fn verify_resources(dir: &Path, manifest: &BTreeMap<String, String>) -> XResult<()> {
    let actual = list_files(dir, "")?;
    for (file, expected) in manifest {
        if !actual.contains(file) {
            return Err(format!("Packaged file differs: {file}"));
        }
        let bytes = std::fs::read(dir.join(file)).map_err(|e| e.to_string())?;
        if sha256_hex(&bytes) != *expected {
            return Err(format!("Packaged file differs: {file}"));
        }
    }
    for file in &actual {
        if file != "app.asar" && file != "elevate.exe" && !manifest.contains_key(file) {
            return Err(format!("Unexpected packaged resource: {file}"));
        }
    }
    Ok(())
}

// ------------------------------------------------------- verify: acme

/// Pebble config from verify-acme.sh (test CA only, never LE prod).
pub fn pebble_config() -> Value {
    json!({"pebble": {
        "listenAddress": "0.0.0.0:14000",
        "managementListenAddress": "0.0.0.0:15000",
        "certificate": "/test/certs/localhost/cert.pem",
        "privateKey": "/test/certs/localhost/key.pem",
        "httpPort": 5002, "tlsPort": 5001,
        "profiles": {
            "default": {"description": "Test domain", "validityPeriod": 7776000},
            "shortlived": {"description": "Test IP", "validityPeriod": 518400}
        }
    }})
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeState {
    Wait,
    Ok,
    Error,
}

/// The `finish()` poll classifier from verify-acme.sh.
pub fn acme_state(status: &Value) -> AcmeState {
    let job = status.get("job");
    if job
        .and_then(|j| j.get("running"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        AcmeState::Wait
    } else if job
        .and_then(|j| j.get("error"))
        .map(|e| !e.is_null() && e.as_str() != Some(""))
        .unwrap_or(false)
    {
        AcmeState::Error
    } else if status
        .get("active")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        AcmeState::Ok
    } else {
        AcmeState::Wait
    }
}

pub fn acme_plan(image: &str) -> Vec<String> {
    vec![
        "docker network create --subnet 198.19.87.0/24 polygate-acme-<suffix>".into(),
        "docker run pebble (ghcr.io/letsencrypt/pebble:latest, test CA only)".into(),
        format!("docker run {image} gateway on the test network"),
        "POST /admin/https/apply {mode:domain,domain:gateway.polygate.test,port:8443,httpPort:5002}".into(),
        "poll /admin/https until acme_state == ok (60s), verify DNS SAN".into(),
        "POST /admin/https/renew, poll again; POST /admin/https/disable".into(),
        "POST /admin/https/apply {mode:ip,ip:198.19.87.10,port:8443,httpPort:5002}".into(),
        "poll again, verify IP SAN + six-day short-lived profile".into(),
    ]
}

/// Short-lived profile check (verify-acme.sh: validity <= 7 days).
pub fn cert_validity_within_days(not_before_unix: i64, not_after_unix: i64, days: i64) -> bool {
    not_after_unix - not_before_unix <= days * 86_400 && not_after_unix > not_before_unix
}

// -------------------------------------------------- verify: installer

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerReport {
    pub archive: String,
    pub sha256: String,
    pub checksum_matches: bool,
}

/// Offline-feasible part of verify-installer.sh: the release archive
/// must match its `.sha256` sidecar (a corrupt archive is rejected
/// before install). The disposable-container install/update/
/// uninstall harness itself stays a documented gap (README).
pub fn verify_installer_archive(archive: &Path, checksum_file: &Path) -> XResult<InstallerReport> {
    let sidecar = std::fs::read_to_string(checksum_file)
        .map_err(|e| format!("{}: {e}", checksum_file.display()))?;
    let expected = sidecar
        .split_whitespace()
        .next()
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("checksum file has no sha256 digest")?
        .to_ascii_lowercase();
    let bytes = std::fs::read(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let actual = sha256_hex(&bytes);
    Ok(InstallerReport {
        archive: archive.display().to_string(),
        sha256: actual.clone(),
        checksum_matches: actual == expected,
    })
}

pub fn installer_plan() -> Vec<String> {
    vec![
        "reject a corrupt archive (checksum mismatch, nothing installed)".into(),
        "install: dedicated polygate user, env file 0600, vault owned by polygate".into(),
        "gateway health; update preserves password + data, swaps release symlink".into(),
        "password reset + login (HttpOnly cookie); uninstall keeps data dir".into(),
        "systemd is simulated in the harness; the gateway really runs".into(),
    ]
}

// ------------------------------------------------------- verify: pool

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolReport {
    pub total: i64,
    pub ready: i64,
    pub deep_ready: i64,
}

/// Report shaping for verify-pool.ts: from an `/admin/pool` status
/// body, every saved proxy must be deep-ready before rotation is
/// trusted. The live forwarder/rotation/blocked-recovery run needs
/// a gateway + mock model (documented gap, README).
pub fn pool_report(status: &Value) -> XResult<PoolReport> {
    let total = status
        .get("total")
        .and_then(Value::as_i64)
        .ok_or("pool status has no total")?;
    let ready = status
        .get("ready")
        .and_then(Value::as_i64)
        .ok_or("pool status has no ready")?;
    let deep_ready = status
        .get("entries")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter(|e| {
                    e.pointer("/health/deep")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
                .count() as i64
        })
        .unwrap_or(0);
    Ok(PoolReport {
        total,
        ready,
        deep_ready,
    })
}

pub fn pool_plan() -> Vec<String> {
    vec![
        "mock model on 127.0.0.2 (/trace, /models, chat SSE)".into(),
        "two local HTTP forwarders as saved pool proxies".into(),
        "deep pool test: both entries deep-ready".into(),
        "attach pool, round_robin: both proxies carry inference".into(),
        "block one exit (403): it is attempted, marked blocked, request recovers".into(),
    ]
}

// ------------------------------------------------------------------ UI

/// `ui-navigation.mjs` logic as a pure plan: Routing expands its
/// submenu; Settings lives in `.sidebar-bottom`; clicking the
/// current page is skipped (it would collapse Routing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiStep {
    ExpandRouting,
    ClickButton { scope: String, name: String },
    WaitHeading { name: String },
}

pub fn navigation_plan(page: &str, routing_expanded: bool, is_current: bool) -> Vec<UiStep> {
    let mut steps = Vec::new();
    if ["Proxies", "Relays", "WARP", "Psiphon"].contains(&page) && !routing_expanded {
        steps.push(UiStep::ExpandRouting);
    }
    if !is_current {
        steps.push(UiStep::ClickButton {
            scope: if page == "Settings" {
                ".sidebar-bottom".into()
            } else {
                "navigation[Workspace]".into()
            },
            name: page.to_string(),
        });
    }
    steps.push(UiStep::WaitHeading {
        name: page.to_string(),
    });
    steps
}

/// ui-crawl.mjs allowlists (read-only crawl).
pub const CRAWL_PAGES: [&str; 12] = [
    "Overview",
    "Models",
    "Chains",
    "Providers",
    "Relays",
    "Routing",
    "WARP",
    "Surfshark",
    "Playground",
    "Requests",
    "Proxies",
    "Settings",
];
pub const CRAWL_SAFE_BUTTONS: [&str; 3] = ["New key", "New chain", "Preview routing"];
pub const CRAWL_SAFE_TABS: [&str; 8] = [
    "List",
    "Map",
    "Model-ready",
    "Failed",
    "All",
    "Server IP address",
    "My domain",
    "Own certificate",
];

/// ui-scenarios.mjs step names, in order.
pub const SCENARIO_STEPS: [&str; 20] = [
    "wrong password is refused",
    "add an OpenAI-compatible provider",
    "Models: refresh catalog lists the mock model",
    "Models: Check marks it available",
    "Playground: a request returns the answer",
    "Chains: new chain dialog opens without saving",
    "WARP: status is on its own page",
    "Surfshark: passive status is on its own page",
    "Requests page lists that request",
    "Routing: add a proxy route, disable and enable it, delete it",
    "Routing: Direct policy radio persists",
    "Settings: save limits",
    "Settings: create a key",
    "Settings: wrong current password is refused",
    "Settings: webhook rejects a non-URL",
    "Relays: both dialogs open, Deploy needs a token, a bad plan check shows an error",
    "Proxies: a private-only list explains itself",
    "Proxies: tabs and filter respond",
    "Pause and resume the gateway",
    "Notifications menu opens and clears",
];

/// verify-ui.mjs page order.
pub const VERIFY_UI_PAGES: [&str; 12] = [
    "Overview",
    "Models",
    "Chains",
    "Providers",
    "Relays",
    "Routing",
    "Playground",
    "Requests",
    "WARP",
    "Surfshark",
    "Proxies",
    "Settings",
];

pub fn ui_plan_json(page: Option<&str>) -> Value {
    let navigation = page.map(|page| {
        navigation_plan(page, false, false)
            .iter()
            .map(|step| match step {
                UiStep::ExpandRouting => json!({"step": "expand-routing"}),
                UiStep::ClickButton { scope, name } => {
                    json!({"step": "click", "scope": scope, "name": name})
                }
                UiStep::WaitHeading { name } => json!({"step": "wait-heading", "name": name}),
            })
            .collect::<Vec<_>>()
    });
    json!({
        "navigation": navigation,
        "crawlPages": CRAWL_PAGES,
        "crawlSafeButtons": CRAWL_SAFE_BUTTONS,
        "crawlSafeTabs": CRAWL_SAFE_TABS,
        "scenarioSteps": SCENARIO_STEPS,
        "verifyUiPages": VERIFY_UI_PAGES,
        "execution": "requires a webdriver/Playwright harness driving Chromium against a throwaway gateway; xtask ports the plan/logic only (see README)",
    })
}

// ------------------------------------------------------------- execute

fn tool_present(tool: &str) -> bool {
    Proc::new(tool)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn run(cmd: Command, root: &Path) -> XResult<String> {
    match cmd {
        Command::Obsolete { script } => Err(format!(
            "cargo xtask {script}: {}",
            obsolete_reason(&script)
        )),
        Command::BuildDesktop {
            debug,
            no_bundle,
            dry_run,
        } => {
            run_plan(&build_desktop_plan(root, debug, no_bundle), dry_run)?;
            Ok(if dry_run {
                "build-desktop plan only (dry-run)".into()
            } else {
                "build-desktop done".into()
            })
        }
        Command::BuildLinux { arch, dry_run } => {
            let plan = build_linux_plan(root, &arch);
            run_plan(&plan, dry_run)?;
            if dry_run {
                return Ok("build-linux plan only (dry-run)".into());
            }
            package_linux(root, &arch)
        }
        Command::FetchWireproxy {
            target,
            offline,
            root: fetch_root,
            from_dir,
        } => {
            let fetch_root = fetch_root.unwrap_or_else(|| root.to_path_buf());
            let pins = WireproxyPins::default();
            let targets: Vec<String> = if target == "all" {
                pins.archives.keys().cloned().collect()
            } else {
                vec![target]
            };
            let mut out = Vec::new();
            for target in &targets {
                let path =
                    provision_wireproxy(&fetch_root, target, offline, from_dir.as_deref(), &pins)?;
                out.push(path.display().to_string());
            }
            Ok(out.join("\n"))
        }
        Command::VerifyWindowsReport => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())?;
            let report: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let count = verify_windows_native_report(&report)?;
            Ok(format!(
                "Verified exactly {count} native Windows tests without skips, failures, or retries."
            ))
        }
        Command::VerifyAcme { dry_run } => {
            let image = std::env::var("POLYGATE_TEST_IMAGE")
                .unwrap_or_else(|_| "polygate:verification".into());
            for step in acme_plan(&image) {
                println!("- {step}");
            }
            if dry_run {
                return Ok("verify-acme plan only (dry-run); pebble config and state classifier are unit-tested".into());
            }
            if !tool_present("docker") {
                return Err("verify-acme needs docker + the verification image + Pebble (test CA); refusing to fake a pass offline".into());
            }
            Err("verify-acme execution harness is not ported yet: it needs a Rust gateway image with an admin control channel equivalent to build/manage.js; plan/preflight/classifier are ported (see README)".into())
        }
        Command::VerifyInstaller {
            archive,
            checksum,
            dry_run,
        } => {
            for step in installer_plan() {
                println!("- {step}");
            }
            if let (Some(archive), Some(checksum)) = (&archive, &checksum) {
                let report = verify_installer_archive(archive, checksum)?;
                if !report.checksum_matches {
                    return Err(format!(
                        "installer archive checksum mismatch: {} (corrupt archive rejected)",
                        report.archive
                    ));
                }
                println!("archive checksum verified: {}", report.sha256);
            }
            if dry_run {
                return Ok("verify-installer plan + archive check only (dry-run)".into());
            }
            if !tool_present("docker") {
                return Err("verify-installer needs docker for the disposable-container harness; refusing to fake a pass offline".into());
            }
            Err("verify-installer container harness is not ported yet (systemctl simulation + install.sh against the Rust tarball); archive verification and plan are ported (see README)".into())
        }
        Command::VerifyPool { report, dry_run } => {
            for step in pool_plan() {
                println!("- {step}");
            }
            if let Some(report_path) = &report {
                let text = std::fs::read_to_string(report_path).map_err(|e| e.to_string())?;
                let status: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
                let report = pool_report(&status)?;
                if report.ready != report.total || report.deep_ready != report.total {
                    return Err(format!(
                        "pool not deep-ready: {report:?} (expected ready == deep == total)"
                    ));
                }
                println!("pool report verified: {report:?}");
            }
            if dry_run {
                return Ok("verify-pool plan + report check only (dry-run)".into());
            }
            Err("verify-pool live run needs a throwaway gateway + local forwarders + mock model; plan/report shaping are ported, execution is a documented gap (see README)".into())
        }
        Command::VerifyResources {
            resources,
            manifest,
        } => {
            let text = std::fs::read_to_string(&manifest).map_err(|e| e.to_string())?;
            let manifest: BTreeMap<String, String> =
                serde_json::from_str(&text).map_err(|e| e.to_string())?;
            verify_resources(&resources, &manifest)?;
            Ok(format!("verified {} packaged resources", manifest.len()))
        }
        Command::UiPlan { page } => {
            Ok(serde_json::to_string_pretty(&ui_plan_json(page.as_deref()))
                .map_err(|e| e.to_string())?)
        }
        Command::Dev { dry_run } => {
            let plan = dev_plan(root);
            if dry_run {
                run_plan(&plan, true)?;
                return Ok("dev plan only (dry-run)".into());
            }
            let mut children: Vec<Child> = Vec::new();
            for cmd in &plan {
                println!("+ {}", cmd.join(" "));
                match Proc::new(&cmd[0]).args(&cmd[1..]).spawn() {
                    Ok(child) => children.push(child),
                    Err(e) => {
                        for mut child in children {
                            let _ = child.kill();
                        }
                        return Err(format!("could not start {}: {e}", cmd[0]));
                    }
                }
            }
            println!("Development UI: http://127.0.0.1:5173/ (Ctrl-C stops both)");
            // Wait for the first child to exit, then stop the other
            // (dev.ts SIGINT handler equivalent).
            let mut status = None;
            while status.is_none() {
                for child in &mut children {
                    if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
                        status = Some(s);
                        break;
                    }
                }
                if status.is_none() {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
            for mut child in children {
                let _ = child.kill();
                let _ = child.wait();
            }
            Ok(format!("dev servers stopped ({})", status.unwrap()))
        }
    }
}

/// Stage `polygate/{bin/backend-rs,release.json}` and write the
/// `.tar.gz` + `.sha256` release pair (build-linux.sh layout).
fn package_linux(root: &Path, arch: &str) -> XResult<String> {
    let target = if arch == "arm64" {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let binary = root
        .join("rust/backend-rs/target")
        .join(target)
        .join("release/backend-rs");
    if !binary.is_file() {
        return Err(format!(
            "built binary not found at {} (cross target installed?)",
            binary.display()
        ));
    }
    let release_dir = root.join("release");
    std::fs::create_dir_all(&release_dir).map_err(|e| e.to_string())?;
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let bytes = std::fs::read(&binary).map_err(|e| e.to_string())?;
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "polygate/bin/backend-rs", &bytes[..])
            .map_err(|e| e.to_string())?;
        let release_json = format!(
            "{{\n  \"version\": \"0.7.2\",\n  \"architecture\": \"{arch}\",\n  \"runtime\": \"rust\"\n}}\n"
        );
        let mut header = tar::Header::new_gnu();
        header.set_size(release_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(
                &mut header,
                "polygate/release.json",
                release_json.as_bytes(),
            )
            .map_err(|e| e.to_string())?;
        builder.finish().map_err(|e| e.to_string())?;
    }
    let mut gz = Vec::new();
    let mut encoder = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
    encoder.write_all(&tar_bytes).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())?;
    let archive = release_dir.join(format!("polygate-linux-{arch}.tar.gz"));
    std::fs::write(&archive, &gz).map_err(|e| e.to_string())?;
    let digest = sha256_hex(&gz);
    std::fs::write(
        release_dir.join(format!("polygate-linux-{arch}.tar.gz.sha256")),
        format!("{digest}  polygate-linux-{arch}.tar.gz\n"),
    )
    .map_err(|e| e.to_string())?;
    Ok(format!("Created {} (sha256 {digest})", archive.display()))
}
