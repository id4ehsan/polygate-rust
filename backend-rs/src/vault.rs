//! Vault, backup and admin-password compatibility (ADR-005).
//!
//! Formats are byte-for-byte with the original Bun build
//! (`original/backend/state.ts`, `backup.ts`, `auth.ts`); see
//! `rust/research/vault-compat.md`. Settings are kept as a raw
//! `serde_json::Value` (preserve_order) so unknown fields round-trip (T7).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub type MasterKey = [u8; 32];

#[derive(Debug)]
pub enum VaultError {
    Io(std::io::Error),
    /// Decryption/authentication failed, or the file is too short/corrupt.
    /// Indistinguishable from a wrong key, exactly as in the original (T2).
    Unreadable(String),
    BadBackup(String),
    ShortPassphrase,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Io(e) => write!(f, "{e}"),
            VaultError::Unreadable(m) => write!(f, "{m}"),
            VaultError::BadBackup(m) => write!(f, "{m}"),
            VaultError::ShortPassphrase => {
                write!(f, "Choose a passphrase of at least 8 characters")
            }
        }
    }
}
impl std::error::Error for VaultError {}
impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("CSPRNG failure");
    buf
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Constant-time equality after a length check (`equal()` in state.ts).
pub fn equal(a: &str, b: &str) -> bool {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    if x.len() != y.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..x.len() {
        diff |= x[i] ^ y[i];
    }
    diff == 0
}

// --- AES-256-GCM primitives -------------------------------------------------
// Node keeps the tag separate; aes-gcm appends it (trap T1). The vault file
// layout is IV(12) || tag(16) || ciphertext, no AAD, no header.

fn gcm_encrypt(key: &MasterKey, iv: &[u8; 12], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let out = cipher
        .encrypt(Nonce::from_slice(iv), plaintext)
        .expect("AES-GCM encryption cannot fail for in-memory input");
    let (ct, tag) = out.split_at(out.len() - 16);
    let mut tag16 = [0u8; 16];
    tag16.copy_from_slice(tag);
    (ct.to_vec(), tag16)
}

fn gcm_decrypt(
    key: &MasterKey,
    iv: &[u8],
    tag: &[u8],
    ct: &[u8],
) -> std::result::Result<Vec<u8>, VaultError> {
    if iv.len() != 12 || tag.len() != 16 {
        return Err(VaultError::Unreadable("invalid iv/tag length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let mut joined = ct.to_vec();
    joined.extend_from_slice(tag);
    cipher
        .decrypt(Nonce::from_slice(iv), joined.as_slice())
        .map_err(|_| VaultError::Unreadable("unable to authenticate data".into()))
}

/// Encrypt settings JSON into the `settings.vault` byte layout (fresh IV).
pub fn encrypt_vault(key: &MasterKey, settings: &Value) -> Vec<u8> {
    let iv = random_bytes::<12>();
    let plaintext = serde_json::to_vec(settings).expect("settings serialize");
    let (ct, tag) = gcm_encrypt(key, &iv, &plaintext);
    let mut out = Vec::with_capacity(28 + ct.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    out
}

/// Decrypt `settings.vault` bytes. Any failure is `Unreadable` (T2).
pub fn decrypt_vault(key: &MasterKey, raw: &[u8]) -> Result<Value> {
    if raw.len() < 28 {
        return Err(VaultError::Unreadable("vault file too short".into()));
    }
    let plain = gcm_decrypt(key, &raw[0..12], &raw[12..28], &raw[28..])?;
    serde_json::from_slice(&plain)
        .map_err(|e| VaultError::Unreadable(format!("vault JSON unreadable: {e}")))
}

// --- state directory ---------------------------------------------------------

/// State directory: the ORIGINAL app location (Bob 2026-12-21,
/// "put the setting in same place of original app"). Original
/// Electron desktop set POLYGATE_STATE=<userData>/state, userData
/// defaulting to `%APPDATA%\Polygate` (Windows),
/// `~/.config/Polygate` (Linux), `~/Library/Application
/// Support/Polygate` (macOS). Desktop and standalone backend now
/// share that one location. POLYGATE_STATE wins, then
/// POLYGATE_USER_DATA/state (original behaviour).
pub fn state_dir_from_env(get: impl Fn(&str) -> Option<String>) -> PathBuf {
    if let Some(d) = get("POLYGATE_STATE").filter(|s| !s.is_empty()) {
        return PathBuf::from(d);
    }
    if let Some(d) = get("POLYGATE_USER_DATA").filter(|s| !s.is_empty()) {
        return PathBuf::from(d).join("state");
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = get("APPDATA").filter(|s| !s.is_empty()) {
            return PathBuf::from(appdata).join("Polygate").join("state");
        }
        let base = get("LOCALAPPDATA").unwrap_or_default();
        return PathBuf::from(base).join("Polygate").join("state");
    }
    #[cfg(target_os = "macos")]
    {
        let home = get("HOME").unwrap_or_default();
        return PathBuf::from(home).join("Library/Application Support/Polygate/state");
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if let Some(x) = get("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(x).join("Polygate").join("state");
        }
        let home = get("HOME").unwrap_or_default();
        PathBuf::from(home).join(".config/Polygate/state")
    }
}

/// Pre-original-location state folders (unified LOCALAPPDATA,
/// port desktop config dir, XDG state), newest settings.vault
/// wins on migration. Never overwritten or deleted.
pub fn legacy_state_candidates(get: impl Fn(&str) -> Option<String>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        if let Some(local) = get("LOCALAPPDATA").filter(|s| !s.is_empty()) {
            dirs.push(PathBuf::from(local).join("Polygate").join("state"));
        }
        if let Some(appdata) = get("APPDATA").filter(|s| !s.is_empty()) {
            dirs.push(
                PathBuf::from(appdata)
                    .join("dev.polygate.desktop")
                    .join("state"),
            );
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(x) = get("XDG_STATE_HOME").filter(|s| !s.is_empty()) {
            dirs.push(PathBuf::from(x).join("polygate"));
        }
        if let Some(home) = get("HOME").filter(|s| !s.is_empty()) {
            dirs.push(PathBuf::from(&home).join(".local/state/polygate"));
            dirs.push(PathBuf::from(home).join(".config/dev.polygate.desktop/state"));
        }
    }
    dirs
}

/// Copy the newest legacy state set into `target` when target has
/// no settings.vault yet. Copy-if-absent per file; legacy folders
/// left intact. Returns files copied.
pub fn migrate_legacy_state_to(target: &Path, legacies: &[PathBuf]) -> std::io::Result<usize> {
    if target.join("settings.vault").exists() {
        return Ok(0);
    }
    let mut best: Option<(std::time::SystemTime, &PathBuf)> = None;
    for legacy in legacies {
        if legacy == target {
            continue;
        }
        if let Ok(meta) = fs::metadata(legacy.join("settings.vault")) {
            let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
            if best.map(|(t, _)| modified > t).unwrap_or(true) {
                best = Some((modified, legacy));
            }
        }
    }
    let Some((_, legacy)) = best else {
        return Ok(0);
    };
    fn copy_if_absent(src: &Path, dst: &Path) -> std::io::Result<usize> {
        let mut copied = 0;
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copied += copy_if_absent(&from, &to)?;
            } else if !to.exists() {
                fs::copy(&from, &to)?;
                copied += 1;
            }
        }
        Ok(copied)
    }
    copy_if_absent(legacy, target)
}

fn set_mode_600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let _ = path;
}

/// Atomic write: temp file in the same dir, fsync, rename (state.ts:17-31).
pub fn write_file_atomic(file: &Path, data: &[u8]) -> Result<()> {
    let suffix = to_hex(&random_bytes::<4>());
    // Match the original temp naming: `<file>.<pid>.<4 random hex>.tmp`
    let tmp = PathBuf::from(format!(
        "{}.{}.{}.tmp",
        file.display(),
        std::process::id(),
        suffix
    ));
    let result = (|| -> Result<()> {
        let mut f = fs::File::create(&tmp)?;
        set_mode_600(&tmp);
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, file)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// The vault on disk: `vault.key` + `settings.vault` in a state directory.
pub struct Vault {
    pub dir: PathBuf,
    pub master: MasterKey,
    pub read_only: bool,
}

impl Vault {
    /// Open (creating dir/key in read-write mode, like state.ts:12-15).
    /// In read-only mode a missing key means an ephemeral in-memory key and
    /// nothing is created.
    pub fn open(dir: PathBuf, read_only: bool) -> Result<Vault> {
        if !read_only
            && std::env::var("POLYGATE_STATE").is_err()
            && std::env::var("POLYGATE_USER_DATA").is_err()
            && dir == state_dir_from_env(|k| std::env::var(k).ok())
        {
            // First run at the original-app location only: bring the
            // newest legacy settings over, copy-if-absent. Explicit
            // or test state dirs must never receive migrated settings.
            let _ =
                migrate_legacy_state_to(&dir, &legacy_state_candidates(|k| std::env::var(k).ok()));
        }
        if !read_only {
            fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            }
        }
        let key_path = dir.join("vault.key");
        let master: MasterKey = match fs::read(&key_path) {
            Ok(bytes) if bytes.len() == 32 => bytes.try_into().expect("len checked"),
            Ok(_) => return Err(VaultError::Unreadable("vault.key is not 32 bytes".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = random_bytes::<32>();
                if !read_only {
                    // create_new == the original's 'wx' flag (T11): if another
                    // process won the race, re-read its key.
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&key_path)
                    {
                        Ok(mut f) => {
                            set_mode_600(&key_path);
                            f.write_all(&key)?;
                            f.sync_all()?;
                            key
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            let bytes = fs::read(&key_path)?;
                            bytes
                                .try_into()
                                .map_err(|_| VaultError::Unreadable("vault.key length".into()))?
                        }
                        Err(e) => return Err(e.into()),
                    }
                } else {
                    key
                }
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Vault {
            dir,
            master,
            read_only,
        })
    }

    pub fn vault_path(&self) -> PathBuf {
        self.dir.join("settings.vault")
    }

    /// Load settings. `Ok(None)` = no vault file yet (caller uses defaults).
    /// On decrypt failure: read-only throws; read-write renames the file to
    /// `settings.vault.unreadable-<ms>` and returns `Ok(None)` (state.ts
    /// load()); if the rename fails it throws and changes nothing.
    pub fn load_settings(&self) -> Result<Option<Value>> {
        let path = self.vault_path();
        let raw = match fs::read(&path) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        match decrypt_vault(&self.master, &raw) {
            Ok(v) => Ok(Some(v)),
            Err(e) => {
                if self.read_only {
                    return Err(VaultError::Unreadable(format!(
                        "Polygate could not open its saved settings ({e}). Nothing was changed. Start Polygate itself to set the file aside, or put the original vault.key back."
                    )));
                }
                let ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let kept = PathBuf::from(format!("{}.unreadable-{ms}", path.display()));
                fs::rename(&path, &kept).map_err(|m| {
                    VaultError::Unreadable(format!(
                        "Polygate could not open its saved settings ({e}) and could not set the file aside ({m}), so it did not start and changed nothing."
                    ))
                })?;
                eprintln!(
                    "[settings] Polygate could not open its saved settings ({e}). The file was kept as {}. Starting with default settings.",
                    kept.display()
                );
                Ok(None)
            }
        }
    }

    /// `writeVault()` — re-encrypt under this machine's key, atomically.
    pub fn write_settings(&self, settings: &Value) -> Result<()> {
        if self.read_only {
            return Err(VaultError::Unreadable(
                "state is read-only (POLYGATE_READ_ONLY_STATE=1)".into(),
            ));
        }
        write_file_atomic(&self.vault_path(), &encrypt_vault(&self.master, settings))
    }

    /// `deriveKey(label)` = HMAC-SHA256(master, label) (state.ts:32).
    pub fn derive_key(&self, label: &str) -> [u8; 32] {
        derive_key(&self.master, label)
    }
}

pub fn derive_key(master: &MasterKey, label: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(master).expect("HMAC any key len");
    mac.update(label.as_bytes());
    mac.finalize().into_bytes().into()
}

// --- scrypt ------------------------------------------------------------------

fn scrypt_key(password: &[u8], salt: &[u8], log_n: u8) -> [u8; 32] {
    // Params::new(log_n, r, p, len) — scrypt 0.11 shape (T4). Never
    // Params::recommended(): its log_n differs from the original's.
    let params = scrypt::Params::new(log_n, 8, 1, 32).expect("valid scrypt params");
    let mut out = [0u8; 32];
    scrypt::scrypt(password, salt, &params, &mut out).expect("scrypt output len");
    out
}

// --- admin password hash (auth.ts:79) ----------------------------------------
// scryptSync(password, salt, 32) with Node defaults N=16384 r=8 p=1; the salt
// is the 32-char HEX STRING itself, not the decoded bytes (T5). Password and
// salt strings are UTF-8 (proven by the non-ASCII fixture, T6).

pub fn hash_admin_password(password: &str, salt_hex: &str) -> String {
    to_hex(&scrypt_key(password.as_bytes(), salt_hex.as_bytes(), 14))
}

pub fn new_admin_password_hash(password: &str) -> Value {
    let salt = to_hex(&random_bytes::<16>());
    json!({ "salt": salt, "hash": hash_admin_password(password, &salt) })
}

pub fn admin_password_matches(password: &str, stored: &Value) -> bool {
    let (Some(salt), Some(hash)) = (
        stored.get("salt").and_then(Value::as_str),
        stored.get("hash").and_then(Value::as_str),
    ) else {
        return false;
    };
    equal(&hash_admin_password(password, salt), hash)
}

// --- session cookie HMAC (auth.ts:116-117) -----------------------------------

pub fn session_sign(master: &MasterKey, body: &str) -> String {
    let key = derive_key(master, "polygate-session");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC any key len");
    mac.update(body.as_bytes());
    to_hex(&mac.finalize().into_bytes())
}

pub fn create_session(master: &MasterKey, epoch: i64, now_ms: i64, days: i64) -> String {
    let body = format!("{}.{}", now_ms + days * 86_400_000, epoch);
    format!("{body}.{}", session_sign(master, &body))
}

pub fn session_valid(master: &MasterKey, value: &str, epoch: i64, now_ms: i64) -> bool {
    let mut parts = value.split('.');
    let (Some(exp), Some(ep), Some(sig)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if exp.is_empty() || sig.is_empty() {
        return false;
    }
    let body = format!("{exp}.{ep}");
    equal(sig, &session_sign(master, &body))
        && exp.parse::<i64>().map(|e| e > now_ms).unwrap_or(false)
        && ep.parse::<i64>().map(|e| e == epoch).unwrap_or(false)
}

// --- backup format v1 (backup.ts) --------------------------------------------

fn check_passphrase(p: &str) -> Result<()> {
    // JS `p.length` counts UTF-16 code units.
    if p.encode_utf16().count() < 8 {
        return Err(VaultError::ShortPassphrase);
    }
    Ok(())
}

/// Create a `.pgbackup` JSON string. `admin` is stripped, as in the original.
/// `created`/`app` are supplied by the caller (clock/version live outside).
pub fn create_backup(
    settings: &Value,
    passphrase: &str,
    created_iso: &str,
    app_version: &str,
) -> Result<String> {
    check_passphrase(passphrase)?;
    let mut content = settings.clone();
    if let Some(obj) = content.as_object_mut() {
        obj.remove("admin");
    }
    // Ephemeral signup exits are never backed up.
    crate::settings::strip_ephemeral_routes(&mut content);
    let salt = random_bytes::<16>();
    let iv = random_bytes::<12>();
    let key = scrypt_key(passphrase.as_bytes(), &salt, 15); // N=32768
    let plaintext = serde_json::to_vec(&content).expect("settings serialize");
    let (ct, tag) = gcm_encrypt(&key, &iv, &plaintext);
    let file = json!({
        "format": "polygate-backup",
        "version": 1,
        "created": created_iso,
        "app": app_version,
        "kdf": { "name": "scrypt", "N": 32768, "r": 8, "p": 1, "salt": B64.encode(salt) },
        "iv": B64.encode(iv),
        "tag": B64.encode(tag),
        "data": B64.encode(ct),
    });
    Ok(serde_json::to_string(&file).expect("backup serialize"))
}

/// Open a `.pgbackup`. Reader validation mirrors backup.ts:36-50 including
/// the N allow-list (16384/32768/65536), checked before any KDF work.
/// Returns the decrypted settings object (admin absent); the full
/// usable-settings validation + restore merge is NOT ported yet (see README).
pub fn open_backup(raw: &str, passphrase: &str) -> Result<Value> {
    check_passphrase(passphrase)?;
    let file: Value = serde_json::from_str(raw)
        .map_err(|_| VaultError::BadBackup("That is not a Polygate backup file".into()))?;
    let bad = || VaultError::BadBackup("That is not a Polygate backup file".into());
    if file.get("format").and_then(Value::as_str) != Some("polygate-backup")
        || file.get("version").and_then(Value::as_i64) != Some(1)
        || file.get("kdf").is_none()
        || file.get("data").and_then(Value::as_str).is_none()
    {
        return Err(bad());
    }
    let kdf = &file["kdf"];
    let n = kdf.get("N").and_then(Value::as_i64).unwrap_or(0);
    let r = kdf.get("r").and_then(Value::as_i64).unwrap_or(0);
    let p = kdf.get("p").and_then(Value::as_i64).unwrap_or(0);
    if ![16384, 32768, 65536].contains(&n) || r != 8 || p != 1 {
        return Err(VaultError::BadBackup(
            "That backup uses settings this version does not support".into(),
        ));
    }
    let log_n = match n {
        16384 => 14,
        32768 => 15,
        _ => 16,
    };
    let decode = |v: &Value| -> Result<Vec<u8>> {
        B64.decode(v.as_str().unwrap_or("")).map_err(|_| {
            VaultError::BadBackup("Wrong passphrase, or the backup file is damaged".into())
        })
    };
    let salt = decode(&kdf["salt"])?;
    let iv = decode(&file["iv"])?;
    let tag = decode(&file["tag"])?;
    let data = decode(&file["data"])?;
    let key = scrypt_key(passphrase.as_bytes(), &salt, log_n);
    let plain = gcm_decrypt(&key, &iv, &tag, &data).map_err(|_| {
        VaultError::BadBackup("Wrong passphrase, or the backup file is damaged".into())
    })?;
    serde_json::from_slice(&plain)
        .map_err(|_| VaultError::BadBackup("The backup could not be read".into()))
}

// --- backup usable-settings validation + restore merge (backup.ts:50-93) ---

fn bad_backup(msg: &str) -> VaultError {
    VaultError::BadBackup(msg.into())
}

fn is_js_integer(v: &Value) -> Option<i64> {
    // Number.isInteger: finite, no fraction. JSON numbers only.
    let n = v.as_f64()?;
    if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
        Some(n as i64)
    } else {
        None
    }
}

/// Validation half of `openBackup()`: takes the decrypted settings object
/// and returns `{...initialSettings(), ...parsed}` with built-ins added
/// and a `direct` route guaranteed. Error messages/status text match
/// backup.ts exactly. `initial` is caller-supplied (fresh key generation
/// only matters for fields the backup lacks).
pub fn validate_backup_settings(parsed: Value, initial: Value) -> Result<Value> {
    let unusable = || bad_backup("The backup does not hold usable settings");
    let Some(obj) = parsed.as_object() else {
        return Err(unusable());
    };
    if obj.contains_key("__proto__") {
        return Err(unusable());
    }
    for name in ["providers", "routes", "keys"] {
        if !obj.get(name).map(Value::is_array).unwrap_or(false) {
            return Err(unusable());
        }
    }
    if obj["keys"].as_array().map(|a| a.is_empty()).unwrap_or(true) {
        return Err(unusable());
    }
    let arr = |name: &str| obj[name].as_array().cloned().unwrap_or_default();
    let str_field = |v: &Value, f: &str| v.get(f).map(Value::is_string).unwrap_or(false);
    if arr("routes")
        .iter()
        .any(|r| !r.is_object() || !str_field(r, "id") || !str_field(r, "kind"))
        || arr("providers")
            .iter()
            .any(|p| !p.is_object() || !str_field(p, "id"))
        || arr("keys")
            .iter()
            .any(|k| !k.is_object() || !str_field(k, "id") || !str_field(k, "value"))
    {
        return Err(unusable());
    }
    for name in ["providers", "routes", "keys"] {
        let items = arr(name);
        let ids: Vec<&str> = items
            .iter()
            .filter_map(|v| v.get("id").and_then(Value::as_str))
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != ids.len() {
            return Err(bad_backup("The backup contains duplicate ids"));
        }
    }
    for (name, min, max) in [
        ("maxConcurrent", 0, 64),
        ("maxQueue", 0, 512),
        ("timeoutMs", 1000, 600000),
        ("retries", 0, 2),
    ] {
        if let Some(v) = obj.get(name) {
            match is_js_integer(v) {
                Some(n) if (min..=max).contains(&n) => {}
                _ => return Err(bad_backup("The backup does not hold usable queue settings")),
            }
        }
    }
    if let Some(mcp) = obj.get("mcp") {
        let bad_mcp = || bad_backup("The backup does not hold usable MCP settings");
        let Some(m) = mcp.as_object() else {
            return Err(bad_mcp());
        };
        let Some(servers) = m.get("servers").and_then(Value::as_array) else {
            return Err(bad_mcp());
        };
        for s in servers {
            let transport = s.get("transport").and_then(Value::as_str).unwrap_or("");
            if !s.is_object()
                || !str_field(s, "id")
                || !str_field(s, "name")
                || !["stdio", "http", "sse"].contains(&transport)
                || (transport == "stdio" && !str_field(s, "command"))
                || (transport != "stdio" && !str_field(s, "url"))
            {
                return Err(bad_mcp());
            }
            for field in ["args", "keys", "disabledTools"] {
                if let Some(v) = s.get(field) {
                    if !v
                        .as_array()
                        .map(|a| a.iter().all(Value::is_string))
                        .unwrap_or(false)
                    {
                        return Err(bad_mcp());
                    }
                }
            }
            for field in ["headers", "env"] {
                if let Some(v) = s.get(field) {
                    if !v
                        .as_object()
                        .map(|o| o.values().all(Value::is_string))
                        .unwrap_or(false)
                    {
                        return Err(bad_mcp());
                    }
                }
            }
        }
        for field in ["id", "name"] {
            let vals: Vec<&str> = servers
                .iter()
                .filter_map(|s| s.get(field).and_then(Value::as_str))
                .collect();
            let mut sorted = vals.clone();
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.len() != vals.len() {
                return Err(bad_backup("The backup contains duplicate MCP servers"));
            }
        }
    }
    let direct_route = initial
        .pointer("/routes/0")
        .cloned()
        .unwrap_or_else(|| json!({ "id": "direct" }));
    // openBackup merges plainly ({...initialSettings(), ...parsed}) and
    // does NOT run noLimitDefaults — a pre-migration backup keeps its 4.
    let mut merged = match initial {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    if let Value::Object(p) = parsed {
        for (k, v) in p {
            merged.insert(k, v);
        }
    }
    let mut merged = Value::Object(merged);
    crate::settings::strip_ephemeral_routes(&mut merged);
    let mut next = crate::settings::with_built_ins(merged);
    if let Some(routes) = next.get_mut("routes").and_then(Value::as_array_mut) {
        if !routes
            .iter()
            .any(|r| r.get("id").and_then(Value::as_str) == Some("direct"))
        {
            routes.insert(0, direct_route);
        }
    }
    Ok(next)
}

/// Full `openBackup()`: decrypt (existing `open_backup`) + validation.
pub fn open_backup_validated(raw: &str, passphrase: &str, initial: Value) -> Result<Value> {
    let parsed = open_backup(raw, passphrase)?;
    validate_backup_settings(parsed, initial)
}

/// Merge half of `restoreBackup()`: given the running settings and the
/// validated backup settings, produce the candidate to write. The
/// dashboard password and this machine's HTTPS stay; a session that
/// cannot run local programs (`can_run_local == false`) does not bring
/// in the WARP helper path, generator python paths, DeepAI proof helper,
/// or stdio MCP servers from the backup.
pub fn restore_merge(current: &Value, mut next: Value, can_run_local: bool) -> Value {
    let get_str = |v: &Value, path: &str| {
        v.pointer(path)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    if !can_run_local {
        // Freebuff local state (device worker, workspace pending
        // journal path) stays with this machine, like the DeepAI
        // proof helper below.
        if next.get("freebuff").map(Value::is_object).unwrap_or(false) {
            if let Some(device_worker) = current.pointer("/freebuff/deviceWorker").cloned() {
                next["freebuff"]["deviceWorker"] = device_worker;
            } else if let Some(freebuff) = next["freebuff"].as_object_mut() {
                freebuff.remove("deviceWorker");
            }
            if next
                .pointer("/freebuff/workspace")
                .map(Value::is_object)
                .unwrap_or(false)
            {
                let pending = current
                    .pointer("/freebuff/workspace/pendingPath")
                    .cloned()
                    .filter(|v| !v.is_null());
                match pending {
                    Some(pending) => next["freebuff"]["workspace"]["pendingPath"] = pending,
                    None => {
                        if let Some(workspace) = next["freebuff"]["workspace"].as_object_mut() {
                            workspace.remove("pendingPath");
                        }
                    }
                }
            }
        }
        if next.get("warp").map(Value::is_object).unwrap_or(false) {
            let keep = get_str(current, "/warp/helperPath");
            next["warp"]["helperPath"] = Value::String(keep);
        }
        if next
            .pointer("/zai/generator")
            .map(Value::is_object)
            .unwrap_or(false)
        {
            let py = get_str(current, "/zai/generator/pythonExe");
            let dir = get_str(current, "/zai/generator/zcodeautoDir");
            next["zai"]["generator"]["pythonExe"] = Value::String(py);
            next["zai"]["generator"]["zcodeautoDir"] = Value::String(dir);
        }
        if next.get("deepai").map(Value::is_object).unwrap_or(false) {
            let keep_helper = get_str(current, "/deepai/proofHelper");
            let current_mode = get_str(current, "/deepai/proofMode");
            let next_mode = get_str(&next, "/deepai/proofMode");
            let keep_mode = if current_mode == "helper" {
                next_mode.clone()
            } else if next_mode == "helper" {
                "off".to_string()
            } else {
                next_mode
            };
            next["deepai"]["proofHelper"] = Value::String(keep_helper);
            if !keep_mode.is_empty() {
                next["deepai"]["proofMode"] = Value::String(keep_mode);
            }
        }
        let local: Vec<Value> = current
            .pointer("/mcp/servers")
            .and_then(Value::as_array)
            .map(|servers| {
                servers
                    .iter()
                    .filter(|s| s.get("transport").and_then(Value::as_str) == Some("stdio"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if next.get("mcp").is_some() || !local.is_empty() {
            let base = if next.get("mcp").map(Value::is_object).unwrap_or(false) {
                next["mcp"].clone()
            } else {
                current.get("mcp").cloned().unwrap_or_else(|| json!({}))
            };
            let kept_remote: Vec<Value> = next
                .pointer("/mcp/servers")
                .and_then(Value::as_array)
                .map(|servers| {
                    servers
                        .iter()
                        .filter(|s| {
                            s.get("transport").and_then(Value::as_str) != Some("stdio")
                                && !local.iter().any(|l| {
                                    l.get("id") == s.get("id") || l.get("name") == s.get("name")
                                })
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let mut servers = kept_remote;
            servers.extend(local);
            let mut mcp = base;
            if let Some(obj) = mcp.as_object_mut() {
                obj.insert("servers".into(), Value::Array(servers));
            }
            if let Some(obj) = next.as_object_mut() {
                obj.insert("mcp".into(), mcp);
            }
        }
    }
    if let Some(obj) = next.as_object_mut() {
        match current.get("https") {
            Some(https) if !https.is_null() => {
                obj.insert("https".into(), https.clone());
            }
            _ => {
                obj.remove("https");
            }
        }
        match current.get("admin") {
            Some(admin) if !admin.is_null() => {
                obj.insert("admin".into(), admin.clone());
            }
            _ => {
                obj.remove("admin");
            }
        }
    }
    next
}
