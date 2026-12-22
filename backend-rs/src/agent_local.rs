//! Local agent controller helpers: folder trust, library/skills, project
//! preferences/sources, permission rules/decisions, paused sessions,
//! attachment validation, Git inspection and the session terminal.
//!
//! Ported from the original `backend/agent-{trust,library,project,
//! permissions,terminal,git,paths,recovery,attachments}.ts` plus the
//! folder helpers in `backend/agent.ts`. Storage locations and formats
//! under the agent root (`<state>/agent`, or `POLYGATE_AGENT_DIR`) match
//! the original so existing user data carries over:
//! `trust/<sha256>.json`, `library.json`, `skills/<id>/SKILL.md`,
//! `projects/<sha256>.json`, `rules/<sha256>.json`, `folders.json`,
//! `paused.json`. Hashes are over the canonical folder path with
//! backslashes turned to slashes and lowercased, exactly as the original.
//!
//! Deviations forced by the required signatures (noted again in the
//! handoff report):
//! - `project_preferences`/`save_project_preferences`/`project_rules`/
//!   `save_project_rule`/`remove_project_rule` take no root, so they use
//!   [`default_agent_root`] (`POLYGATE_AGENT_DIR`, else `<state>/agent`).
//!   `permission_decision` takes the root explicitly and reads rules
//!   from there; keep the two in agreement via the environment.
//! - Read-only getters that cannot fail in this API (`agent_library`,
//!   `project_preferences`, `project_rules`, `library_instructions`)
//!   surface a corrupt file as an `error` field / empty value instead of
//!   throwing; the matching save paths still refuse to overwrite it.
//! - `TerminalManager::clear` is a no-op while running (the original
//!   throws); callers check `state().running` first.
//! - Terminal output redaction covers `Bearer …` tokens only; the
//!   original also redacted configured secret values, which this module
//!   has no access to. Secret-looking environment variables are still
//!   stripped from the child environment, as in the original.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::vault::{state_dir_from_env, write_file_atomic};

#[derive(Debug, Clone)]
pub struct LocalError {
    pub status: u16,
    pub code: String,
    pub message: String,
}
impl LocalError {
    pub fn new(status: u16, code: &str, message: impl Into<String>) -> Self {
        LocalError {
            status,
            code: code.to_string(),
            message: message.into(),
        }
    }
}
impl std::fmt::Display for LocalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for LocalError {}
pub type LResult<T> = Result<T, LocalError>;

fn err<T>(status: u16, code: &str, message: impl Into<String>) -> LResult<T> {
    Err(LocalError::new(status, code, message))
}

pub const BUILTIN_SKILLS: [&str; 3] = ["opencode", "report", "browser"];

/// The agent root the original `enginePaths()` derives:
/// `POLYGATE_AGENT_DIR`, else `<state>/agent`.
pub fn default_agent_root() -> PathBuf {
    if let Ok(d) = std::env::var("POLYGATE_AGENT_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    state_dir_from_env(|k| std::env::var(k).ok()).join("agent")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
fn digest_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
fn digest_str(s: &str) -> String {
    digest_bytes(s.as_bytes())
}
fn random_hex<const N: usize>() -> String {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("CSPRNG failure");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}
fn random_uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("CSPRNG failure");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].join(""),
        h[4..6].join(""),
        h[6..8].join(""),
        h[8..10].join(""),
        h[10..16].join("")
    )
}

// --- paths (agent-paths.ts) -------------------------------------------------

/// `realpathSync` equivalent. On Windows, strips the `\\?\` verbatim
/// prefix `fs::canonicalize` adds, so stored paths and hashes match the
/// original's.
fn canonical(p: &Path) -> Option<PathBuf> {
    let c = fs::canonicalize(p).ok()?;
    #[cfg(windows)]
    {
        let s = c.to_string_lossy().into_owned();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return Some(PathBuf::from(format!(r"\\{rest}")));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return Some(PathBuf::from(rest));
        }
    }
    Some(c)
}

/// Lexically resolve `.`/`..` (Node `path.resolve` without touching disk).
fn resolve_lexical(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(std::path::MAIN_SEPARATOR.to_string());
    }
    out
}

pub fn folder_key(p: &Path) -> String {
    let resolved = canonical(p).unwrap_or_else(|| resolve_lexical(p));
    let s = resolved.to_string_lossy().into_owned();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

fn is_inside(folder: &Path, parent: &Path) -> bool {
    let (f, par) = (folder_key(folder), folder_key(parent));
    let rel = rel_lexical(Path::new(&par), Path::new(&f));
    rel.as_os_str().is_empty() || (!rel.starts_with("..") && !rel.is_absolute())
}

/// Node `path.relative(from, to)` on already-resolved paths.
fn rel_lexical(from: &Path, to: &Path) -> PathBuf {
    let fc: Vec<_> = from.components().collect();
    let tc: Vec<_> = to.components().collect();
    let mut i = 0;
    while i < fc.len() && i < tc.len() && fc[i] == tc[i] {
        i += 1;
    }
    // Different roots/drives: Node returns the absolute target.
    if i == 0 && (from.is_absolute() || to.is_absolute()) && fc.first() != tc.first() {
        return to.to_path_buf();
    }
    let mut out = PathBuf::new();
    for _ in i..fc.len() {
        out.push("..");
    }
    for c in &tc[i..] {
        out.push(c.as_os_str());
    }
    out
}

pub fn folders_overlap(a: &Path, b: &Path) -> bool {
    if a.as_os_str().is_empty() || b.as_os_str().is_empty() {
        return false;
    }
    is_inside(a, b) || is_inside(b, a)
}
pub fn same_folder(a: &Path, b: &Path) -> bool {
    folder_key(a) == folder_key(b)
}

/// `checkFolder` in agent.ts: full path, existing directory, and not
/// Polygate's own state/agent folders (or a folder holding them).
pub fn check_folder(raw: Option<&str>) -> LResult<PathBuf> {
    let folder = raw.unwrap_or("").trim();
    if folder.is_empty() || !Path::new(folder).is_absolute() {
        return err(
            400,
            "agent_folder",
            "Choose the working folder by its full path.",
        );
    }
    let path = Path::new(folder);
    match fs::metadata(path) {
        Ok(m) if m.is_dir() => {}
        _ => return err(400, "agent_folder", "That folder does not exist."),
    }
    let root = default_agent_root();
    let state = state_dir_from_env(|k| std::env::var(k).ok());
    for own in [state, root.clone(), root.join("data")] {
        if is_inside(path, &own) || is_inside(&own, path) {
            return err(
                400,
                "agent_folder",
                "That is Polygate's own folder, or holds it. Choose a project folder.",
            );
        }
    }
    Ok(canonical(path).unwrap_or_else(|| resolve_lexical(path)))
}

// --- trust (agent-trust.ts) -------------------------------------------------

fn folder_digest(folder: &Path) -> String {
    let canon = canonical(folder).unwrap_or_else(|| resolve_lexical(folder));
    digest_str(&canon.to_string_lossy().replace('\\', "/").to_lowercase())
}
fn trust_file(root: &Path, folder: &Path) -> PathBuf {
    root.join("trust")
        .join(format!("{}.json", folder_digest(folder)))
}

const ROOT_FILES: [&str; 4] = ["opencode.json", "opencode.jsonc", "AGENTS.md", "CLAUDE.md"];
const TRUST_DIRS: [&str; 3] = [".opencode", ".claude", ".agents"];
const MORE: &str = "More customization files than are listed; the rest are not loaded either.";

fn is_instructions(rel: &str) -> bool {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    base.eq_ignore_ascii_case("AGENTS.md") || base.eq_ignore_ascii_case("CLAUDE.md")
}

struct Inspect {
    folder: PathBuf,
    files: Vec<Value>,
    problems: Vec<String>,
    skipped: Vec<String>,
    count: usize,
    bytes: u64,
}
impl Inspect {
    fn note(&mut self, rel: &str, why: &str) {
        let line = format!("{rel}: {why}");
        if is_instructions(rel) {
            self.problems.push(line);
        } else {
            self.skipped.push(line);
        }
    }
    fn inspect(&mut self, full: &Path, depth: usize) {
        let rel = rel_lexical(&self.folder, full)
            .to_string_lossy()
            .replace('\\', "/");
        let st = match fs::symlink_metadata(full) {
            Ok(st) => st,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    self.note(&rel, "could not be read.");
                }
                return;
            }
        };
        if st.file_type().is_symlink() {
            self.note(&rel, "a link or junction, not followed.");
            return;
        }
        self.count += 1;
        if self.count > 500 || depth > 8 {
            if !self.skipped.iter().any(|s| s == MORE) {
                self.skipped.push(MORE.to_string());
            }
            return;
        }
        if st.is_dir() {
            let mut names: Vec<String> = match fs::read_dir(full) {
                Ok(rd) => rd
                    .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
                    .collect(),
                Err(_) => {
                    self.note(&rel, "could not be read.");
                    return;
                }
            };
            names.sort();
            for name in names {
                if self.count > 500 {
                    break;
                }
                self.inspect(&full.join(name), depth + 1);
            }
            return;
        }
        if !st.is_file() || st.len() > 1024 * 1024 || self.bytes + st.len() > 4 * 1024 * 1024 {
            self.note(&rel, "too large to inspect.");
            return;
        }
        match fs::read(full) {
            Ok(content) => {
                self.bytes += content.len() as u64;
                self.files.push(json!({
                    "path": rel,
                    "behavior": if is_instructions(&rel) { "instructions" } else { "disabled" },
                    "hash": digest_bytes(&content),
                    "bytes": content.len(),
                }));
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    self.note(&rel, "could not be read.");
                }
            }
        }
    }
}

/// Original `TrustReport`: `{folder, fingerprint, trusted, acceptedAt,
/// complete, files:[{path,behavior,hash,bytes}], problems, skipped}`.
/// Consent is per folder and is not withdrawn by later file changes;
/// the inventory only shows what the agent would read there.
pub fn inspect_trust(root: &Path, folder: &Path) -> Value {
    let Some(canon) = canonical(folder) else {
        return json!({
            "folder": folder.to_string_lossy(), "fingerprint": digest_str("{}"),
            "trusted": false, "acceptedAt": 0, "complete": true,
            "files": [], "problems": [], "skipped": [],
        });
    };
    let mut st = Inspect {
        folder: canon.clone(),
        files: vec![],
        problems: vec![],
        skipped: vec![],
        count: 0,
        bytes: 0,
    };
    for f in ROOT_FILES {
        st.inspect(&canon.join(f), 0);
    }
    let mut parent = canon.parent().map(|p| p.to_path_buf());
    while let Some(p) = parent {
        for name in ["AGENTS.md", "CLAUDE.md"] {
            st.inspect(&p.join(name), 0);
        }
        parent = p.parent().map(|x| x.to_path_buf());
    }
    for d in TRUST_DIRS {
        st.inspect(&canon.join(d), 0);
    }
    st.files.sort_by(|a, b| {
        a["path"]
            .as_str()
            .unwrap_or("")
            .cmp(b["path"].as_str().unwrap_or(""))
    });
    let folder_str = canon.to_string_lossy().into_owned();
    let fingerprint = digest_str(
        &serde_json::to_string(&json!({
            "folder": folder_str, "files": st.files, "problems": st.problems, "skipped": st.skipped,
        }))
        .unwrap_or_default(),
    );
    let (mut trusted, mut accepted_at) = (false, json!(0));
    if let Ok(text) = fs::read_to_string(trust_file(root, &canon)) {
        if let Ok(saved) = serde_json::from_str::<Value>(&text) {
            trusted = saved["folder"].as_str() == Some(folder_str.as_str());
            if trusted {
                accepted_at = saved["acceptedAt"].clone();
            }
        }
    }
    json!({
        "folder": folder_str, "fingerprint": fingerprint, "trusted": trusted,
        "acceptedAt": accepted_at, "complete": true,
        "files": st.files, "problems": st.problems, "skipped": st.skipped,
    })
}

/// Grants consent only for the inventory the user reviewed: the
/// fingerprint must match the current `inspect_trust` fingerprint, so a
/// folder that changed since review is re-reviewed, not silently
/// trusted. Once granted, later changes do not take consent back.
pub fn grant_trust(root: &Path, folder: &Path, fingerprint: &str) -> LResult<Value> {
    let report = inspect_trust(root, folder);
    if report["fingerprint"].as_str() != Some(fingerprint) {
        return err(
            409,
            "agent_trust_changed",
            "This folder changed since it was reviewed. Review it again before trusting it.",
        );
    }
    let file = trust_file(root, folder);
    let write = (|| -> std::io::Result<()> {
        fs::create_dir_all(file.parent().unwrap())?;
        write_file_atomic(
            &file,
            serde_json::to_string(&json!({
                "folder": report["folder"], "acceptedAt": now_ms(),
            }))
            .unwrap()
            .as_bytes(),
        )
        .map_err(|e| std::io::Error::other(e.to_string()))
    })();
    if let Err(e) = write {
        return err(409, "agent_trust_changed", e.to_string());
    }
    Ok(inspect_trust(root, folder))
}

pub fn revoke_trust(root: &Path, folder: &Path) -> LResult<()> {
    let file = trust_file(root, folder);
    let write = (|| -> std::io::Result<()> {
        fs::create_dir_all(file.parent().unwrap())?;
        write_file_atomic(&file, b"{}").map_err(|e| std::io::Error::other(e.to_string()))
    })();
    match write {
        Ok(()) => Ok(()),
        Err(e) => err(500, "agent_trust_revoke", e.to_string()),
    }
}

pub fn is_trusted(root: &Path, folder: &Path) -> bool {
    inspect_trust(root, folder)["trusted"]
        .as_bool()
        .unwrap_or(false)
}

pub fn require_trust(root: &Path, folder: &Path) -> LResult<()> {
    if is_trusted(root, folder) {
        Ok(())
    } else {
        err(
            409,
            "agent_trust_required",
            "Trust this working folder before the agent works in it.",
        )
    }
}

fn trusted_folders(root: &Path) -> Vec<String> {
    let mut out = vec![];
    if let Ok(rd) = fs::read_dir(root.join("trust")) {
        let mut names: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        names.sort_by_key(|e| e.file_name());
        for e in names {
            if e.file_name().to_string_lossy().ends_with(".json") {
                if let Ok(v) = fs::read_to_string(e.path()).and_then(|t| {
                    serde_json::from_str::<Value>(&t)
                        .map_err(|x| std::io::Error::new(std::io::ErrorKind::InvalidData, x))
                }) {
                    if let Some(f) = v["folder"].as_str().filter(|s| !s.is_empty()) {
                        out.push(f.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Folders sessions were started in (`folders.json`), plus folders with
/// consent records; gone folders are left out.
pub fn known_folders(root: &Path) -> Vec<PathBuf> {
    let saved: Vec<Value> = fs::read_to_string(root.join("folders.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut seen = HashSet::new();
    let mut out = vec![];
    let candidates = saved
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .chain(trusted_folders(root));
    for f in candidates {
        let key = folder_key(Path::new(&f));
        if !seen.contains(&key) && fs::metadata(&f).map(|m| m.is_dir()).unwrap_or(false) {
            seen.insert(key);
            out.push(PathBuf::from(f));
        }
    }
    out
}

pub fn remember_folder(root: &Path, folder: &Path) {
    let saved: Vec<Value> = fs::read_to_string(root.join("folders.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut seen = HashSet::new();
    let mut list: Vec<String> = vec![];
    for f in std::iter::once(folder.to_string_lossy().into_owned()).chain(
        saved
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string())),
    ) {
        if seen.insert(folder_key(Path::new(&f))) {
            list.push(f);
        }
    }
    list.truncate(100);
    let _ = fs::create_dir_all(root);
    let _ = write_file_atomic(
        &root.join("folders.json"),
        serde_json::to_string(&list).unwrap_or_default().as_bytes(),
    );
}

/// "No folder" scratch area: `POLYGATE_AGENT_SCRATCH`, else
/// `~/Polygate Agent` (the `root` argument is unused, as in the original
/// the scratch root is not under the agent root).
pub fn scratch_root(_root: &Path) -> PathBuf {
    if let Ok(d) = std::env::var("POLYGATE_AGENT_SCRATCH") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    let home =
        std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).unwrap_or_default();
    PathBuf::from(home).join("Polygate Agent")
}
pub fn is_scratch(root: &Path, folder: &Path) -> bool {
    is_inside(folder, &scratch_root(root))
}

// --- library / skills (agent-library.ts) ------------------------------------

fn valid_skill_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .unwrap_or(false)
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !BUILTIN_SKILLS.contains(&id)
}

/// Slug for a new skill id. The original NFKD-normalizes first; here
/// common Latin accents are folded, other non-ASCII becomes a separator.
fn skill_id(name: &str, taken: &HashSet<String>) -> String {
    let mut base = String::new();
    let mut last_dash = true; // trims leading separators
    for c in name.to_lowercase().chars() {
        let folded = match c {
            'à'..='å' => Some('a'),
            'è'..='ë' => Some('e'),
            'ì'..='ï' => Some('i'),
            'ò'..='ö' | 'ø' => Some('o'),
            'ù'..='ü' => Some('u'),
            'ý' | 'ÿ' => Some('y'),
            'ñ' => Some('n'),
            'ç' => Some('c'),
            'ß' => None,
            c if c.is_ascii_alphanumeric() => Some(c),
            _ => None,
        };
        match folded {
            Some(c) => {
                base.push(c);
                last_dash = false;
            }
            None if c == 'ß' => {
                base.push_str("ss");
                last_dash = false;
            }
            None => {
                if !last_dash {
                    base.push('-');
                    last_dash = true;
                }
            }
        }
    }
    let mut base: String = base.trim_end_matches('-').chars().take(48).collect();
    while base.ends_with('-') {
        base.pop();
    }
    if base.is_empty() {
        base = "skill".to_string();
    }
    let mut id = base.clone();
    let mut n = 2;
    while taken.contains(&id) || BUILTIN_SKILLS.contains(&id.as_str()) {
        id = format!("{base}-{n}");
        n += 1;
    }
    id
}

fn read_library(root: &Path) -> LResult<(String, Vec<Value>)> {
    let file = root.join("library.json");
    match fs::read_to_string(&file) {
        Ok(text) => {
            let p: Value = serde_json::from_str(&text).map_err(|_| {
                LocalError::new(409, "agent_library", "The Agent library could not be read. Do not overwrite it until the file is repaired.")
            })?;
            match (p["instructions"].as_str(), p["skills"].as_array()) {
                (Some(i), Some(s)) => Ok((i.to_string(), s.clone())),
                _ => err(409, "agent_library", "The Agent library could not be read. Do not overwrite it until the file is repaired."),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), vec![])),
        Err(_) => err(
            409,
            "agent_library",
            "The Agent library could not be read. Do not overwrite it until the file is repaired.",
        ),
    }
}

fn library_value(instructions: &str, skills: &[Value]) -> Value {
    let revision =
        digest_str(&serde_json::to_string(&json!([instructions, skills])).unwrap_or_default());
    json!({ "instructions": instructions, "skills": skills, "revision": revision })
}

/// `{instructions, skills:[{id,name,description,text,auto}], revision}`.
/// A corrupt `library.json` adds an `error` field (see module docs).
pub fn agent_library(root: &Path) -> Value {
    match read_library(root) {
        Ok((i, s)) => library_value(&i, &s),
        Err(e) => json!({ "instructions": "", "skills": [], "revision": "", "error": e.message }),
    }
}

pub fn library_instructions(root: &Path) -> String {
    read_library(root).map(|(i, _)| i).unwrap_or_default()
}

fn skill_file(s: &Value) -> String {
    let mut lines = vec![
        "---".to_string(),
        format!(
            "name: {}",
            serde_json::to_string(&s["name"]).unwrap_or_default()
        ),
        format!(
            "description: {}",
            serde_json::to_string(&s["description"]).unwrap_or_default()
        ),
    ];
    if s["auto"].as_bool() == Some(false) {
        lines.push("disable-model-invocation: true".to_string());
    }
    lines.push("---".to_string());
    lines.push(String::new());
    lines.push(s["text"].as_str().unwrap_or("").to_string());
    lines.push(String::new());
    lines.join("\n")
}

fn remove_entry(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Makes `<root>/skills` hold exactly the saved skills; anything else in
/// it (added or changed outside Polygate) goes. Links are removed, never
/// followed.
pub fn sync_skills(root: &Path) -> LResult<()> {
    let (_, skills) = read_library(root)?;
    for s in &skills {
        let id = s["id"].as_str().unwrap_or("");
        if !valid_skill_id(id) {
            return err(
                409,
                "agent_library",
                format!("The saved skill id “{id}” is not valid. Repair the Agent library file."),
            );
        }
    }
    let dir = root.join("skills");
    let io = |e: std::io::Error| LocalError::new(409, "agent_library", e.to_string());
    // A symlinked skills dir would redirect writes outside the root.
    if fs::symlink_metadata(&dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        remove_entry(&dir).map_err(io)?;
    }
    fs::create_dir_all(&dir).map_err(io)?;
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.filter_map(|e| e.ok()) {
            if !skills
                .iter()
                .any(|s| s["id"].as_str() == Some(e.file_name().to_string_lossy().as_ref()))
            {
                remove_entry(&e.path()).map_err(io)?;
            }
        }
    }
    for s in &skills {
        let folder = dir.join(s["id"].as_str().unwrap());
        if fs::symlink_metadata(&folder)
            .map(|m| m.file_type().is_symlink() || !m.is_dir())
            .unwrap_or(false)
        {
            remove_entry(&folder).map_err(io)?;
        }
        fs::create_dir_all(&folder).map_err(io)?;
        if let Ok(rd) = fs::read_dir(&folder) {
            for e in rd.filter_map(|e| e.ok()) {
                if e.file_name().to_string_lossy() != "SKILL.md" {
                    remove_entry(&e.path()).map_err(io)?;
                }
            }
        }
        let file = folder.join("SKILL.md");
        let want = skill_file(s);
        let now = if fs::symlink_metadata(&file)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            String::new()
        } else {
            fs::read_to_string(&file).unwrap_or_default()
        };
        if now != want {
            write_file_atomic(&file, want.as_bytes())
                .map_err(|e| LocalError::new(409, "agent_library", e.to_string()))?;
        }
    }
    Ok(())
}

pub fn save_agent_library(root: &Path, body: &Value) -> LResult<Value> {
    let (cur_i, cur_skills) = read_library(root)?;
    let current = library_value(&cur_i, &cur_skills);
    if body["revision"].as_str() != current["revision"].as_str() {
        return err(
            409,
            "agent_library",
            "The Agent library changed. Refresh before saving again.",
        );
    }
    let instructions = body["instructions"].as_str().unwrap_or("\0");
    if body["instructions"].as_str().is_none()
        || instructions.len() > 32000
        || instructions.contains('\0')
    {
        return err(
            409,
            "agent_library",
            "The system prompt must be text of up to 32,000 bytes.",
        );
    }
    let Some(input) = body["skills"].as_array() else {
        return err(409, "agent_library", "Save up to 50 skills.");
    };
    if input.len() > 50 {
        return err(409, "agent_library", "Save up to 50 skills.");
    }
    // A saved skill keeps its ID through renames; a new one gets an ID from its name.
    let mut ids: HashSet<String> = HashSet::new();
    for s in input {
        if let Some(id) = s["id"].as_str() {
            if valid_skill_id(id) && cur_skills.iter().any(|c| c["id"].as_str() == Some(id)) {
                ids.insert(id.to_string());
            }
        }
    }
    let mut names = HashSet::new();
    let mut kept: HashSet<String> = HashSet::new();
    let mut bytes = instructions.len();
    let mut skills: Vec<Value> = vec![];
    for s in input {
        let text_ok = |v: &Value, max: usize| {
            v.as_str()
                .map(|t| !t.trim().is_empty() && t.len() <= max && !t.contains('\0'))
                .unwrap_or(false)
        };
        let name_raw = s["name"].as_str().unwrap_or("");
        if !text_ok(&s["name"], 240)
            || name_raw.chars().count() > 80
            || name_raw.chars().any(|c| (c as u32) < 0x20)
        {
            return err(
                409,
                "agent_library",
                "Each skill needs a name of up to 80 characters.",
            );
        }
        let name = name_raw.trim();
        let desc = s["description"].as_str().unwrap_or("");
        if !text_ok(&s["description"], 1024)
            || desc
                .chars()
                .any(|c| matches!(c as u32, 0..=8 | 11 | 12 | 14..=31))
        {
            return err(409, "agent_library", format!("Describe when to use the skill “{name}” (up to 1,024 bytes). The agent decides from this description."));
        }
        if !text_ok(&s["text"], 32000) {
            return err(
                409,
                "agent_library",
                format!("The skill “{name}” needs instructions of up to 32,000 bytes."),
            );
        }
        if !names.insert(name.to_lowercase()) {
            return err(409, "agent_library", "Skill names must be unique.");
        }
        bytes += s["text"].as_str().unwrap().len() + desc.len();
        let id = match s["id"].as_str() {
            Some(id) if ids.contains(id) && !kept.contains(id) => id.to_string(),
            _ => skill_id(name, &ids.union(&kept).cloned().collect()),
        };
        kept.insert(id.clone());
        skills.push(json!({
            "id": id, "name": name, "description": desc.trim(),
            "text": s["text"], "auto": s["auto"].as_bool() != Some(false),
        }));
    }
    if bytes > 256000 {
        return err(
            409,
            "agent_library",
            "The system prompt and skills must total 256,000 bytes or less.",
        );
    }
    let file = root.join("library.json");
    fs::create_dir_all(root).map_err(|e| LocalError::new(409, "agent_library", e.to_string()))?;
    write_file_atomic(
        &file,
        serde_json::to_string(&json!({
            "instructions": instructions, "skills": skills,
        }))
        .unwrap()
        .as_bytes(),
    )
    .map_err(|e| LocalError::new(409, "agent_library", e.to_string()))?;
    sync_skills(root)?;
    Ok(agent_library(root))
}

// --- project preferences / sources (agent-project.ts) -----------------------
// Stored under the agent root, keyed by folder hash; the required
// signatures take no root, so `default_agent_root()` is used.

fn project_file(root: &Path, folder: &Path) -> PathBuf {
    root.join("projects")
        .join(format!("{}.json", folder_digest(folder)))
}

fn read_project(root: &Path, folder: &Path) -> LResult<(String, Vec<Value>)> {
    match fs::read_to_string(project_file(root, folder)) {
        Ok(text) => {
            let p: Value = serde_json::from_str(&text).map_err(|_| {
                LocalError::new(409, "agent_project", "Project preferences could not be read. Do not overwrite them until the file is repaired.")
            })?;
            match (p["instructions"].as_str(), p["templates"].as_array()) {
                (Some(i), Some(t)) => Ok((i.to_string(), t.clone())),
                _ => err(409, "agent_project", "Project preferences could not be read. Do not overwrite them until the file is repaired."),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), vec![])),
        Err(_) => err(409, "agent_project", "Project preferences could not be read. Do not overwrite them until the file is repaired."),
    }
}

fn project_value(instructions: &str, templates: &[Value]) -> Value {
    let revision =
        digest_str(&serde_json::to_string(&json!([instructions, templates])).unwrap_or_default());
    json!({ "instructions": instructions, "templates": templates, "revision": revision })
}

/// `{instructions, templates:[{id,kind,name,text}], revision}`.
pub fn project_preferences(folder: &Path) -> Value {
    match read_project(&default_agent_root(), folder) {
        Ok((i, t)) => project_value(&i, &t),
        Err(e) => {
            json!({ "instructions": "", "templates": [], "revision": "", "error": e.message })
        }
    }
}

pub fn save_project_preferences(folder: &Path, body: &Value) -> LResult<Value> {
    let root = default_agent_root();
    let (cur_i, cur_t) = read_project(&root, folder)?;
    if body["revision"].as_str() != project_value(&cur_i, &cur_t)["revision"].as_str() {
        return err(
            409,
            "agent_project",
            "Project preferences changed. Refresh before saving again.",
        );
    }
    let instructions = body["instructions"].as_str().unwrap_or("\0");
    if body["instructions"].as_str().is_none()
        || instructions.len() > 32000
        || instructions.contains('\0')
    {
        return err(
            409,
            "agent_project",
            "Instructions must be text of up to 32,000 bytes.",
        );
    }
    let Some(input) = body["templates"].as_array() else {
        return err(409, "agent_project", "Save up to 50 commands and skills.");
    };
    if input.len() > 50 {
        return err(409, "agent_project", "Save up to 50 commands and skills.");
    }
    let mut seen = HashSet::new();
    let mut bytes = instructions.len();
    let mut templates: Vec<Value> = vec![];
    for t in input {
        let kind = t["kind"].as_str().unwrap_or("");
        let name = t["name"].as_str().unwrap_or("");
        let text = t["text"].as_str().unwrap_or("");
        if !matches!(kind, "command" | "skill")
            || name.trim().is_empty()
            || name.chars().count() > 80
            || name.chars().any(|c| (c as u32) < 0x20)
            || text.trim().is_empty()
            || text.len() > 32000
            || text.contains('\0')
        {
            return err(
                409,
                "agent_project",
                "Each command or skill needs a name and text (up to 32,000 bytes).",
            );
        }
        if !seen.insert(format!("{kind}:{}", name.trim().to_lowercase())) {
            return err(
                409,
                "agent_project",
                "Command and skill names must be unique within their kind.",
            );
        }
        bytes += text.len();
        let id = match t["id"].as_str() {
            Some(id)
                if !id.is_empty()
                    && id.len() <= 80
                    && id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') =>
            {
                id.to_string()
            }
            _ => random_uuid(),
        };
        templates.push(json!({ "id": id, "kind": kind, "name": name.trim(), "text": text }));
    }
    if bytes > 128000 {
        return err(
            409,
            "agent_project",
            "Project text must total 128,000 bytes or less.",
        );
    }
    let file = project_file(&root, folder);
    fs::create_dir_all(file.parent().unwrap())
        .map_err(|e| LocalError::new(409, "agent_project", e.to_string()))?;
    write_file_atomic(
        &file,
        serde_json::to_string(&json!({
            "instructions": instructions, "templates": templates,
        }))
        .unwrap()
        .as_bytes(),
    )
    .map_err(|e| LocalError::new(409, "agent_project", e.to_string()))?;
    Ok(project_preferences(folder))
}

/// Importable sources from the trust inventory: instruction files and
/// command/skill markdown up to 32,000 bytes. `[{path,hash,bytes}]`.
pub fn project_sources(folder: &Path) -> Value {
    let report = inspect_trust(&default_agent_root(), folder);
    let mut out = vec![];
    if let Some(files) = report["files"].as_array() {
        for f in files {
            let path = f["path"].as_str().unwrap_or("");
            let lower = path.to_lowercase();
            let segs: Vec<&str> = lower.split('/').collect();
            let importable = is_instructions(path)
                || segs
                    .windows(2)
                    .any(|w| matches!(w[0], "command" | "commands"))
                    && lower.ends_with(".md")
                || segs.contains(&"skills") && lower.ends_with("/skill.md") && segs.len() >= 3;
            if f["bytes"].as_u64().unwrap_or(u64::MAX) <= 32000 && importable {
                out.push(json!({ "path": path, "hash": f["hash"], "bytes": f["bytes"] }));
            }
        }
    }
    Value::Array(out)
}

/// Reads one inventoried source, only if it still matches the reviewed
/// hash and no path component is a link. `{path, text}`.
pub fn read_project_source(folder: &Path, path: &str, hash: &str) -> LResult<Value> {
    let sources = project_sources(folder);
    let found = sources
        .as_array()
        .map(|a| {
            a.iter()
                .any(|f| f["path"].as_str() == Some(path) && f["hash"].as_str() == Some(hash))
        })
        .unwrap_or(false);
    if !found {
        return err(409, "agent_project_changed", "This source changed or is not in the reviewed project inventory. Refresh and review it again.");
    }
    let canon = canonical(folder).unwrap_or_else(|| resolve_lexical(folder));
    let full = resolve_lexical(&canon.join(path));
    // Recheck path components immediately before reading, as the original.
    let mut current = full.clone();
    loop {
        match fs::symlink_metadata(&current) {
            Ok(m) if m.file_type().is_symlink() => {
                return err(
                    409,
                    "agent_project_changed",
                    "Linked project sources are not imported.",
                );
            }
            Ok(_) => {}
            Err(_) => {
                return err(
                    409,
                    "agent_project_changed",
                    "Project source changed or is not valid text. Refresh and review it again.",
                );
            }
        }
        match current.parent() {
            Some(p) if p != current => current = p.to_path_buf(),
            _ => break,
        }
    }
    let text = fs::read_to_string(&full).map_err(|_| {
        LocalError::new(
            409,
            "agent_project_changed",
            "Project source changed or is not valid text. Refresh and review it again.",
        )
    })?;
    if text.len() > 32000 || digest_str(&text) != hash || text.contains('\0') {
        return err(
            409,
            "agent_project_changed",
            "Project source changed or is not valid text. Refresh and review it again.",
        );
    }
    Ok(json!({ "path": path, "text": text }))
}

// --- rules / permissions (agent-permissions.ts) -----------------------------

fn rules_file(root: &Path, folder: &Path) -> PathBuf {
    root.join("rules")
        .join(format!("{}.json", folder_digest(folder)))
}

fn read_rules(root: &Path, folder: &Path) -> LResult<Vec<Value>> {
    let bad = || {
        LocalError::new(409, "agent_rules", "Project approval rules could not be read. Repair or remove the rules file before running this session.")
    };
    match fs::read_to_string(rules_file(root, folder)) {
        Ok(text) => {
            let rules: Value = serde_json::from_str(&text).map_err(|_| bad())?;
            let Some(rules) = rules.as_array() else {
                return Err(bad());
            };
            let valid = rules.len() <= 200
                && rules.iter().all(|r| {
                    r["id"].is_string()
                        && r["action"].is_string()
                        && matches!(r["effect"].as_str(), Some("allow") | Some("deny"))
                        && r["resources"]
                            .as_array()
                            .map(|res| {
                                !res.is_empty()
                                    && res.iter().all(|x| {
                                        x.as_str()
                                            .map(|s| !s.is_empty() && s.chars().count() <= 10000)
                                            .unwrap_or(false)
                                    })
                            })
                            .unwrap_or(false)
                });
            if valid {
                Ok(rules.clone())
            } else {
                Err(bad())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(_) => Err(bad()),
    }
}

/// `[{id, action, resources, effect, created}]`. A corrupt rules file
/// reads as empty here; `permission_decision` refuses to run instead.
pub fn project_rules(folder: &Path) -> Value {
    Value::Array(read_rules(&default_agent_root(), folder).unwrap_or_default())
}

fn write_rules(root: &Path, folder: &Path, rules: &[Value]) -> LResult<()> {
    let file = rules_file(root, folder);
    fs::create_dir_all(file.parent().unwrap())
        .map_err(|e| LocalError::new(409, "agent_rules", e.to_string()))?;
    write_file_atomic(
        &file,
        serde_json::to_string(rules).unwrap_or_default().as_bytes(),
    )
    .map_err(|e| LocalError::new(409, "agent_rules", e.to_string()))
}

pub fn save_project_rule(
    folder: &Path,
    action: &str,
    resources: &[String],
    effect: &str,
) -> LResult<()> {
    save_project_rule_in(&default_agent_root(), folder, action, resources, effect)
}
fn save_project_rule_in(
    root: &Path,
    folder: &Path,
    action: &str,
    resources: &[String],
    effect: &str,
) -> LResult<()> {
    if !matches!(
        action,
        "shell" | "edit" | "read" | "webfetch" | "websearch" | "external_directory" | "subagent"
    ) || resources.is_empty()
        || resources.len() > 100
        || resources
            .iter()
            .any(|r| r.is_empty() || r.chars().count() > 10000)
        || !matches!(effect, "allow" | "deny")
    {
        return err(
            409,
            "agent_rules",
            "This request cannot be saved as a project rule.",
        );
    }
    let mut rules: Vec<Value> = read_rules(root, folder)?
        .into_iter()
        .filter(|r| {
            !(r["action"].as_str() == Some(action)
                && r["resources"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>())
                    == Some(resources.iter().map(|s| s.as_str()).collect::<Vec<_>>()))
        })
        .collect();
    if rules.len() >= 200 {
        return err(
            409,
            "agent_rules",
            "Remove a project rule before saving another (limit 200).",
        );
    }
    rules.push(json!({
        "id": random_hex::<12>(), "action": action, "resources": resources,
        "effect": effect, "created": now_ms(),
    }));
    write_rules(root, folder, &rules)
}

pub fn remove_project_rule(folder: &Path, rule: &str) -> LResult<()> {
    let root = default_agent_root();
    let rules: Vec<Value> = read_rules(&root, folder)?
        .into_iter()
        .filter(|r| r["id"].as_str() != Some(rule))
        .collect();
    write_rules(&root, folder, &rules)
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|s| s.to_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for ext in &exts {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(if cand.is_absolute() {
                    cand
                } else {
                    resolve_lexical(&cand)
                });
            }
        }
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(if cand.is_absolute() {
                cand
            } else {
                resolve_lexical(&cand)
            });
        }
    }
    None
}

/// The hardened read-only Git inspections allowed without asking in
/// Rules mode, as literal PowerShell commands (original wording; empty
/// when Git is not on PATH).
pub fn inspection_commands() -> Value {
    let Some(git) = which("git") else {
        return json!([]);
    };
    if !git.is_absolute() {
        return json!([]);
    }
    let exe = format!("& '{}'", git.to_string_lossy().replace('\'', "''"));
    let base = format!("{exe} --no-pager -c core.fsmonitor=false -c core.hooksPath=NUL -c core.pager=cat -c diff.external= -c interactive.diffFilter= -c log.showSignature=false");
    json!([
        format!("{base} ls-files --cached --"),
        format!("{base} diff --cached --no-ext-diff --no-textconv --ignore-submodules=all --"),
        format!("{base} log -n 10 --format=oneline --no-show-signature --no-decorate"),
    ])
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}
/// Case-insensitive whole-word occurrences of any of `words` in `hay`
/// (already lowercased), as byte ranges.
fn word_hits(hay: &str, words: &[&str]) -> Vec<(usize, usize)> {
    let bytes: Vec<char> = hay.chars().collect();
    let mut out = vec![];
    for w in words {
        let wc: Vec<char> = w.chars().collect();
        if wc.is_empty() || wc.len() > bytes.len() {
            continue;
        }
        for i in 0..=bytes.len() - wc.len() {
            if bytes[i..i + wc.len()] == wc[..]
                && (i == 0 || !is_word_char(bytes[i - 1]))
                && (i + wc.len() >= bytes.len() || !is_word_char(bytes[i + wc.len()]))
            {
                out.push((i, i + wc.len()));
            }
        }
    }
    out.sort();
    out
}

/// The Rules-mode shell hard denies from agent-permissions.ts.
fn dangerous_shell(command: &str) -> bool {
    let c = command.to_lowercase();
    // powershell/pwsh with an encoded-command flag on the same line
    for (_, end) in word_hits(&c, &["powershell", "powershell.exe", "pwsh", "pwsh.exe"]) {
        let rest: String = c
            .chars()
            .skip(end)
            .take_while(|&ch| ch != '\n' && ch != '\r')
            .collect();
        for tok in rest.split_whitespace() {
            let t = tok.trim_matches(|ch| matches!(ch, '"' | '\''));
            if matches!(t, "-enc" | "-encodedcommand" | "-e" | "-ec") {
                return true;
            }
        }
    }
    // destructive/system tools at a command position
    for (start, _) in word_hits(
        &c,
        &[
            "diskpart",
            "format",
            "format.com",
            "bcdedit",
            "reg",
            "reg.exe",
            "regedit",
            "cmdkey",
            "vaultcmd",
        ],
    ) {
        let before: Vec<char> = c.chars().take(start).collect();
        if before.is_empty() || matches!(before[before.len() - 1], ' ' | '\t' | ';' | '&' | '|') {
            return true;
        }
    }
    // download piped into a shell
    if !word_hits(&c, &["curl", "wget", "invoke-webrequest", "irm", "iwr"]).is_empty() {
        for (start, _) in word_hits(
            &c,
            &[
                "sh",
                "bash",
                "pwsh",
                "powershell",
                "iex",
                "invoke-expression",
            ],
        ) {
            let before: String = c.chars().take(start).collect();
            if before.trim_end().ends_with('|') {
                return true;
            }
        }
    }
    // recursive delete
    for (_, end) in word_hits(&c, &["remove-item", "rm", "rmdir", "rd"]) {
        let rest: String = c
            .chars()
            .skip(end)
            .take_while(|&ch| ch != '\n' && ch != '\r')
            .collect();
        for tok in rest.split_whitespace() {
            let t = tok.trim_matches(|ch| matches!(ch, '"' | '\''));
            if matches!(
                t.trim_end_matches([';', '&', '|']),
                "-r" | "-recurse" | "-rf" | "/s"
            ) {
                return true;
            }
        }
    }
    false
}

/// Permission decision for one engine request, exactly as the original
/// controller (agent-permissions.ts): Plan denies shell/edit/subagent/
/// shared-MCP, `execute` (Code Mode wrapper) and Full allow, empty
/// resources ask, Rules hard-denies dangerous shell forms, an exact
/// saved project rule decides, Rules allows the hardened inspections,
/// everything else asks. Engine-side mode allowances (reads, web,
/// accept-edits edits) are NOT repeated here: the engine pre-allows
/// those, and when it still asks (e.g. a `.env` read) the controller
/// must ask, not auto-allow.
pub fn permission_decision(
    root: &Path,
    folder: &Path,
    mode: &str,
    action: &str,
    resources: &[String],
) -> LResult<&'static str> {
    if !matches!(mode, "ask" | "accept-edits" | "plan" | "rules" | "full") {
        return err(
            400,
            "agent_mode",
            "Unknown mode. Use one of: ask, accept-edits, plan, rules, full.",
        );
    }
    if mode == "plan"
        && (matches!(action, "shell" | "edit" | "subagent")
            || action.starts_with("polygate_shared_"))
    {
        return Ok("deny");
    }
    // Code Mode is an isolated orchestration wrapper, not a shell. Each
    // invoked leaf checks its own permissions.
    if action == "execute" {
        return Ok("allow");
    }
    if mode == "full" {
        return Ok("allow");
    }
    if resources.is_empty() {
        return Ok("ask");
    }
    if mode == "rules" && action == "shell" && resources.iter().any(|c| dangerous_shell(c)) {
        return Ok("deny");
    }
    let rules = read_rules(root, folder)?;
    if let Some(exact) = rules.iter().rev().find(|r| {
        r["action"].as_str() == Some(action)
            && r["resources"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>())
                == Some(resources.iter().map(|s| s.as_str()).collect::<Vec<_>>())
    }) {
        return Ok(if exact["effect"].as_str() == Some("deny") {
            "deny"
        } else {
            "allow"
        });
    }
    if mode == "rules" && action == "shell" {
        let inspections = inspection_commands();
        if let Some(list) = inspections.as_array() {
            if resources
                .iter()
                .all(|r| list.iter().any(|i| i.as_str() == Some(r.as_str())))
            {
                return Ok("allow");
            }
        }
    }
    Ok("ask")
}

// --- paused sessions (agent-recovery.ts) ------------------------------------

pub fn paused_agents(root: &Path) -> Vec<Value> {
    let data: Value = fs::read_to_string(root.join("paused.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let mut items: Vec<Value> = data
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|s| s["id"].is_string() && s["paused"].is_string())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if items.len() > 100 {
        items = items.split_off(items.len() - 100);
    }
    items
}

pub fn set_agent_pause(root: &Path, id: &str, paused: Option<&str>) {
    let mut items: Vec<Value> = paused_agents(root)
        .into_iter()
        .filter(|s| s["id"].as_str() != Some(id))
        .collect();
    if let Some(message) = paused.filter(|m| !m.is_empty()) {
        items.push(json!({
            "id": id.chars().take(100).collect::<String>(),
            "paused": message.chars().take(2000).collect::<String>(),
        }));
    }
    if items.len() > 100 {
        items = items.split_off(items.len() - 100);
    }
    let _ = fs::create_dir_all(root);
    let _ = write_file_atomic(
        &root.join("paused.json"),
        serde_json::to_string(&items).unwrap_or_default().as_bytes(),
    );
}

// --- attachments (agent-attachments.ts) -------------------------------------

/// Validates `body.files` (inline base64 only, never a URL or path;
/// up to 8 files, 10 MiB total) and returns the engine file array
/// `[{name, uri: "data:<mime>;base64,…", source:{type:"inline"}}]`.
pub fn validate_attachments(body: &Value) -> LResult<Vec<Value>> {
    use base64::Engine;
    let Some(files) = body.get("files") else {
        return Ok(vec![]);
    };
    let Some(files) = files.as_array() else {
        return err(400, "agent_attachment", "Attach up to 8 files per message.");
    };
    if files.len() > 8 {
        return err(400, "agent_attachment", "Attach up to 8 files per message.");
    }
    let mut total = 0usize;
    let mut out = vec![];
    for f in files {
        let name = f["name"].as_str().unwrap_or("");
        if name.trim().is_empty()
            || name.chars().count() > 255
            || name.chars().any(|c| (c as u32) < 0x20)
        {
            return err(
                400,
                "agent_attachment",
                "Each attachment needs a valid file name.",
            );
        }
        let mime = f["mime"].as_str().unwrap_or("");
        let mime_ok = {
            let parts: Vec<&str> = mime.split('/').collect();
            parts.len() == 2
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-')
                        })
                })
        };
        if !mime_ok {
            return err(
                400,
                "agent_attachment",
                "Each attachment needs a valid file type.",
            );
        }
        let data = f["data"].as_str().unwrap_or("");
        let decoded = if !data.is_empty() && data.len() % 4 == 0 {
            base64::engine::general_purpose::STANDARD.decode(data).ok()
        } else {
            None
        };
        let Some(bytes) =
            decoded.filter(|b| base64::engine::general_purpose::STANDARD.encode(b) == data)
        else {
            return err(
                400,
                "agent_attachment",
                "An attachment contains invalid file data.",
            );
        };
        total += bytes.len();
        if total > 10 * 1024 * 1024 {
            return err(
                400,
                "agent_attachment",
                "Attachments must total 10 MiB or less per message.",
            );
        }
        out.push(json!({
            "name": name,
            "uri": format!("data:{};base64,{}", mime.to_lowercase(), data),
            "source": { "type": "inline" },
        }));
    }
    Ok(out)
}

// --- Git inspection (agent-git.ts) ------------------------------------------
// Explicit user consent is required by the caller: even read-only
// working-tree inspection can execute repository clean filters.

fn secret_env_key(k: &str) -> bool {
    let u = k.to_uppercase();
    u.starts_with("POLYGATE_")
        || u.starts_with("OPENCODE_")
        || u.contains("TOKEN")
        || u.contains("PASSWORD")
        || u.contains("SECRET")
        || u.contains("API_KEY")
}

struct GitRun {
    stdout: String,
    stderr: String,
    ok: bool,
    timed_out: bool,
    too_big: bool,
}

fn run_git(git: &Path, folder: &Path, args: &[&str]) -> GitRun {
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut cmd = std::process::Command::new(git);
    cmd.args([
        "--no-pager",
        "--literal-pathspecs",
        "-c",
        "core.fsmonitor=false",
        "-c",
        &format!("core.hooksPath={null}"),
        "-c",
        "core.pager=cat",
        "-c",
        "diff.external=",
        "-c",
        "interactive.diffFilter=",
        "-c",
        "log.showSignature=false",
    ])
    .args(args)
    .current_dir(folder)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    for (k, _) in std::env::vars_os() {
        let ks = k.to_string_lossy();
        if ks.to_uppercase().starts_with("GIT_") || secret_env_key(&ks) {
            cmd.env_remove(&k);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_PAGER", "cat");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return GitRun {
                stdout: String::new(),
                stderr: e.to_string(),
                ok: false,
                timed_out: false,
                too_big: false,
            }
        }
    };
    let cap = 2 * 1024 * 1024usize;
    let read_capped = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut too_big = false;
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() + n > cap {
                            too_big = true;
                            buf.extend_from_slice(&chunk[..cap.saturating_sub(buf.len()).min(n)]);
                        } else {
                            buf.extend_from_slice(&chunk[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
            (buf, too_big)
        })
    };
    let out_t = read_capped(Box::new(child.stdout.take().unwrap()));
    let err_t = read_capped(Box::new(child.stderr.take().unwrap()));
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let (ok, timed_out) = loop {
        match child.try_wait() {
            Ok(Some(status)) => break (status.success(), false),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (false, true);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break (false, false),
        }
    };
    let (out, out_big) = out_t.join().unwrap_or_default();
    let (errb, err_big) = err_t.join().unwrap_or_default();
    GitRun {
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&errb).into_owned(),
        ok,
        timed_out,
        too_big: out_big || err_big,
    }
}

fn git_call(git: &Path, folder: &Path, args: &[&str]) -> LResult<Option<String>> {
    let r = run_git(git, folder, args);
    if r.ok {
        return Ok(Some(r.stdout));
    }
    if r.stderr.contains("not a git repository") {
        return Ok(None);
    }
    if args.first() == Some(&"log") {
        let s = r.stderr.to_lowercase();
        if s.contains("does not have any commits")
            || s.contains("bad default revision")
            || s.contains("unknown revision")
        {
            return Ok(Some(String::new()));
        }
    }
    // Don't echo repository-configured command output into errors.
    err(
        409,
        "agent_git_inspection",
        if r.timed_out {
            "Git inspection timed out after 15 seconds."
        } else if r.too_big {
            "Git output exceeded 2 MiB. Inspect a smaller set of changes in your Git client."
        } else {
            "Git inspection failed. Check folder access and repository configuration in your Git client."
        },
    )
}

fn inspect_git_sync(folder: &Path, file: Option<&str>) -> LResult<Value> {
    let Some(git) = which("git") else {
        return err(
            409,
            "agent_git_inspection",
            "Git is not installed or is not on PATH. Recorded Agent changes are still available.",
        );
    };
    if let Some(file) = file {
        let rel = rel_lexical(
            &resolve_lexical(folder),
            &resolve_lexical(&folder.join(file)),
        );
        if file.is_empty()
            || file.contains('\0')
            || Path::new(file).is_absolute()
            || rel.starts_with("..")
            || rel.is_absolute()
        {
            return err(
                409,
                "agent_git_inspection",
                "Choose a file inside this working folder.",
            );
        }
    }
    if let Some(file) = file {
        let Some(worktree) = git_call(
            &git,
            folder,
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "--no-renames",
                "--",
                file,
            ],
        )?
        else {
            return Ok(json!({ "repository": false }));
        };
        let staged = git_call(
            &git,
            folder,
            &[
                "diff",
                "--cached",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "--no-renames",
                "--",
                file,
            ],
        )?
        .unwrap_or_default();
        let limit = 200000usize;
        let trunc = |s: &str| s.chars().take(limit).collect::<String>();
        return Ok(json!({
            "repository": true, "file": file,
            "worktree": trunc(&worktree), "staged": trunc(&staged),
            "truncated": worktree.chars().count() > limit || staged.chars().count() > limit,
        }));
    }
    let Some(status) = git_call(
        &git,
        folder,
        &[
            "status",
            "--porcelain=v1",
            "--branch",
            "-z",
            "--untracked-files=normal",
            "--ignore-submodules=all",
            "--",
            ".",
        ],
    )?
    else {
        return Ok(json!({ "repository": false }));
    };
    // Porcelain paths are repository-relative even in a nested folder.
    let prefix = git_call(&git, folder, &["rev-parse", "--show-prefix"])?
        .unwrap_or_default()
        .trim()
        .to_string();
    let records: Vec<&str> = status.split('\0').collect();
    let mut branch = String::new();
    let mut files: Vec<Value> = vec![];
    let mut i = 0;
    while i < records.len() {
        let line = records[i];
        i += 1;
        if line.is_empty() {
            continue;
        }
        if let Some(b) = line.strip_prefix("## ") {
            branch = b.to_string();
            continue;
        }
        if line.len() < 3 {
            continue;
        }
        let (index, worktree) = (&line[0..1], &line[1..2]);
        let mut entry = Map::new();
        entry.insert("file".into(), json!(line[3..]));
        entry.insert("index".into(), json!(index));
        entry.insert("worktree".into(), json!(worktree));
        if (index == "R" || index == "C" || worktree == "R" || worktree == "C") && i < records.len()
        {
            entry.insert("from".into(), json!(records[i]));
            i += 1;
        }
        files.push(Value::Object(entry));
    }
    let files: Vec<Value> = files
        .into_iter()
        .filter_map(|f| {
            let file = f["file"].as_str().unwrap_or("");
            let stripped = file.strip_prefix(&prefix)?;
            let mut entry = Map::new();
            entry.insert("file".into(), json!(stripped));
            if let Some(from) = f["from"].as_str().and_then(|s| s.strip_prefix(&prefix)) {
                entry.insert("from".into(), json!(from));
            }
            entry.insert("index".into(), f["index"].clone());
            entry.insert("worktree".into(), f["worktree"].clone());
            Some(Value::Object(entry))
        })
        .collect();
    let log = git_call(
        &git,
        folder,
        &[
            "log",
            "-n",
            "10",
            "--format=%h%x09%s",
            "--no-show-signature",
            "--no-decorate",
        ],
    )?
    .unwrap_or_default();
    let commits: Vec<Value> = log
        .trim()
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(|line| match line.find('\t') {
            Some(at) => json!({ "hash": &line[..at], "subject": &line[at + 1..] }),
            None => json!({ "hash": line, "subject": "" }),
        })
        .collect();
    Ok(json!({
        "repository": true, "branch": branch, "files": files,
        "commits": commits, "at": now_ms(),
    }))
}

/// `{repository:false}`, or status `{repository,branch,files,commits,at}`,
/// or one file's `{repository,file,worktree,staged,truncated}`.
/// Runs the blocking Git calls on a worker thread so it needs no
/// particular async runtime.
pub async fn inspect_git(folder: &Path, file: Option<&str>) -> LResult<Value> {
    let folder = folder.to_path_buf();
    let file = file.map(|s| s.to_string());
    let slot = Arc::new(Mutex::new(None::<LResult<Value>>));
    let waker_slot: Arc<Mutex<Option<std::task::Waker>>> = Arc::new(Mutex::new(None));
    {
        let (slot, waker_slot) = (slot.clone(), waker_slot.clone());
        std::thread::spawn(move || {
            let result = inspect_git_sync(&folder, file.as_deref());
            *slot.lock().unwrap() = Some(result);
            if let Some(w) = waker_slot.lock().unwrap().take() {
                w.wake();
            }
        });
    }
    std::future::poll_fn(move |cx| {
        {
            let mut guard = slot.lock().unwrap();
            if let Some(result) = guard.take() {
                return std::task::Poll::Ready(result);
            }
        }
        *waker_slot.lock().unwrap() = Some(cx.waker().clone());
        // Recheck after registering the waker to avoid a lost wakeup.
        let mut guard = slot.lock().unwrap();
        match guard.take() {
            Some(result) => std::task::Poll::Ready(result),
            None => std::task::Poll::Pending,
        }
    })
    .await
}

// --- terminal (agent-terminal.ts) -------------------------------------------

struct TermInner {
    folder: PathBuf,
    command: String,
    output: String,
    running: bool,
    started: i64,
    ended: Option<i64>,
    exit_code: Option<Option<i32>>,
    truncated: bool,
    pid: Option<u32>,
}
impl TermInner {
    fn state(&self) -> Value {
        let mut m = Map::new();
        m.insert("folder".into(), json!(self.folder.to_string_lossy()));
        m.insert("command".into(), json!(self.command));
        m.insert("output".into(), json!(self.output));
        m.insert("running".into(), json!(self.running));
        m.insert("started".into(), json!(self.started));
        if let Some(ended) = self.ended {
            m.insert("ended".into(), json!(ended));
        }
        if let Some(code) = self.exit_code {
            m.insert("exitCode".into(), json!(code));
        }
        m.insert("truncated".into(), json!(self.truncated));
        Value::Object(m)
    }
    fn append(&mut self, text: &str) {
        self.output.push_str(&redact_bearer(text));
        if self.output.chars().count() > 200000 {
            self.output = self
                .output
                .chars()
                .skip(self.output.chars().count() - 200000)
                .collect();
            self.truncated = true;
        }
    }
}

fn redact_bearer(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let lower = s.to_lowercase();
    let mut i = 0;
    while i < s.len() {
        if lower[i..].starts_with("bearer")
            && (i == 0 || !is_word_char(s[..i].chars().last().unwrap_or(' ')))
        {
            let after = &s[i + 6..];
            let ws = after.len() - after.trim_start().len();
            if ws > 0 {
                let token = &after[ws..];
                let token_len = token
                    .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                    .unwrap_or(token.len());
                if token_len > 0 {
                    out.push_str(&s[i..i + 6 + ws]);
                    out.push_str("[redacted]");
                    i += 6 + ws + token_len;
                    continue;
                }
            }
        }
        let ch_len = s[i..].chars().next().unwrap().len_utf8();
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Best-effort tree kill on Unix: process-group SIGKILL first (the
/// original), then every descendant found via /proc and the process
/// itself by pid — group signals alone are not delivered in some
/// sandboxed environments.
#[cfg(unix)]
fn kill_tree_unix(pid: u32) {
    let kill = |target: String| {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &target])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    };
    kill(format!("-{pid}"));
    // pid -> ppid from /proc
    let mut ppids: HashMap<u32, u32> = HashMap::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(child) = name.parse::<u32>() else {
                continue;
            };
            if let Ok(stat) = fs::read_to_string(e.path().join("stat")) {
                if let Some(rest) = stat.rsplit(") ").next() {
                    let fields: Vec<&str> = rest.split_whitespace().collect();
                    if fields.len() > 1 {
                        if let Ok(ppid) = fields[1].parse::<u32>() {
                            ppids.insert(child, ppid);
                        }
                    }
                }
            }
        }
    }
    let mut descendants: Vec<u32> = vec![];
    let mut frontier = vec![pid];
    while let Some(parent) = frontier.pop() {
        for (child, ppid) in &ppids {
            if *ppid == parent && !descendants.contains(child) {
                descendants.push(*child);
                frontier.push(*child);
            }
        }
    }
    for child in descendants.iter().rev() {
        kill(child.to_string());
    }
    kill(pid.to_string());
}
#[cfg(not(unix))]
fn kill_tree_unix(_pid: u32) {}

/// Session terminals: one running command per folder, four at once,
/// output capped at the last 200,000 characters. Windows runs through
/// PowerShell 7 when installed, else Windows PowerShell (the original
/// `chooseShell`); elsewhere `sh -c`. Commands run with the user's
/// account access, outside the Agent permission mode.
pub struct TerminalManager {
    terminals: Mutex<HashMap<String, Arc<Mutex<TermInner>>>>,
}

impl TerminalManager {
    pub fn new() -> Arc<Self> {
        Arc::new(TerminalManager {
            terminals: Mutex::new(HashMap::new()),
        })
    }

    pub fn state(&self, id: &str) -> Option<Value> {
        self.terminals
            .lock()
            .unwrap()
            .get(id)
            .map(|t| t.lock().unwrap().state())
    }

    pub fn in_folder(&self, folder: &Path) -> bool {
        self.terminals.lock().unwrap().values().any(|t| {
            let t = t.lock().unwrap();
            t.running && folders_overlap(&t.folder, folder)
        })
    }

    pub fn start(&self, id: &str, folder: &Path, command: &str) -> LResult<Value> {
        if self.in_folder(folder) {
            return err(409, "agent_terminal", "This folder already has a running terminal command. Stop it or wait for it to finish.");
        }
        if command.trim().is_empty() || command.chars().count() > 20000 || command.contains('\0') {
            return err(
                409,
                "agent_terminal",
                "Enter a command of up to 20,000 characters.",
            );
        }
        {
            let mut map = self.terminals.lock().unwrap();
            if map.values().filter(|t| t.lock().unwrap().running).count() >= 4 {
                return err(
                    409,
                    "agent_terminal",
                    "Four terminal commands are already running. Stop one first.",
                );
            }
            if map.len() >= 100 {
                if let Some(key) = map
                    .iter()
                    .find(|(_, t)| !t.lock().unwrap().running)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&key);
                }
            }
        }
        let inner = Arc::new(Mutex::new(TermInner {
            folder: folder.to_path_buf(),
            command: command.to_string(),
            output: String::new(),
            running: true,
            started: now_ms(),
            ended: None,
            exit_code: None,
            truncated: false,
            pid: None,
        }));
        self.terminals
            .lock()
            .unwrap()
            .insert(id.to_string(), inner.clone());

        let mut cmd = if cfg!(windows) {
            let shell = which("pwsh").unwrap_or_else(|| {
                let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
                PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
            });
            let mut c = std::process::Command::new(shell);
            c.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ]);
            c
        } else {
            let shell = which("sh").unwrap_or_else(|| PathBuf::from("/bin/sh"));
            let mut c = std::process::Command::new(shell);
            c.args(["-c", command]);
            c
        };
        cmd.current_dir(folder)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        for (k, _) in std::env::vars_os() {
            if secret_env_key(&k.to_string_lossy()) {
                cmd.env_remove(&k);
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let mut t = inner.lock().unwrap();
                t.running = false;
                t.ended = Some(now_ms());
                return err(409, "agent_terminal", e.to_string());
            }
        };
        inner.lock().unwrap().pid = Some(child.id());
        for pipe in [
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let inner = inner.clone();
            std::thread::spawn(move || {
                let mut pipe = pipe;
                let mut buf = [0u8; 8192];
                let mut pending: Vec<u8> = vec![];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            pending.extend_from_slice(&buf[..n]);
                            // Emit the longest valid UTF-8 prefix; keep a
                            // split multi-byte tail for the next chunk.
                            let valid = match std::str::from_utf8(&pending) {
                                Ok(_) => pending.len(),
                                Err(e) => e.valid_up_to(),
                            };
                            if valid > 0 {
                                let text = String::from_utf8_lossy(&pending[..valid]).into_owned();
                                pending.drain(..valid);
                                inner.lock().unwrap().append(&text);
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !pending.is_empty() {
                    let text = String::from_utf8_lossy(&pending).into_owned();
                    inner.lock().unwrap().append(&text);
                }
            });
        }
        {
            let inner = inner.clone();
            std::thread::spawn(move || {
                let code = child.wait().ok().and_then(|s| s.code());
                let mut t = inner.lock().unwrap();
                t.running = false;
                t.exit_code = Some(code);
                t.ended = Some(now_ms());
                t.pid = None;
            });
        }
        let state = inner.lock().unwrap().state();
        Ok(state)
    }

    /// Kills the command tree best-effort (taskkill /T on Windows,
    /// process-group SIGKILL elsewhere) and returns the state as of the
    /// stop request, like the original.
    pub fn stop(&self, id: &str) -> Option<Value> {
        let inner = self.terminals.lock().unwrap().get(id).cloned()?;
        let pid = {
            let t = inner.lock().unwrap();
            if t.running {
                t.pid
            } else {
                None
            }
        };
        if let Some(pid) = pid {
            if cfg!(windows) {
                let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
                let mut cmd =
                    std::process::Command::new(PathBuf::from(root).join(r"System32\taskkill.exe"));
                cmd.args(["/pid", &pid.to_string(), "/T", "/F"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                crate::hide_console_std(&mut cmd);
                let _ = cmd.status();
            } else {
                kill_tree_unix(pid);
            }
        }
        let state = inner.lock().unwrap().state();
        Some(state)
    }

    /// No-op while the command is running (the original throws; this
    /// signature cannot). Check `state()` first.
    pub fn clear(&self, id: &str) {
        let mut map = self.terminals.lock().unwrap();
        if map
            .get(id)
            .map(|t| !t.lock().unwrap().running)
            .unwrap_or(false)
        {
            map.remove(id);
        }
    }

    pub fn stop_all(&self) {
        let ids: Vec<String> = self.terminals.lock().unwrap().keys().cloned().collect();
        for id in ids {
            self.stop(&id);
        }
    }
}
