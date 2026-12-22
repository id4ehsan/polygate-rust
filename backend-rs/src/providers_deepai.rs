//! DeepAI Code provider surface: account pool state shapes, catalog,
//! pooled inference (chat + responses lanes), check-in/theos probe,
//! usage summary, and the /v1/deepai/* + transcription extensions.
//!
//! Ported from original/backend/{deepai,deepai-pool,deepai-auth,
//! deepai-shape,deepai-machine,deepai-proof}.ts. Proof modes are all
//! real: "random" mints a random tag, "helper" drives the configured
//! local helper subprocess (`--attest`, JSON line in / hex line out,
//! see the proof section below; a missing/invalid/failing helper
//! yields no proof header, exactly as the original — never a faked
//! tag and never a 501). OAuth login + desktop credential import +
//! Fix Routing live in `admin_deepai.rs`. Explicit gaps (never
//! faked): desktop-shape compaction of oversized bodies (bodyCapMode
//! "reject" is honoured; "warn" sends uncompacted), sticky affinity
//! and in-flight slot accounting across the buffered gateway, lane
//! auto-detection retry (426 surfaces; /admin/deepai/detect-lane
//! probes), and account-state persistence from inference (shared
//! in-memory; admin persists).

use crate::gateway::now_ms;
use crate::providers::{ChatRequest, ChatResponse, SharedSettings, UpstreamError};
use crate::settings::{new_uuid, random_hex, DEEPAI_BASE};
use bytes::Bytes;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub const APP_VERSION: &str = "0.3.60"; // issue #15 deviation (Bob 2026-12-19)
pub const DEFAULT_LANE: &str = "10"; // issue #15
const PATH_PREFIX: &str = "/deepai_code";
const ERROR_STALE_MS: i64 = 600_000;
const ZERO_QUOTA_STALE_MS: i64 = 900_000;
const CHECKIN_MIN_GAP_MS: i64 = 30_000;
const THEOS_FALLBACK_QUOTA_LOCK_MS: i64 = 6 * 3_600_000;
static RR_CURSOR: AtomicUsize = AtomicUsize::new(0);
static PROCESS_INSTANCE: Mutex<Option<String>> = Mutex::new(None);
/// Catalog metadata by upstream id (api lane, premier/theos cost).
static CATALOG_META: Mutex<Option<HashMap<String, Value>>> = Mutex::new(None);

pub fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn i(v: &Value, field: &str) -> i64 {
    v.get(field).and_then(Value::as_i64).unwrap_or(0)
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(x)) => !x.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(_) => true,
    }
}
fn process_instance() -> String {
    let mut guard = PROCESS_INSTANCE.lock().unwrap();
    guard.get_or_insert_with(|| random_hex(16)).clone()
}

pub fn deepai_state(settings: &Value) -> Value {
    let mut d = json!({
        "origin": "", "lane": "", "detectedLane": "",
        "checkInBudgetMs": 10000, "maxRetries": 2, "maxInFlightPerAccount": 0,
        "contextBodyBytes": 196608, "bodyCapMode": "warn",
        "presetDesktopShape": false, "proofMode": "off", "proofHelper": "",
        "requestTimeoutMs": 120000, "accounts": [],
    });
    if let Some(saved) = settings.get("deepai").and_then(Value::as_object) {
        for (k, v) in saved {
            d[k] = v.clone();
        }
    }
    if d.get("accounts").and_then(Value::as_array).is_none() {
        d["accounts"] = json!([]);
    }
    d
}
pub fn accounts(settings: &Value) -> Vec<Value> {
    deepai_state(settings)
        .get("accounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
pub fn provider_of(settings: &Value) -> Option<Value> {
    settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|p| s(p, "id") == "deepai" || s(p, "kind") == "deepai")
                .cloned()
        })
}
pub fn origin(settings: &Value, provider: Option<&Value>) -> String {
    let configured = {
        let from_state = s(&deepai_state(settings), "origin");
        let from_state = from_state.trim();
        if !from_state.is_empty() {
            from_state.to_string()
        } else {
            let from_provider = provider.map(|p| s(p, "baseUrl")).unwrap_or_default();
            let from_provider = from_provider.trim();
            if from_provider.is_empty() {
                DEEPAI_BASE.to_string()
            } else {
                from_provider.to_string()
            }
        }
    };
    let configured = configured.trim_end_matches('/').to_string();
    if configured.starts_with("http://") || configured.starts_with("https://") {
        configured
    } else {
        DEEPAI_BASE.to_string()
    }
}
pub fn lane(settings: &Value) -> String {
    let d = deepai_state(settings);
    let explicit = s(&d, "lane");
    if !explicit.trim().is_empty() {
        return explicit.trim().to_string();
    }
    let detected = s(&d, "detectedLane");
    if !detected.trim().is_empty() {
        return detected.trim().to_string();
    }
    DEFAULT_LANE.to_string()
}
pub fn model_url(settings: &Value, provider: Option<&Value>, sub: &str) -> String {
    format!("{}{}{}", origin(settings, provider), PATH_PREFIX, sub)
}
pub fn root_url(settings: &Value, provider: Option<&Value>, sub: &str) -> String {
    format!("{}{}", origin(settings, provider), sub)
}

/// Issue #15 strict guard for Linux `/etc/machine-id` contents.
fn valid_linux_machine_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) && id.chars().any(|c| c != '0')
}

fn machine_fingerprint(account: &Value) -> String {
    let raw = {
        let from_account = s(account, "machineId");
        let from_account = from_account.trim();
        if !from_account.is_empty() {
            from_account.to_string()
        } else if let Ok(env) = std::env::var("DEEPAI_MACHINE_ID") {
            env.trim().to_string()
        } else {
            // Issue #15: strict Linux machine-id guard — only a
            // 32-hex, non-zero id is a real machine id; anything
            // else (placeholder/garbage) yields no fingerprint
            // rather than a shared bogus one.
            ["/etc/machine-id", "/var/lib/dbus/machine-id"]
                .iter()
                .find_map(|path| {
                    std::fs::read_to_string(path)
                        .ok()
                        .map(|x| x.trim().to_ascii_lowercase())
                        .filter(|x| valid_linux_machine_id(x))
                })
                .unwrap_or_default()
        }
    };
    let clean = raw.trim().to_ascii_lowercase();
    if clean.is_empty()
        || matches!(
            clean.as_str(),
            "00000000-0000-0000-0000-000000000000"
                | "ffffffff-ffff-ffff-ffff-ffffffffffff"
                | "03000200-0400-0500-0006-000700080009"
                | "00000000000000000000000000000000"
        )
    {
        return String::new();
    }
    crate::vault::to_hex(&Sha256::digest(clean.as_bytes()))
}
pub fn mask_key_hint(key: &str) -> String {
    let trimmed = key.trim();
    if trimmed.chars().count() < 12 {
        return "••••".into();
    }
    let first: String = trimmed.chars().take(4).collect();
    let last: String = trimmed
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{first}…{last}")
}
/// buildDeepaiHeaders() (check-in beacon uses process uptime approx).
pub fn headers(
    settings: &Value,
    account: &Value,
    lane_override: Option<&str>,
    affinity: &str,
    proof: &str,
    include_check_in: bool,
) -> Vec<(String, String)> {
    let mut h: Vec<(String, String)> = vec![
        ("content-type".into(), "application/json".into()),
        (
            "x-deepai-code-theos".into(),
            lane_override
                .map(str::to_string)
                .unwrap_or_else(|| lane(settings)),
        ),
        ("x-deepai-code-instance".into(), process_instance()),
        ("user-agent".into(), "node".into()),
        ("accept".into(), "*/*".into()),
        ("accept-language".into(), "*".into()),
        ("sec-fetch-mode".into(), "cors".into()),
    ];
    let fp = machine_fingerprint(account);
    if !fp.is_empty() {
        h.push(("x-deepai-code-machine".into(), fp));
    }
    if truthy(account.get("apiKey")) {
        h.push(("api-key".into(), s(account, "apiKey")));
    }
    if !affinity.is_empty() {
        h.push(("x-session-affinity".into(), affinity.to_string()));
    }
    if !proof.is_empty() {
        h.push(("x-deepai-code-proof".into(), proof.to_string()));
    }
    if include_check_in {
        let nonce = s(account, "checkInNonce");
        if nonce.len() == 32 && nonce.chars().all(|c| c.is_ascii_hexdigit()) {
            h.push(("x-deepai-code-check-in".into(), nonce));
        }
        h.push((
            "x-deepai-code-beacon".into(),
            format!("v={APP_VERSION};up=0;pi=0"),
        ));
    }
    h
}
// --- proof (deepai-proof.ts) ---------------------------------------------------
//
// proofMode "off": no proof header. "random": a fresh 16-byte hex
// tag. "helper": a long-lived local subprocess per configured helper
// path, spawned as `<helper> --attest`, speaking one JSON line per
// request on stdin and answering one hex line (24-64 hex chars) on
// stdout; requests are serialised per worker, a dead reused worker
// is retried once on a fresh process, and any failure (no helper
// configured, invalid path, spawn error, timeout, malformed answer)
// yields "" — the request proceeds without a proof header, exactly
// as the original. Configuring/enabling the helper is gated to
// desktop/local-manager in admin settings; the payloads carry only
// hashes (apiKey/body SHA-256), never secrets.

pub const PROOF_TIMEOUT_MS: u64 = 5_000;

pub fn is_valid_proof_helper_path(helper_path: &str) -> bool {
    let trimmed = helper_path.trim();
    !trimmed.is_empty() && !trimmed.contains('\0') && std::path::Path::new(trimmed).is_absolute()
}
pub fn normalize_proof_value(raw: &str) -> String {
    let value = raw.trim().to_ascii_lowercase();
    if (24..=64).contains(&value.len()) && value.chars().all(|c| c.is_ascii_hexdigit()) {
        value
    } else {
        String::new()
    }
}
fn sha256_hex(bytes: &[u8]) -> String {
    crate::vault::to_hex(&Sha256::digest(bytes))
}

struct ProofWorkerInner {
    child: Option<tokio::process::Child>,
    stdin: Option<tokio::process::ChildStdin>,
    stdout: Option<tokio::io::BufReader<tokio::process::ChildStdout>>,
}
struct ProofWorker {
    target: String,
    closed: std::sync::atomic::AtomicBool,
    close_notify: tokio::sync::Notify,
    inner: tokio::sync::Mutex<ProofWorkerInner>,
}
impl ProofWorker {
    fn new(target: String) -> Self {
        ProofWorker {
            target,
            closed: std::sync::atomic::AtomicBool::new(false),
            close_notify: tokio::sync::Notify::new(),
            inner: tokio::sync::Mutex::new(ProofWorkerInner {
                child: None,
                stdin: None,
                stdout: None,
            }),
        }
    }
    fn close(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.close_notify.notify_waiters();
    }
    fn kill(inner: &mut ProofWorkerInner) {
        inner.stdin = None;
        inner.stdout = None;
        if let Some(mut child) = inner.child.take() {
            let _ = child.start_kill();
        }
    }
    /// One exchange; returns (value, retry) where retry means the
    /// reused worker died and a fresh one may answer.
    async fn exchange_once(
        &self,
        inner: &mut ProofWorkerInner,
        line: &str,
        timeout: std::time::Duration,
    ) -> (String, bool) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let reused = match inner.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        };
        if !reused {
            Self::kill(inner);
            let mut cmd = tokio::process::Command::new(&self.target);
            cmd.arg("--attest")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true);
            crate::hide_console_tokio(&mut cmd);
            let spawned = cmd.spawn();
            match spawned {
                Ok(mut child) => {
                    inner.stdin = child.stdin.take();
                    inner.stdout = child.stdout.take().map(tokio::io::BufReader::new);
                    inner.child = Some(child);
                }
                Err(_) => return (String::new(), false),
            }
        }
        let (Some(stdin), Some(stdout)) = (inner.stdin.as_mut(), inner.stdout.as_mut()) else {
            Self::kill(inner);
            return (String::new(), reused);
        };
        if stdin.write_all(line.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
            Self::kill(inner);
            return (String::new(), reused);
        }
        let mut answer = String::new();
        let read = stdout.read_line(&mut answer);
        tokio::select! {
            result = tokio::time::timeout(timeout, read) => match result {
                Err(_elapsed) => {
                    Self::kill(inner);
                    (String::new(), reused)
                }
                Ok(Err(_)) => {
                    Self::kill(inner);
                    (String::new(), reused)
                }
                // EOF: a leftover unterminated line still counts
                // (the original resolves with the buffered remainder).
                Ok(Ok(0)) => {
                    Self::kill(inner);
                    if answer.trim().is_empty() {
                        (String::new(), reused)
                    } else {
                        (normalize_proof_value(&answer), false)
                    }
                }
                Ok(Ok(_)) => (normalize_proof_value(&answer), false),
            },
            _ = self.close_notify.notified() => {
                Self::kill(inner);
                (String::new(), false)
            }
        }
    }
    async fn ask(&self, payload: &Value, timeout: std::time::Duration) -> String {
        // The inner lock is the serial queue (original: promise chain).
        let mut inner = self.inner.lock().await;
        if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
            Self::kill(&mut inner);
            return String::new();
        }
        let line = format!("{payload}\n");
        for _ in 0..2 {
            let (value, retry) = self.exchange_once(&mut inner, &line, timeout).await;
            if !retry {
                return value;
            }
            if self.closed.load(std::sync::atomic::Ordering::SeqCst) {
                return String::new();
            }
        }
        String::new()
    }
}

static PROOF_WORKERS: Mutex<Option<HashMap<String, std::sync::Arc<ProofWorker>>>> =
    Mutex::new(None);
fn proof_worker(helper_path: &str) -> Option<std::sync::Arc<ProofWorker>> {
    if !is_valid_proof_helper_path(helper_path) {
        return None;
    }
    let target = helper_path.trim().to_string();
    let mut guard = PROOF_WORKERS.lock().unwrap();
    let workers = guard.get_or_insert_with(HashMap::new);
    Some(
        workers
            .entry(target.clone())
            .or_insert_with(|| std::sync::Arc::new(ProofWorker::new(target)))
            .clone(),
    )
}
/// closeDeepaiProofHelpers(): settings proof changes close every
/// worker; the next ask respawns from the new configuration.
pub fn close_proof_helpers() {
    let workers = PROOF_WORKERS.lock().unwrap().take();
    if let Some(workers) = workers {
        for worker in workers.values() {
            worker.close();
        }
    }
}
/// Ask the configured helper directly (test seam + signProof core).
pub async fn proof_helper_ask(
    helper_path: &str,
    payload: &Value,
    timeout: std::time::Duration,
) -> String {
    match proof_worker(helper_path) {
        Some(worker) => worker.ask(payload, timeout).await,
        None => String::new(),
    }
}
async fn sign_proof(cfg: &Value, payload: Value) -> String {
    match s(cfg, "proofMode").as_str() {
        "random" => random_hex(16),
        "helper" => {
            let helper = s(cfg, "proofHelper");
            if helper.trim().is_empty() {
                return String::new();
            }
            proof_helper_ask(
                &helper,
                &payload,
                std::time::Duration::from_millis(PROOF_TIMEOUT_MS),
            )
            .await
        }
        _ => String::new(),
    }
}
/// proofCheckIn(): theos check-in proof for one account.
pub async fn proof_check_in(cfg: &Value, account: &Value, nonce: &str) -> String {
    if !matches!(s(cfg, "proofMode").as_str(), "random" | "helper") {
        return String::new();
    }
    sign_proof(
        cfg,
        json!({
            "n": nonce,
            "a": sha256_hex(s(account, "apiKey").as_bytes()),
            "m": machine_fingerprint(account),
            "i": process_instance(),
            "v": APP_VERSION,
        }),
    )
    .await
}
/// proofCallTag(): per-call proof over the check-in nonce + body
/// hash. An invalid nonce yields no tag in every mode (original).
pub async fn proof_call_tag(cfg: &Value, nonce: &str, body: &[u8]) -> String {
    if !matches!(s(cfg, "proofMode").as_str(), "random" | "helper") {
        return String::new();
    }
    if nonce.len() != 32
        || !nonce
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return String::new();
    }
    sign_proof(cfg, json!({ "n": nonce, "b": sha256_hex(body) })).await
}

// --- pool predicates / selection ---------------------------------------------

pub fn parse_refresh_at(raw: &str) -> i64 {
    let raw = raw.trim();
    if raw.is_empty() {
        return 0;
    }
    // ISO-8601 subset the original emits (Date.parse in JS).
    parse_iso_ms(raw).unwrap_or(0)
}
pub fn parse_iso_ms(raw: &str) -> Option<i64> {
    // YYYY-MM-DD[T ]HH:MM:SS(.fff)?(Z|±HH:MM)?
    let bytes = raw.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let num = |from: usize, len: usize| raw.get(from..from + len)?.parse::<i64>().ok();
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let mut ms = 0i64;
    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        let start = idx + 1;
        let mut end = start;
        while bytes.get(end).map(|b| b.is_ascii_digit()).unwrap_or(false) {
            end += 1;
        }
        let frac = &raw[start..end];
        ms = format!("{:0<3}", &frac[..frac.len().min(3)])
            .parse()
            .unwrap_or(0);
        idx = end;
    }
    let mut offset_ms = 0i64;
    match bytes.get(idx) {
        None | Some(b'Z') | Some(b'z') => {}
        Some(sign @ (b'+' | b'-')) => {
            let rest = &raw[idx + 1..];
            let (oh, om) = if let Some((h, m)) = rest.split_once(':') {
                (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
            } else if rest.len() == 4 {
                (rest[..2].parse().ok()?, rest[2..].parse().ok()?)
            } else {
                return None;
            };
            offset_ms = (oh * 3600 + om * 60) * 1000;
            if *sign == b'-' {
                offset_ms = -offset_ms;
            }
        }
        _ => return None,
    }
    // Days from civil (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + hour * 3600 + minute * 60 + second) * 1000 + ms) - offset_ms)
}
fn account_ready(a: &Value, now: i64) -> bool {
    if a.get("enabled").and_then(Value::as_bool) != Some(true) || s(a, "status") == "blocked" {
        return false;
    }
    if i(a, "quotaUntil") > now {
        return false;
    }
    if s(a, "status") != "error" {
        return true;
    }
    i(a, "lastErrAt") == 0 || now - i(a, "lastErrAt") >= ERROR_STALE_MS
}
fn account_degraded(a: &Value, now: i64) -> bool {
    a.get("enabled").and_then(Value::as_bool) == Some(true)
        && s(a, "status") == "error"
        && i(a, "lastErrAt") != 0
        && now - i(a, "lastErrAt") < ERROR_STALE_MS
}
fn balance_value(a: &Value) -> Option<f64> {
    if let Some(balance) = a.pointer("/theos/balance") {
        let text = match balance {
            Value::String(x) => x.trim().to_string(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        };
        if !text.is_empty() {
            if let Ok(parsed) = text.parse::<f64>() {
                if parsed.is_finite() {
                    return Some(parsed);
                }
            }
        }
    }
    a.pointer("/theos/remaining")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite())
}
fn has_quota(a: &Value, now: i64) -> bool {
    let Some(theos) = a.get("theos") else {
        return true;
    };
    if theos.get("enabled").and_then(Value::as_bool) == Some(false) {
        return true;
    }
    let Some(val) = balance_value(a) else {
        return true;
    };
    if val > 0.0 {
        return true;
    }
    if val < 0.0 {
        let refresh = parse_refresh_at(&s(theos, "refreshAt"));
        return refresh == 0 || now >= refresh;
    }
    if i(theos, "checkedAt") <= 0 {
        return true;
    }
    now - i(theos, "checkedAt") > ZERO_QUOTA_STALE_MS
}
pub fn eligible(a: &Value, group: &str, now: i64) -> bool {
    if a.get("enabled").and_then(Value::as_bool) != Some(true) || s(a, "status") == "blocked" {
        return false;
    }
    if i(a, "quotaUntil") > now {
        return false;
    }
    let group = group.trim().to_ascii_lowercase();
    if !group.is_empty() {
        let own = {
            let g = s(a, "group");
            if g.trim().is_empty() {
                "default".to_string()
            } else {
                g.trim().to_ascii_lowercase()
            }
        };
        if own != group {
            return false;
        }
    }
    true
}
/// pickDeepaiAccount() without sticky/in-flight state.
pub fn pick_account(
    settings: &Value,
    exclude: &HashSet<String>,
    group: &str,
    require_quota: bool,
    now: i64,
) -> Option<Value> {
    let accts = accounts(settings);
    let pool: Vec<Value> = accts
        .iter()
        .filter(|a| {
            eligible(a, group, now)
                && (!require_quota || has_quota(a, now))
                && !exclude.contains(&s(a, "id"))
        })
        .cloned()
        .collect();
    if pool.is_empty() {
        return None;
    }
    let scan = |need_quota: bool| -> Option<Value> {
        let candidates: Vec<&Value> = pool
            .iter()
            .filter(|a| !need_quota || has_quota(a, now))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let start = RR_CURSOR.load(Ordering::Relaxed) % accts.len().max(1);
        let mut best: Option<&Value> = None;
        for offset in 0..accts.len() {
            let candidate = &accts[(start + offset) % accts.len()];
            if !candidates.iter().any(|c| s(c, "id") == s(candidate, "id")) {
                continue;
            }
            if best
                .map(|b| i(candidate, "failures") < i(b, "failures"))
                .unwrap_or(true)
            {
                best = Some(candidate);
            }
            if i(candidate, "failures") == 0 {
                RR_CURSOR.store((start + offset + 1) % accts.len(), Ordering::Relaxed);
                return Some(candidate.clone());
            }
        }
        best.cloned()
    };
    scan(true).or_else(|| if require_quota { None } else { scan(false) })
}
pub fn no_account_error(
    settings: &Value,
    group: &str,
    require_quota: bool,
    now: i64,
) -> (u16, String, String) {
    let accts = accounts(settings);
    if accts.is_empty() {
        return (
            503,
            "models_unavailable".into(),
            "No DeepAI account configured. Sign in, import desktop credentials, or add an API key in DeepAI.".into(),
        );
    }
    let in_group: Vec<&Value> = accts
        .iter()
        .filter(|a| {
            group.is_empty() || {
                let g = s(a, "group");
                let g = if g.trim().is_empty() {
                    "default".into()
                } else {
                    g
                };
                g.eq_ignore_ascii_case(group)
            }
        })
        .collect();
    if in_group.is_empty() {
        return (
            503,
            "models_unavailable".into(),
            format!("No DeepAI account exists in group \"{group}\"."),
        );
    }
    let enabled = |a: &Value| a.get("enabled").and_then(Value::as_bool) == Some(true);
    if in_group.iter().all(|a| !enabled(a)) {
        return (
            503,
            "models_unavailable".into(),
            "All DeepAI accounts are disabled.".into(),
        );
    }
    if in_group
        .iter()
        .all(|a| !enabled(a) || s(a, "status") == "blocked")
    {
        return (
            403,
            "account_blocked".into(),
            "All eligible DeepAI accounts are blocked by upstream policy (social_login_required / email_unverified).".into(),
        );
    }
    if in_group
        .iter()
        .all(|a| !enabled(a) || s(a, "status") == "blocked" || i(a, "quotaUntil") > now)
    {
        return (
            429,
            "insufficient_quota".into(),
            "All DeepAI accounts have exhausted their daily Theos quota.".into(),
        );
    }
    if require_quota {
        return (
            429,
            "insufficient_quota".into(),
            "No DeepAI account has positive Theos balance remaining for this paid model.".into(),
        );
    }
    (
        503,
        "models_unavailable".into(),
        "No eligible DeepAI account is available right now.".into(),
    )
}

// --- public shapes -------------------------------------------------------------

pub fn public_account(a: &Value, now: i64) -> Value {
    let fp = machine_fingerprint(a);
    json!({
        "id": a.get("id"), "name": a.get("name").cloned().unwrap_or(json!("")),
        "keyHint": mask_key_hint(&s(a, "apiKey")),
        "isPro": a.get("isPro").and_then(Value::as_bool).unwrap_or(false),
        "enabled": a.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        "group": if truthy(a.get("group")) { a["group"].clone() } else { json!("default") },
        "addedAt": a.get("addedAt").cloned().unwrap_or(json!(0)),
        "lastUsed": i(a, "lastUsed"),
        "status": if truthy(a.get("status")) { a["status"].clone() } else { json!("unknown") },
        "ready": account_ready(a, now),
        "degraded": account_degraded(a, now),
        "inFlight": 0,
        "lastError": s(a, "lastError"),
        "lastErrAt": i(a, "lastErrAt"),
        "failures": i(a, "failures"),
        "quotaUntil": i(a, "quotaUntil"),
        "machineId": s(a, "machineId"),
        "machineFp": fp.chars().take(12).collect::<String>(),
        "theos": a.get("theos").cloned().unwrap_or(Value::Null),
        "checkInAt": i(a, "checkInAt"),
        "ackedAt": i(a, "ackedAt"),
        "checkInLockedUntil": i(a, "checkInLockedUntil"),
        "source": if truthy(a.get("source")) { a["source"].clone() } else { json!("manual") },
    })
}
pub fn public_settings(settings: &Value) -> Value {
    let d = deepai_state(settings);
    let provider = provider_of(settings);
    json!({
        "origin": origin(settings, provider.as_ref()),
        "lane": s(&d, "lane"),
        "detectedLane": s(&d, "detectedLane"),
        "effectiveLane": lane(settings),
        "checkInBudgetMs": d.get("checkInBudgetMs").cloned().unwrap_or(json!(10000)),
        "maxRetries": d.get("maxRetries").cloned().unwrap_or(json!(2)),
        "maxInFlightPerAccount": d.get("maxInFlightPerAccount").cloned().unwrap_or(json!(0)),
        "contextBodyBytes": d.get("contextBodyBytes").cloned().unwrap_or(json!(196608)),
        "bodyCapMode": if truthy(d.get("bodyCapMode")) { d["bodyCapMode"].clone() } else { json!("warn") },
        "presetDesktopShape": d.get("presetDesktopShape").and_then(Value::as_bool).unwrap_or(false),
        "proofMode": if truthy(d.get("proofMode")) { d["proofMode"].clone() } else { json!("off") },
        "proofHelper": s(&d, "proofHelper"),
        "requestTimeoutMs": d.get("requestTimeoutMs").cloned().unwrap_or(json!(120000)),
    })
}
pub fn availability(settings: &Value, now: i64) -> Value {
    let accts = accounts(settings);
    let (mut enabled, mut ready, mut degraded, mut blocked, mut quota_exhausted) = (0, 0, 0, 0, 0);
    let (mut total_theos, mut available_theos, mut total_granted) = (0.0, 0.0, 0.0);
    let (mut known, mut with_theos, mut next_refresh) = (0, 0, 0i64);
    for a in &accts {
        let is_enabled = a.get("enabled").and_then(Value::as_bool) == Some(true);
        if is_enabled {
            enabled += 1;
        }
        if s(a, "status") == "blocked" {
            blocked += 1;
        } else if i(a, "quotaUntil") > now {
            quota_exhausted += 1;
        } else if account_ready(a, now) {
            ready += 1;
        }
        if account_degraded(a, now) {
            degraded += 1;
        }
        if let Some(balance) = balance_value(a) {
            known += 1;
            if balance > 0.0 {
                with_theos += 1;
                total_theos += balance;
                if is_enabled && s(a, "status") != "blocked" && i(a, "quotaUntil") <= now {
                    available_theos += balance;
                }
            }
        }
        let granted = a
            .pointer("/theos/granted")
            .map(|v| match v {
                Value::String(x) => x.trim().parse::<f64>().unwrap_or(0.0),
                Value::Number(n) => n.as_f64().unwrap_or(0.0),
                _ => 0.0,
            })
            .unwrap_or(0.0);
        if granted > 0.0 {
            total_granted += granted;
        }
        let refresh = parse_refresh_at(
            a.pointer("/theos/refreshAt")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if refresh > now && (next_refresh == 0 || refresh < next_refresh) {
            next_refresh = refresh;
        }
    }
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    json!({
        "total": accts.len(), "enabled": enabled, "ready": ready,
        "degraded": degraded, "blocked": blocked, "quotaExhausted": quota_exhausted,
        "totalTheos": round2(total_theos), "availableTheos": round2(available_theos),
        "totalGranted": round2(total_granted),
        "knownTheosAccounts": known, "withTheosAccounts": with_theos,
        "nextRefreshAt": next_refresh, "inFlightTotal": 0,
        "lane": lane(settings),
    })
}
pub fn state_payload(settings: &Value, now: i64) -> Value {
    json!({
        "accounts": accounts(settings).iter().map(|a| public_account(a, now)).collect::<Vec<_>>(),
        "pool": availability(settings, now),
        "settings": public_settings(settings),
    })
}

// --- account CRUD (deepai-auth enroll/update/remove) --------------------------

pub fn ensure_deepai(settings: &mut Value) -> &mut Map<String, Value> {
    if !settings.is_object() {
        *settings = json!({});
    }
    let root = settings.as_object_mut().unwrap();
    let d = root.entry("deepai".to_string()).or_insert_with(|| {
        json!({ "accounts": [], "origin": "", "lane": "", "detectedLane": "",
                "proofMode": "off", "proofHelper": "" })
    });
    if !d.is_object() {
        *d = json!({ "accounts": [] });
    }
    let d = d.as_object_mut().unwrap();
    if d.get("accounts").and_then(Value::as_array).is_none() {
        d.insert("accounts".into(), json!([]));
    }
    d
}
pub fn account_mut<'a>(settings: &'a mut Value, id: &str) -> Option<&'a mut Value> {
    ensure_deepai(settings)
        .get_mut("accounts")
        .and_then(Value::as_array_mut)?
        .iter_mut()
        .find(|a| s(a, "id") == id)
}
pub fn add_manual_account(
    settings: &mut Value,
    api_key: &Value,
    name: &Value,
    group: &Value,
    is_pro: &Value,
    now: i64,
) -> Result<Value, (u16, String)> {
    enroll_account(
        settings,
        api_key.as_str().unwrap_or(""),
        name.as_str(),
        group.as_str(),
        is_pro.as_bool(),
        "manual",
        now,
    )
}

/// enrollDeepaiAccount(): shared by manual add, OAuth login and
/// desktop import. An existing key updates in place (name/group/isPro
/// only when supplied); the returned account is the public shape —
/// the API key never leaves settings.
#[allow(clippy::too_many_arguments)]
pub fn enroll_account(
    settings: &mut Value,
    api_key: &str,
    name: Option<&str>,
    group: Option<&str>,
    is_pro: Option<bool>,
    source: &str,
    now: i64,
) -> Result<Value, (u16, String)> {
    let name = &json!(name);
    let group = &json!(group);
    let is_pro = &json!(is_pro);
    let key = api_key.trim().to_string();
    if key.is_empty() || key.len() > 512 || key.chars().any(char::is_whitespace) {
        return Err((
            400,
            "Enter a valid DeepAI API key without whitespace".into(),
        ));
    }
    let clean_name = {
        let n = name.as_str().unwrap_or("").trim();
        if n.is_empty() {
            format!("DeepAI {}", mask_key_hint(&key))
        } else {
            n.to_string()
        }
    };
    let clean_group = {
        let g = group.as_str().unwrap_or("").trim();
        if g.is_empty() {
            "default".into()
        } else {
            g.to_string()
        }
    };
    let existing_id = accounts(settings)
        .iter()
        .find(|a| s(a, "apiKey") == key)
        .map(|a| s(a, "id"));
    if let Some(id) = existing_id {
        if let Some(a) = account_mut(settings, &id) {
            if truthy(Some(name)) && !name.as_str().unwrap_or("").trim().is_empty() {
                a["name"] = json!(name.as_str().unwrap().trim());
            }
            if !group.as_str().unwrap_or("").trim().is_empty() {
                a["group"] = json!(clean_group);
            }
            if is_pro.is_boolean() {
                a["isPro"] = is_pro.clone();
            }
            a["enabled"] = json!(true);
            if s(a, "status") == "blocked" || !truthy(a.get("status")) {
                a["status"] = json!("unknown");
            }
            a["lastError"] = json!("");
            if !truthy(a.get("machineId")) {
                a["machineId"] = json!(new_uuid());
            }
        }
        let account = accounts(settings)
            .into_iter()
            .find(|a| s(a, "id") == id)
            .unwrap();
        return Ok(json!({
            "imported": false, "updated": true,
            "account": public_account(&account, now),
        }));
    }
    let account = json!({
        "id": random_hex(8), "name": clean_name, "apiKey": key,
        "isPro": is_pro.as_bool().unwrap_or(false),
        "enabled": true, "group": clean_group, "addedAt": now,
        "status": "unknown", "machineId": new_uuid(), "source": source,
    });
    ensure_deepai(settings)
        .get_mut("accounts")
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(account.clone());
    Ok(json!({
        "imported": true, "updated": false,
        "account": public_account(&account, now),
    }))
}
pub fn update_account(
    settings: &mut Value,
    id: &str,
    patch: &Value,
    now: i64,
) -> Result<Value, (u16, String)> {
    let Some(a) = account_mut(settings, id) else {
        return Err((404, "DeepAI account not found".into()));
    };
    if let Some(name) = patch.get("name").and_then(Value::as_str) {
        if !name.trim().is_empty() {
            a["name"] = json!(name.trim().chars().take(80).collect::<String>());
        }
    }
    if let Some(enabled) = patch.get("enabled").and_then(Value::as_bool) {
        a["enabled"] = json!(enabled);
    }
    if let Some(group) = patch.get("group").and_then(Value::as_str) {
        let group = group.trim().chars().take(40).collect::<String>();
        a["group"] = json!(if group.is_empty() {
            "default".into()
        } else {
            group
        });
    }
    if patch.get("clearErrors").and_then(Value::as_bool) == Some(true) {
        a["status"] = json!("unknown");
        a["lastError"] = json!("");
        a["lastErrAt"] = json!(0);
        a["failures"] = json!(0);
        a["quotaUntil"] = json!(0);
        a["probeAfter"] = json!(0);
        a["probeFailures"] = json!(0);
        a["checkInLockedUntil"] = json!(0);
    }
    if patch.get("assignMachine").and_then(Value::as_bool) == Some(true) {
        a["machineId"] = json!(new_uuid());
    }
    Ok(public_account(&a.clone(), now))
}
pub fn remove_account(settings: &mut Value, id: &str) -> Result<(), (u16, String)> {
    let d = ensure_deepai(settings);
    let list = d.get_mut("accounts").unwrap().as_array_mut().unwrap();
    let before = list.len();
    list.retain(|a| s(a, "id") != id);
    if list.len() == before {
        return Err((404, "DeepAI account not found".into()));
    }
    Ok(())
}
pub fn mutate_account(shared: &SharedSettings, id: &str, f: impl FnOnce(&mut Value)) {
    let mut guard = shared.lock().unwrap();
    if let Some(a) = account_mut(&mut guard, id) {
        f(a);
    }
}

// --- upstream errors / catalog -------------------------------------------------

pub struct ParsedError {
    pub status: u16,
    pub code: String,
    pub message: String,
    pub refresh_at: String,
    pub waf_html: bool,
}
pub fn parse_error(status: u16, body: &str, content_type: &str) -> ParsedError {
    let head: String = body
        .trim_start()
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    let waf_html = content_type.to_ascii_lowercase().contains("text/html")
        || head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.contains("<title>403 forbidden</title>")
        || head.contains("cf-error-details");
    let mut code = String::new();
    let mut message = String::new();
    let mut refresh_at = String::new();
    if let Ok(parsed) = serde_json::from_str::<Value>(body) {
        let error = parsed
            .get("error")
            .filter(|e| e.is_object())
            .cloned()
            .unwrap_or(parsed.clone());
        code = {
            let c = s(&error, "code");
            let c = if c.is_empty() { s(&error, "type") } else { c };
            let c = if c.is_empty() { s(&parsed, "code") } else { c };
            c.trim().to_ascii_lowercase()
        };
        message = {
            let m = s(&error, "message");
            let m = if m.is_empty() {
                s(&parsed, "detail")
            } else {
                m
            };
            let m = if m.is_empty() {
                s(&parsed, "message")
            } else {
                m
            };
            m.trim().to_string()
        };
        refresh_at = {
            let r = s(&error, "refresh_at");
            if r.is_empty() {
                s(&parsed, "refresh_at")
            } else {
                r
            }
        };
    }
    if message.is_empty() {
        message = if waf_html {
            format!("Upstream WAF/HTML response (HTTP {status})")
        } else {
            let collapsed = body.split_whitespace().collect::<Vec<_>>().join(" ");
            let collapsed: String = collapsed.chars().take(240).collect();
            if collapsed.is_empty() {
                format!("HTTP {status}")
            } else {
                collapsed
            }
        };
    }
    ParsedError {
        status,
        code,
        message,
        refresh_at,
        waf_html,
    }
}
fn effective_context(model_id: &str, raw: i64) -> i64 {
    let lower = model_id.trim().to_ascii_lowercase();
    let cap = if lower == "mimo-2.6-flash" || lower.ends_with("/mimo-2.6-flash") {
        140_000
    } else if lower == "glyph-cluster" || lower.ends_with("/glyph-cluster") {
        256_000
    } else {
        1_048_576 // issue #15: official glm-5.3-flash contextWindow
    };
    if raw > 0 {
        raw.min(cap)
    } else {
        cap
    }
}
fn fallback_meta() -> Value {
    json!({
        "id": "glm-5.3-flash", "name": "GLM 5.3 Flash", "api": "openai-completions",
        "reasoning": true, "input": ["text", "image"], "contextWindow": 1048576,
        "effectiveContext": effective_context("glm-5.3-flash", 1048576),
        "maxTokens": 131072, "premier": false, "theosPerRequest": "0",
        "available": true,
    })
}
fn catalog_entry(meta: &Value) -> Value {
    json!({
        "id": meta["id"], "name": meta["name"],
        "context_length": meta["effectiveContext"],
        "maxOutput": meta["maxTokens"],
        "reasoning": meta["reasoning"], "tool_call": true,
        "modalities": { "input": meta["input"] },
    })
}
fn set_catalog_meta(metas: &[Value]) {
    let mut guard = CATALOG_META.lock().unwrap();
    *guard = Some(metas.iter().map(|m| (s(m, "id"), m.clone())).collect());
}
fn catalog_meta(model: &str) -> Option<Value> {
    CATALOG_META
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|m| m.get(model).cloned())
}
fn model_requires_quota(model: &str) -> bool {
    let Some(meta) = catalog_meta(model) else {
        return false;
    };
    let cost = s(&meta, "theosPerRequest");
    if cost.trim().parse::<f64>().map(|v| v > 0.0).unwrap_or(false) {
        return true;
    }
    if !matches!(cost.trim(), "" | "0" | "0.0" | "0.00") {
        return true;
    }
    meta.get("premier")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// deepaiCatalog(): no enabled account -> fallback model only; upstream
/// list parsed/filtered; errors are Gateway 502s (never faked).
pub async fn catalog(
    client: &crate::providers::RouteClient,
    settings: &Value,
    provider: &Value,
) -> Result<Vec<Value>, UpstreamError> {
    let enabled: Vec<Value> = accounts(settings)
        .into_iter()
        .filter(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
        .collect();
    let Some(picked) = pick_account(settings, &HashSet::new(), "", false, now_ms())
        .or_else(|| enabled.first().cloned())
    else {
        let fallback = fallback_meta();
        set_catalog_meta(std::slice::from_ref(&fallback));
        return Ok(vec![catalog_entry(&fallback)]);
    };
    let url = model_url(settings, Some(provider), "/models");
    let mut builder = client.get(url);
    for (k, v) in headers(settings, &picked, None, "", "", false) {
        builder = builder.header(k, v);
    }
    let resp = builder.send().await.map_err(|e| {
        set_catalog_meta(&[fallback_meta()]);
        UpstreamError::Gateway(
            502,
            "gateway_error",
            format!("Failed to reach DeepAI model catalog: {e}"),
        )
    })?;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let raw = resp.text().await.unwrap_or_default();
    if (300..400).contains(&status) {
        return Err(UpstreamError::Gateway(
            502,
            "gateway_error",
            format!(
                "DeepAI catalog HTTP 401: upstream redirected the request to the login page (API key invalid or expired, status={status})"
            ),
        ));
    }
    if !(200..300).contains(&status) {
        let error = parse_error(status, &raw, &content_type);
        return Err(UpstreamError::Gateway(
            502,
            "gateway_error",
            format!("DeepAI catalog HTTP {status}: {}", error.message),
        ));
    }
    let parsed: Value = serde_json::from_str(&raw).map_err(|_| {
        UpstreamError::Gateway(
            502,
            "gateway_error",
            "DeepAI model catalog returned invalid JSON".into(),
        )
    })?;
    let raw_list = parsed
        .get("models")
        .and_then(Value::as_array)
        .or_else(|| parsed.get("data").and_then(Value::as_array))
        .cloned()
        .unwrap_or_default();
    let mut seen: HashSet<String> = HashSet::new();
    let mut metas: Vec<Value> = Vec::new();
    for item in &raw_list {
        let id = s(item, "id").trim().to_string();
        if id.is_empty() || seen.contains(&id) {
            continue;
        }
        if item.get("available").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        // Issue #15: gpt-oss-120b is not a usable DeepAI catalog
        // model; filter it (exact id, case-insensitive).
        if id.eq_ignore_ascii_case("gpt-oss-120b") {
            continue;
        }
        seen.insert(id.clone());
        let raw_context = item
            .get("contextWindow")
            .and_then(Value::as_i64)
            .or_else(|| item.get("context_length").and_then(Value::as_i64))
            .unwrap_or(0);
        let inputs: Vec<Value> = item
            .get("input")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|v| json!(v.as_str().unwrap_or("")))
                    .collect()
            })
            .filter(|list: &Vec<Value>| !list.is_empty())
            .unwrap_or_else(|| vec![json!("text")]);
        metas.push(json!({
            "id": id,
            "name": ({ let n = s(item, "name"); if n.is_empty() { id.clone() } else { n } }),
            "api": ({ let a = s(item, "api"); if a.is_empty() { "openai-completions".into() } else { a } }),
            "reasoning": item.get("reasoning").and_then(Value::as_bool) != Some(false),
            "input": inputs,
            "contextWindow": raw_context,
            "effectiveContext": effective_context(&id, raw_context),
            "maxTokens": item.get("maxTokens").and_then(Value::as_i64)
                .or_else(|| item.get("max_output_tokens").and_then(Value::as_i64))
                .filter(|v| *v != 0).unwrap_or(131072),
            "premier": item.get("premier").and_then(Value::as_bool).unwrap_or(false),
            "theosPerRequest": match item.get("theosPerRequest") {
                Some(Value::String(x)) => x.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => "0".into(),
            },
            "available": true,
        }));
    }
    if metas.is_empty() {
        let fallback = fallback_meta();
        set_catalog_meta(std::slice::from_ref(&fallback));
        return Ok(vec![catalog_entry(&fallback)]);
    }
    set_catalog_meta(&metas);
    Ok(metas.iter().map(catalog_entry).collect())
}

// --- theos probe / check-in / usage --------------------------------------------

fn capture_check_in(account: &mut Value, payload: &Value, sent_nonce: &str, now: i64) {
    if sent_nonce.len() == 32 && sent_nonce.chars().all(|c| c.is_ascii_hexdigit()) {
        account["ackedNonce"] = json!(sent_nonce);
        account["ackedAt"] = json!(now);
    }
    if let Some(ci) = payload.get("check_in").filter(|v| v.is_object()) {
        let nonce = s(ci, "nonce");
        let seconds = ci.get("seconds").and_then(Value::as_f64).unwrap_or(0.0);
        if nonce.len() == 32 && nonce.chars().all(|c| c.is_ascii_hexdigit()) && seconds > 0.0 {
            account["checkInNonce"] = json!(nonce);
            account["checkInSeconds"] = json!(seconds.floor() as i64);
            account["checkInAt"] = json!(now);
        }
    }
}
fn apply_check_in_success(
    shared: &SharedSettings,
    account_id: &str,
    data: &Value,
    now: i64,
) -> Value {
    let num_balance = data
        .get("balance")
        .and_then(|v| match v {
            Value::String(x) if !x.trim().is_empty() => x.trim().parse::<f64>().ok(),
            Value::Number(n) => n.as_f64(),
            _ => None,
        })
        .filter(|v| v.is_finite());
    let mut allowance = json!({
        "enabled": data.get("enabled").and_then(Value::as_bool) != Some(false),
        "checkedAt": now,
    });
    if let Some(balance) = data.get("balance") {
        allowance["balance"] = json!(match balance {
            Value::String(x) => x.clone(),
            other => other.to_string(),
        });
    }
    if let Some(granted) = data.get("granted") {
        allowance["granted"] = json!(match granted {
            Value::String(x) => x.clone(),
            other => other.to_string(),
        });
    }
    if let Some(balance) = num_balance {
        allowance["remaining"] = json!(balance);
    }
    if truthy(data.get("refresh_at")) {
        allowance["refreshAt"] = data["refresh_at"].clone();
    }
    if data
        .get("lane_version")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        > 0.0
    {
        allowance["laneVersion"] = data["lane_version"].clone();
    }
    if truthy(data.pointer("/check_in/nonce")) {
        allowance["checkInNonce"] = data["check_in"]["nonce"].clone();
    }
    if data
        .pointer("/check_in/seconds")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        > 0.0
    {
        allowance["checkInSeconds"] =
            json!(data["check_in"]["seconds"].as_f64().unwrap().floor() as i64);
    }
    if let Some(pro) = data.get("is_pro").and_then(Value::as_bool) {
        allowance["pro"] = json!(pro);
    }
    let lane_version = data
        .get("lane_version")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    mutate_account(shared, account_id, |a| {
        a["theos"] = allowance.clone();
        if let Some(pro) = data.get("is_pro").and_then(Value::as_bool) {
            a["isPro"] = json!(pro);
        }
        a["status"] = json!("ok");
        a["failures"] = json!(0);
        a["lastError"] = json!("");
        a["probeFailures"] = json!(0);
        a["probeAfter"] = json!(0);
        if num_balance.map(|b| b > 0.0).unwrap_or(false)
            || (num_balance.is_none()
                && allowance.get("enabled").and_then(Value::as_bool) == Some(true))
        {
            a["quotaUntil"] = json!(0);
        }
    });
    if lane_version > 0.0 {
        let mut guard = shared.lock().unwrap();
        let current = lane(&guard).parse::<f64>().unwrap_or(0.0);
        if lane_version > current {
            ensure_deepai(&mut guard).insert(
                "detectedLane".into(),
                json!(format!("{}", lane_version as i64)),
            );
        }
    }
    allowance
}
fn record_probe_failure(
    shared: &SharedSettings,
    account_id: &str,
    message: &str,
    mark_error: bool,
    now: i64,
) {
    mutate_account(shared, account_id, |a| {
        let n = i(a, "probeFailures") + 1;
        a["probeFailures"] = json!(n);
        let backoff = ((1i64 << (n - 1).clamp(0, 4)) * 120_000).min(30 * 60_000);
        a["probeAfter"] = json!(now + backoff);
        if mark_error {
            a["status"] = json!("error");
            a["lastError"] = json!(message);
            a["lastErrAt"] = json!(now);
            a["failures"] = json!(i(a, "failures") + 1);
        }
    });
}
/// probeAccountTheos(): GET /deepai_code/theos with check-in headers.
pub async fn probe_theos(
    client: &crate::providers::RouteClient,
    shared: &SharedSettings,
    provider: Option<&Value>,
    account: &Value,
    strict: bool,
) -> Value {
    let settings = shared.lock().unwrap().clone();
    let account_id = s(account, "id");
    let sent_nonce = {
        let nonce = s(account, "checkInNonce");
        if nonce.len() == 32 && nonce.chars().all(|c| c.is_ascii_hexdigit()) {
            nonce
        } else {
            String::new()
        }
    };
    let cfg = deepai_state(&settings);
    let proof = proof_check_in(&cfg, account, &sent_nonce).await;
    mutate_account(shared, &account_id, |a| {
        a["checkInAt"] = json!(now_ms());
    });
    let url = model_url(&settings, provider, "/theos");
    let mut builder = client.get(url);
    for (k, v) in headers(&settings, account, None, "", &proof, true) {
        builder = builder.header(k, v);
    }
    let resp = match builder.send().await {
        Ok(resp) => resp,
        Err(e) => {
            let message = e.to_string();
            record_probe_failure(shared, &account_id, &message, strict, now_ms());
            return json!({ "ok": false, "error": message });
        }
    };
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let raw = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    let now = now_ms();
    if parsed.is_object() {
        let sent = if (200..300).contains(&status) || parsed.get("check_in").is_some() {
            sent_nonce.clone()
        } else {
            String::new()
        };
        mutate_account(shared, &account_id, |a| {
            capture_check_in(a, &parsed, &sent, now);
        });
    } else if (200..300).contains(&status) && !sent_nonce.is_empty() {
        mutate_account(shared, &account_id, |a| {
            a["ackedNonce"] = json!(sent_nonce);
            a["ackedAt"] = json!(now);
        });
    }
    if (200..300).contains(&status) {
        let empty = json!({});
        let allowance = apply_check_in_success(
            shared,
            &account_id,
            if parsed.is_object() { &parsed } else { &empty },
            now,
        );
        return json!({ "ok": true, "allowance": allowance, "status": status });
    }
    let error = parse_error(status, &raw, &content_type);
    if error.code == "social_login_required" {
        mutate_account(shared, &account_id, |a| {
            a["status"] = json!("blocked");
            a["lastError"] = json!(error.message);
            a["lastErrAt"] = json!(now);
        });
        return json!({ "ok": false, "error": error.message, "code": error.code, "status": status });
    }
    if error.code == "check_in_refused" {
        mutate_account(shared, &account_id, |a| {
            a["checkInLockedUntil"] = json!(now + 6 * 3_600_000);
            a["probeAfter"] = json!(i(a, "probeAfter").max(now + 6 * 3_600_000));
        });
        return json!({ "ok": false, "error": error.message, "code": error.code, "status": status });
    }
    record_probe_failure(shared, &account_id, &error.message, strict, now);
    json!({ "ok": false, "error": error.message, "code": error.code, "status": status })
}
pub fn check_in_due(account: &Value, now: i64) -> bool {
    if i(account, "checkInLockedUntil") > now {
        return false;
    }
    let nonce = s(account, "checkInNonce");
    if nonce.len() == 32
        && nonce.chars().all(|c| c.is_ascii_hexdigit())
        && i(account, "ackedAt") > 0
    {
        let ttl_ms = if i(account, "checkInSeconds") > 0 {
            i(account, "checkInSeconds") * 1000
        } else {
            600_000
        };
        if now - i(account, "ackedAt") < ttl_ms / 2 {
            return false;
        }
    }
    !(i(account, "checkInAt") != 0 && now - i(account, "checkInAt") < CHECKIN_MIN_GAP_MS)
}
async fn ensure_check_in(
    client: &crate::providers::RouteClient,
    shared: &SharedSettings,
    provider: Option<&Value>,
    account: &Value,
) {
    if !check_in_due(account, now_ms()) {
        return;
    }
    let _ = probe_theos(client, shared, provider, account, false).await;
}
/// fetchDeepaiUsageSummary(): GET {origin}/get_usage_summary.
pub async fn usage_summary(
    client: &crate::providers::RouteClient,
    settings: &Value,
    provider: Option<&Value>,
    account: &Value,
) -> Result<Value, (u16, String)> {
    let url = root_url(settings, provider, "/get_usage_summary");
    let mut builder = client.get(url);
    for (k, v) in headers(settings, account, None, "", "", false) {
        builder = builder.header(k, v);
    }
    let resp = builder.send().await.map_err(|e| (502, e.to_string()))?;
    let status = resp.status().as_u16();
    let raw = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        return Err((
            if (400..500).contains(&status) {
                status
            } else {
                502
            },
            format!(
                "DeepAI usage query failed (HTTP {status}): {}",
                collapsed.chars().take(200).collect::<String>()
            ),
        ));
    }
    serde_json::from_str(&raw).map_err(|_| {
        (
            502,
            "DeepAI usage summary response was not valid JSON".into(),
        )
    })
}
/// detectLane(): probe candidate lanes against /models.
pub async fn detect_lane(
    client: &crate::providers::RouteClient,
    shared: &SharedSettings,
    provider: Option<&Value>,
    account: &Value,
) -> Value {
    let settings = shared.lock().unwrap().clone();
    let current = lane(&settings);
    let base = current.parse::<i64>().unwrap_or(0);
    let candidates: Vec<String> = if base <= 0 {
        vec![DEFAULT_LANE.to_string()]
    } else {
        let mut list: Vec<String> = (base..=base + 6).map(|n| n.to_string()).collect();
        list.extend((2..base).rev().map(|n| n.to_string()));
        list
    };
    let mut last_error = "All candidate lanes were rejected (426)".to_string();
    for candidate in candidates {
        let url = model_url(&settings, provider, "/models");
        let mut builder = client.get(url);
        for (k, v) in headers(&settings, account, Some(&candidate), "", "", false) {
            builder = builder.header(k, v);
        }
        match builder.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    if candidate != current {
                        let mut guard = shared.lock().unwrap();
                        let d = ensure_deepai(&mut guard);
                        d.insert("detectedLane".into(), json!(candidate));
                        if s(&Value::Object(d.clone()), "lane").trim() == current {
                            d.insert("lane".into(), json!(""));
                        }
                    }
                    return json!({ "lane": candidate });
                }
                last_error = format!("Lane {candidate} rejected (HTTP {status})");
            }
            Err(e) => last_error = e.to_string().chars().take(200).collect(),
        }
    }
    json!({ "error": last_error })
}

// --- shape conversion (deepai-shape.ts subset) ---------------------------------

const DESKTOP_SYSTEM: &str = "You are a helpful AI assistant. Answer the user's request directly.";
fn ensure_system(payload: &Value) -> Value {
    let Some(messages) = payload.get("messages").and_then(Value::as_array) else {
        return payload.clone();
    };
    if messages.is_empty()
        || messages
            .iter()
            .any(|m| matches!(s(m, "role").as_str(), "system" | "developer"))
    {
        return payload.clone();
    }
    let mut out = payload.clone();
    let mut next = vec![json!({ "role": "system", "content": DESKTOP_SYSTEM })];
    next.extend(messages.iter().cloned());
    out["messages"] = Value::Array(next);
    out
}
fn chat_body_fallback(payload: &Value) -> Option<Value> {
    let messages = payload.get("messages").and_then(Value::as_array)?;
    if messages.is_empty() {
        return None;
    }
    let keys = [
        "model",
        "messages",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "max_tokens",
        "max_completion_tokens",
        "temperature",
        "top_p",
        "stop",
        "stream",
        "stream_options",
        "store",
        "seed",
        "service_tier",
        "reasoning_effort",
        "prompt_cache_key",
    ];
    let mut strict = Map::new();
    for key in keys {
        if let Some(v) = payload.get(key) {
            strict.insert(key.into(), v.clone());
        }
    }
    strict.insert(
        "stream".into(),
        json!(payload.get("stream").and_then(Value::as_bool) != Some(false)),
    );
    Some(ensure_system(&Value::Object(strict)))
}
fn is_shape_400(status: u16, body: &str, code: &str) -> bool {
    if status != 400 {
        return false;
    }
    if code == "invalid_request_error" {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("not one deepai code sends") || lower.contains("this request cannot be accepted")
}
fn content_to_responses(content: Option<&Value>, role: &str) -> Vec<Value> {
    let text_type = if role == "assistant" {
        "output_text"
    } else {
        "input_text"
    };
    match content {
        Some(Value::String(text)) => vec![json!({ "type": text_type, "text": text })],
        Some(Value::Array(parts)) => {
            let mut out = Vec::new();
            for part in parts {
                if matches!(
                    s(part, "type").as_str(),
                    "text" | "input_text" | "output_text"
                ) && part.get("text").map(Value::is_string).unwrap_or(false)
                {
                    out.push(json!({ "type": text_type, "text": part["text"] }));
                } else if s(part, "type") == "image_url" {
                    let url = match part.get("image_url") {
                        Some(Value::String(u)) => u.clone(),
                        Some(obj) => s(obj, "url"),
                        None => String::new(),
                    };
                    if !url.is_empty() {
                        out.push(json!({ "type": "input_image", "image_url": url }));
                    }
                } else if s(part, "type") == "input_image" && truthy(part.get("image_url")) {
                    out.push(json!({
                        "type": "input_image",
                        "image_url": part["image_url"].clone(),
                    }));
                }
            }
            out
        }
        _ => Vec::new(),
    }
}
pub fn chat_to_responses(chat: &Value, model_id: &str) -> Value {
    let messages = chat
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut instructions: Vec<String> = Vec::new();
    let mut rest: Vec<Value> = Vec::new();
    for m in &messages {
        if matches!(s(m, "role").as_str(), "system" | "developer") && rest.is_empty() {
            match m.get("content") {
                Some(Value::String(text)) if !text.trim().is_empty() => {
                    instructions.push(text.clone())
                }
                Some(Value::Array(parts)) => {
                    let joined = parts
                        .iter()
                        .filter_map(|p| p.get("text").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("\n");
                    if !joined.trim().is_empty() {
                        instructions.push(joined);
                    }
                }
                _ => {}
            }
        } else {
            rest.push(m.clone());
        }
    }
    let mut input: Vec<Value> = Vec::new();
    for m in &rest {
        let role = {
            let r = s(m, "role");
            if r.is_empty() {
                "user".into()
            } else {
                r
            }
        };
        if role == "tool" {
            input.push(json!({
                "type": "function_call_output",
                "call_id": m.get("tool_call_id").cloned()
                    .or_else(|| m.get("id").cloned()).unwrap_or(json!("")),
                "output": match m.get("content") {
                    Some(Value::String(text)) => text.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                },
            }));
            continue;
        }
        let tool_calls = m
            .get("tool_calls")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if role == "assistant" && !tool_calls.is_empty() {
            let parts = content_to_responses(m.get("content"), "assistant");
            if !parts.is_empty() {
                input.push(json!({ "type": "message", "role": "assistant", "content": parts }));
            }
            for call in &tool_calls {
                input.push(json!({
                    "type": "function_call",
                    "call_id": call.get("id").cloned()
                        .or_else(|| call.get("call_id").cloned())
                        .unwrap_or_else(|| json!(format!("call_{}", random_hex(6)))),
                    "name": call.pointer("/function/name").cloned()
                        .or_else(|| call.get("name").cloned()).unwrap_or(json!("")),
                    "arguments": match call.pointer("/function/arguments") {
                        Some(Value::String(text)) => text.clone(),
                        Some(other) => other.to_string(),
                        None => "{}".into(),
                    },
                }));
            }
            continue;
        }
        input.push(json!({
            "type": "message",
            "role": if matches!(role.as_str(), "system" | "developer") { "developer" } else { &role },
            "content": content_to_responses(m.get("content"), &role),
        }));
    }
    let mut out = json!({
        "model": model_id, "input": input, "stream": true, "store": false,
    });
    if !instructions.is_empty() {
        out["instructions"] = json!(instructions.join("\n\n"));
    }
    for key in ["temperature", "top_p"] {
        if chat.get(key).map(Value::is_number).unwrap_or(false) {
            out[key] = chat[key].clone();
        }
    }
    for key in ["max_output_tokens", "max_completion_tokens", "max_tokens"] {
        if chat.get(key).map(Value::is_number).unwrap_or(false) {
            out["max_output_tokens"] = chat[key].clone();
            break;
        }
    }
    if truthy(chat.get("reasoning_effort")) {
        out["reasoning"] = json!({ "effort": chat["reasoning_effort"] });
    }
    if chat
        .get("parallel_tool_calls")
        .map(Value::is_boolean)
        .unwrap_or(false)
    {
        out["parallel_tool_calls"] = chat["parallel_tool_calls"].clone();
    }
    let tools = chat
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !tools.is_empty() {
        out["tools"] = Value::Array(
            tools
                .iter()
                .map(|t| {
                    if s(t, "type") == "function" && t.get("function").is_some() {
                        let mut shaped = json!({
                            "type": "function",
                            "name": t.pointer("/function/name").cloned().unwrap_or(Value::Null),
                        });
                        if truthy(t.pointer("/function/description")) {
                            shaped["description"] = t["function"]["description"].clone();
                        }
                        if t.pointer("/function/parameters").is_some() {
                            shaped["parameters"] = t["function"]["parameters"].clone();
                        }
                        shaped
                    } else {
                        t.clone()
                    }
                })
                .collect(),
        );
        if let Some(choice) = chat.get("tool_choice") {
            out["tool_choice"] = if choice.is_string() {
                choice.clone()
            } else if s(choice, "type") == "function" && truthy(choice.pointer("/function/name")) {
                json!({ "type": "function", "name": choice["function"]["name"] })
            } else {
                choice.clone()
            };
        }
    }
    out
}
fn responses_usage(usage: &Value) -> Option<Value> {
    if !usage.is_object() {
        return None;
    }
    let prompt = usage
        .get("input_tokens")
        .or_else(|| usage.get("prompt_tokens"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let completion = usage
        .get("output_tokens")
        .or_else(|| usage.get("completion_tokens"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let total = usage
        .get("total_tokens")
        .and_then(Value::as_f64)
        .unwrap_or(prompt + completion);
    let mut out = json!({
        "prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": total,
    });
    if let Some(cached) = usage.pointer("/input_tokens_details/cached_tokens") {
        out["prompt_tokens_details"] = json!({ "cached_tokens": cached });
    }
    if let Some(reasoning) = usage.pointer("/output_tokens_details/reasoning_tokens") {
        out["completion_tokens_details"] = json!({ "reasoning_tokens": reasoning });
    }
    Some(out)
}
/// responsesToChatSse() buffered over a complete body.
pub fn responses_to_chat_sse(text: &str, content_type: &str, model_id: &str) -> String {
    let id = format!("chatcmpl-{}", random_hex(8));
    let created = now_ms() / 1000;
    let head = |delta: Value, finish: Option<&str>| {
        format!(
            "data: {}\n\n",
            json!({
                "id": id, "object": "chat.completion.chunk", "created": created,
                "model": model_id,
                "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
            })
        )
    };
    let mut out = String::new();
    if !content_type
        .to_ascii_lowercase()
        .contains("text/event-stream")
    {
        let Ok(data) = serde_json::from_str::<Value>(text) else {
            return text.to_string();
        };
        if !data.is_object() {
            return text.to_string();
        }
        let mut tool_idx = 0usize;
        let mut saw_tool = false;
        if let Some(output) = data.get("output").and_then(Value::as_array) {
            for item in output {
                match s(item, "type").as_str() {
                    "reasoning" => {
                        let txt = item
                            .get("summary")
                            .and_then(Value::as_array)
                            .map(|list| {
                                list.iter()
                                    .map(|x| s(x, "text"))
                                    .collect::<Vec<_>>()
                                    .join("")
                            })
                            .unwrap_or_default();
                        if !txt.is_empty() {
                            out.push_str(&head(
                                json!({ "role": "assistant", "reasoning_content": txt }),
                                None,
                            ));
                        }
                    }
                    "message" => {
                        let txt = item
                            .get("content")
                            .and_then(Value::as_array)
                            .map(|list| {
                                list.iter()
                                    .map(|x| s(x, "text"))
                                    .collect::<Vec<_>>()
                                    .join("")
                            })
                            .unwrap_or_default();
                        if !txt.is_empty() {
                            out.push_str(&head(
                                json!({ "role": "assistant", "content": txt }),
                                None,
                            ));
                        }
                    }
                    "function_call" => {
                        saw_tool = true;
                        out.push_str(&head(
                            json!({
                                "role": "assistant",
                                "tool_calls": [{
                                    "index": tool_idx,
                                    "id": item.get("call_id").cloned()
                                        .or_else(|| item.get("id").cloned())
                                        .unwrap_or_else(|| json!(format!("call_{}", random_hex(6)))),
                                    "type": "function",
                                    "function": {
                                        "name": s(item, "name"),
                                        "arguments": s(item, "arguments"),
                                    },
                                }],
                            }),
                            None,
                        ));
                        tool_idx += 1;
                    }
                    _ => {}
                }
            }
        }
        if out.is_empty() && truthy(data.get("output_text")) {
            out.push_str(&head(
                json!({ "role": "assistant", "content": data["output_text"] }),
                None,
            ));
        }
        out.push_str(&head(
            json!({}),
            Some(if saw_tool { "tool_calls" } else { "stop" }),
        ));
        if let Some(usage) = data.get("usage").and_then(responses_usage) {
            out.push_str(&format!(
                "data: {}\n\n",
                json!({
                    "id": id, "object": "chat.completion.chunk", "created": created,
                    "model": model_id, "choices": [], "usage": usage,
                })
            ));
        }
        out.push_str("data: [DONE]\n\n");
        return out;
    }
    let mut sent_role = false;
    let mut saw_tool = false;
    let mut finished = false;
    let mut sent_done = false;
    let mut saw_error = false;
    let mut tool_idx_by_item: HashMap<String, usize> = HashMap::new();
    let mut next_tool_idx = 0usize;
    for block in text.replace("\r\n", "\n").split("\n\n") {
        let data: Vec<&str> = block
            .lines()
            .filter(|l| l.starts_with("data:"))
            .map(|l| l[5..].strip_prefix(' ').unwrap_or(&l[5..]))
            .collect();
        let data = data.join("\n");
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if data == "[DONE]" {
            if saw_error {
                continue;
            }
            if !finished {
                finished = true;
                out.push_str(&head(
                    json!({}),
                    Some(if saw_tool { "tool_calls" } else { "stop" }),
                ));
            }
            if !sent_done {
                sent_done = true;
                out.push_str("data: [DONE]\n\n");
            }
            continue;
        }
        let Ok(event) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        let kind = s(&event, "type");
        let delta_with_role = |delta: Value, sent_role: &mut bool| -> Value {
            let mut delta = delta;
            if !*sent_role {
                delta["role"] = json!("assistant");
                *sent_role = true;
            }
            delta
        };
        match kind.as_str() {
            "response.output_text.delta"
                if event.get("delta").map(Value::is_string).unwrap_or(false) =>
            {
                let delta = delta_with_role(json!({ "content": event["delta"] }), &mut sent_role);
                out.push_str(&head(delta, None));
            }
            "response.reasoning_summary_text.delta"
                if event.get("delta").map(Value::is_string).unwrap_or(false) =>
            {
                let delta = delta_with_role(
                    json!({ "reasoning_content": event["delta"] }),
                    &mut sent_role,
                );
                out.push_str(&head(delta, None));
            }
            "response.output_item.added"
                if event.pointer("/item/type").and_then(Value::as_str) == Some("function_call") =>
            {
                saw_tool = true;
                let item = event.get("item").cloned().unwrap_or(json!({}));
                let item_id = {
                    let id = s(&item, "id");
                    let id = if id.is_empty() {
                        s(&item, "call_id")
                    } else {
                        id
                    };
                    if id.is_empty() {
                        format!("idx_{next_tool_idx}")
                    } else {
                        id
                    }
                };
                let idx = next_tool_idx;
                next_tool_idx += 1;
                tool_idx_by_item.insert(item_id, idx);
                let delta = delta_with_role(
                    json!({ "tool_calls": [{
                        "index": idx,
                        "id": item.get("call_id").cloned()
                            .or_else(|| item.get("id").cloned())
                            .unwrap_or_else(|| json!(format!("call_{}", random_hex(6)))),
                        "type": "function",
                        "function": { "name": s(&item, "name"), "arguments": "" },
                    }] }),
                    &mut sent_role,
                );
                out.push_str(&head(delta, None));
            }
            "response.function_call_arguments.delta"
                if event.get("delta").map(Value::is_string).unwrap_or(false) =>
            {
                let idx = tool_idx_by_item
                    .get(&s(&event, "item_id"))
                    .copied()
                    .unwrap_or(0);
                out.push_str(&head(
                    json!({ "tool_calls": [{
                        "index": idx, "function": { "arguments": event["delta"] },
                    }] }),
                    None,
                ));
            }
            "response.completed" | "response.incomplete" => {
                if !finished {
                    finished = true;
                    out.push_str(&head(
                        json!({}),
                        Some(if saw_tool {
                            "tool_calls"
                        } else if kind == "response.incomplete" {
                            "length"
                        } else {
                            "stop"
                        }),
                    ));
                }
                if let Some(usage) = event.pointer("/response/usage").and_then(responses_usage) {
                    out.push_str(&format!(
                        "data: {}\n\n",
                        json!({
                            "id": id, "object": "chat.completion.chunk", "created": created,
                            "model": model_id, "choices": [], "usage": usage,
                        })
                    ));
                }
                if !sent_done {
                    sent_done = true;
                    out.push_str("data: [DONE]\n\n");
                }
            }
            "response.failed" | "error" => {
                saw_error = true;
                finished = true;
                let error = event
                    .pointer("/response/error")
                    .cloned()
                    .or_else(|| event.get("error").cloned())
                    .unwrap_or_else(|| {
                        json!({ "message": ({
                            let m = s(&event, "message");
                            if m.is_empty() { "Upstream responses error".into() } else { m }
                        }) })
                    });
                out.push_str(&format!("data: {}\n\n", json!({ "error": error })));
            }
            _ if event.get("error").is_some() => {
                saw_error = true;
                finished = true;
                out.push_str(&format!("data: {}\n\n", json!({ "error": event["error"] })));
            }
            _ => {}
        }
    }
    if finished && !sent_done && !saw_error {
        out.push_str("data: [DONE]\n\n");
    }
    out
}

// --- inference -------------------------------------------------------------------

fn json_error(status: u16, ty: &str, message: &str, retry_after: Option<i64>) -> ChatResponse {
    let body = json!({ "error": { "type": ty, "code": ty, "message": message } }).to_string();
    ChatResponse {
        account_id: None,
        relay: Default::default(),
        status,
        content_type: "application/json; charset=utf-8".into(),
        retry_after: retry_after.map(|s| s.to_string()),
        body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
    }
}
pub fn record_failure(
    shared: &SharedSettings,
    account_id: &str,
    status: u16,
    body: &str,
    error: &ParsedError,
    now: i64,
) {
    let transient = !body
        .to_ascii_lowercase()
        .contains("too many requests today")
        && (matches!(status, 408 | 425 | 429)
            || status >= 500
            || (status == 409 && error.code == "session_busy")
            || error.code == "check_in_refused");
    mutate_account(shared, account_id, |a| {
        a["failures"] = json!(i(a, "failures") + 1);
        if !transient {
            a["status"] = json!("error");
            a["lastError"] = json!(error.message.chars().take(240).collect::<String>());
            a["lastErrAt"] = json!(now);
        }
    });
}
pub fn record_success(shared: &SharedSettings, account_id: &str, now: i64) {
    mutate_account(shared, account_id, |a| {
        a["lastUsed"] = json!(now);
        a["status"] = json!("ok");
        a["failures"] = json!(0);
        a["lastError"] = json!("");
    });
}

/// Pooled DeepAI inference. Direct route only (checked by caller).
pub async fn chat(
    client: &crate::providers::RouteClient,
    settings: &SharedSettings,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    let snapshot0 = settings.lock().unwrap().clone();
    let model = s(&req.model, "upstreamId");
    let meta = catalog_meta(&model);
    let is_responses = meta
        .as_ref()
        .map(|m| s(m, "api") == "openai-responses")
        .unwrap_or(false);
    let endpoint = if is_responses {
        "/responses"
    } else {
        "/chat/completions"
    };
    let require_quota = model_requires_quota(&model);
    let cfg = deepai_state(&snapshot0);
    let mut outbound = if is_responses {
        chat_to_responses(&req.chat, &model)
    } else {
        let mut body = req.chat.clone();
        body["model"] = json!(model);
        body["stream"] = json!(true);
        body
    };
    if !is_responses && cfg.get("presetDesktopShape").and_then(Value::as_bool) == Some(true) {
        outbound = ensure_system(&outbound);
    }
    let limit_bytes = cfg
        .get("contextBodyBytes")
        .and_then(Value::as_i64)
        .unwrap_or(196608);
    let body_bytes = outbound.to_string().len() as i64;
    if limit_bytes > 0 && body_bytes > limit_bytes && s(&cfg, "bodyCapMode") == "reject" {
        return Err(UpstreamError::Gateway(
            400,
            "invalid_request_error",
            format!(
                "Request body ({body_bytes} bytes) exceeds DeepAI's {limit_bytes}-byte context boundary."
            ),
        ));
    }
    let accts = accounts(&snapshot0);
    if accts.is_empty() {
        let (status, ty, message) = no_account_error(&snapshot0, "", require_quota, now_ms());
        return Ok(json_error(status, &ty, &message, None));
    }
    let max_tries = ((cfg.get("maxRetries").and_then(Value::as_i64).unwrap_or(2) + 1) as usize)
        .clamp(1, accts.len() + 3);
    let mut exclude: HashSet<String> = HashSet::new();
    let mut same_retried: HashSet<String> = HashSet::new();
    let mut retry_same = String::new();
    let mut last: Option<ChatResponse> = None;
    let mut last_transport: Option<String> = None;
    for _ in 0..max_tries {
        let snapshot = settings.lock().unwrap().clone();
        let account = if !retry_same.is_empty() {
            let id = retry_same.clone();
            retry_same.clear();
            accounts(&snapshot)
                .into_iter()
                .find(|a| s(a, "id") == id && eligible(a, "", now_ms()))
        } else {
            pick_account(&snapshot, &exclude, "", require_quota, now_ms())
        };
        let Some(account) = account else { break };
        let account_id = s(&account, "id");
        ensure_check_in(client, settings, Some(&req.provider), &account).await;
        let account = accounts(&settings.lock().unwrap().clone())
            .into_iter()
            .find(|a| s(a, "id") == account_id)
            .unwrap_or(account);
        // One attempt, with a desktop-shape fallback retry on shape 400.
        let mut payload = outbound.clone();
        let mut shape_retried = false;
        let (status, content_type, retry_after, raw) = loop {
            let url = model_url(&snapshot, Some(&req.provider), endpoint);
            let body_text = payload.to_string();
            let proof =
                proof_call_tag(&cfg, &s(&account, "checkInNonce"), body_text.as_bytes()).await;
            let mut builder = client.post(url).body(body_text);
            for (k, v) in headers(&snapshot, &account, None, &req.session, &proof, false) {
                builder = builder.header(k, v);
            }
            let resp = match builder.send().await {
                Ok(resp) => resp,
                Err(e) => {
                    mutate_account(settings, &account_id, |a| {
                        a["failures"] = json!(i(a, "failures") + 1);
                    });
                    last_transport = Some(e.to_string());
                    if !same_retried.contains(&account_id) {
                        same_retried.insert(account_id.clone());
                        retry_same = account_id.clone();
                    } else {
                        exclude.insert(account_id.clone());
                    }
                    break (0, String::new(), None, String::new());
                }
            };
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let raw = resp.text().await.unwrap_or_default();
            if (300..400).contains(&status) {
                break (
                    401,
                    "application/json".into(),
                    retry_after,
                    json!({ "error": {
                        "type": "auth_required", "code": "auth_required",
                        "message": format!("upstream redirected the request to the login page (API key invalid or expired, status={status})"),
                    } })
                    .to_string(),
                );
            }
            if !shape_retried
                && endpoint == "/chat/completions"
                && is_shape_400(status, &raw, &parse_error(status, &raw, &content_type).code)
            {
                if let Some(fallback) = chat_body_fallback(&payload) {
                    shape_retried = true;
                    payload = fallback;
                    continue;
                }
            }
            break (status, content_type, retry_after, raw);
        };
        if status == 0 {
            continue;
        }
        let now = now_ms();
        if (200..300).contains(&status) {
            // In-stream error at the head of an SSE answer rotates like
            // an HTTP error (inspectDeepaiSseStart).
            let head_error = if content_type.contains("text/event-stream") {
                raw.replace("\r\n", "\n")
                    .split("\n\n")
                    .filter_map(|block| {
                        let data: Vec<&str> = block
                            .lines()
                            .filter(|l| l.starts_with("data:"))
                            .map(|l| l[5..].strip_prefix(' ').unwrap_or(&l[5..]))
                            .collect();
                        let data = data.join("\n");
                        let data = data.trim().to_string();
                        if data.is_empty() || data == "[DONE]" {
                            return None;
                        }
                        let event: Value = serde_json::from_str(&data).ok()?;
                        let kind = s(&event, "type");
                        if kind == "response.failed"
                            || kind == "error"
                            || event.get("error").is_some()
                        {
                            let error = event
                                .pointer("/response/error")
                                .cloned()
                                .or_else(|| event.get("error").cloned())
                                .unwrap_or_else(|| json!({ "message": "Upstream stream error" }));
                            Some(json!({ "error": error }).to_string())
                        } else if kind == "response.created" || kind == "response.in_progress" {
                            None
                        } else {
                            Some(String::new())
                        }
                    })
                    .next()
                    .filter(|e| !e.is_empty())
            } else {
                None
            };
            if let Some(error_raw) = head_error {
                let error = parse_error(502, &error_raw, "application/json");
                record_failure(settings, &account_id, 502, &error_raw, &error, now);
                exclude.insert(account_id.clone());
                // finalizeOkResponse failure: fresh JSON headers,
                // retry-after preserved from the upstream answer.
                last = Some(ChatResponse {
                    account_id: Some(account_id.clone()),
                    relay: Default::default(),
                    status: 502,
                    content_type: "application/json; charset=utf-8".into(),
                    retry_after: retry_after.clone(),
                    body: Box::pin(futures::stream::once(
                        async move { Ok(Bytes::from(error_raw)) },
                    )),
                });
                continue;
            }
            record_success(settings, &account_id, now);
            let body = if is_responses {
                responses_to_chat_sse(&raw, &content_type, &model)
            } else {
                raw
            };
            return Ok(ChatResponse {
                account_id: Some(account_id.clone()),
                relay: Default::default(),
                status,
                content_type: if is_responses {
                    "text/event-stream; charset=utf-8".into()
                } else if content_type.is_empty() {
                    "application/json".into()
                } else {
                    content_type
                },
                retry_after,
                body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
            });
        }
        let error = parse_error(status, &raw, &content_type);
        last = Some(ChatResponse {
            account_id: Some(account_id.clone()),
            relay: Default::default(),
            status,
            content_type: if content_type.is_empty() {
                "application/json".into()
            } else {
                content_type.clone()
            },
            retry_after: retry_after.clone(),
            body: Box::pin(futures::stream::once({
                let raw = raw.clone();
                async move { Ok(Bytes::from(raw)) }
            })),
        });
        // classifyUpstreamError()
        if error.code == "email_unverified" {
            mutate_account(settings, &account_id, |a| {
                a["status"] = json!("blocked");
                a["lastError"] = json!(error.message);
                a["lastErrAt"] = json!(now);
            });
            exclude.insert(account_id);
            continue;
        }
        if error.code == "social_login_required" {
            mutate_account(settings, &account_id, |a| {
                a["status"] = json!("blocked");
                a["lastError"] = json!(error.message);
                a["lastErrAt"] = json!(now);
            });
            return Ok(last.unwrap());
        }
        if error.code == "machine_required" {
            return Ok(last.unwrap());
        }
        if error.code == "theos_exhausted"
            || raw.to_ascii_lowercase().contains("too many requests today")
        {
            let refresh = parse_refresh_at(&error.refresh_at);
            mutate_account(settings, &account_id, |a| {
                if let Ok(payload) = serde_json::from_str::<Value>(&raw) {
                    capture_check_in(a, &payload, "", now);
                }
                a["quotaUntil"] = json!(if refresh > now {
                    refresh
                } else {
                    now + THEOS_FALLBACK_QUOTA_LOCK_MS
                });
            });
            exclude.insert(account_id);
            continue;
        }
        if status == 426 || error.code == "lane_version_unsupported" {
            // Lane re-probe is /admin/deepai/detect-lane; surface as-is.
            return Ok(last.unwrap());
        }
        if status == 409 && error.code == "session_busy" {
            exclude.insert(account_id);
            continue;
        }
        if (status == 401 || status == 403 || status == 429 || status >= 500)
            && matches!(status, 500 | 502 | 503 | 504)
            && !same_retried.contains(&account_id)
        {
            same_retried.insert(account_id.clone());
            record_failure(settings, &account_id, status, &raw, &error, now);
            retry_same = account_id;
            continue;
        }
        if status == 401 || status == 403 || status == 429 || status >= 500 {
            record_failure(settings, &account_id, status, &raw, &error, now);
            exclude.insert(account_id);
            continue;
        }
        return Ok(last.unwrap());
    }
    if let Some(last) = last {
        return Ok(last);
    }
    if let Some(message) = last_transport {
        return Ok(json_error(502, "upstream_error", &message, None));
    }
    let snapshot = settings.lock().unwrap().clone();
    let (status, ty, message) = no_account_error(&snapshot, "", require_quota, now_ms());
    Ok(json_error(status, &ty, &message, None))
}

#[cfg(test)]
mod machine_id_tests {
    use super::valid_linux_machine_id;
    #[test]
    fn strict_32_hex_nonzero() {
        assert!(valid_linux_machine_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_linux_machine_id("00000000000000000000000000000000"));
        assert!(!valid_linux_machine_id("0123456789abcdef"));
        assert!(!valid_linux_machine_id("0123456789abcdef0123456789abcdeg"));
        assert!(!valid_linux_machine_id(""));
    }
}
