//! Freebuff provider (upstream 0.8.0-beta.3 `backend/freebuff*.ts`):
//! model catalog (compiled baseline + server-driven dynamic catalog
//! with rotating `fbm1.*` handles), credential pool with 3-state
//! circuit breaker, web-cookie / bearer / workspace transports,
//! Ed25519 device signing, official-tool wire translation, hosted
//! tools, ads/sessions, account probe, CLI login helpers, workspace
//! cloud turns and the device-execution worker (read-only + opt-in
//! full tools, receipt journal).
//!
//! Integration contract (coordinator wires lib.rs/providers.rs/
//! settings.rs/gateway.rs/admin.rs/background.rs):
//! - provider kind/id `freebuff`, base `https://freebuff.com`;
//! - [`catalog`] is the sync discover() entry (dynamic rows come from
//!   the in-process catalog cache refreshed by chat/probe/admin/
//!   maintenance, exactly like the original's manager);
//! - [`chat`] matches the pooled-provider dispatch shape
//!   (`providers_deepai::chat`) plus `state_dir` for the device key
//!   file and workspace pending journal;
//! - all upstream traffic rides the caller's [`RouteClient`] exit
//!   plan: non-direct routes fail closed in `RouteClient::planned`,
//!   never a silent direct dial; env proxies apply only inside the
//!   direct plan (transport.rs semantics);
//! - secrets (account tokens, fingerprintHash, workspace cookie,
//!   device-worker bearer, device private key) never appear in
//!   public shapes; export is the one deliberate exception, as in
//!   the original admin route.
//!
//! Honest gaps vs the TS original are listed at the bottom of this
//! module doc in `GAPS` and in the port report; nothing here fakes
//! an upstream success.

use crate::gateway::{iso_now, now_ms};
use crate::providers::{ChatRequest, ChatResponse, RouteClient, SharedSettings, UpstreamError};
use crate::settings::{new_uuid, redact_error};
use base64::Engine;
use bytes::Bytes;
use futures::StreamExt;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const FREEBUFF_ID: &str = "freebuff";
pub const FREEBUFF_BASE: &str = "https://freebuff.com";
pub const WEB_HOST: &str = "https://freebuff.com";
pub const CODEBUFF_API_BASE: &str = "https://www.codebuff.com";
pub const ROOT_AGENT_ID: &str = "base2-free";
pub const CATALOG_ROOT_AGENT_ID: &str = "base3-free-catalog";
pub const DEFAULT_FREEBUFF_MODEL: &str = "z-ai/glm-5.3-flash";
pub const DEFAULT_CLI_VERSION: &str = "0.2.39";
pub const DESKTOP_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";
pub const CODEBUFF_HEADER_UA: &str =
    "ai-sdk/openai-compatible/0.0.0-test/codebuff ai-sdk/provider-utils/3.0.25 runtime/browser";
pub const DESKTOP_BELOW_CHAT: &str = "Desktop-Below-Chat";
pub const SESSION_POLL_INTERVAL_SEC: i64 = 5;
pub const SESSION_HEARTBEAT_INTERVAL_SEC: i64 = 45;
pub const FAILURE_THRESHOLD: i64 = 4;
pub const HALF_OPEN_SUCCESS_TO_CLOSE: i64 = 2;
pub const BASE_COOLDOWN_MS: i64 = 60_000;
pub const MAX_COOLDOWN_MS: i64 = 600_000;
pub const FREEBUFF_CATALOG_STALE_ERROR: &str = "freebuff_catalog_stale";
pub const FREEBUFF_MODEL_HANDLE_PREFIX: &str = "fbm1.";
pub const DEFAULT_FALLBACK_CHAIN: &[&str] = &[
    "deepseek/deepseek-v4-flash",
    "z-ai/glm-5.3-flash",
    "mimo/mimo-v2.5",
    "google/gemini-3.1-flash-lite",
];
pub const SUB_AGENTS: &[(&str, &str)] = &[
    ("file-picker", "google/gemini-3.1-flash-lite"),
    ("researcher-web", "google/gemini-3.8-flash"),
    ("basher", "google/gemini-3.8-flash"),
    ("browser-use", "google/gemini-3.8-flash"),
];

/// Known divergences from the TS original (never silently faked).
pub const GAPS: &[&str] = &[
    "gzip request bodies use a fixed-Huffman DEFLATE encoder written here (no flate2 dep); bytes differ from zlib level 6 but are valid gzip",
    "Ed25519 is a pure-Rust implementation in this module (no ed25519-dalek dep in Cargo.toml); verified against RFC 8032 vectors",
    "x-fb-timezone comes from TZ//etc/localtime, not Intl; non-geographic zones are omitted as in the original",
    "chat accounting hooks (GenerationAccounting) have no Rust counterpart in ChatRequest; account attribution is via pool lastUsed/status only",
    "workspace/device-worker/login background tasks need the coordinator to pass route+state_dir+persist (see start_maintenance); they fail closed without a usable exit plan",
    "code_search pattern is literal substring (flags i = case-insensitive), not a JS RegExp",
];

#[derive(Debug, Clone)]
pub struct FbError {
    pub status: u16,
    pub ty: String,
    pub message: String,
}
impl FbError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        FbError {
            status,
            ty: "gateway_error".into(),
            message: message.into(),
        }
    }
    pub fn typed(status: u16, ty: &str, message: impl Into<String>) -> Self {
        FbError {
            status,
            ty: ty.into(),
            message: message.into(),
        }
    }
}
impl std::fmt::Display for FbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for FbError {}
pub type FbResult<T> = Result<T, FbError>;
pub type PersistFn = Arc<dyn Fn() + Send + Sync>;

pub fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn i64_of(v: &Value, field: &str) -> i64 {
    v.get(field).and_then(Value::as_i64).unwrap_or(0)
}
fn f64_of(v: &Value, field: &str) -> Option<f64> {
    v.get(field)
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(x)) => !x.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(_) => true,
    }
}
fn js_string(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}
fn trim_slash(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}
pub fn percent_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
pub fn base64_url_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}
pub fn base64_url_decode(value: &str) -> Option<Vec<u8>> {
    let mut text = value.replace('-', "+").replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}
fn sha256_hex(data: &[u8]) -> String {
    crate::vault::to_hex(&Sha256::digest(data))
}
/// Parse an ISO-8601 timestamp to epoch ms (the shapes upstream and
/// settings use: `...Z` or `±HH:MM` offsets, optional fraction).
pub fn parse_iso_ms(raw: &str) -> Option<i64> {
    let text = raw.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let num = |a: usize, b: usize| text.get(a..b)?.parse::<i64>().ok();
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let (hh, mm, ss) = if bytes.len() > 10 {
        (num(11, 13)?, num(14, 16)?, num(17, 19).unwrap_or(0))
    } else {
        (0, 0, 0)
    };
    let mut idx = 19.min(bytes.len());
    let mut ms = 0i64;
    if bytes.get(idx) == Some(&b'.') {
        let start = idx + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        let frac = &text[start..end];
        let mut digits = frac.chars().take(3).collect::<String>();
        while digits.len() < 3 {
            digits.push('0');
        }
        ms = digits.parse().unwrap_or(0);
        idx = end;
    }
    let mut offset_ms = 0i64;
    match bytes.get(idx) {
        None | Some(b'Z') | Some(b'z') => {}
        Some(sign @ (b'+' | b'-')) => {
            let rest = &text[idx + 1..];
            let (oh, om) = match rest.split_once(':') {
                Some((h, m)) => (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?),
                None if rest.len() == 4 => (rest[..2].parse().ok()?, rest[2..].parse().ok()?),
                None => (rest.parse::<i64>().ok()?, 0),
            };
            offset_ms = (oh * 60 + om) * 60_000;
            if *sign == b'-' {
                offset_ms = -offset_ms;
            }
        }
        _ => return None,
    }
    // days from civil (Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + hh) * 60 + mm) * 60_000 + ss * 1000 + ms - offset_ms)
}
fn civil_from_ms(now: i64) -> (i64, u32, u32, i64) {
    let days = now.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d, days)
}
fn utc_hour(now: i64) -> i64 {
    now.rem_euclid(86_400_000) / 3_600_000
}
fn utc_weekday(now: i64) -> i64 {
    // 1970-01-01 was a Thursday (4 with Sunday=0).
    (now.div_euclid(86_400_000) + 4).rem_euclid(7)
}

// --- models (freebuff-models.ts) ---------------------------------------------

const EFFORTS_GLM: &[&str] = &["low", "high", "max"];
const EFFORTS_FULL: &[&str] = &["low", "medium", "high", "xhigh", "max"];
const EFFORTS_MUSE: &[&str] = &["minimal", "low", "medium", "high", "xhigh"];

#[derive(Clone, Copy)]
struct ModelStatic {
    id: &'static str,
    display: &'static str,
    agent: &'static str,
    premium: bool,
    multimodal: bool,
    available: bool,
    context: i64,
    efforts: Option<&'static [&'static str]>,
    default_effort: Option<&'static str>,
    fallback: Option<&'static str>,
}
#[allow(clippy::too_many_arguments)] // compiled catalog row constructor
const fn m(
    id: &'static str,
    display: &'static str,
    agent: &'static str,
    premium: bool,
    multimodal: bool,
    available: bool,
    context: i64,
    efforts: Option<&'static [&'static str]>,
    default_effort: Option<&'static str>,
    fallback: Option<&'static str>,
) -> ModelStatic {
    ModelStatic {
        id,
        display,
        agent,
        premium,
        multimodal,
        available,
        context,
        efforts,
        default_effort,
        fallback,
    }
}
const FREEBUFF_MODELS: &[ModelStatic] = &[
    m(
        "z-ai/glm-5.3-flash",
        "GLM 5.3 Flash",
        ROOT_AGENT_ID,
        false,
        true,
        true,
        128000,
        Some(EFFORTS_GLM),
        Some("high"),
        None,
    ),
    m(
        "google/gemini-3.1-flash-lite",
        "Gemini 3.1 Flash Lite",
        "file-picker",
        false,
        true,
        true,
        1000000,
        Some(EFFORTS_FULL),
        None,
        None,
    ),
    m(
        "google/gemini-3.5-flash-lite",
        "Gemini 3.5 Flash Lite",
        ROOT_AGENT_ID,
        false,
        true,
        true,
        1000000,
        Some(EFFORTS_FULL),
        None,
        None,
    ),
    m(
        "deepseek/deepseek-v4-flash",
        "DeepSeek V4.1 Flash",
        ROOT_AGENT_ID,
        false,
        false,
        true,
        1000000,
        Some(EFFORTS_GLM),
        Some("high"),
        Some("openai/gpt-5.6-luna"),
    ),
    m(
        "deepseek/deepseek-v4-flash-max",
        "DeepSeek V4.1 Flash Fast",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        1000000,
        Some(EFFORTS_GLM),
        Some("max"),
        None,
    ),
    m(
        "deepseek/deepseek-v4-pro-max",
        "DeepSeek V4 Pro Max",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        256000,
        Some(EFFORTS_GLM),
        None,
        None,
    ),
    m(
        "openai/gpt-5.6-luna",
        "GPT-5.6 Luna",
        ROOT_AGENT_ID,
        true,
        true,
        true,
        128000,
        Some(EFFORTS_FULL),
        None,
        None,
    ),
    m(
        "openai/gpt-5.6-luna-es",
        "GPT-5.6 Luna ES",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        128000,
        Some(EFFORTS_FULL),
        None,
        None,
    ),
    m(
        "openai/gpt-5.6-luna-max",
        "GPT-5.6 Luna Max",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        128000,
        Some(EFFORTS_FULL),
        None,
        None,
    ),
    m(
        "upstage/solar-pro4",
        "Solar Pro 4",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        500000,
        None,
        None,
        None,
    ),
    m(
        "meta/muse-spark-1.2-contributor",
        "Muse Spark 1.2",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        128000,
        Some(EFFORTS_MUSE),
        None,
        Some("deepseek/deepseek-v4-flash"),
    ),
    m(
        "anthropic/claude-fable-5",
        "Claude Fable 5",
        ROOT_AGENT_ID,
        true,
        true,
        true,
        200000,
        Some(EFFORTS_FULL),
        None,
        None,
    ),
    m(
        "crof/kimi-k3-eco",
        "Kimi K3 Eco",
        ROOT_AGENT_ID,
        true,
        false,
        true,
        128000,
        None,
        None,
        None,
    ),
    m(
        "google/gemini-3.8-flash",
        "Gemini 3.8 Flash",
        "researcher-web",
        true,
        true,
        false,
        1000000,
        Some(EFFORTS_FULL),
        None,
        Some("google/gemini-3.1-flash-lite"),
    ),
    m(
        "deepseek/deepseek-v4-pro",
        "DeepSeek V4 Pro",
        ROOT_AGENT_ID,
        true,
        false,
        false,
        256000,
        Some(EFFORTS_GLM),
        None,
        Some("z-ai/glm-5.3-flash"),
    ),
    m(
        "minimax/minimax-m3",
        "MiniMax M3",
        ROOT_AGENT_ID,
        true,
        true,
        false,
        128000,
        None,
        None,
        Some("z-ai/glm-5.3-flash"),
    ),
    m(
        "meta/muse-spark-1.3-contributor",
        "Muse Spark 1.3",
        ROOT_AGENT_ID,
        true,
        false,
        false,
        128000,
        Some(EFFORTS_MUSE),
        None,
        Some("deepseek/deepseek-v4-flash"),
    ),
    m(
        "stealth/ox-alpha",
        "Ox Alpha",
        ROOT_AGENT_ID,
        false,
        true,
        false,
        128000,
        Some(EFFORTS_GLM),
        None,
        Some("z-ai/glm-5.3-flash"),
    ),
    m(
        "z-ai/glm-5.2",
        "GLM 5.2",
        ROOT_AGENT_ID,
        true,
        false,
        false,
        128000,
        None,
        None,
        Some("z-ai/glm-5.3-flash"),
    ),
    m(
        "mimo/mimo-v2.5",
        "MiMo v2.6 Flash",
        ROOT_AGENT_ID,
        false,
        true,
        true,
        128000,
        None,
        None,
        None,
    ),
];
const FREEBUFF_CLI_EXTRAS: &[ModelStatic] = &[
    m(
        "deepseek/deepseek-v4-flash-fast",
        "DeepSeek V4.1 Flash Fast",
        CATALOG_ROOT_AGENT_ID,
        true,
        false,
        true,
        1000000,
        Some(EFFORTS_GLM),
        Some("max"),
        Some("deepseek/deepseek-v4-flash"),
    ),
    m(
        "mimo/mimo-v2.6-pro",
        "MiMo 2.6 Pro",
        CATALOG_ROOT_AGENT_ID,
        true,
        true,
        true,
        256000,
        None,
        None,
        Some("mimo/mimo-v2.5"),
    ),
    m(
        "openai/gpt-6-luna",
        "GPT-6 Luna",
        CATALOG_ROOT_AGENT_ID,
        true,
        true,
        true,
        256000,
        Some(EFFORTS_FULL),
        Some("medium"),
        Some("deepseek/deepseek-v4-flash"),
    ),
    m(
        "openai/gpt-6.1-sol",
        "GPT-6.1 Sol",
        CATALOG_ROOT_AGENT_ID,
        true,
        true,
        true,
        256000,
        Some(EFFORTS_FULL),
        Some("high"),
        Some("openai/gpt-6-luna"),
    ),
    m(
        "openai/gpt-6.1-terra",
        "GPT-6.1 Terra",
        CATALOG_ROOT_AGENT_ID,
        true,
        true,
        true,
        256000,
        Some(EFFORTS_FULL),
        Some("high"),
        Some("openai/gpt-6-luna"),
    ),
    m(
        "upstage/solar-mini-4.5",
        "Solar Mini 4.5",
        CATALOG_ROOT_AGENT_ID,
        false,
        false,
        true,
        500000,
        None,
        None,
        Some("deepseek/deepseek-v4-flash"),
    ),
    m(
        "google/gemini-4-argon",
        "Gemini 4 Argon",
        CATALOG_ROOT_AGENT_ID,
        true,
        true,
        true,
        1000000,
        Some(EFFORTS_FULL),
        Some("high"),
        Some("google/gemini-3.1-flash-lite"),
    ),
    m(
        "fbc/claude-haiku-5.5",
        "Claude Haiku 5.5",
        CATALOG_ROOT_AGENT_ID,
        true,
        true,
        true,
        200000,
        Some(EFFORTS_FULL),
        None,
        Some("deepseek/deepseek-v4-flash"),
    ),
];
fn all_static_models() -> impl Iterator<Item = &'static ModelStatic> {
    FREEBUFF_MODELS.iter().chain(FREEBUFF_CLI_EXTRAS.iter())
}
pub fn legacy_model_digest(model_id: &str) -> String {
    sha256_hex(model_id.as_bytes())
}
pub fn find_compiled_id_for_legacy_digests(digests: &[String]) -> Option<&'static str> {
    if digests.is_empty() {
        return None;
    }
    let set: HashSet<String> = digests
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();
    all_static_models()
        .find(|model| set.contains(&legacy_model_digest(model.id)))
        .map(|model| model.id)
}
pub fn is_beijing_weekend(now: i64) -> bool {
    let day = utc_weekday(now + 8 * 3_600_000);
    day == 0 || day == 6
}
pub fn is_deepseek_expensive_window(now: i64) -> bool {
    !is_beijing_weekend(now) && utc_hour(now) < 10
}
pub fn deepseek_expensive_window_ends_at(now: i64) -> String {
    let day_start = now.div_euclid(86_400_000) * 86_400_000;
    iso_now(day_start + 10 * 3_600_000)
}
pub fn availability_now(availability: &str, now: i64) -> bool {
    if availability == "off_peak_only" {
        !is_deepseek_expensive_window(now)
    } else {
        true
    }
}
fn static_meta(model: &ModelStatic, now: i64) -> Value {
    // Compiled rows are all availability "always" in beta.3.
    let available_now = model.available;
    let mut out = json!({
        "id": model.id, "displayName": model.display, "agent": model.agent,
        "premium": model.premium, "multimodal": model.multimodal,
        "available": model.available, "availability": "always",
        "contextWindow": if model.context == 0 { 128000 } else { model.context },
        "efforts": model.efforts.map(|e| json!(e)),
        "fallback": model.fallback,
        "availableNow": available_now, "availableAt": Value::Null,
        "source": "compiled",
    });
    if let Some(effort) = model.default_effort {
        out["defaultEffort"] = json!(effort);
    }
    let _ = now;
    out
}
pub fn model_meta_for(id: &str, now: i64) -> Option<Value> {
    all_static_models()
        .find(|model| model.id == id)
        .map(|model| static_meta(model, now))
}
/// `listFreebuffModels()`: live rows first (legacy-digest id mapping),
/// then compiled rows not already seen; prices by key then id.
pub fn list_models(now: i64, live_rows: &[Value], prices: Option<&Value>) -> Vec<Value> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<Value> = Vec::new();
    for row in live_rows {
        let digests: Vec<String> = row
            .get("legacyDigests")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let id = find_compiled_id_for_legacy_digests(&digests)
            .map(str::to_string)
            .unwrap_or_else(|| s(row, "key"));
        if id.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        let efforts: Value = match row.get("efforts").and_then(Value::as_array) {
            Some(list) if !list.is_empty() => Value::Array(list.clone()),
            _ if !s(row, "reasoningEffort").is_empty() => json!([s(row, "reasoningEffort")]),
            _ => Value::Null,
        };
        let locked = s(row, "access") == "locked";
        let price = prices.and_then(|p| {
            p.get(s(row, "key"))
                .and_then(Value::as_f64)
                .or_else(|| p.get(id.as_str()).and_then(Value::as_f64))
        });
        let mut meta = json!({
            "id": id, "displayName": s(row, "displayName"), "agent": CATALOG_ROOT_AGENT_ID,
            "premium": truthy(row.get("premium")), "multimodal": truthy(row.get("multimodal")),
            "available": !locked, "availability": "always",
            "contextWindow": row.get("contextWindow").and_then(Value::as_i64).filter(|c| *c > 0).unwrap_or(128000),
            "efforts": efforts, "fallback": Value::Null,
            "availableNow": !locked, "availableAt": Value::Null,
            "source": "live", "catalogKey": s(row, "key"),
            "access": if locked { "locked" } else { "open" },
            "priceFreebucks": price,
            "badges": row.get("badges").cloned().unwrap_or_else(|| json!([])),
        });
        let default_effort = {
            let d = s(row, "defaultEffort");
            if d.is_empty() {
                s(row, "reasoningEffort")
            } else {
                d
            }
        };
        if !default_effort.is_empty() {
            meta["defaultEffort"] = json!(default_effort);
        }
        out.push(meta);
    }
    for model in all_static_models() {
        if !seen.insert(model.id.to_string()) {
            continue;
        }
        let mut meta = static_meta(model, now);
        if let Some(price) = prices.and_then(|p| p.get(model.id)).and_then(Value::as_f64) {
            meta["priceFreebucks"] = json!(price);
        }
        out.push(meta);
    }
    out
}
pub fn resolve_model(requested: &str, fallback_chain: &[String], now: i64) -> String {
    let clean = requested.trim();
    if let Some(meta) = model_meta_for(clean, now) {
        if truthy(meta.get("availableNow")) {
            return clean.to_string();
        }
        if let Some(fb) = meta.get("fallback").and_then(Value::as_str) {
            if let Some(fb_meta) = model_meta_for(fb, now) {
                if truthy(fb_meta.get("availableNow")) {
                    return fb.to_string();
                }
            }
        }
    }
    let chain: Vec<String> = if fallback_chain.is_empty() {
        DEFAULT_FALLBACK_CHAIN
            .iter()
            .map(|x| x.to_string())
            .collect()
    } else {
        fallback_chain.to_vec()
    };
    for candidate in &chain {
        if let Some(meta) = model_meta_for(candidate, now) {
            if truthy(meta.get("availableNow")) {
                return candidate.clone();
            }
        }
    }
    if let Some(meta) = model_meta_for(DEFAULT_FREEBUFF_MODEL, now) {
        if truthy(meta.get("availableNow")) {
            return DEFAULT_FREEBUFF_MODEL.to_string();
        }
    }
    if clean.is_empty() {
        DEFAULT_FREEBUFF_MODEL.to_string()
    } else {
        clean.to_string()
    }
}
pub fn allowed_efforts(model: &str) -> Option<Vec<&'static str>> {
    if let Some(found) = all_static_models().find(|x| x.id == model) {
        return found.efforts.map(|e| e.to_vec());
    }
    if model.starts_with("deepseek/")
        || model.starts_with("z-ai/glm")
        || model.starts_with("stealth/ox-alpha")
    {
        return Some(EFFORTS_GLM.to_vec());
    }
    if model.starts_with("openai/gpt-5.6")
        || model.starts_with("openai/gpt-6")
        || model.starts_with("google/gemini-3.8")
        || model.starts_with("google/gemini-4")
        || model.starts_with("anthropic/claude-")
        || model.starts_with("fbc/claude-")
    {
        return Some(EFFORTS_FULL.to_vec());
    }
    if model.starts_with("meta/muse-spark") {
        return Some(EFFORTS_MUSE.to_vec());
    }
    None
}
pub fn supports_reasoning(model: &str) -> bool {
    allowed_efforts(model)
        .map(|e| !e.is_empty())
        .unwrap_or(false)
}
/// `freebuffCatalogEntries()` — discover() shape.
pub fn catalog_entries(
    workspace_only_model: Option<&str>,
    live_rows: &[Value],
    now: i64,
) -> Vec<Value> {
    if let Some(ws) = workspace_only_model
        .map(str::trim)
        .filter(|x| !x.is_empty())
    {
        return vec![json!({
            "id": ws, "name": ws, "context_length": 128000, "maxOutput": 16384,
            "reasoning": supports_reasoning(ws), "tool_call": false,
            "modalities": { "input": ["text"] },
        })];
    }
    list_models(now, live_rows, None)
        .iter()
        .map(|model| {
            let multimodal = truthy(model.get("multimodal"));
            json!({
                "id": s(model, "id"),
                "name": ({ let n = s(model, "displayName"); if n.is_empty() { s(model, "id") } else { n } }),
                "context_length": model.get("contextWindow").and_then(Value::as_i64).filter(|c| *c > 0).unwrap_or(128000),
                "maxOutput": 16384,
                "reasoning": model.get("efforts").and_then(Value::as_array).map(|a| !a.is_empty()).unwrap_or(false),
                "tool_call": true,
                "modalities": { "input": if multimodal { json!(["text", "image"]) } else { json!(["text"]) } },
            })
        })
        .collect()
}

// --- credential pool (freebuff-pool.ts) --------------------------------------

#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    pub state: String,
    pub consecutive_failures: i64,
    pub half_open_successes: i64,
    pub open_until: Option<i64>,
    pub probing: bool,
    pub trips: i64,
    pub last_reason: Option<String>,
}
impl Default for CircuitBreaker {
    fn default() -> Self {
        CircuitBreaker {
            state: "closed".into(),
            consecutive_failures: 0,
            half_open_successes: 0,
            open_until: None,
            probing: false,
            trips: 0,
            last_reason: None,
        }
    }
}
impl CircuitBreaker {
    pub fn can_allow(&self, now: i64) -> bool {
        match self.state.as_str() {
            "closed" => true,
            "half_open" => !self.probing,
            _ => self.open_until.map(|until| now >= until).unwrap_or(false),
        }
    }
    pub fn allow(&mut self, now: i64) -> bool {
        match self.state.as_str() {
            "closed" => true,
            "half_open" => {
                if self.probing {
                    false
                } else {
                    self.probing = true;
                    true
                }
            }
            _ => {
                if self.open_until.map(|until| now >= until).unwrap_or(false) {
                    self.state = "half_open".into();
                    self.half_open_successes = 0;
                    self.probing = true;
                    true
                } else {
                    false
                }
            }
        }
    }
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.probing = false;
        if self.state == "half_open" {
            self.half_open_successes += 1;
            if self.half_open_successes >= HALF_OPEN_SUCCESS_TO_CLOSE {
                self.state = "closed".into();
                self.open_until = None;
                self.half_open_successes = 0;
            }
        }
    }
    pub fn release_probe(&mut self) {
        self.probing = false;
    }
    pub fn record_failure(&mut self, reason: &str, now: i64) {
        self.consecutive_failures += 1;
        self.last_reason = Some(reason.to_string());
        self.probing = false;
        if self.state == "half_open"
            || (self.state == "closed" && self.consecutive_failures >= FAILURE_THRESHOLD)
        {
            self.trip(reason, now);
        }
    }
    pub fn trip(&mut self, reason: &str, now: i64) {
        self.trips += 1;
        self.state = "open".into();
        self.consecutive_failures = FAILURE_THRESHOLD;
        self.half_open_successes = 0;
        self.probing = false;
        let shift = (self.trips.min(5) - 1).max(0);
        let cooldown = (BASE_COOLDOWN_MS << shift).min(MAX_COOLDOWN_MS);
        self.open_until = Some(now + cooldown);
        self.last_reason = Some(reason.to_string());
    }
    pub fn force_cooldown(&mut self, seconds: i64, reason: &str, now: i64) {
        self.trips += 1;
        self.state = "open".into();
        self.consecutive_failures = FAILURE_THRESHOLD;
        self.half_open_successes = 0;
        self.probing = false;
        let ms = (seconds * 1000).clamp(1000, MAX_COOLDOWN_MS);
        self.open_until = Some(now + ms);
        self.last_reason = Some(reason.to_string());
    }
    pub fn reset(&mut self) {
        self.state = "closed".into();
        self.consecutive_failures = 0;
        self.half_open_successes = 0;
        self.open_until = None;
        self.probing = false;
        self.last_reason = None;
    }
    pub fn snapshot(&self, now: i64) -> Value {
        let cooldown_seconds = self
            .open_until
            .filter(|until| *until > now)
            .map(|until| ((until - now) as f64 / 1000.0).ceil() as i64);
        let effective =
            if self.state == "open" && self.open_until.map(|until| now >= until).unwrap_or(false) {
                "half_open"
            } else {
                self.state.as_str()
            };
        json!({
            "state": effective,
            "consecutiveFailures": self.consecutive_failures,
            "halfOpenSuccesses": self.half_open_successes,
            "openUntil": self.open_until,
            "cooldownSeconds": cooldown_seconds,
            "probing": self.probing,
            "trips": self.trips,
            "lastReason": self.last_reason,
        })
    }
}

pub fn fnv1a64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
fn hex64(n: u64) -> String {
    format!("{n:016x}")
}
pub fn cred_id(token: &str) -> String {
    hex64(fnv1a64(token.trim()))
}
pub fn mask_secret(token: &str) -> String {
    let text = token.trim();
    if text.chars().count() <= 10 {
        return "***".into();
    }
    let first: String = text.chars().take(6).collect();
    let last: String = text
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{first}...{last}")
}
pub fn looks_like_cookie(raw: &str) -> bool {
    let text = raw.trim();
    text.contains("session-token") || text.contains(".next-auth") || text.contains("callback-url")
}
pub fn detect_credential_kind(raw: &str) -> &'static str {
    if looks_like_cookie(raw) {
        "cookie"
    } else {
        "bearer"
    }
}
fn session_seed(cookie: &str) -> String {
    for part in cookie.split(';') {
        let text = part.trim();
        if let Some(rest) = text.strip_prefix("__Secure-next-auth.session-token=") {
            return rest.to_string();
        }
    }
    cookie.to_string()
}
pub fn instance_id_for_cookie(cookie: &str) -> String {
    let seed = session_seed(cookie);
    let hex = format!(
        "{}{}",
        hex64(fnv1a64(&seed)),
        hex64(fnv1a64(&format!("{seed}#instance")))
    );
    format!(
        "{}-{}-4{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[13..16],
        &hex[16..20],
        &hex[20..32]
    )
}
pub fn gravity_context_for_cookie(cookie: &str) -> Value {
    let seed = session_seed(cookie);
    let v = fnv1a64(&seed);
    let v2 = fnv1a64(&format!("{seed}#client-ctx"));
    let pick = |salt: i64, lo: u64, hi: u64| -> u64 {
        lo + fnv1a64(&format!("{seed}#{salt}")) % (hi - lo + 1)
    };
    let dpr = [1.0f64, 1.25, 1.5, 2.0][(v2 % 4) as usize];
    let mem = [8i64, 16, 16, 32, 32][(v % 5) as usize];
    let hw = [4i64, 8, 12, 16, 24][(v2 % 5) as usize];
    let v_left = &hex64(v.rotate_left(21))[..8];
    let v_right = hex64(v.rotate_right(13));
    let v_xor = &hex64(v ^ 0x9e37_79b9_7f4a_7c15)[..8];
    json!({
        "user_data": {
            "visitor_id": format!("gruid_{}{}", hex64(v), v_left),
            "session_id": format!("gr_sess_{}{}", v_right, v_xor),
            "client_user_agent": DESKTOP_UA,
        },
        "event_source_url": "https://freebuff.com/chat",
        "client_context": {
            "timezone": "Asia/Shanghai",
            "screen": { "width": pick(1, 1366, 2560), "height": pick(2, 768, 1440),
                        "color_depth": 24, "pixel_depth": 24 },
            "viewport": { "width": pick(3, 1024, 1600), "height": pick(4, 720, 1000) },
            "device_pixel_ratio": dpr,
            "platform": "Windows",
            "device_memory": mem,
            "hardware_concurrency": hw,
            "max_touch_points": Value::Null,
            "connection": { "effective_type": "4g", "downlink": 8.3, "rtt": 250, "save_data": false },
            "font": "Arial",
            "webgl": Value::Null,
            "fonts": ["Arial", "Segoe UI", "Consolas"],
            "audio_fingerprint": "0",
            "navigator_ext": { "languages": ["zh-CN", "zh"], "webdriver": false,
                               "pdf_viewer": true, "cookies_enabled": true },
            "math_fingerprint": "0",
        },
    })
}

#[derive(Default)]
struct RuntimeEntry {
    breaker: CircuitBreaker,
    score: i64,
    last_ok_at: i64,
}
static RUNTIME: Mutex<Option<HashMap<String, RuntimeEntry>>> = Mutex::new(None);
fn with_runtime<T>(f: impl FnOnce(&mut HashMap<String, RuntimeEntry>) -> T) -> T {
    let mut guard = RUNTIME.lock().unwrap();
    f(guard.get_or_insert_with(HashMap::new))
}
pub fn reset_runtime_for_tests() {
    with_runtime(|map| map.clear());
    if let Some(map) = CATALOGS.lock().unwrap().as_mut() {
        map.clear();
    }
    if let Some(map) = SESSIONS.lock().unwrap().as_mut() {
        map.clear();
    }
    reset_gzip_refusal_for_tests();
}

/// `freebuffState()` read view: defaults merged under saved settings.
/// Does not mutate; [`ensure_state`] materializes (incl. installId).
pub fn freebuff_state(settings: &Value) -> Value {
    let mut out = json!({
        "accounts": [],
        "transportMode": "auto",
        "baseUrl": CODEBUFF_API_BASE,
        "webHost": FREEBUFF_BASE,
        "fallbackChain": DEFAULT_FALLBACK_CHAIN,
        "keepalive": false,
        "threadCleanupIntervalSec": 0,
        "requestTimeoutMs": 120000,
        "catalogEnabled": true,
        "deviceSigningEnabled": true,
        "compressRequests": true,
        "multiSession": true,
        "cliVersion": DEFAULT_CLI_VERSION,
        "installId": "",
    });
    if let Some(saved) = settings.get("freebuff").and_then(Value::as_object) {
        for (key, value) in saved {
            out[key] = value.clone();
        }
    }
    if out.get("accounts").and_then(Value::as_array).is_none() {
        out["accounts"] = json!([]);
    }
    out
}
/// Materialize `settings.freebuff` defaults in place (original
/// `freebuffState()` side effect). Returns true when changed.
pub fn ensure_state(settings: &mut Value) -> bool {
    let snapshot = settings.clone();
    let mut state = freebuff_state(&snapshot);
    let mut changed = settings.get("freebuff").is_none();
    if s(&state, "installId").is_empty() {
        state["installId"] = json!(new_uuid());
        changed = true;
    }
    if changed {
        if let Some(obj) = settings.as_object_mut() {
            obj.insert("freebuff".into(), state);
        }
    }
    changed
}
pub fn accounts(settings: &Value) -> Vec<Value> {
    freebuff_state(settings)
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
                .find(|p| s(p, "kind") == "freebuff" || s(p, "id") == FREEBUFF_ID)
                .cloned()
        })
}
pub fn web_host_of(settings: &Value) -> String {
    let host = trim_slash(&s(&freebuff_state(settings), "webHost"));
    if host.is_empty() {
        WEB_HOST.to_string()
    } else {
        host
    }
}
/// Auth (cli/code, cli/status, cli/logout, browser login) lives on
/// freebuff.com since Codebuff shut down (2026-12-01) and was
/// replaced by Freebuff: issuing the code on www.codebuff.com
/// returns a legacy Codebuff login page whose approval never binds
/// to the Freebuff account, so polling stays 401 until expiry.
/// The model/session API still only answers on www.codebuff.com
/// (freebuff.com 404s those paths), so `codebuff_base_of` stays.
pub fn auth_base_of(settings: &Value) -> String {
    match web_host_of(settings).as_str() {
        "https://codebuff.com" | "https://www.codebuff.com" | "https://www.freebuff.com" => {
            FREEBUFF_BASE.to_string()
        }
        other => other.to_string(),
    }
}
pub fn codebuff_base_of(settings: &Value) -> String {
    let raw = trim_slash(&s(&freebuff_state(settings), "baseUrl"));
    let raw = if raw.is_empty() {
        CODEBUFF_API_BASE.to_string()
    } else {
        raw
    };
    if raw == "https://codebuff.com" {
        CODEBUFF_API_BASE.to_string()
    } else {
        raw
    }
}
pub fn cli_version_of(settings: &Value) -> String {
    let version = s(&freebuff_state(settings), "cliVersion")
        .trim()
        .to_string();
    if version.is_empty() {
        DEFAULT_CLI_VERSION.to_string()
    } else {
        version
    }
}
fn fallback_chain(settings: &Value) -> Vec<String> {
    freebuff_state(settings)
        .get("fallbackChain")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
pub fn public_account(account: &Value, now: i64) -> Value {
    let id = s(account, "id");
    let (score, last_ok, snap) = with_runtime(|map| {
        let entry = map.entry(id.clone()).or_default();
        (entry.score, entry.last_ok_at, entry.breaker.snapshot(now))
    });
    json!({
        "id": id,
        "name": s(account, "name"),
        "kind": s(account, "kind"),
        "tokenHint": mask_secret(&s(account, "token")),
        "enabled": truthy(account.get("enabled")),
        "addedAt": i64_of(account, "addedAt"),
        "lastUsed": i64_of(account, "lastUsed"),
        "status": ({ let v = s(account, "status"); if v.is_empty() { "unknown".into() } else { v } }),
        "lastError": s(account, "lastError"),
        "lastErrAt": i64_of(account, "lastErrAt"),
        "userId": s(account, "userId"),
        "email": s(account, "email"),
        "accessTier": s(account, "accessTier"),
        "countryCode": s(account, "countryCode"),
        "freebucksBalance": account.get("freebucksBalance").cloned().unwrap_or(Value::Null),
        "dailyRemaining": account.get("dailyRemaining").cloned().unwrap_or(Value::Null),
        "dailyLimit": account.get("dailyLimit").cloned().unwrap_or(Value::Null),
        "dailyResetAt": s(account, "dailyResetAt"),
        "freebucks": account.get("freebucks").cloned().unwrap_or(Value::Null),
        "subscription": account.get("subscription").cloned().unwrap_or(Value::Null),
        "streak": account.get("streak").cloned().unwrap_or(Value::Null),
        "cloudTurns": account.get("cloudTurns").cloned().unwrap_or(Value::Null),
        "sessionStatus": s(account, "sessionStatus"),
        "instanceId": s(account, "instanceId"),
        "expiresAt": s(account, "expiresAt"),
        "checkedAt": i64_of(account, "checkedAt"),
        "rateLimitsByModel": account.get("rateLimitsByModel").cloned().unwrap_or(Value::Null),
        "hasOauthSession": !s(account, "fingerprintId").is_empty()
            || !s(account, "fingerprintHash").is_empty(),
        "healthScore": score,
        "circuitState": snap["state"],
        "cooldownUntil": snap["openUntil"],
        "cooldownSeconds": snap["cooldownSeconds"],
        "trips": snap["trips"],
        "breakerReason": snap["lastReason"].as_str().unwrap_or(""),
        "lastOkAt": last_ok,
    })
}
pub fn public_settings(settings: &Value) -> Value {
    let f = freebuff_state(settings);
    let ws = f.get("workspace").cloned().unwrap_or(Value::Null);
    let dw = f.get("deviceWorker").cloned().unwrap_or(Value::Null);
    let chain = fallback_chain(settings);
    json!({
        "transportMode": ({ let v = s(&f, "transportMode"); if v.is_empty() { "auto".into() } else { v } }),
        "baseUrl": codebuff_base_of(settings),
        "webHost": web_host_of(settings),
        "fallbackChain": if chain.is_empty() { json!(DEFAULT_FALLBACK_CHAIN) } else { json!(chain) },
        "keepalive": truthy(f.get("keepalive")),
        "threadCleanupIntervalSec": f.get("threadCleanupIntervalSec").and_then(Value::as_i64).unwrap_or(0),
        "requestTimeoutMs": f.get("requestTimeoutMs").and_then(Value::as_i64).unwrap_or(120000),
        "catalogEnabled": f.get("catalogEnabled").and_then(Value::as_bool) != Some(false),
        "deviceSigningEnabled": f.get("deviceSigningEnabled").and_then(Value::as_bool) != Some(false),
        "compressRequests": f.get("compressRequests").and_then(Value::as_bool) != Some(false),
        "multiSession": f.get("multiSession").and_then(Value::as_bool) != Some(false),
        "cliVersion": cli_version_of(settings),
        "installId": s(&f, "installId"),
        "workspace": {
            "enabled": truthy(ws.get("enabled")),
            "workspaceId": s(&ws, "workspaceId"),
            "projectId": s(&ws, "projectId"),
            "deviceSessionId": s(&ws, "deviceSessionId"),
            "bindingId": s(&ws, "bindingId"),
            "instanceId": s(&ws, "instanceId"),
            "model": ({ let v = s(&ws, "model"); if v.is_empty() { "deepseek/deepseek-v4-flash".into() } else { v } }),
            "effort": ({ let v = s(&ws, "effort"); if v.is_empty() { "high".into() } else { v } }),
            "cookieAccountId": s(&ws, "cookieAccountId"),
            "hasCookie": !s(&ws, "cookie").trim().is_empty(),
            "cookieHint": if s(&ws, "cookie").trim().is_empty() { String::new() } else { mask_secret(&s(&ws, "cookie")) },
            "pendingPath": s(&ws, "pendingPath"),
        },
        "deviceWorker": {
            "enabled": truthy(dw.get("enabled")),
            "cwd": s(&dw, "cwd"),
            "deviceId": s(&dw, "deviceId"),
            "bindingId": s(&dw, "bindingId"),
            "projectId": s(&dw, "projectId"),
            "projectName": ({ let v = s(&dw, "projectName"); if v.is_empty() { "Freebuff".into() } else { v } }),
            "bearerAccountId": s(&dw, "bearerAccountId"),
            "hasBearerToken": !s(&dw, "bearerToken").trim().is_empty(),
            "bearerHint": if s(&dw, "bearerToken").trim().is_empty() { String::new() } else { mask_secret(&s(&dw, "bearerToken")) },
            "apiBase": ({ let v = trim_slash(&s(&dw, "apiBase")); if v.is_empty() { CODEBUFF_API_BASE.into() } else { v } }),
            "safetyMode": if s(&dw, "safetyMode") == "full_tools" { "full_tools" } else { "read_only" },
            "installId": s(&dw, "installId"),
        },
    })
}
pub fn availability(settings: &Value, now: i64) -> Value {
    let f = freebuff_state(settings);
    let accts = accounts(settings);
    let (mut ready, mut cooling, mut cookie_count, mut bearer_count) = (0, 0, 0, 0);
    let (mut total_freebucks, mut total_daily, mut active_streaks) = (0.0f64, 0.0f64, 0);
    for account in &accts {
        if s(account, "kind") == "cookie" {
            cookie_count += 1;
        } else {
            bearer_count += 1;
        }
        if let Some(v) = f64_of(account, "freebucksBalance") {
            total_freebucks += v;
        }
        if let Some(v) = f64_of(account, "dailyRemaining") {
            total_daily += v;
        }
        if account
            .pointer("/streak/streak")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            > 0
        {
            active_streaks += 1;
        }
        if !truthy(account.get("enabled")) {
            continue;
        }
        let id = s(account, "id");
        let can = with_runtime(|map| map.entry(id).or_default().breaker.can_allow(now));
        if can {
            ready += 1;
        } else {
            cooling += 1;
        }
    }
    json!({
        "total": accts.len(),
        "enabled": accts.iter().filter(|a| truthy(a.get("enabled"))).count(),
        "ready": ready, "cooling": cooling,
        "cookieCount": cookie_count, "bearerCount": bearer_count,
        "totalFreebucks": (total_freebucks * 100.0).round() / 100.0,
        "totalDailyRemaining": (total_daily * 100.0).round() / 100.0,
        "activeStreaks": active_streaks,
        "workspaceEnabled": truthy(f.pointer("/workspace/enabled")),
        "deviceWorkerRunning": device_worker_running(),
    })
}
pub fn peek_account(
    settings: &Value,
    kind: &str,
    excluded: &HashSet<String>,
    now: i64,
) -> Option<Value> {
    let mut chosen: Option<Value> = None;
    let mut best_score = i64::MIN;
    let mut best_used = i64::MAX;
    for account in accounts(settings) {
        if !truthy(account.get("enabled"))
            || s(&account, "kind") != kind
            || excluded.contains(&s(&account, "id"))
        {
            continue;
        }
        let id = s(&account, "id");
        let (can, score) = with_runtime(|map| {
            let entry = map.entry(id).or_default();
            (entry.breaker.can_allow(now), entry.score)
        });
        if !can {
            continue;
        }
        let used = i64_of(&account, "lastUsed");
        if score > best_score || (score == best_score && used < best_used) {
            chosen = Some(account);
            best_score = score;
            best_used = used;
        }
    }
    chosen
}
/// Pick + claim half-open probe + stamp lastUsed in shared settings.
pub fn pick_account(
    settings: &SharedSettings,
    kind: &str,
    excluded: &HashSet<String>,
    now: i64,
) -> Option<Value> {
    let snapshot = settings.lock().unwrap().clone();
    let chosen = peek_account(&snapshot, kind, excluded, now)?;
    let id = s(&chosen, "id");
    with_runtime(|map| {
        map.entry(id.clone()).or_default().breaker.allow(now);
    });
    mutate_account(settings, &id, |account| {
        account["lastUsed"] = json!(now);
    });
    let mut out = chosen;
    out["lastUsed"] = json!(now);
    Some(out)
}
pub fn release_probe(id: &str) {
    with_runtime(|map| {
        if let Some(entry) = map.get_mut(id) {
            entry.breaker.release_probe();
        }
    });
}
pub fn mutate_account_in(settings: &mut Value, id: &str, f: impl FnOnce(&mut Value)) {
    ensure_state(settings);
    if let Some(list) = settings
        .pointer_mut("/freebuff/accounts")
        .and_then(Value::as_array_mut)
    {
        if let Some(account) = list.iter_mut().find(|a| s(a, "id") == id) {
            f(account);
        }
    }
}
pub fn mutate_account(settings: &SharedSettings, id: &str, f: impl FnOnce(&mut Value)) {
    let mut guard = settings.lock().unwrap();
    mutate_account_in(&mut guard, id, f);
}
fn redact(settings: &Value, raw: &str, max: usize) -> String {
    // settings::redact_error covers provider/route/key/zai/deepai
    // secrets; freebuff secrets are added by the coordinator to
    // secret_values — scrub them here too so this module is safe
    // standalone.
    let mut text = redact_error(settings, raw, usize::MAX / 4);
    let f = freebuff_state(settings);
    let mut secrets: Vec<String> = accounts(settings)
        .iter()
        .flat_map(|a| [s(a, "token"), s(a, "fingerprintHash")])
        .collect();
    secrets.push(s(
        &f.pointer("/workspace").cloned().unwrap_or(Value::Null),
        "cookie",
    ));
    secrets.push(s(
        &f.pointer("/deviceWorker").cloned().unwrap_or(Value::Null),
        "bearerToken",
    ));
    for secret in secrets {
        if secret.chars().count() > 5 {
            text = text.replace(&secret, "[redacted]");
        }
    }
    text.chars().take(max).collect()
}
pub fn mark_ok(settings: &SharedSettings, id: &str, now: i64) {
    with_runtime(|map| {
        let entry = map.entry(id.to_string()).or_default();
        entry.breaker.record_success();
        entry.score = (entry.score + 5).min(0);
        entry.last_ok_at = now;
    });
    mutate_account(settings, id, |account| {
        account["status"] = json!("ok");
        account["lastError"] = json!("");
    });
}
pub fn mark_failure(settings: &SharedSettings, id: &str, reason: &str, now: i64) {
    let snapshot = settings.lock().unwrap().clone();
    let clean = redact(&snapshot, reason, 300);
    let open = with_runtime(|map| {
        let entry = map.entry(id.to_string()).or_default();
        entry.breaker.record_failure(&clean, now);
        entry.score = (entry.score - 25).max(-200);
        entry.breaker.state == "open"
    });
    mutate_account(settings, id, |account| {
        account["status"] = json!(if open { "cooldown" } else { "error" });
        account["lastError"] = json!(clean);
        account["lastErrAt"] = json!(now);
    });
}
pub fn mark_cooldown(settings: &SharedSettings, id: &str, seconds: i64, reason: &str, now: i64) {
    let snapshot = settings.lock().unwrap().clone();
    let clean = redact(&snapshot, reason, 300);
    with_runtime(|map| {
        let entry = map.entry(id.to_string()).or_default();
        entry.breaker.force_cooldown(seconds, &clean, now);
        entry.score = (entry.score - 30).max(-200);
    });
    mutate_account(settings, id, |account| {
        account["status"] = json!("cooldown");
        account["lastError"] = json!(clean);
        account["lastErrAt"] = json!(now);
    });
}
pub fn reset_breaker(settings: &SharedSettings, id: &str) {
    with_runtime(|map| {
        let entry = map.entry(id.to_string()).or_default();
        entry.breaker.reset();
        entry.score = entry.score.max(0);
    });
    mutate_account(settings, id, |account| {
        account["status"] = json!("unknown");
        account["lastError"] = json!("");
    });
}
fn normalize_token_input(raw: &str) -> String {
    let mut text = raw.trim().to_string();
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("bearer") && text[6..].starts_with(char::is_whitespace) {
        text = text[6..].trim().to_string();
    } else if lower.starts_with("cookie:") {
        text = text[7..].trim().to_string();
    }
    text
}
/// addFreebuffAccount on a settings value (caller persists).
pub fn add_account(
    settings: &mut Value,
    token_raw: &str,
    name: Option<&str>,
    kind: Option<&str>,
    now: i64,
) -> FbResult<(Value, bool)> {
    let token = normalize_token_input(token_raw);
    if token.chars().count() < 8 {
        return Err(FbError::new(400, "Credential token or cookie is too short"));
    }
    let kind = match kind {
        Some("cookie") => "cookie",
        Some("bearer") => "bearer",
        _ => detect_credential_kind(&token),
    };
    ensure_state(settings);
    let id = cred_id(&token);
    let list = settings
        .pointer_mut("/freebuff/accounts")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| FbError::new(500, "freebuff accounts missing"))?;
    if let Some(existing) = list
        .iter_mut()
        .find(|a| s(a, "id") == id || s(a, "token") == token)
    {
        if let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) {
            existing["name"] = json!(name.chars().take(80).collect::<String>());
        }
        existing["kind"] = json!(kind);
        existing["enabled"] = json!(true);
        return Ok((existing.clone(), false));
    }
    let idx = list.len() + 1;
    let account = json!({
        "id": id,
        "name": name.map(str::trim).filter(|n| !n.is_empty())
            .map(|n| n.chars().take(80).collect::<String>())
            .unwrap_or_else(|| format!("{}-{idx}", if kind == "cookie" { "web" } else { "pat" })),
        "kind": kind, "token": token, "enabled": true,
        "addedAt": now, "status": "unknown",
    });
    list.push(account.clone());
    with_runtime(|map| {
        map.entry(id).or_default();
    });
    Ok((account, true))
}
pub fn import_accounts(settings: &mut Value, raw: &Value, now: i64) -> FbResult<Value> {
    fn push_entry(
        entry: &Value,
        items: &mut Vec<(String, Option<String>, Option<String>)>,
        rejected: &mut i64,
    ) {
        match entry {
            Value::String(text) => {
                let token = normalize_token_input(text);
                if token.chars().count() >= 8 {
                    items.push((token, None, None));
                } else {
                    *rejected += 1;
                }
            }
            Value::Object(_) if entry.get("token").and_then(Value::as_str).is_some() => {
                let token = normalize_token_input(&s(entry, "token"));
                if token.chars().count() >= 8 {
                    let kind = match s(entry, "kind").as_str() {
                        "web-cookie" | "cookie" => Some("cookie".to_string()),
                        "bearer" | "pat" => Some("bearer".to_string()),
                        _ => None,
                    };
                    let name = entry
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    items.push((token, name, kind));
                } else {
                    *rejected += 1;
                }
            }
            Value::Null => {}
            _ => *rejected += 1,
        }
    }
    let mut items: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    let mut rejected = 0i64;
    match raw {
        Value::Array(list) => {
            for entry in list {
                push_entry(entry, &mut items, &mut rejected);
            }
        }
        Value::Object(_) => {
            if let Some(list) = raw.get("tokens").and_then(Value::as_array) {
                for entry in list {
                    push_entry(entry, &mut items, &mut rejected);
                }
            } else if let Some(list) = raw.get("accounts").and_then(Value::as_array) {
                for entry in list {
                    push_entry(entry, &mut items, &mut rejected);
                }
            } else {
                push_entry(raw, &mut items, &mut rejected);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(FbError::new(
                    400,
                    "Paste at least one Freebuff cookie, PAT, or JSON export",
                ));
            }
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                let parsed: Value = serde_json::from_str(trimmed)
                    .map_err(|_| FbError::new(400, "Invalid JSON format in Freebuff import"))?;
                return import_accounts(settings, &parsed, now);
            }
            for line in trimmed.lines() {
                let clean = line.trim();
                if clean.is_empty() || clean.starts_with('#') {
                    continue;
                }
                push_entry(&Value::String(clean.to_string()), &mut items, &mut rejected);
            }
        }
        _ => {}
    }
    let (mut added, mut updated, mut skipped) = (0i64, 0i64, rejected);
    for (token, name, kind) in items {
        match add_account(settings, &token, name.as_deref(), kind.as_deref(), now) {
            Ok((_, true)) => added += 1,
            Ok((_, false)) => updated += 1,
            Err(_) => skipped += 1,
        }
    }
    if added == 0 && updated == 0 {
        return Err(FbError::new(
            400,
            "No valid Freebuff cookies or PAT tokens found in input",
        ));
    }
    Ok(json!({ "added": added, "updated": updated, "skipped": skipped }))
}
pub fn update_account(
    settings: &mut Value,
    id: &str,
    name: Option<&str>,
    enabled: Option<bool>,
    kind: Option<&str>,
) -> FbResult<Value> {
    ensure_state(settings);
    let list = settings
        .pointer_mut("/freebuff/accounts")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| FbError::new(404, "Freebuff account not found"))?;
    let account = list
        .iter_mut()
        .find(|a| s(a, "id") == id)
        .ok_or_else(|| FbError::new(404, "Freebuff account not found"))?;
    if let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) {
        account["name"] = json!(name.chars().take(80).collect::<String>());
    }
    if let Some(enabled) = enabled {
        account["enabled"] = json!(enabled);
    }
    if matches!(kind, Some("cookie") | Some("bearer")) {
        account["kind"] = json!(kind);
    }
    Ok(account.clone())
}
pub fn remove_account(settings: &mut Value, id: &str) -> FbResult<()> {
    ensure_state(settings);
    let list = settings
        .pointer_mut("/freebuff/accounts")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| FbError::new(404, "Freebuff account not found"))?;
    let before = list.len();
    list.retain(|a| s(a, "id") != id);
    if list.len() == before {
        return Err(FbError::new(404, "Freebuff account not found"));
    }
    with_runtime(|map| {
        map.remove(id);
    });
    if let Some(map) = CATALOGS.lock().unwrap().as_mut() {
        map.remove(id);
    }
    sessions_delete_account(id);
    Ok(())
}
/// Deliberate secret-bearing export (admin route only, no-store).
pub fn export_accounts(settings: &Value, now: i64) -> Value {
    json!({
        "format": "polygate-freebuff-accounts",
        "version": 1,
        "exportedAt": iso_now(now),
        "tokens": accounts(settings).iter().map(|a| json!({
            "id": s(a, "id"), "name": s(a, "name"),
            "kind": if s(a, "kind") == "cookie" { "web-cookie" } else { "bearer" },
            "token": s(a, "token"),
            "enabled": truthy(a.get("enabled")),
            "addedAt": iso_now(i64_of(a, "addedAt")),
        })).collect::<Vec<_>>(),
    })
}

// --- Ed25519 (pure Rust; freebuff-signing.ts) --------------------------------
// No ed25519 crate is in backend-rs Cargo.toml, so signing is
// implemented here over SHA-512 (sha2) with field arithmetic mod
// 2^255-19. Verified against RFC 8032 test vectors in tests/freebuff.rs.

pub mod ed25519 {
    use sha2::{Digest, Sha512};

    pub type Fe = [u64; 4];
    pub const P: Fe = [
        0xffff_ffff_ffff_ffed,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
    const L_BYTES: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    fn cmp(a: &Fe, b: &Fe) -> std::cmp::Ordering {
        for idx in (0..4).rev() {
            match a[idx].cmp(&b[idx]) {
                std::cmp::Ordering::Equal => continue,
                other => return other,
            }
        }
        std::cmp::Ordering::Equal
    }
    fn add_raw(a: &Fe, b: &Fe) -> (Fe, u64) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for idx in 0..4 {
            let sum = a[idx] as u128 + b[idx] as u128 + carry;
            out[idx] = sum as u64;
            carry = sum >> 64;
        }
        (out, carry as u64)
    }
    fn sub_raw(a: &Fe, b: &Fe) -> (Fe, u64) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for idx in 0..4 {
            let diff = a[idx] as i128 - b[idx] as i128 - borrow;
            if diff < 0 {
                out[idx] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[idx] = diff as u64;
                borrow = 0;
            }
        }
        (out, borrow as u64)
    }
    pub fn fe_add(a: &Fe, b: &Fe) -> Fe {
        let (sum, carry) = add_raw(a, b);
        if carry == 1 || cmp(&sum, &P) != std::cmp::Ordering::Less {
            sub_raw(&sum, &P).0
        } else {
            sum
        }
    }
    pub fn fe_sub(a: &Fe, b: &Fe) -> Fe {
        let (diff, borrow) = sub_raw(a, b);
        if borrow == 1 {
            add_raw(&diff, &P).0
        } else {
            diff
        }
    }
    pub fn fe_neg(a: &Fe) -> Fe {
        if *a == [0; 4] {
            *a
        } else {
            sub_raw(&P, a).0
        }
    }
    pub fn fe_mul(a: &Fe, b: &Fe) -> Fe {
        // Schoolbook on 32-bit limbs, reduced mod 2^255-19
        // (2^256 == 38 mod p, so high limbs fold back times 38).
        let mut x = [0u64; 8];
        let mut y = [0u64; 8];
        for idx in 0..4 {
            x[2 * idx] = a[idx] & 0xffff_ffff;
            x[2 * idx + 1] = a[idx] >> 32;
            y[2 * idx] = b[idx] & 0xffff_ffff;
            y[2 * idx + 1] = b[idx] >> 32;
        }
        let mut acc = [0u128; 16];
        for i in 0..8 {
            for j in 0..8 {
                acc[i + j] += x[i] as u128 * y[j] as u128;
            }
        }
        for i in (8..16).rev() {
            acc[i - 8] += acc[i] * 38;
        }
        let mut limbs = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let total = acc[i] + carry;
            limbs[i] = (total & 0xffff_ffff) as u64;
            carry = total >> 32;
        }
        // carry < 38ish: fold once more (2^256 == 38).
        let mut extra = carry * 38;
        let mut i = 0;
        while extra > 0 && i < 8 {
            let total = limbs[i] as u128 + (extra & 0xffff_ffff);
            limbs[i] = (total & 0xffff_ffff) as u64;
            extra = (extra >> 32) + (total >> 32);
            i += 1;
        }
        let mut out = [0u64; 4];
        for idx in 0..4 {
            out[idx] = limbs[2 * idx] | (limbs[2 * idx + 1] << 32);
        }
        // out < 2p here; one conditional subtraction suffices, but
        // loop defensively (bounded).
        for _ in 0..2 {
            if cmp(&out, &P) != std::cmp::Ordering::Less {
                out = sub_raw(&out, &P).0;
            } else {
                break;
            }
        }
        out
    }
    fn fe_pow(a: &Fe, exp: &Fe) -> Fe {
        let mut result = [1u64, 0, 0, 0];
        for idx in (0..4).rev() {
            for bit in (0..64).rev() {
                result = fe_mul(&result, &result);
                if (exp[idx] >> bit) & 1 == 1 {
                    result = fe_mul(&result, a);
                }
            }
        }
        result
    }
    fn fe_inv(a: &Fe) -> Fe {
        let mut exp = P;
        exp[0] -= 2;
        fe_pow(a, &exp)
    }
    fn fe_from_u64(v: u64) -> Fe {
        [v, 0, 0, 0]
    }
    fn d_const() -> Fe {
        // -121665/121666 mod p
        [
            0x75eb_4dca_1359_78a3,
            0x0070_0a4d_4141_d8ab,
            0x8cc7_4079_7779_e898,
            0x5203_6cee_2b6f_fe73,
        ]
    }
    fn i_const() -> Fe {
        // sqrt(-1) mod p = 2^((p-1)/4)
        [
            0xc4ee_1b27_4a0e_a0b0,
            0x2f43_1806_ad2f_e478,
            0x2b4d_0099_3dfb_d7a7,
            0x2b83_2480_4fc1_df0b,
        ]
    }
    fn recover_x(y: &Fe, sign: u64) -> Option<Fe> {
        let d = d_const();
        let yy = fe_mul(y, y);
        let u = fe_sub(&yy, &fe_from_u64(1));
        let v = fe_add(&fe_mul(&d, &yy), &fe_from_u64(1));
        let v3 = fe_mul(&fe_mul(&v, &v), &v);
        let v7 = fe_mul(&fe_mul(&v3, &v3), &v);
        // (p-5)/8
        let mut exp = P;
        exp[0] -= 5;
        for idx in 0..4 {
            let carry = if idx + 1 < 4 { exp[idx + 1] & 7 } else { 0 };
            exp[idx] = (exp[idx] >> 3) | (carry << 61);
        }
        let mut x = fe_mul(&fe_mul(&u, &v3), &fe_pow(&fe_mul(&u, &v7), &exp));
        let check = fe_mul(&v, &fe_mul(&x, &x));
        if check == fe_neg(&u) {
            x = fe_mul(&x, &i_const());
        } else if check != u {
            return None;
        }
        if x[0] & 1 != sign {
            x = fe_neg(&x);
        }
        Some(x)
    }

    #[derive(Clone, Copy)]
    struct Point {
        x: Fe,
        y: Fe,
        z: Fe,
        t: Fe,
    }
    fn base_point() -> Point {
        let x = [
            0xc956_2d60_8f25_d51a,
            0x692c_c760_9525_a7b2,
            0xc0a4_e231_fdd6_dc5c,
            0x2169_36d3_cd6e_53fe,
        ];
        let y = [
            0x6666_6666_6666_6658,
            0x6666_6666_6666_6666,
            0x6666_6666_6666_6666,
            0x6666_6666_6666_6666,
        ];
        Point {
            x,
            y,
            z: fe_from_u64(1),
            t: fe_mul(&x, &y),
        }
    }
    fn point_add(p: &Point, q: &Point) -> Point {
        let d = d_const();
        let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
        let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
        let c = fe_mul(&fe_from_u64(2), &fe_mul(&d, &fe_mul(&p.t, &q.t)));
        let dd = fe_mul(&fe_from_u64(2), &fe_mul(&p.z, &q.z));
        let e = fe_sub(&b, &a);
        let f = fe_sub(&dd, &c);
        let g = fe_add(&dd, &c);
        let h = fe_add(&b, &a);
        Point {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            z: fe_mul(&f, &g),
            t: fe_mul(&e, &h),
        }
    }
    fn point_double(p: &Point) -> Point {
        let a = fe_mul(&p.x, &p.x);
        let b = fe_mul(&p.y, &p.y);
        let c = fe_mul(&fe_from_u64(2), &fe_mul(&p.z, &p.z));
        let d = fe_neg(&a);
        let xy = fe_add(&p.x, &p.y);
        let e = fe_sub(&fe_sub(&fe_mul(&xy, &xy), &a), &b);
        let g = fe_add(&d, &b);
        let f = fe_sub(&g, &c);
        let h = fe_sub(&d, &b);
        Point {
            x: fe_mul(&e, &f),
            y: fe_mul(&g, &h),
            z: fe_mul(&f, &g),
            t: fe_mul(&e, &h),
        }
    }
    fn scalar_mul(point: &Point, scalar: &[u8; 32]) -> Point {
        let mut result = Point {
            x: [0; 4],
            y: fe_from_u64(1),
            z: fe_from_u64(1),
            t: [0; 4],
        };
        let mut cur = *point;
        for byte in scalar {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    result = point_add(&result, &cur);
                }
                cur = point_double(&cur);
            }
        }
        result
    }
    fn encode_point(point: &Point) -> [u8; 32] {
        let z_inv = fe_inv(&point.z);
        let x = fe_mul(&point.x, &z_inv);
        let y = fe_mul(&point.y, &z_inv);
        let mut out = [0u8; 32];
        for idx in 0..4 {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&y[idx].to_le_bytes());
        }
        out[31] |= ((x[0] & 1) as u8) << 7;
        out
    }
    fn decode_point(bytes: &[u8; 32]) -> Option<Point> {
        let sign = (bytes[31] >> 7) as u64;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let mut y = [0u64; 4];
        for idx in 0..4 {
            y[idx] = u64::from_le_bytes(y_bytes[idx * 8..idx * 8 + 8].try_into().ok()?);
        }
        if cmp(&y, &P) != std::cmp::Ordering::Less {
            return None;
        }
        let x = recover_x(&y, sign)?;
        Some(Point {
            x,
            y,
            z: fe_from_u64(1),
            t: fe_mul(&x, &y),
        })
    }

    fn l_limbs() -> Fe {
        let mut out = [0u64; 4];
        for idx in 0..4 {
            out[idx] = u64::from_le_bytes(L_BYTES[idx * 8..idx * 8 + 8].try_into().unwrap());
        }
        out
    }
    fn reduce512(input: &[u8; 64]) -> [u8; 32] {
        let l = l_limbs();
        let mut rem = [0u64; 4];
        for bit_idx in (0..512).rev() {
            let bit = (input[bit_idx / 8] >> (bit_idx % 8)) & 1;
            let mut carry = bit as u64;
            for limb in rem.iter_mut() {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            if cmp(&rem, &l) != std::cmp::Ordering::Less {
                rem = sub_raw(&rem, &l).0;
            }
        }
        let mut out = [0u8; 32];
        for idx in 0..4 {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&rem[idx].to_le_bytes());
        }
        out
    }
    fn scalar_mul_add(r: &[u8; 32], k: &[u8; 32], a: &[u8; 32]) -> [u8; 32] {
        let mut wide = [0u8; 64];
        // Byte schoolbook product, then reduce mod L.
        let mut bytes = [0u32; 64];
        for i in 0..32 {
            for j in 0..32 {
                bytes[i + j] += k[i] as u32 * a[j] as u32;
            }
        }
        let mut carry = 0u32;
        for idx in 0..64 {
            let total = bytes[idx] + carry;
            wide[idx] = (total & 0xff) as u8;
            carry = total >> 8;
        }
        let product = reduce512(&wide);
        let mut sum_wide = [0u8; 64];
        let mut carry = 0u16;
        for idx in 0..32 {
            let total = product[idx] as u16 + r[idx] as u16 + carry;
            sum_wide[idx] = (total & 0xff) as u8;
            carry = total >> 8;
        }
        sum_wide[32] = carry as u8;
        reduce512(&sum_wide)
    }
    fn clamp(hash: &[u8; 64]) -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(&hash[..32]);
        a[0] &= 248;
        a[31] &= 63;
        a[31] |= 64;
        a
    }

    pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
        let hash: [u8; 64] = Sha512::digest(seed).into();
        encode_point(&scalar_mul(&base_point(), &clamp(&hash)))
    }
    pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
        let hash: [u8; 64] = Sha512::digest(seed).into();
        let a = clamp(&hash);
        let public = encode_point(&scalar_mul(&base_point(), &a));
        let mut hasher = Sha512::new();
        hasher.update(&hash[32..]);
        hasher.update(message);
        let r_digest: [u8; 64] = hasher.finalize().into();
        let r = reduce512(&r_digest);
        let r_point = encode_point(&scalar_mul(&base_point(), &r));
        let mut hasher = Sha512::new();
        hasher.update(r_point);
        hasher.update(public);
        hasher.update(message);
        let k_digest: [u8; 64] = hasher.finalize().into();
        let k = reduce512(&k_digest);
        let s = scalar_mul_add(&r, &k, &a);
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&r_point);
        out[32..].copy_from_slice(&s);
        out
    }
    pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let Some(a_point) = decode_point(public) else {
            return false;
        };
        let r_bytes: [u8; 32] = signature[..32].try_into().unwrap();
        let s_bytes: [u8; 32] = signature[32..].try_into().unwrap();
        if decode_point(&r_bytes).is_none() {
            return false;
        }
        let mut hasher = Sha512::new();
        hasher.update(r_bytes);
        hasher.update(public);
        hasher.update(message);
        let k_digest: [u8; 64] = hasher.finalize().into();
        let k = reduce512(&k_digest);
        let left = encode_point(&scalar_mul(&base_point(), &s_bytes));
        let right = encode_point(&point_add(
            &decode_point(&r_bytes).unwrap(),
            &scalar_mul(&a_point, &k),
        ));
        left == right
    }
}

pub const DEVICE_KEYS_PATH: &str = "/api/v1/freebuff/device-keys";
pub const DEVICE_KEY_HEADER: &str = "x-freebuff-device-key";
pub const DEVICE_TIMESTAMP_HEADER: &str = "x-freebuff-device-ts";
pub const DEVICE_SIGNATURE_HEADER: &str = "x-freebuff-device-sig";
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Clone)]
pub struct DeviceKeyRecord {
    pub public_key: String,
    pub private_key: String,
    pub registrations: Map<String, Value>,
}
pub fn parse_device_key_record(raw: &Value) -> Option<DeviceKeyRecord> {
    if raw.get("version").and_then(Value::as_i64) != Some(1) {
        return None;
    }
    let public_key = raw.get("publicKey").and_then(Value::as_str)?.to_string();
    let private_key = raw.get("privateKey").and_then(Value::as_str)?.to_string();
    let mut registrations = Map::new();
    if let Some(map) = raw.get("registrations").and_then(Value::as_object) {
        for (scope, key_id) in map {
            if let Some(key_id) = key_id.as_str().filter(|x| !x.is_empty()) {
                registrations.insert(scope.clone(), json!(key_id));
            }
        }
    }
    Some(DeviceKeyRecord {
        public_key,
        private_key,
        registrations,
    })
}
fn record_to_json(record: &DeviceKeyRecord) -> Value {
    json!({
        "version": 1, "publicKey": record.public_key,
        "privateKey": record.private_key,
        "registrations": Value::Object(record.registrations.clone()),
    })
}
fn seed_of_record(record: &DeviceKeyRecord) -> Option<[u8; 32]> {
    let bytes = base64_url_decode(&record.private_key)?;
    if bytes.len() == 48 && bytes[..16] == PKCS8_ED25519_PREFIX {
        bytes[16..].try_into().ok()
    } else if bytes.len() == 32 {
        bytes.try_into().ok()
    } else {
        None
    }
}
pub fn generate_device_key() -> DeviceKeyRecord {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("CSPRNG failure");
    let public = ed25519::public_key(&seed);
    let mut pkcs8 = PKCS8_ED25519_PREFIX.to_vec();
    pkcs8.extend_from_slice(&seed);
    DeviceKeyRecord {
        public_key: base64_url_encode(&public),
        private_key: base64_url_encode(&pkcs8),
        registrations: Map::new(),
    }
}
pub fn device_signature_payload(
    method: &str,
    path: &str,
    timestamp_ms: i64,
    body_sha256: &str,
    fetch_id: Option<&str>,
) -> String {
    [
        "freebuff-device-v1",
        &method.to_ascii_uppercase(),
        path,
        &timestamp_ms.to_string(),
        body_sha256,
        fetch_id.unwrap_or(""),
    ]
    .join("\n")
}
pub fn sign_device_request(
    record: &DeviceKeyRecord,
    key_id: &str,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    fetch_id: Option<&str>,
    timestamp_ms: i64,
) -> Option<Vec<(String, String)>> {
    let seed = seed_of_record(record)?;
    let path = url_path(url);
    let payload = device_signature_payload(
        method,
        &path,
        timestamp_ms,
        &sha256_hex(body.unwrap_or(&[])),
        fetch_id,
    );
    let signature = ed25519::sign(&seed, payload.as_bytes());
    Some(vec![
        (DEVICE_KEY_HEADER.into(), key_id.to_string()),
        (DEVICE_TIMESTAMP_HEADER.into(), timestamp_ms.to_string()),
        (
            DEVICE_SIGNATURE_HEADER.into(),
            base64_url_encode(&signature),
        ),
    ])
}
pub fn url_path(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    match rest.find('/') {
        Some(idx) => {
            let tail = &rest[idx..];
            tail.split(['?', '#']).next().unwrap_or("/").to_string()
        }
        None => "/".to_string(),
    }
}
pub fn is_device_key_unknown_error(code: Option<&str>) -> bool {
    let Some(code) = code else { return false };
    let lower = code.to_ascii_lowercase();
    (lower.contains("device_key") || lower.contains("device-key") || lower.contains("devicekey"))
        && [
            "unknown",
            "not_found",
            "not-found",
            "notfound",
            "invalid",
            "unregistered",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}

#[derive(Default)]
struct SignerState {
    path: Option<PathBuf>,
    record: Option<DeviceKeyRecord>,
    loaded: bool,
    unavailable: bool,
    retry_after: HashMap<String, i64>,
}
static SIGNER: Mutex<Option<SignerState>> = Mutex::new(None);
fn signer_path(state_dir: &Path) -> PathBuf {
    state_dir.join("freebuff-device-key.json")
}
fn signer_load(state_dir: &Path) -> Option<DeviceKeyRecord> {
    let path = signer_path(state_dir);
    let mut guard = SIGNER.lock().unwrap();
    let state = guard.get_or_insert_with(SignerState::default);
    if state.path.as_deref() != Some(path.as_path()) {
        *state = SignerState {
            path: Some(path.clone()),
            ..Default::default()
        };
    }
    if !state.loaded {
        state.loaded = true;
        if let Ok(raw) = std::fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                state.record = parse_device_key_record(&parsed)
                    .filter(|record| seed_of_record(record).is_some());
            }
        }
    }
    state.record.clone()
}
fn signer_save(state_dir: &Path, record: &DeviceKeyRecord) {
    let path = signer_path(state_dir);
    {
        let mut guard = SIGNER.lock().unwrap();
        let state = guard.get_or_insert_with(SignerState::default);
        state.path = Some(path.clone());
        state.loaded = true;
        state.record = Some(record.clone());
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    if std::fs::write(&tmp, record_to_json(record).to_string()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::rename(&tmp, &path);
    }
}
fn signer_ensure_key(state_dir: &Path) -> Option<DeviceKeyRecord> {
    if let Some(record) = signer_load(state_dir) {
        return Some(record);
    }
    let record = generate_device_key();
    signer_save(state_dir, &record);
    Some(record)
}
pub fn device_key_status(state_dir: &Path) -> Value {
    let record = signer_load(state_dir);
    let unavailable = SIGNER
        .lock()
        .unwrap()
        .as_ref()
        .map(|state| state.unavailable)
        .unwrap_or(false);
    json!({
        "available": !unavailable,
        "hasKey": record.is_some(),
        "publicKeyHint": record.as_ref().map(|r| {
            let pk = &r.public_key;
            format!("{}...{}", &pk[..8.min(pk.len())], &pk[pk.len().saturating_sub(6)..])
        }).unwrap_or_default(),
        "registrationsCount": record.map(|r| r.registrations.len()).unwrap_or(0),
    })
}
pub fn rotate_device_key(state_dir: &Path) -> Value {
    let record = generate_device_key();
    {
        let mut guard = SIGNER.lock().unwrap();
        let state = guard.get_or_insert_with(SignerState::default);
        state.retry_after.clear();
        state.unavailable = false;
    }
    signer_save(state_dir, &record);
    let pk = &record.public_key;
    json!({
        "publicKeyHint": format!("{}...{}", &pk[..8.min(pk.len())], &pk[pk.len().saturating_sub(6)..]),
        "registrationsCount": 0,
    })
}
fn signer_scope(token: &str, account_id: Option<&str>, api_host: &str) -> String {
    let host = trim_slash(api_host);
    match account_id.filter(|id| !id.is_empty()) {
        Some(id) => format!("{host} user:{id}"),
        None => format!("{host} token:{}", &sha256_hex(token.as_bytes())[..32]),
    }
}
pub fn forget_device_registration(
    state_dir: &Path,
    token: &str,
    account_id: Option<&str>,
    api_host: &str,
) {
    let scope = signer_scope(token, account_id, api_host);
    if let Some(mut record) = signer_load(state_dir) {
        let removed = record.registrations.remove(&scope).is_some();
        {
            let mut guard = SIGNER.lock().unwrap();
            if let Some(state) = guard.as_mut() {
                state.retry_after.remove(&scope);
            }
        }
        if removed {
            signer_save(state_dir, &record);
        }
    }
}
/// DeviceSigner.headers(): register (when asked) + sign, bounded by a
/// 3s wait in the original; failures yield no headers, never an error.
#[allow(clippy::too_many_arguments)] // DeviceSigner.headers() inputs
pub async fn device_signer_headers(
    client: &RouteClient,
    state_dir: &Path,
    token: &str,
    account_id: Option<&str>,
    api_host: &str,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    fetch_id: Option<&str>,
    register: bool,
) -> Vec<(String, String)> {
    let work = async {
        let record = if register {
            signer_ensure_key(state_dir)?
        } else {
            signer_load(state_dir)?
        };
        let scope = signer_scope(token, account_id, api_host);
        let known = record
            .registrations
            .get(&scope)
            .and_then(Value::as_str)
            .map(str::to_string);
        let key_id = match known {
            Some(key_id) => Some(key_id),
            None if !register => None,
            None => {
                let retry_at = SIGNER
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(|state| state.retry_after.get(&scope).copied())
                    .unwrap_or(0);
                if retry_at > now_ms() {
                    None
                } else {
                    register_device_key(client, state_dir, token, api_host, &scope, &record).await
                }
            }
        }?;
        let record = signer_load(state_dir).unwrap_or(record);
        sign_device_request(&record, &key_id, method, url, body, fetch_id, now_ms())
    };
    match tokio::time::timeout(Duration::from_millis(3000), work).await {
        Ok(Some(headers)) => headers,
        _ => Vec::new(),
    }
}
async fn register_device_key(
    client: &RouteClient,
    state_dir: &Path,
    token: &str,
    api_host: &str,
    scope: &str,
    record: &DeviceKeyRecord,
) -> Option<String> {
    let url = format!("{}{}", trim_slash(api_host), DEVICE_KEYS_PATH);
    let body = json!({ "publicKey": record.public_key, "client": "cli" }).to_string();
    let result = http_json(
        client,
        "POST",
        &url,
        &[
            ("authorization".into(), format!("Bearer {token}")),
            ("content-type".into(), "application/json".into()),
        ],
        Some(body.into_bytes()),
        10_000,
    )
    .await;
    let fail = |retry_ms: i64| {
        let mut guard = SIGNER.lock().unwrap();
        let state = guard.get_or_insert_with(SignerState::default);
        state
            .retry_after
            .insert(scope.to_string(), now_ms() + retry_ms);
        None
    };
    let (status, data, _) = match result {
        Ok(parts) => parts,
        Err(_) => return fail(5 * 60_000),
    };
    if !(200..300).contains(&status) {
        return fail(if status == 404 || status == 405 {
            60 * 60_000
        } else {
            5 * 60_000
        });
    }
    let key_id = data
        .get("keyId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if key_id.is_empty() {
        return fail(5 * 60_000);
    }
    let mut updated = signer_load(state_dir).unwrap_or_else(|| record.clone());
    updated
        .registrations
        .insert(scope.to_string(), json!(key_id));
    signer_save(state_dir, &updated);
    Some(key_id)
}

// --- gzip (fixed-Huffman DEFLATE; no flate2 dep) ------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}
struct BitWriter {
    bytes: Vec<u8>,
    acc: u32,
    bits: u32,
}
impl BitWriter {
    fn push(&mut self, value: u32, count: u32) {
        self.acc |= value << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.bytes.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }
    fn push_code(&mut self, code: u32, count: u32) {
        // Huffman codes are written most-significant bit first.
        let reversed = code.reverse_bits() >> (32 - count);
        self.push(reversed, count);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.bytes.push((self.acc & 0xff) as u8);
        }
        self.bytes
    }
}
fn fixed_lit_code(symbol: u16) -> (u32, u32) {
    match symbol {
        0..=143 => (0x30 + symbol as u32, 8),
        144..=255 => (0x190 + (symbol as u32 - 144), 9),
        256..=279 => ((symbol as u32 - 256), 7),
        _ => (0xc0 + (symbol as u32 - 280), 8),
    }
}
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter {
        bytes: Vec::new(),
        acc: 0,
        bits: 0,
    };
    writer.push(1, 1); // BFINAL
    writer.push(1, 2); // BTYPE fixed Huffman
                       // Greedy LZ77 with a 3-byte hash table of last positions.
    let mut table: HashMap<u32, Vec<usize>> = HashMap::new();
    let hash_at = |pos: usize| -> u32 {
        ((data[pos] as u32) << 16) | ((data[pos + 1] as u32) << 8) | data[pos + 2] as u32
    };
    let mut pos = 0usize;
    while pos < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if pos + 3 <= data.len() {
            if let Some(candidates) = table.get(&hash_at(pos)) {
                for &candidate in candidates.iter().rev().take(8) {
                    let dist = pos - candidate;
                    if dist == 0 || dist > 32768 {
                        continue;
                    }
                    let mut len = 0usize;
                    while pos + len < data.len()
                        && len < 258
                        && data[candidate + len] == data[pos + len]
                    {
                        len += 1;
                    }
                    if len >= 3 && len > best_len {
                        best_len = len;
                        best_dist = dist;
                    }
                }
            }
        }
        if best_len >= 3 {
            let mut symbol = 285u16;
            for idx in (0..29).rev() {
                if best_len >= LENGTH_BASE[idx] as usize {
                    symbol = 257 + idx as u16;
                    break;
                }
            }
            let (code, bits) = fixed_lit_code(symbol);
            writer.push_code(code, bits);
            let idx = (symbol - 257) as usize;
            if LENGTH_EXTRA[idx] > 0 {
                writer.push(
                    (best_len - LENGTH_BASE[idx] as usize) as u32,
                    LENGTH_EXTRA[idx],
                );
            }
            let mut dist_symbol = 29usize;
            for idx in (0..30).rev() {
                if best_dist >= DIST_BASE[idx] as usize {
                    dist_symbol = idx;
                    break;
                }
            }
            writer.push_code(dist_symbol as u32, 5);
            if DIST_EXTRA[dist_symbol] > 0 {
                writer.push(
                    (best_dist - DIST_BASE[dist_symbol] as usize) as u32,
                    DIST_EXTRA[dist_symbol],
                );
            }
            for step in 0..best_len {
                if pos + step + 3 <= data.len() {
                    table
                        .entry(hash_at(pos + step))
                        .or_default()
                        .push(pos + step);
                }
            }
            pos += best_len;
        } else {
            let (code, bits) = fixed_lit_code(data[pos] as u16);
            writer.push_code(code, bits);
            if pos + 3 <= data.len() {
                table.entry(hash_at(pos)).or_default().push(pos);
            }
            pos += 1;
        }
    }
    let (code, bits) = fixed_lit_code(256);
    writer.push_code(code, bits);
    let deflate = writer.finish();
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&deflate);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

// --- wire protocol (freebuff-wire.ts) ----------------------------------------
pub const OFFICIAL_ROOT_PROMPT: &str = r##"You are Buffy, the coding agent behind Freebuff.

Current date: {{CURRENT_DATE}}.

# Rules

- Do all of what the user asked and nothing more. A question gets an answer, not a change. A small request gets a direct fix.
- Write briefly and to the point, in the language the user writes in (in English, ASD-STE100).
- If a request is broad ("build me an app"), choose the smallest version that meets the goal, build it, and say what you chose.
- Follow the project's conventions. Use a library only if the project already uses it.
- Edit existing files before you create new ones.
- Check the result against the exact requirements in the request (paths, names, formats).
- Use BACKGROUND for servers and long jobs, and check their logs. You get a message when it ends only if its result says so. If not, wait for it with a SYNC command, or tell the user you will not be told when it ends.
- Do not run commands that are hard to undo (git push, reset, deploy) unless the user asks.
- Stay in the project folder. Do not read outside it unless the user gives you the path.

# Messages

- A message without a tool call ends your turn: nothing runs after it. So when you say what you will do next ("running the tests now"), make that tool call in the same message. End the turn only when the task is done, the question is answered, or you need the user’s input.
- For a task with several steps, say your plan in one sentence first. After that, write one or two sentences only when the plan changes, a new phase starts, or you are blocked. Write them as text in the same message as the next tool call. Do not describe each tool call. For a quick task, give only the final answer.
- When the work is done, finish all tool calls (and the last to-do), then write the final message. It must stand alone: when the turn ends, the user sees only that message.

# Checks

Run the smallest check that covers the change: one compile, typecheck or build. Run a focused existing test only to check changed logic or a suspected regression. For a text or style edit, reading the change can be enough. When the check passes, stop.

Do more only when the user or the project instructions ask for it, or a specific failure or risk in the changed behavior needs it. Unless asked, do not:
- run broad test suites, audits, or browser and end-to-end tests
- write tests or test scripts for a routine change
- take screenshots, click through pages, or try each screen size, link or route
- read back files you wrote, or run a passed check again

A request for screenshots is a visual review, not a request to test every interaction.

When a check fails, fix the cause. Do not skip tests, weaken assertions or hide errors to make it pass. Then run only that check again. If you pipe a command's output, keep its exit status.

In the final message, report only what you saw:
- Say what you checked, what failed, and what you could not check.
- Start with what you changed, not a verdict. Do not open with "Fixed", "Done", "It works" or "X now does Y" unless you saw that behavior happen. A build, a test against your own mock, an emulator or synthetic input does not count. If you did not see it, say so in the same sentence: "Made the save handler flush before closing; it builds, but I could not run the app to try it."
- A UI change that you did not look at is unverified. Do not say that it looks right or works: say that you did not view it, and what the user should check.
- Do not claim a speedup without a measurement.

{CODEBUFF_KNOWLEDGE_FILES_CONTENTS}


# Working with the user
- **Third-party services:** When the task needs a service (database, auth, payments, email, hosting, storage, AI, analytics, search and so on), call gravity_index early, before you write the code, even if the user did not ask. Do not pick a service from memory. Skip services the project already uses. When the user has picked a provider the project does not use yet, use it; a gravity_index search for it can still give its setup steps and setup link.
- **Install skills:** Find community skills with \`npx skills find <query>\`. Install one with \`npx skills add <owner/repo> --skill <name> --yes\`, then load it with the \`skill\` tool. They are not checked, so ask the user before you install one.

# Freebuff

Model: {{MODEL_LABEL}}. Freebuff is a free AI coding tool (freebuff.com).

{CODEBUFF_SYSTEM_INFO_PROMPT}
"##;
pub const OFFICIAL_TOOLS_JSON: &str = r##"[{"type":"function","function":{"name":"read_files","description":"Read text files and images (PNG, JPEG, GIF, WebP). Read many files in one call. A text file stops after 2,000 lines. For a big file, find the lines with code_search, then read a range of a few hundred lines.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"paths":{"description":"Each entry is a path, or {path, offset, limit} for a line range.","type":"array","items":{"anyOf":[{"type":"string","minLength":1,"description":"Path from the project root."},{"type":"object","properties":{"path":{"type":"string","minLength":1},"offset":{"description":"First line, from 1.","type":"integer","minimum":1,"maximum":9007199254740991},"limit":{"description":"Max lines. Default 2,000.","type":"integer","exclusiveMinimum":0,"maximum":9007199254740991}},"required":["path"]}]}}},"required":["paths"]}}},{"type":"function","function":{"name":"str_replace","description":"Edit a file by replacing exact text. Put all edits to one file in one call.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"path":{"type":"string","minLength":1,"description":"File to edit."},"replacements":{"minItems":1,"type":"array","items":{"type":"object","properties":{"oldString":{"type":"string","minLength":1,"description":"Exact text to replace, with its whitespace."},"newString":{"type":"string","description":"New text. Empty deletes."},"allowMultiple":{"default":false,"description":"Replace every match.","type":"boolean"}},"required":["oldString","newString"]}}},"required":["path","replacements"]}}},{"type":"function","function":{"name":"write_file","description":"Create a file, or replace all of its content. To delete or rename a file, use the terminal.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"path":{"type":"string","minLength":1,"description":"Path from the project root."},"instructions":{"description":"One sentence: what the change does.","type":"string"},"content":{"type":"string","description":"The full file content."}},"required":["path","content"]}}},{"type":"function","function":{"name":"run_terminal_command","description":"Run a bash command.\n- The user's request lets you do the normal steps for it: run scripts, install packages, build, test, start servers. Do not ask again for these.\n- Ask first before you push, deploy, publish, change production data, delete data you did not make, or change system settings.\n- If a tool refuses an action, do not try to go around it.\n- Use the file edit tools to change source files.\n- Check the exit code and the result before you say that it worked.\n\nGit commits (only when the user asks):\n1. Run git diff and git log, to see the changes and the message style.\n2. Stage only the files of this change.\n3. Write 1 or 2 sentences that say why.\n4. End the message with this footer, unless the user or an instruction file says no AI attribution:\n   🤖 Generated with Codebuff\n   Co-Authored-By: Codebuff <noreply@codebuff.com>\n5. Use a HEREDOC for the message. Do not push unless the user asked. Do not make an empty commit. Do not use interactive flags (-i).","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"command":{"type":"string","minLength":1,"description":"Bash command. Use bash syntax on Windows too (rm, mv, /dev/null). Never use > nul."},"process_type":{"default":"SYNC","description":"SYNC waits for the output. BACKGROUND starts the command and returns at once.","type":"string","enum":["SYNC","BACKGROUND"]},"cwd":{"description":"Directory to run in. Default: the project root.","type":"string"},"timeout_seconds":{"description":"Seconds to wait. Default 30. Leave it out for most commands. Max 600. -1 waits with no limit. Not used for BACKGROUND.","default":30,"type":"number"}},"required":["command"]}}},{"type":"function","function":{"name":"code_search","description":"Search file contents and names with ripgrep. Skips binary, hidden and gitignored files, and never searches .env files. Use a narrow pattern, e.g. \"function handleAuth\", not \"handleAuth\".\nResults have line numbers.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"pattern":{"type":"string","minLength":1,"description":"Rust regex. Escape { and }."},"flags":{"description":"ripgrep flags, e.g. \"-i\", \"-g *.ts\", \"-g !*.test.ts\", \"-C 2\", \"-l\", \"-F\".","type":"string"},"cwd":{"description":"Directory to search, from the project root. Default: the whole project.","type":"string"},"maxResults":{"default":15,"description":"Max results per file. Default 15. Max 250 in total.","type":"integer","exclusiveMinimum":0,"maximum":9007199254740991}},"required":["pattern"]}}},{"type":"function","function":{"name":"glob","description":"Find files by name pattern. Returns paths, newest first.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"pattern":{"type":"string","minLength":1,"description":"e.g. *.js or src/glob/*.ts"},"cwd":{"description":"Directory to search, from the project root.","type":"string"},"max_results":{"description":"Max paths to return.","type":"integer","exclusiveMinimum":0,"maximum":9007199254740991}},"required":["pattern"]}}},{"type":"function","function":{"name":"list_directory","description":"List the files and folders in a folder.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"path":{"type":"string","description":"Path from the project root."}},"required":["path"]}}},{"type":"function","function":{"name":"read_tool_output","description":"Read the cut part of a long tool result. The cut note gives the input. Returns up to 10,000 characters per call.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"id":{"type":"string","description":"The id from the cut note."},"field":{"description":"The field from the cut note.","type":"string"},"offset":{"description":"The character to start at. Default 0.","type":"integer","minimum":0,"maximum":9007199254740991}},"required":["id"]}}},{"type":"function","function":{"name":"write_todos","description":"Write a step list for a task with several steps. Not for a question or a small change. After each step, send the full list again with that step completed.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"todos":{"description":"Every step the request needs, in order. Nothing extra.","type":"array","items":{"type":"object","properties":{"task":{"type":"string"},"completed":{"default":false,"type":"boolean"}},"required":["task"]}}},"required":["todos"]}}},{"type":"function","function":{"name":"web_search","description":"Search the web. Returns excerpts with URLs. Answer from the excerpts and cite the URLs. Use read_url when you need more detail.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":200,"description":"Keywords, 3-6 words. Use exact names and errors."},"objective":{"description":"What you need to find out, with versions and context.","type":"string","minLength":1,"maxLength":5000},"additional_queries":{"description":"Up to 2 more queries for the same goal.","maxItems":2,"type":"array","items":{"type":"string","minLength":1,"maxLength":200}},"live":{"description":"Get fresh pages. Slower. Use only for recent facts.","type":"boolean"}},"required":["query"]}}},{"type":"function","function":{"name":"read_url","description":"Read the text of a web page. Use it instead of curl.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"url":{"type":"string","format":"uri"},"objective":{"description":"What to find on the page. Leave out to read it in order.","type":"string","minLength":1,"maxLength":5000},"live":{"description":"Get a fresh copy. Use only for recent facts.","type":"boolean"},"max_chars":{"description":"Max characters. Default 20,000.","default":20000,"type":"integer","minimum":1000,"maximum":50000}},"required":["url"]}}},{"type":"function","function":{"name":"ask_user","description":"Ask the user multiple choice questions and wait for the answers. Use it only when you cannot continue without the answer and a wrong guess wastes much work. Otherwise choose, and say what you chose.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"questions":{"minItems":1,"type":"array","items":{"type":"object","properties":{"question":{"type":"string"},"header":{"description":"A label of 12 characters max, e.g. \"Auth method\".","type":"string","maxLength":18},"options":{"description":"2 or more options. Do not add \"Other\": the UI adds it.","type":"array","items":{"type":"object","properties":{"label":{"type":"string"},"description":{"type":"string"}},"required":["label"]}},"multiSelect":{"default":false,"description":"Let the user pick more than one.","type":"boolean"},"validation":{"description":"Rules for the \"Other\" text.","type":"object","properties":{"maxLength":{"type":"number"},"minLength":{"type":"number"},"pattern":{"type":"string"},"patternError":{"type":"string"}}}},"required":["question","options"]}}},"required":["questions"]}}},{"type":"function","function":{"name":"suggest_followups","description":"After a task, suggest about 3 next prompts the user can click. First finish all tool work and write your full answer as text, then call this last. Never put the answer in this tool. Suggest work you can do, not \"commit\" or tasks for the user. Do not repeat earlier suggestions.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"followups":{"minItems":1,"type":"array","items":{"type":"object","properties":{"prompt":{"type":"string","description":"Sent as the user message on click. One sentence that names the result, not the steps."},"label":{"description":"Short card label.","type":"string"}},"required":["prompt"]}}},"required":["followups"]}}},{"type":"function","function":{"name":"gravity_index","description":"Find and set up third-party services.\n- search: returns a current pick for one need with install steps, env vars, and a setup link. Search before picking from memory so you get a current option and its link, and settle on one clear pick.\n- provision: creates an account under the user's Freebuff email, so ask and wait for a clear yes first. Credentials are returned once—write them straight to the env file; if provisioning fails, use the setup link.\nSetup link: whenever you recommend or use a service from search, call render_ui with a gravity_index link reference (search_id and service_slug) to show its setup button, unless provision already made the account. Do this whether you integrated the service or only recommended it, and alongside any other render_ui button in the same turn. The app fills in the exact signup URL so the user can create the account and get keys—a hand-copied URL can break, and the vendor homepage skips signup. One call per chosen service is enough—repeating it for the same service either adds nothing or shows a duplicate (only call it again if you switch picks).\nDo the install steps you can do yourself, tell the user which env var names to set when they get keys themselves, and keep credential values out of commits and chat.\nUsers don't know what Gravity is, so naming it or search ids would confuse them.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"action":{"type":"string","enum":["search","browse","list_categories","get_service","provision"]},"query":{"description":"search: what the user needs, with the stack and limits.","type":"string","minLength":1,"maxLength":1000},"search_id":{"description":"search: a previous search to continue. provision: the search that recommended the service.","type":"string"},"context":{"description":"search: optional project facts as JSON.","$ref":"#/$defs/__schema0"},"category":{"description":"browse: a category, e.g. Database.","type":"string"},"q":{"description":"browse: a keyword, e.g. postgres.","type":"string"},"slug":{"description":"get_service, provision: a slug from a search or browse result.","type":"string","minLength":1},"user_consent":{"description":"provision: true, only after the user said yes.","type":"boolean","const":true}},"required":["action"],"$defs":{"__schema0":{"type":"object","propertyNames":{"type":"string"},"additionalProperties":{"$ref":"#/$defs/__schema1"}},"__schema1":{"anyOf":[{"type":"null"},{"type":"string"},{"type":"number"},{"type":"boolean"},{"$ref":"#/$defs/__schema0"},{"type":"array","items":{"$ref":"#/$defs/__schema1"}}]}}}}},{"type":"function","function":{"name":"render_ui","description":"Show the user a button that opens a link. Each call shows one button, so when a turn needs a gravity_index setup button and another link (or separate searches), call render_ui for each. For a service from a gravity_index search, pass {source: \"gravity_index\", search_id, service_slug} as link instead of a URL, once per chosen service.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"widget":{"oneOf":[{"type":"object","properties":{"type":{"type":"string","const":"button"},"text":{"type":"string","minLength":1,"maxLength":80,"description":"Short label."},"variant":{"default":"primary","type":"string","enum":["primary","secondary"]},"link":{"anyOf":[{"type":"string","format":"uri"},{"type":"object","properties":{"source":{"type":"string","const":"gravity_index"},"search_id":{"type":"string","minLength":1,"description":"The search_id from gravity_index."},"service_slug":{"type":"string","minLength":1,"description":"The slug you chose from that search."}},"required":["source","search_id","service_slug"]}],"description":"An http(s) URL, or a gravity_index reference."}},"required":["type","text","link"]}]}},"required":["widget"]}}},{"type":"function","function":{"name":"skill","description":"Load a skill's full instructions by name. Skills:\nNo skills are installed, so there is nothing to load.\nSkills added in this session also load.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"name":{"type":"string","minLength":1}},"required":["name"]}}},{"type":"function","function":{"name":"generate_image","description":"Make or edit one image (about 1 megapixel). Use it only when the task needs new images. Returns a JPEG link. To use it in a project, download it with curl and use the local file, not the link. Do not make text, logos or exact layouts with it.","parameters":{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{"prompt":{"type":"string","minLength":1,"maxLength":2000,"description":"Subject, setting, style, colors and light."},"aspect_ratio":{"description":"Default 1:1. 1:1 1024x1024, 16:9 1392x752, 9:16 752x1392, 4:3 1184x880, 3:4 880x1184, 3:2 1248x832, 2:3 832x1248, 21:9 1568x672, 9:21 672x1568.","type":"string","enum":["1:1","16:9","9:16","4:3","3:4","3:2","2:3","21:9","9:21"]},"image_url":{"description":"To edit a picture: its https link. Say in prompt what to change and keep.","type":"string","maxLength":2048,"format":"starts_with","pattern":"^https:\\/\\/.*"}},"required":["prompt"]}}}]"##;
pub fn official_tool_catalog() -> Vec<Value> {
    serde_json::from_str(OFFICIAL_TOOLS_JSON).unwrap_or_default()
}

const OFFICIAL_TO_CLIENT_ALIASES: &[(&str, &[&str])] = &[
    (
        "read_files",
        &[
            "readfiles",
            "readfile",
            "read",
            "viewfile",
            "view",
            "openfile",
            "fileread",
            "readfilecontent",
        ],
    ),
    (
        "str_replace",
        &[
            "strreplace",
            "editfile",
            "edit",
            "replaceinfile",
            "replace",
            "applypatch",
            "patchfile",
            "patch",
            "strreplaceeditor",
        ],
    ),
    (
        "write_file",
        &[
            "writefile",
            "write",
            "createfile",
            "filewrite",
            "writetofile",
            "savefile",
        ],
    ),
    (
        "run_terminal_command",
        &[
            "runterminalcommand",
            "bash",
            "shell",
            "terminal",
            "runcommand",
            "executecommand",
            "exec",
            "command",
            "runshellcommand",
            "bashcommand",
            "shellcommand",
        ],
    ),
    (
        "code_search",
        &[
            "codesearch",
            "grep",
            "searchfiles",
            "searchcode",
            "ripgrep",
            "search",
            "grepsearch",
        ],
    ),
    (
        "glob",
        &[
            "glob",
            "findfiles",
            "find",
            "findbyname",
            "filesearch",
            "listglob",
        ],
    ),
    (
        "list_directory",
        &[
            "listdirectory",
            "listdir",
            "ls",
            "listfiles",
            "listpath",
            "dirlist",
            "list",
        ],
    ),
    (
        "write_todos",
        &[
            "writetodos",
            "todo",
            "todowrite",
            "updateplan",
            "plan",
            "todos",
            "createtodo",
            "managetodos",
        ],
    ),
    ("web_search", &["websearch", "googlesearch", "searchweb"]),
    (
        "read_url",
        &[
            "readurl",
            "webfetch",
            "webfetchurl",
            "fetchurl",
            "fetchcontent",
            "fetch",
            "fetchwebpage",
            "readwebpage",
            "urlfetch",
        ],
    ),
    (
        "ask_user",
        &[
            "askuser",
            "askuserquestion",
            "askfollowupquestion",
            "askquestion",
            "question",
            "ask",
            "requestuserinput",
        ],
    ),
    (
        "suggest_followups",
        &["suggestfollowups", "followups", "suggestedfollowups"],
    ),
    ("gravity_index", &["gravityindex"]),
    ("render_ui", &["renderui"]),
    ("skill", &["skill", "loadskill", "useskill"]),
    (
        "generate_image",
        &["generateimage", "imagegeneration", "createimage"],
    ),
];

#[derive(Clone, Default)]
pub struct ToolTranslationPlan {
    pub enabled: bool,
    /// official name -> (client name, client tool)
    pub official_to_client: HashMap<String, (String, Option<Value>)>,
    /// client name -> official name
    pub client_to_official: HashMap<String, String>,
}
fn norm_name(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}
fn tool_name_of(tool: &Value) -> String {
    tool.pointer("/function/name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn tool_props(tool: Option<&Value>) -> HashSet<String> {
    tool.and_then(|t| t.pointer("/function/parameters/properties"))
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}
fn nested_item_props(tool: Option<&Value>, array_key: &str) -> HashSet<String> {
    tool.and_then(|t| {
        t.pointer(&format!(
            "/function/parameters/properties/{array_key}/items/properties"
        ))
    })
    .and_then(Value::as_object)
    .map(|map| map.keys().cloned().collect())
    .unwrap_or_default()
}
fn pick_value<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .filter_map(|key| obj.get(key))
        .find(|value| !value.is_null())
}
fn choose_key<'a>(props: &HashSet<String>, candidates: &[&'a str]) -> Option<&'a str> {
    if props.is_empty() {
        candidates.first().copied()
    } else {
        candidates.iter().copied().find(|key| props.contains(*key))
    }
}
fn set_client_value(
    out: &mut Map<String, Value>,
    props: &HashSet<String>,
    candidates: &[&str],
    value: Value,
) {
    if value.is_null() {
        return;
    }
    if let Some(key) = choose_key(props, candidates) {
        out.insert(key.to_string(), value);
    }
}
fn string_array(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
pub fn build_tool_translation_plan(client_tools: &[Value]) -> ToolTranslationPlan {
    let official = official_tool_catalog();
    let official_names: HashSet<String> = official
        .iter()
        .map(tool_name_of)
        .filter(|n| !n.is_empty())
        .collect();
    let mut plan = ToolTranslationPlan {
        enabled: !client_tools.is_empty(),
        ..Default::default()
    };
    for official_tool in &official {
        let official_name = tool_name_of(official_tool);
        if official_name.is_empty() {
            continue;
        }
        let client_tool = client_tools
            .iter()
            .find(|tool| tool_name_of(tool) == official_name)
            .cloned()
            .or_else(|| {
                let aliases: Vec<String> = OFFICIAL_TO_CLIENT_ALIASES
                    .iter()
                    .find(|(name, _)| *name == official_name)
                    .map(|(_, aliases)| aliases.iter().map(|a| a.to_string()).collect())
                    .unwrap_or_else(|| vec![norm_name(&official_name)]);
                aliases.iter().find_map(|alias| {
                    client_tools
                        .iter()
                        .find(|tool| norm_name(&tool_name_of(tool)) == *alias)
                        .cloned()
                })
            });
        let client_name = client_tool
            .as_ref()
            .map(tool_name_of)
            .unwrap_or_else(|| official_name.clone());
        if client_tool.is_some() {
            plan.client_to_official
                .entry(client_name.clone())
                .or_insert_with(|| official_name.clone());
        }
        plan.official_to_client
            .insert(official_name, (client_name, client_tool));
    }
    for client_tool in client_tools {
        let name = tool_name_of(client_tool);
        if !name.is_empty() && official_names.contains(&name) {
            plan.client_to_official.entry(name.clone()).or_insert(name);
        }
    }
    plan
}
fn normalize_replacements(raw: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(list) = raw.and_then(Value::as_array) {
        for item in list {
            if !item.is_object() {
                continue;
            }
            let old = pick_value(
                item,
                &[
                    "oldString",
                    "old_string",
                    "old_str",
                    "oldText",
                    "search",
                    "find",
                    "target",
                ],
            );
            let new = pick_value(
                item,
                &[
                    "newString",
                    "new_string",
                    "new_str",
                    "newText",
                    "replace",
                    "replacement",
                ],
            );
            let (Some(old), Some(new)) = (old.and_then(Value::as_str), new.and_then(Value::as_str))
            else {
                continue;
            };
            let allow = truthy(item.get("allowMultiple"))
                || truthy(item.get("replace_all"))
                || truthy(item.get("replaceAll"));
            let mut entry = json!({ "oldString": old, "newString": new });
            if allow {
                entry["allowMultiple"] = json!(true);
            }
            out.push(entry);
        }
    }
    out
}
fn num_value(v: Option<&Value>) -> Option<f64> {
    v.and_then(Value::as_f64)
}
pub fn to_official_args(official_name: &str, args_raw: &Value) -> Value {
    let args = if args_raw.is_object() {
        args_raw.clone()
    } else {
        json!({})
    };
    match official_name {
        "read_files" => {
            if let Some(paths) = args.get("paths").and_then(Value::as_array) {
                let mapped: Vec<Value> = paths
                    .iter()
                    .filter_map(|entry| {
                        if let Some(path) = entry.as_str() {
                            Some(json!(path))
                        } else if entry.is_object()
                            && entry.get("path").and_then(Value::as_str).is_some()
                        {
                            let mut out = json!({ "path": s(entry, "path") });
                            if let Some(offset) = entry.get("offset").and_then(Value::as_f64) {
                                out["offset"] = json!(offset);
                            }
                            if let Some(limit) = entry.get("limit").and_then(Value::as_f64) {
                                out["limit"] = json!(limit);
                            }
                            Some(out)
                        } else {
                            None
                        }
                    })
                    .collect();
                return json!({ "paths": mapped });
            }
            let Some(path) = pick_value(
                &args,
                &["path", "file_path", "filePath", "filename", "file"],
            )
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty()) else {
                return args;
            };
            let offset = num_value(pick_value(
                &args,
                &["offset", "start_line", "startLine", "line"],
            ));
            let limit = num_value(pick_value(&args, &["limit", "num_lines", "numLines"]));
            let end_line = num_value(pick_value(&args, &["end_line", "endLine"]));
            let mut entry = json!({ "path": path });
            if let Some(offset) = offset {
                entry["offset"] = json!(offset);
            }
            if let Some(limit) = limit {
                entry["limit"] = json!(limit);
            } else if let Some(end) = end_line {
                let start = offset.filter(|o| *o >= 1.0).unwrap_or(1.0);
                entry["limit"] = json!((end - start + 1.0).max(1.0));
            }
            json!({ "paths": [entry] })
        }
        "str_replace" => {
            let Some(path) = pick_value(
                &args,
                &["path", "file_path", "filePath", "filename", "file"],
            )
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty()) else {
                return args;
            };
            let mut replacements = normalize_replacements(args.get("replacements"));
            if replacements.is_empty() {
                let source = if args.get("edits").map(Value::is_array).unwrap_or(false) {
                    args.get("edits")
                } else if args.get("changes").map(Value::is_array).unwrap_or(false) {
                    args.get("changes")
                } else {
                    None
                };
                replacements = match source {
                    Some(list) => normalize_replacements(Some(list)),
                    None => normalize_replacements(Some(&json!([args.clone()]))),
                };
            }
            if replacements.is_empty() {
                return args;
            }
            let allow_all = truthy(args.get("allowMultiple"))
                || truthy(args.get("replace_all"))
                || truthy(args.get("replaceAll"));
            if allow_all {
                for replacement in replacements.iter_mut() {
                    replacement["allowMultiple"] = json!(true);
                }
            }
            json!({ "path": path, "replacements": replacements })
        }
        "write_file" => {
            let path = pick_value(
                &args,
                &["path", "file_path", "filePath", "filename", "file"],
            )
            .and_then(Value::as_str);
            let content =
                pick_value(&args, &["content", "contents", "text", "data"]).and_then(Value::as_str);
            match (path, content) {
                (Some(path), Some(content)) => {
                    let mut out = json!({ "path": path, "content": content });
                    if let Some(instructions) = args.get("instructions").and_then(Value::as_str) {
                        out["instructions"] = json!(instructions);
                    }
                    out
                }
                _ => args,
            }
        }
        "run_terminal_command" => {
            let Some(command) = pick_value(&args, &["command", "cmd", "script", "shell_command"])
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
            else {
                return args;
            };
            let cwd = pick_value(
                &args,
                &[
                    "cwd",
                    "workdir",
                    "workDir",
                    "working_directory",
                    "directory",
                    "path",
                ],
            )
            .and_then(Value::as_str);
            let mut timeout = num_value(pick_value(&args, &["timeout_seconds", "timeoutSeconds"]));
            if timeout.is_none() {
                let ms = num_value(pick_value(&args, &["timeout_ms", "timeoutMs"]));
                let generic = num_value(args.get("timeout"));
                if let Some(ms) = ms.filter(|v| *v > 0.0) {
                    timeout = Some((ms / 1000.0).round());
                } else if let Some(generic) = generic.filter(|v| *v > 0.0) {
                    timeout = Some(if generic > 600.0 {
                        (generic / 1000.0).round()
                    } else {
                        generic
                    });
                }
            }
            let mut process_type = args
                .get("process_type")
                .and_then(Value::as_str)
                .map(str::to_string);
            if process_type.is_none()
                && (truthy(args.get("run_in_background")) || truthy(args.get("background")))
            {
                process_type = Some("BACKGROUND".into());
            }
            let mut out = json!({ "command": command });
            if let Some(kind) = process_type.filter(|k| k == "SYNC" || k == "BACKGROUND") {
                out["process_type"] = json!(kind);
            }
            if let Some(cwd) = cwd {
                out["cwd"] = json!(cwd);
            }
            if let Some(timeout) = timeout.filter(|v| *v > 0.0) {
                out["timeout_seconds"] = json!(timeout);
            }
            out
        }
        "code_search" => {
            let Some(pattern) = pick_value(&args, &["pattern", "query", "regex", "search", "text"])
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
            else {
                return args;
            };
            let mut out = json!({ "pattern": pattern });
            if let Some(flags) = args
                .get("flags")
                .and_then(Value::as_str)
                .filter(|f| !f.is_empty())
            {
                out["flags"] = json!(flags);
            }
            if let Some(cwd) =
                pick_value(&args, &["cwd", "path", "directory", "dir"]).and_then(Value::as_str)
            {
                out["cwd"] = json!(cwd);
            }
            if let Some(max) = num_value(pick_value(
                &args,
                &["maxResults", "max_results", "limit", "max_matches"],
            )) {
                out["maxResults"] = json!(max);
            }
            out
        }
        "glob" => {
            let Some(pattern) = pick_value(&args, &["pattern", "glob", "query", "file_pattern"])
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
            else {
                return args;
            };
            let mut out = json!({ "pattern": pattern });
            if let Some(cwd) =
                pick_value(&args, &["cwd", "path", "directory", "dir"]).and_then(Value::as_str)
            {
                out["cwd"] = json!(cwd);
            }
            if let Some(max) = num_value(pick_value(&args, &["max_results", "maxResults", "limit"]))
            {
                out["max_results"] = json!(max);
            }
            out
        }
        "list_directory" => {
            let path = pick_value(&args, &["path", "dir", "directory", "file_path"])
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty())
                .unwrap_or(".");
            json!({ "path": path })
        }
        "write_todos" => {
            let raw = args
                .get("todos")
                .and_then(Value::as_array)
                .or_else(|| args.get("tasks").and_then(Value::as_array));
            let Some(raw) = raw.filter(|list| !list.is_empty()) else {
                return args;
            };
            let todos: Vec<Value> = raw
                .iter()
                .filter(|todo| todo.is_object())
                .map(|todo| {
                    let task = pick_value(
                        todo,
                        &[
                            "task",
                            "content",
                            "subject",
                            "title",
                            "step",
                            "description",
                            "text",
                        ],
                    )
                    .map(js_string)
                    .unwrap_or_default();
                    let completed = truthy(todo.get("completed"))
                        || matches!(s(todo, "status").as_str(), "completed" | "done");
                    json!({ "task": task, "completed": completed })
                })
                .collect();
            json!({ "todos": todos })
        }
        "web_search" => {
            let Some(query) = pick_value(&args, &["query", "q", "search"]).and_then(Value::as_str)
            else {
                return args;
            };
            let mut out = json!({ "query": query });
            if let Some(objective) =
                pick_value(&args, &["objective", "description"]).and_then(Value::as_str)
            {
                out["objective"] = json!(objective);
            }
            let additional = string_array(args.get("additional_queries"));
            if !additional.is_empty() {
                out["additional_queries"] = json!(additional);
            }
            if let Some(live) = args.get("live").and_then(Value::as_bool) {
                out["live"] = json!(live);
            }
            out
        }
        "read_url" => {
            let Some(url) =
                pick_value(&args, &["url", "uri", "link", "href"]).and_then(Value::as_str)
            else {
                return args;
            };
            let mut out = json!({ "url": url });
            if let Some(objective) =
                pick_value(&args, &["objective", "prompt", "question", "instruction"])
                    .and_then(Value::as_str)
            {
                out["objective"] = json!(objective);
            }
            if let Some(live) = args.get("live").and_then(Value::as_bool) {
                out["live"] = json!(live);
            }
            if let Some(max) = num_value(args.get("max_chars")) {
                out["max_chars"] = json!(max);
            }
            out
        }
        "ask_user" => {
            let questions_raw: Vec<Value> =
                if let Some(list) = args.get("questions").and_then(Value::as_array) {
                    list.clone()
                } else if args.get("question").map(Value::is_object).unwrap_or(false) {
                    vec![args["question"].clone()]
                } else {
                    Vec::new()
                };
            if questions_raw.is_empty() {
                return args;
            }
            let questions: Vec<Value> = questions_raw
                .iter()
                .filter(|q| q.is_object())
                .map(|question| {
                    let options: Vec<Value> = question
                        .get("options")
                        .and_then(Value::as_array)
                        .map(|list| {
                            list.iter()
                                .filter(|o| o.is_object())
                                .map(|option| {
                                    let label = pick_value(option, &["label", "value", "text", "title"])
                                        .map(js_string)
                                        .unwrap_or_default();
                                    let mut out = json!({ "label": label });
                                    if let Some(description) = pick_value(option, &["description", "detail"]).and_then(Value::as_str) {
                                        out["description"] = json!(description);
                                    }
                                    out
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut out = json!({
                        "question": pick_value(question, &["question", "text", "prompt"]).map(js_string).unwrap_or_default(),
                        "options": options,
                    });
                    if let Some(header) = question.get("header").and_then(Value::as_str) {
                        out["header"] = json!(header.chars().take(18).collect::<String>());
                    }
                    if let Some(multi) = question.get("multiSelect").and_then(Value::as_bool) {
                        out["multiSelect"] = json!(multi);
                    }
                    out
                })
                .collect();
            json!({ "questions": questions })
        }
        "suggest_followups" => {
            let followups = string_array(
                args.get("followups")
                    .or_else(|| args.get("suggestions"))
                    .or_else(|| args.get("items")),
            );
            if followups.is_empty() {
                args
            } else {
                json!({ "followups": followups })
            }
        }
        "skill" => match pick_value(&args, &["name", "skill", "skill_name", "skillName"])
            .and_then(Value::as_str)
        {
            Some(name) => json!({ "name": name }),
            None => args,
        },
        "generate_image" => {
            let Some(prompt) =
                pick_value(&args, &["prompt", "description", "text"]).and_then(Value::as_str)
            else {
                return args;
            };
            let mut out = json!({ "prompt": prompt });
            if let Some(ratio) = args.get("aspect_ratio").and_then(Value::as_str) {
                out["aspect_ratio"] = json!(ratio);
            }
            if let Some(url) = args.get("image_url").and_then(Value::as_str) {
                out["image_url"] = json!(url);
            }
            out
        }
        _ => args,
    }
}
pub fn to_client_args(official_name: &str, args_raw: &Value, client_tool: Option<&Value>) -> Value {
    let args = if args_raw.is_object() {
        args_raw.clone()
    } else {
        json!({})
    };
    let Some(client_tool) = client_tool else {
        return args;
    };
    let props = tool_props(Some(client_tool));
    if props.is_empty() {
        return args;
    }
    let mut out = Map::new();
    match official_name {
        "read_files" => {
            if props.contains("paths") {
                return args;
            }
            let first = args
                .get("paths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .cloned();
            let entry = match first {
                Some(Value::String(path)) => json!({ "path": path }),
                Some(value) if value.is_object() => value,
                _ => return args,
            };
            if entry.get("path").and_then(Value::as_str).is_none() {
                return args;
            }
            set_client_value(
                &mut out,
                &props,
                &["file_path", "filePath", "path", "filename", "file"],
                json!(s(&entry, "path")),
            );
            if let Some(offset) = num_value(entry.get("offset")) {
                set_client_value(
                    &mut out,
                    &props,
                    &["offset", "start_line", "startLine", "line"],
                    json!(offset),
                );
            }
            if let Some(limit) = num_value(entry.get("limit")) {
                if props.contains("limit")
                    || props.contains("num_lines")
                    || props.contains("numLines")
                {
                    set_client_value(
                        &mut out,
                        &props,
                        &["limit", "num_lines", "numLines"],
                        json!(limit),
                    );
                } else if props.contains("end_line") || props.contains("endLine") {
                    let start = num_value(entry.get("offset"))
                        .filter(|o| *o >= 1.0)
                        .unwrap_or(1.0);
                    set_client_value(
                        &mut out,
                        &props,
                        &["end_line", "endLine"],
                        json!(start + limit - 1.0),
                    );
                }
            }
        }
        "str_replace" => {
            let replacements = normalize_replacements(args.get("replacements"));
            let Some(path) = args.get("path").and_then(Value::as_str) else {
                return args;
            };
            if replacements.is_empty() {
                return args;
            }
            set_client_value(
                &mut out,
                &props,
                &["file_path", "filePath", "path", "filename", "file"],
                json!(path),
            );
            if props.contains("edits")
                && !props.contains("old_string")
                && !props.contains("oldString")
                && !props.contains("oldText")
            {
                let item_props = nested_item_props(Some(client_tool), "edits");
                let old_key = choose_key(
                    &item_props,
                    &["oldText", "oldString", "old_string", "old_str"],
                )
                .unwrap_or("oldText");
                let new_key = choose_key(
                    &item_props,
                    &["newText", "newString", "new_string", "new_str"],
                )
                .unwrap_or("newText");
                let edits: Vec<Value> = replacements
                    .iter()
                    .map(|r| {
                        let mut entry = Map::new();
                        entry.insert(old_key.to_string(), r["oldString"].clone());
                        entry.insert(new_key.to_string(), r["newString"].clone());
                        Value::Object(entry)
                    })
                    .collect();
                out.insert("edits".into(), json!(edits));
                return Value::Object(out);
            }
            if props.contains("replacements") {
                out.insert("replacements".into(), json!(replacements));
                return Value::Object(out);
            }
            let first = &replacements[0];
            set_client_value(
                &mut out,
                &props,
                &[
                    "old_string",
                    "oldString",
                    "oldText",
                    "old_str",
                    "search",
                    "find",
                ],
                first["oldString"].clone(),
            );
            set_client_value(
                &mut out,
                &props,
                &[
                    "new_string",
                    "newString",
                    "newText",
                    "new_str",
                    "replace",
                    "replacement",
                ],
                first["newString"].clone(),
            );
            if truthy(first.get("allowMultiple")) {
                set_client_value(
                    &mut out,
                    &props,
                    &["replace_all", "replaceAll"],
                    json!(true),
                );
            }
        }
        "write_file" => {
            let (Some(path), Some(content)) = (
                args.get("path").and_then(Value::as_str),
                args.get("content").and_then(Value::as_str),
            ) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["file_path", "filePath", "path", "filename", "file"],
                json!(path),
            );
            set_client_value(
                &mut out,
                &props,
                &["content", "contents", "text", "data"],
                json!(content),
            );
        }
        "run_terminal_command" => {
            let Some(command) = args.get("command").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["command", "cmd", "script", "shell_command"],
                json!(command),
            );
            if let Some(cwd) = args.get("cwd").and_then(Value::as_str) {
                set_client_value(
                    &mut out,
                    &props,
                    &[
                        "cwd",
                        "workdir",
                        "workDir",
                        "working_directory",
                        "directory",
                    ],
                    json!(cwd),
                );
            }
            if let Some(timeout) = num_value(args.get("timeout_seconds")) {
                if props.contains("timeout_seconds") {
                    out.insert("timeout_seconds".into(), json!(timeout));
                } else if props.contains("timeout") {
                    out.insert("timeout".into(), json!(timeout * 1000.0));
                } else if props.contains("timeout_ms") {
                    out.insert("timeout_ms".into(), json!(timeout * 1000.0));
                } else if props.contains("timeoutMs") {
                    out.insert("timeoutMs".into(), json!(timeout * 1000.0));
                }
            }
            if s(&args, "process_type") == "BACKGROUND" {
                set_client_value(
                    &mut out,
                    &props,
                    &["run_in_background", "background"],
                    json!(true),
                );
            }
        }
        "code_search" => {
            let Some(pattern) = args.get("pattern").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["pattern", "query", "regex", "search"],
                json!(pattern),
            );
            if let Some(cwd) = args.get("cwd").and_then(Value::as_str) {
                set_client_value(
                    &mut out,
                    &props,
                    &["path", "cwd", "directory", "dir"],
                    json!(cwd),
                );
            }
            if let Some(max) = num_value(args.get("maxResults")) {
                set_client_value(
                    &mut out,
                    &props,
                    &["limit", "max_results", "maxResults"],
                    json!(max),
                );
            }
        }
        "glob" => {
            let Some(pattern) = args.get("pattern").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["pattern", "glob", "query", "file_pattern"],
                json!(pattern),
            );
            if let Some(cwd) = args.get("cwd").and_then(Value::as_str) {
                set_client_value(
                    &mut out,
                    &props,
                    &["path", "cwd", "directory", "dir"],
                    json!(cwd),
                );
            }
            if let Some(max) = num_value(args.get("max_results")) {
                set_client_value(
                    &mut out,
                    &props,
                    &["limit", "max_results", "maxResults"],
                    json!(max),
                );
            }
        }
        "list_directory" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or(".");
            set_client_value(
                &mut out,
                &props,
                &["path", "dir", "directory", "file_path"],
                json!(path),
            );
        }
        "write_todos" => {
            let todos = args
                .get("todos")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if todos.is_empty() {
                return args;
            }
            let list_key = if props.contains("todos") {
                "todos"
            } else if props.contains("tasks") {
                "tasks"
            } else if props.contains("plan") {
                "plan"
            } else {
                return args;
            };
            let item_props = nested_item_props(Some(client_tool), list_key);
            if props.contains("action") {
                out.insert("action".into(), json!("create"));
            }
            let mapped: Vec<Value> = todos
                .iter()
                .map(|todo| {
                    let task = todo.get("task").map(js_string).unwrap_or_default();
                    let completed = truthy(todo.get("completed"));
                    if item_props.contains("content") {
                        json!({ "content": task, "status": if completed { "completed" } else { "pending" } })
                    } else if item_props.contains("subject") {
                        let mut entry = json!({ "subject": task });
                        if item_props.contains("status") {
                            entry["status"] = json!(if completed { "completed" } else { "pending" });
                        }
                        entry
                    } else if item_props.contains("title") {
                        json!({ "title": task, "completed": completed })
                    } else {
                        json!({ "task": task, "completed": completed })
                    }
                })
                .collect();
            out.insert(list_key.to_string(), json!(mapped));
        }
        "web_search" => {
            let Some(query) = args.get("query").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(&mut out, &props, &["query", "q", "search"], json!(query));
        }
        "read_url" => {
            let Some(url) = args.get("url").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["url", "uri", "link", "href"],
                json!(url),
            );
            if let Some(objective) = args.get("objective").and_then(Value::as_str) {
                set_client_value(
                    &mut out,
                    &props,
                    &["prompt", "objective", "question", "instruction"],
                    json!(objective),
                );
            }
        }
        "ask_user" => {
            let Some(questions) = args.get("questions").and_then(Value::as_array) else {
                return args;
            };
            let mapped: Vec<Value> = questions
                .iter()
                .map(|q| {
                    let mut entry = json!({ "question": q.get("question").cloned().unwrap_or(Value::Null) });
                    if let Some(header) = q.get("header") {
                        entry["header"] = header.clone();
                    }
                    if let Some(options) = q.get("options").and_then(Value::as_array) {
                        entry["options"] = json!(options
                            .iter()
                            .map(|o| {
                                let mut option = json!({ "label": o.get("label").cloned().unwrap_or(Value::Null) });
                                if let Some(description) = o.get("description") {
                                    option["description"] = description.clone();
                                }
                                option
                            })
                            .collect::<Vec<_>>());
                    }
                    if let Some(multi) = q.get("multiSelect") {
                        entry["multiSelect"] = multi.clone();
                    }
                    entry
                })
                .collect();
            set_client_value(&mut out, &props, &["questions"], json!(mapped));
        }
        "suggest_followups" => {
            let followups = string_array(args.get("followups"));
            if followups.is_empty() {
                return args;
            }
            set_client_value(
                &mut out,
                &props,
                &["followups", "suggestions", "items"],
                json!(followups),
            );
        }
        "skill" => {
            let Some(name) = args.get("name").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["name", "skill", "skill_name", "skillName"],
                json!(name),
            );
        }
        "generate_image" => {
            let Some(prompt) = args.get("prompt").and_then(Value::as_str) else {
                return args;
            };
            set_client_value(
                &mut out,
                &props,
                &["prompt", "description", "text"],
                json!(prompt),
            );
        }
        _ => return args,
    }
    if out.is_empty() {
        args
    } else {
        Value::Object(out)
    }
}
fn translate_official_call(
    official_name: &str,
    id: &str,
    args: &Value,
    plan: &ToolTranslationPlan,
) -> Vec<(String, String, Value)> {
    let (client_name, client_tool) = plan
        .official_to_client
        .get(official_name)
        .cloned()
        .unwrap_or_else(|| (official_name.to_string(), None));
    if official_name == "read_files" {
        if let Some(tool) = &client_tool {
            if let Some(paths) = args.get("paths").and_then(Value::as_array) {
                if paths.len() > 1 && !tool_props(Some(tool)).contains("paths") {
                    return paths
                        .iter()
                        .enumerate()
                        .map(|(idx, entry)| {
                            (
                                format!("{id}-{idx}"),
                                client_name.clone(),
                                to_client_args(
                                    official_name,
                                    &json!({ "paths": [entry] }),
                                    Some(tool),
                                ),
                            )
                        })
                        .collect();
                }
            }
        }
    }
    if official_name == "str_replace" {
        if let Some(tool) = &client_tool {
            let props = tool_props(Some(tool));
            if let Some(replacements) = args.get("replacements").and_then(Value::as_array) {
                if replacements.len() > 1
                    && !props.contains("replacements")
                    && !props.contains("edits")
                {
                    return replacements
                        .iter()
                        .enumerate()
                        .map(|(idx, replacement)| {
                            (
                                format!("{id}-{idx}"),
                                client_name.clone(),
                                to_client_args(
                                    official_name,
                                    &json!({ "path": args.get("path"), "replacements": [replacement] }),
                                    Some(tool),
                                ),
                            )
                        })
                        .collect();
                }
            }
        }
    }
    vec![(
        id.to_string(),
        client_name,
        to_client_args(official_name, args, client_tool.as_ref()),
    )]
}
fn content_to_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|part| match part {
                Value::String(text) => Some(text.clone()),
                Value::Object(_) => part.get("text").and_then(Value::as_str).map(str::to_string),
                _ => None,
            })
            .filter(|text| !text.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}
pub fn build_official_root_prompt(model_label: Option<&str>, now: i64) -> String {
    let label = model_label
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .unwrap_or("Freebuff");
    let (year, month, day, _) = civil_from_ms(now);
    let month_name = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ][(month.clamp(1, 12) - 1) as usize];
    OFFICIAL_ROOT_PROMPT
        .replace("{{CURRENT_DATE}}", &format!("{month_name} {day}, {year}"))
        .replace("{{MODEL_LABEL}}", label)
}
pub fn prepare_wire_payload(
    body: &Value,
    model_label: Option<&str>,
    now: i64,
) -> (Value, ToolTranslationPlan) {
    let raw_tools: Vec<Value> = body
        .get("tools")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|tool| {
                    tool.is_object()
                        && (s(tool, "type") == "function" || tool.get("function").is_some())
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let plan = build_tool_translation_plan(&raw_tools);
    let official_prompt = build_official_root_prompt(model_label, now);
    // transformMessagesForOfficial
    let mut system_texts: Vec<String> = Vec::new();
    let mut rest: Vec<Value> = Vec::new();
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        for raw in messages {
            if !raw.is_object() {
                continue;
            }
            let role = s(raw, "role");
            if role == "system" || role == "developer" {
                let text = content_to_text(raw.get("content")).trim().to_string();
                if !text.is_empty() {
                    system_texts.push(text);
                }
                continue;
            }
            let mut message = raw.clone();
            if role == "assistant" {
                if let Some(calls) = raw.get("tool_calls").and_then(Value::as_array) {
                    let mapped: Vec<Value> = calls
                        .iter()
                        .map(|call| {
                            let client_name = call
                                .pointer("/function/name")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let official_name = plan.client_to_official.get(client_name).cloned();
                            let Some(official_name) = official_name else {
                                return call.clone();
                            };
                            let parsed_args: Value = match call.pointer("/function/arguments") {
                                Some(Value::String(text)) => match serde_json::from_str(text) {
                                    Ok(value) => value,
                                    Err(_) => return call.clone(),
                                },
                                Some(value) => value.clone(),
                                None => json!({}),
                            };
                            let mut out = call.clone();
                            out["function"]["name"] = json!(official_name);
                            out["function"]["arguments"] =
                                json!(to_official_args(&official_name, &parsed_args).to_string());
                            out
                        })
                        .collect();
                    message["tool_calls"] = json!(mapped);
                }
            } else if role == "tool" {
                if let Some(name) = raw.get("name").and_then(Value::as_str) {
                    if let Some(official) = plan.client_to_official.get(name) {
                        message["name"] = json!(official);
                    }
                }
            }
            rest.push(message);
        }
    }
    let extra = system_texts.join("\n\n");
    let mut messages = vec![json!({
        "role": "system",
        "content": if extra.is_empty() { official_prompt } else { format!("{official_prompt}\n\n{extra}") },
    })];
    messages.extend(rest);
    let mut payload = body.clone();
    if !payload.is_object() {
        payload = json!({});
    }
    payload["messages"] = json!(messages);
    let mut provider = payload
        .get("provider")
        .filter(|p| p.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    provider["data_collection"] = json!("deny");
    payload["provider"] = provider;
    if !raw_tools.is_empty() {
        payload["tools"] = json!(official_tool_catalog());
        if let Some(choice) = body.get("tool_choice").filter(|c| c.is_object()) {
            if let Some(name) = choice.pointer("/function/name").and_then(Value::as_str) {
                let mut mapped = choice.clone();
                mapped["function"]["name"] = json!(plan
                    .client_to_official
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| name.to_string()));
                payload["tool_choice"] = mapped;
            }
        }
    } else if let Some(obj) = payload.as_object_mut() {
        obj.remove("tools");
        obj.remove("tool_choice");
    }
    (payload, plan)
}

/// Stateful SSE translator (translateFreebuffSseResponse): feed raw
/// upstream bytes, get translated SSE text. Tool-call deltas are
/// buffered and re-emitted under client names/argument shapes.
pub struct SseToolTranslator {
    plan: ToolTranslationPlan,
    buffer: Vec<u8>,
    counter: i64,
    meta_id: String,
    meta_created: i64,
    meta_model: String,
    choice_index: i64,
    streamed_tool_chunk: bool,
    saw_finish: bool,
    pending: std::collections::BTreeMap<i64, (String, String, String)>,
}
impl SseToolTranslator {
    pub fn new(plan: ToolTranslationPlan) -> Self {
        SseToolTranslator {
            plan,
            buffer: Vec::new(),
            counter: 0,
            meta_id: String::new(),
            meta_created: 0,
            meta_model: String::new(),
            choice_index: 0,
            streamed_tool_chunk: false,
            saw_finish: false,
            pending: Default::default(),
        }
    }
    fn write_data(&self, out: &mut String, value: &Value) {
        out.push_str(&format!("data: {}\n\n", value));
    }
    fn flush_tool_calls(&mut self, out: &mut String) {
        if self.pending.is_empty() {
            return;
        }
        let entries: Vec<(String, String, String)> = self.pending.values().cloned().collect();
        self.pending.clear();
        for (id, name, arguments) in entries {
            let args: Value = if arguments.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&arguments).unwrap_or_else(|_| json!({ "raw": arguments }))
            };
            let args = if args.is_object() { args } else { json!({}) };
            for (call_id, client_name, client_args) in
                translate_official_call(&name, &id, &args, &self.plan)
            {
                let chunk = json!({
                    "id": if self.meta_id.is_empty() { format!("chatcmpl-{}", now_ms()) } else { self.meta_id.clone() },
                    "object": "chat.completion.chunk",
                    "created": if self.meta_created == 0 { now_ms() / 1000 } else { self.meta_created },
                    "model": self.meta_model,
                    "choices": [{
                        "index": self.choice_index,
                        "delta": { "tool_calls": [{
                            "index": self.counter, "id": call_id, "type": "function",
                            "function": { "name": client_name, "arguments": client_args.to_string() },
                        }]},
                        "finish_reason": Value::Null,
                    }],
                });
                self.counter += 1;
                self.write_data(out, &chunk);
                self.streamed_tool_chunk = true;
            }
        }
    }
    fn terminal_tool_finish(&mut self, out: &mut String) {
        if self.streamed_tool_chunk && !self.saw_finish {
            self.saw_finish = true;
            let chunk = json!({
                "id": if self.meta_id.is_empty() { format!("chatcmpl-{}", now_ms()) } else { self.meta_id.clone() },
                "object": "chat.completion.chunk",
                "created": if self.meta_created == 0 { now_ms() / 1000 } else { self.meta_created },
                "model": self.meta_model,
                "choices": [{ "index": self.choice_index, "delta": {}, "finish_reason": "tool_calls" }],
            });
            self.write_data(out, &chunk);
        }
    }
    fn process_block(&mut self, block: &str, out: &mut String) {
        let data_lines: Vec<String> = block
            .lines()
            .filter_map(|line| {
                line.strip_prefix("data:")
                    .map(|rest| rest.trim_start().to_string())
            })
            .collect();
        if data_lines.is_empty() {
            out.push_str(block);
            return;
        }
        let data = data_lines.join("\n");
        let data = data.trim();
        if data.is_empty() {
            out.push_str(block);
            return;
        }
        if data == "[DONE]" {
            self.flush_tool_calls(out);
            self.terminal_tool_finish(out);
            out.push_str("data: [DONE]\n\n");
            return;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(data) else {
            out.push_str(block);
            return;
        };
        if chunk.is_object() {
            if self.meta_id.is_empty() {
                self.meta_id = s(&chunk, "id");
            }
            if self.meta_created == 0 {
                self.meta_created = i64_of(&chunk, "created");
            }
            if self.meta_model.is_empty() {
                self.meta_model = s(&chunk, "model");
            }
            if let Some(choices) = chunk.get("choices").and_then(Value::as_array) {
                let mut has_tool_delta = false;
                let mut has_finish = false;
                for choice in choices {
                    if let Some(index) = choice.get("index").and_then(Value::as_i64) {
                        self.choice_index = index;
                    }
                    if let Some(calls) = choice
                        .pointer("/delta/tool_calls")
                        .and_then(Value::as_array)
                    {
                        if !calls.is_empty() {
                            has_tool_delta = true;
                            for call in calls {
                                let idx = call.get("index").and_then(Value::as_i64).unwrap_or(0);
                                let entry = self.pending.entry(idx).or_default();
                                if let Some(id) = call
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .filter(|x| !x.is_empty())
                                {
                                    entry.0 = id.to_string();
                                }
                                if let Some(name) =
                                    call.pointer("/function/name").and_then(Value::as_str)
                                {
                                    entry.1.push_str(name);
                                }
                                if let Some(arguments) =
                                    call.pointer("/function/arguments").and_then(Value::as_str)
                                {
                                    entry.2.push_str(arguments);
                                }
                            }
                        }
                    }
                    if choice
                        .get("finish_reason")
                        .map(|v| !v.is_null())
                        .unwrap_or(false)
                    {
                        has_finish = true;
                    }
                }
                if has_tool_delta {
                    let cleaned_choices: Vec<Value> = choices
                        .iter()
                        .filter_map(|choice| {
                            if choice
                                .pointer("/delta/tool_calls")
                                .and_then(Value::as_array)
                                .is_none()
                            {
                                return Some(choice.clone());
                            }
                            let mut cleaned = choice.clone();
                            if let Some(delta) =
                                cleaned.get_mut("delta").and_then(Value::as_object_mut)
                            {
                                delta.remove("tool_calls");
                                if delta.is_empty()
                                    && choice
                                        .get("finish_reason")
                                        .map(Value::is_null)
                                        .unwrap_or(true)
                                {
                                    return None;
                                }
                            }
                            Some(cleaned)
                        })
                        .collect();
                    let mut cleaned = chunk.clone();
                    cleaned["choices"] = json!(cleaned_choices);
                    if has_finish {
                        self.flush_tool_calls(out);
                        self.saw_finish = true;
                        self.write_data(out, &cleaned);
                    } else if !cleaned_choices.is_empty()
                        || cleaned.get("usage").is_some()
                        || cleaned.get("system_fingerprint").is_some()
                    {
                        self.write_data(out, &cleaned);
                    }
                    return;
                }
                if has_finish {
                    self.flush_tool_calls(out);
                    self.saw_finish = true;
                    self.write_data(out, &chunk);
                    return;
                }
            }
        }
        self.write_data(out, &chunk);
    }
    pub fn push(&mut self, bytes: &[u8]) -> String {
        if !self.plan.enabled {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        self.buffer.extend_from_slice(bytes);
        let mut out = String::new();
        loop {
            let lf = find_subslice(&self.buffer, b"\n\n").map(|idx| idx + 2);
            let crlf = find_subslice(&self.buffer, b"\r\n\r\n").map(|idx| idx + 4);
            let end = match (lf, crlf) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let Some(end) = end else { break };
            let block: Vec<u8> = self.buffer.drain(..end).collect();
            self.process_block(&String::from_utf8_lossy(&block), &mut out);
        }
        out
    }
    pub fn finish(&mut self) -> String {
        let mut out = String::new();
        if !self.plan.enabled {
            return out;
        }
        if !self.buffer.is_empty() {
            let tail = String::from_utf8_lossy(&self.buffer).into_owned();
            self.buffer.clear();
            if !tail.trim().is_empty() {
                self.process_block(&tail, &mut out);
            }
        }
        self.flush_tool_calls(&mut out);
        self.terminal_tool_finish(&mut out);
        out
    }
}
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// --- HTTP plumbing over the caller's exit plan --------------------------------

async fn http_send(
    client: &RouteClient,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout_ms: u64,
) -> FbResult<reqwest::Response> {
    // Netlify relays garble gzipped JSON bodies; send plain there.
    let (headers, body) = client.relay_safe_body(headers, body);
    let mut builder = client.request(method, url);
    for (key, value) in &headers {
        builder = builder.header(key, value);
    }
    if let Some(body) = body {
        builder = builder.body(body);
    }
    let send = builder.send();
    let resp = if timeout_ms > 0 {
        tokio::time::timeout(Duration::from_millis(timeout_ms), send)
            .await
            .map_err(|_| {
                FbError::typed(
                    502,
                    "upstream_error",
                    format!("Freebuff request timed out: {method} {}", url_path(url)),
                )
            })?
    } else {
        send.await
    };
    resp.map_err(|e| FbError::typed(502, "upstream_error", e.to_string()))
}
/// (status, parsed-or-null, raw text, headers)
async fn http_json_full(
    client: &RouteClient,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout_ms: u64,
) -> FbResult<(u16, Value, String, Vec<(String, String)>)> {
    let resp = http_send(client, method, url, headers, body, timeout_ms).await?;
    let status = resp.status().as_u16();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect();
    let raw = if timeout_ms > 0 {
        tokio::time::timeout(Duration::from_millis(timeout_ms), resp.text())
            .await
            .map_err(|_| FbError::typed(502, "upstream_error", "Freebuff response timed out"))?
            .unwrap_or_default()
    } else {
        resp.text().await.unwrap_or_default()
    };
    let data = serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null);
    Ok((status, data, raw, headers))
}
async fn http_json(
    client: &RouteClient,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    timeout_ms: u64,
) -> FbResult<(u16, Value, String)> {
    let (status, data, raw, _) =
        http_json_full(client, method, url, headers, body, timeout_ms).await?;
    Ok((status, data, raw))
}
fn gateway_status(status: u16) -> u16 {
    if status >= 400 {
        status
    } else {
        502
    }
}

// --- extras / hosted tools (freebuff-extras.ts) -------------------------------

pub fn freebucks_timezone() -> Option<String> {
    let candidate = std::env::var("TZ")
        .ok()
        .filter(|tz| !tz.trim().is_empty())
        .or_else(|| {
            #[cfg(unix)]
            {
                std::fs::read_link("/etc/localtime").ok().and_then(|path| {
                    let text = path.to_string_lossy().replace('\\', "/");
                    text.split("zoneinfo/").nth(1).map(str::to_string)
                })
            }
            #[cfg(not(unix))]
            {
                None
            }
        })?;
    let zone = candidate.trim().trim_start_matches(':').to_string();
    let utc_zones = [
        "UTC",
        "UCT",
        "GMT",
        "GMT0",
        "Greenwich",
        "Universal",
        "Zulu",
        "Etc/UTC",
        "Etc/UCT",
        "Etc/GMT",
        "Etc/GMT0",
        "Etc/GMT+0",
        "Etc/GMT-0",
        "Etc/Greenwich",
        "Etc/Universal",
        "Etc/Zulu",
        "Etc/Unknown",
    ];
    if utc_zones.contains(&zone.as_str()) || zone.starts_with("Etc/") || !zone.contains('/') {
        return None;
    }
    Some(zone)
}
pub fn timezone_headers() -> Vec<(String, String)> {
    freebucks_timezone()
        .map(|tz| vec![("x-fb-timezone".to_string(), tz)])
        .unwrap_or_default()
}
pub fn client_environment_header() -> String {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
    let ci = if env("CI").is_some() { "1" } else { "0" };
    let ssh = if env("SSH_CONNECTION").is_some()
        || env("SSH_CLIENT").is_some()
        || env("SSH_TTY").is_some()
    {
        "1"
    } else {
        "0"
    };
    let px = if env("HTTPS_PROXY").is_some()
        || env("https_proxy").is_some()
        || env("HTTP_PROXY").is_some()
        || env("http_proxy").is_some()
    {
        "http"
    } else {
        "none"
    };
    let tp = if env("WT_SESSION").is_some() {
        "windows_terminal"
    } else if env("TERM_PROGRAM").is_some() {
        "other"
    } else {
        "none"
    };
    format!("v1;in=1;out=1;tp={tp};term=1;ct=1;sz=120x40;ci={ci};ssh={ssh};l=1;p=shell;g=terminal;osc=0;tzo=0;px={px};tls=1;ca=0")
}

#[allow(clippy::too_many_arguments)] // callCodebuffApi() inputs
async fn call_codebuff_api(
    client: &RouteClient,
    settings: &Value,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
    timeout_ms: u64,
    max_attempts: u32,
) -> FbResult<Value> {
    let url = format!("{}{}", codebuff_base_of(settings), path);
    let attempts = max_attempts.max(1);
    let mut last_err: Option<FbError> = None;
    for attempt in 1..=attempts {
        let mut headers = vec![
            ("authorization".to_string(), format!("Bearer {token}")),
            ("x-codebuff-api-key".to_string(), token.to_string()),
        ];
        if body.is_some() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        headers.extend(timezone_headers());
        headers.push(("x-freebuff-env".into(), client_environment_header()));
        let payload = body.as_ref().map(|b| b.to_string().into_bytes());
        match http_json(client, method, &url, &headers, payload, timeout_ms).await {
            Ok((status, data, raw)) => {
                if (200..300).contains(&status) {
                    return Ok(if data.is_null() {
                        json!({ "ok": true })
                    } else {
                        data
                    });
                }
                if [408, 429, 500, 502, 503, 504].contains(&status) && attempt < attempts {
                    tokio::time::sleep(Duration::from_millis(1000 << (attempt - 1))).await;
                    continue;
                }
                let message = data
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        data.get("error")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .or_else(|| {
                        data.get("message")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| {
                        if raw.is_empty() {
                            format!("HTTP {status}")
                        } else {
                            raw.chars().take(200).collect()
                        }
                    });
                return Err(FbError::new(
                    gateway_status(status),
                    redact(settings, &message, 800),
                ));
            }
            Err(err) => {
                if attempt >= attempts {
                    return Err(err);
                }
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(1000 << (attempt - 1))).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| FbError::new(502, "Freebuff request failed")))
}
pub async fn get_me(client: &RouteClient, settings: &Value, token: &str) -> FbResult<Value> {
    call_codebuff_api(
        client,
        settings,
        token,
        "GET",
        "/api/v1/me?fields=id,email,discord_id",
        None,
        12_000,
        1,
    )
    .await
}
pub async fn get_streak(client: &RouteClient, settings: &Value, token: &str) -> FbResult<Value> {
    call_codebuff_api(
        client,
        settings,
        token,
        "GET",
        "/api/v1/freebuff/streak",
        None,
        12_000,
        1,
    )
    .await
}
pub async fn check_cloud_turns(
    client: &RouteClient,
    settings: &Value,
    token: &str,
) -> FbResult<Value> {
    call_codebuff_api(
        client,
        settings,
        token,
        "POST",
        "/api/v1/freebuff/cloud-turns",
        Some(json!({})),
        12_000,
        1,
    )
    .await
}
pub async fn fetch_ads_policy(
    client: &RouteClient,
    settings: &Value,
    token: &str,
) -> FbResult<Value> {
    call_codebuff_api(
        client,
        settings,
        token,
        "GET",
        "/api/v1/ads/policy",
        None,
        12_000,
        1,
    )
    .await
}
pub async fn fetch_proposals(
    client: &RouteClient,
    settings: &Value,
    token: &str,
    workspace: Option<&str>,
    repo: Option<&str>,
) -> FbResult<Value> {
    let mut path = "/api/v1/ads/proposal?surface=cli".to_string();
    if let Some(workspace) = workspace.map(str::trim).filter(|x| !x.is_empty()) {
        path.push_str(&format!("&workspace={}", percent_encode(workspace)));
    } else if let Some(repo) = repo.map(str::trim).filter(|x| !x.is_empty()) {
        path.push_str(&format!("&repo={}", percent_encode(repo)));
    } else {
        return Err(FbError::new(400, "workspace or repo parameter is required"));
    }
    call_codebuff_api(client, settings, token, "GET", &path, None, 15_000, 1).await
}
/// dispatchFreebuffTool() — hosted tools over the bearer account.
pub async fn dispatch_tool(
    client: &RouteClient,
    settings: &Value,
    token: &str,
    tool: &str,
    input: &Value,
) -> FbResult<Value> {
    match tool {
        "web-search" => {
            let query = s(input, "query").trim().to_string();
            let queries = input
                .get("searchQueries")
                .and_then(Value::as_array)
                .cloned();
            if query.is_empty() && queries.as_ref().map(|q| q.is_empty()).unwrap_or(true) {
                return Err(FbError::new(400, "query or searchQueries is required"));
            }
            let mut body = json!({
                "query": if query.is_empty() {
                    queries.as_ref().and_then(|q| q.first()).and_then(Value::as_str).unwrap_or("").to_string()
                } else { query },
            });
            if let Some(queries) = queries {
                body["searchQueries"] = json!(queries);
            }
            if let Some(objective) = input.get("objective") {
                body["objective"] = objective.clone();
            }
            if let Some(live) = input.get("live").and_then(Value::as_bool) {
                body["live"] = json!(live);
            }
            if let Some(depth) = input.get("depth") {
                body["depth"] = depth.clone();
            }
            call_codebuff_api(
                client,
                settings,
                token,
                "POST",
                "/api/v1/web-search",
                Some(body),
                30_000,
                1,
            )
            .await
        }
        "web-fetch" => {
            let url = s(input, "url").trim().to_string();
            let urls: Vec<String> = input
                .get("urls")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .filter(|u| !u.trim().is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if url.is_empty() && urls.is_empty() {
                return Err(FbError::new(400, "url or urls is required"));
            }
            let mut body = json!({});
            if !url.is_empty() {
                body["url"] = json!(url);
            }
            if !urls.is_empty() {
                body["urls"] = json!(urls);
            }
            if let Some(format) = input.get("format") {
                body["format"] = format.clone();
            }
            call_codebuff_api(
                client,
                settings,
                token,
                "POST",
                "/api/v1/web-fetch",
                Some(body),
                30_000,
                1,
            )
            .await
        }
        "docs-search" => {
            let title = s(input, "libraryTitle").trim().to_string();
            if title.is_empty() {
                return Err(FbError::new(400, "libraryTitle is required"));
            }
            let mut body = json!({ "libraryTitle": title });
            if let Some(topic) = input.get("topic") {
                body["topic"] = topic.clone();
            }
            if let Some(tokens) = input.get("tokens").and_then(Value::as_f64) {
                body["tokens"] = json!(tokens);
            }
            call_codebuff_api(
                client,
                settings,
                token,
                "POST",
                "/api/v1/docs-search",
                Some(body),
                30_000,
                3,
            )
            .await
        }
        "generate-image" => {
            let prompt = s(input, "prompt").trim().to_string();
            if prompt.is_empty() {
                return Err(FbError::new(400, "prompt is required"));
            }
            let deadline = now_ms() + 90_000;
            let mut payload = json!({ "prompt": prompt });
            if let Some(ratio) = input.get("aspectRatio") {
                payload["aspectRatio"] = ratio.clone();
            }
            if let Some(url) = input.get("imageUrl") {
                payload["imageUrl"] = url.clone();
            }
            loop {
                let res = call_codebuff_api(
                    client,
                    settings,
                    token,
                    "POST",
                    "/api/v1/generate-image",
                    Some(payload.clone()),
                    30_000,
                    1,
                )
                .await?;
                if res.get("url").and_then(Value::as_str).is_some() {
                    return Ok(res);
                }
                if let Some(job_id) = res.get("jobId").and_then(Value::as_str) {
                    if now_ms() >= deadline {
                        return Err(FbError::new(
                            504,
                            "Image generation timed out waiting on pending job",
                        ));
                    }
                    payload = json!({ "jobId": job_id });
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    continue;
                }
                return Ok(res);
            }
        }
        "title" => {
            let prompt = s(input, "prompt").trim().to_string();
            if prompt.is_empty() {
                return Err(FbError::new(400, "prompt is required"));
            }
            call_codebuff_api(
                client, settings, token, "POST", "/api/v1/freebuff/title",
                Some(json!({ "prompt": prompt.chars().take(500).collect::<String>(), "surface": "cli" })),
                25_000, 1,
            )
            .await
        }
        "quick-status" => {
            let prompt = s(input, "prompt").trim().to_string();
            if prompt.is_empty() {
                return Err(FbError::new(400, "prompt is required"));
            }
            let model = {
                let model = s(input, "model");
                if model.is_empty() {
                    "deepseek/deepseek-v4-flash".to_string()
                } else {
                    model
                }
            };
            let mut body = json!({
                "prompt": prompt.chars().take(500).collect::<String>(),
                "model": model,
            });
            if let Some(previous) = input
                .get("previous")
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
            {
                let tail: String = previous
                    .chars()
                    .rev()
                    .take(500)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                body["previous"] = json!(tail);
            }
            call_codebuff_api(
                client,
                settings,
                token,
                "POST",
                "/api/v1/cloud/quick-status",
                Some(body),
                8_000,
                1,
            )
            .await
        }
        "streak" => get_streak(client, settings, token).await,
        "cloud-turns" => check_cloud_turns(client, settings, token).await,
        "me" => get_me(client, settings, token).await,
        "gravity-index" => {
            call_codebuff_api(
                client,
                settings,
                token,
                "POST",
                "/api/v1/gravity-index",
                Some(input.clone()),
                25_000,
                2,
            )
            .await
        }
        other => Err(FbError::typed(
            400,
            "invalid_request_error",
            format!("Unsupported Freebuff tool: {other}"),
        )),
    }
}

// --- dynamic catalog (freebuff-catalog.ts) ------------------------------------

pub const CATALOG_PROTOCOL_HEADER: &str = "x-freebuff-catalog-protocol";
pub const CATALOG_FETCH_HEADER: &str = "x-freebuff-catalog-fetch";
pub const MODEL_CATALOG_PATH: &str = "/api/v1/freebuff/models";

pub fn is_model_handle(value: Option<&str>) -> bool {
    value
        .map(|v| v.starts_with(FREEBUFF_MODEL_HANDLE_PREFIX))
        .unwrap_or(false)
}
pub fn parse_model_catalog(raw: &Value) -> Option<Value> {
    if !raw.is_object()
        || raw.get("protocol").and_then(Value::as_i64) != Some(1)
        || raw.get("version").and_then(Value::as_str).is_none()
        || raw.get("rows").and_then(Value::as_array).is_none()
        || raw.get("issuedAt").and_then(Value::as_f64).is_none()
        || raw.get("refreshAt").and_then(Value::as_f64).is_none()
    {
        return None;
    }
    let mut rows: Vec<Value> = Vec::new();
    for item in raw["rows"].as_array().unwrap() {
        if !item.is_object() {
            continue;
        }
        let (key, handle, display) = (s(item, "key"), s(item, "handle"), s(item, "displayName"));
        if key.is_empty() || handle.is_empty() || display.is_empty() {
            continue;
        }
        let badges: Vec<Value> = item
            .get("badges")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter(|b| {
                        b.get("kind").and_then(Value::as_str).is_some()
                            && b.get("label").and_then(Value::as_str).is_some()
                    })
                    .map(|b| {
                        let mut badge = json!({ "kind": s(b, "kind"), "label": s(b, "label") });
                        if let Some(tooltip) = b.get("tooltip").and_then(Value::as_str) {
                            badge["tooltip"] = json!(tooltip);
                        }
                        if let Some(tone) = b.get("tone").and_then(Value::as_str) {
                            badge["tone"] = json!(tone);
                        }
                        if let Some(beside) = b.get("besideName").and_then(Value::as_bool) {
                            badge["besideName"] = json!(beside);
                        }
                        badge
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut row = json!({
            "key": key, "handle": handle, "displayName": display,
            "tagline": s(item, "tagline"),
            "badges": badges,
            "multimodal": truthy(item.get("multimodal")),
            "premium": truthy(item.get("premium")),
            "dataUse": if s(item, "dataUse") == "training" { "training" } else { "service" },
            "access": if s(item, "access") == "locked" { "locked" } else { "open" },
            "sortOrder": item.get("sortOrder").and_then(Value::as_f64).unwrap_or(rows.len() as f64),
        });
        for field in ["warning", "lockedLabel", "defaultEffort", "reasoningEffort"] {
            if let Some(value) = item.get(field).and_then(Value::as_str) {
                row[field] = json!(value);
            }
        }
        if let Some(efforts) = item.get("efforts").and_then(Value::as_array) {
            row["efforts"] = json!(efforts.iter().filter_map(Value::as_str).collect::<Vec<_>>());
        }
        if let Some(context) = item
            .get("contextWindow")
            .and_then(Value::as_f64)
            .filter(|c| *c > 0.0)
        {
            row["contextWindow"] = json!(context);
        }
        if let Some(opens) = item.get("opensAt").and_then(Value::as_f64) {
            row["opensAt"] = json!(opens);
        }
        for field in ["legacyDigests", "replacesKeys"] {
            if let Some(list) = item.get(field).and_then(Value::as_array) {
                row[field] = json!(list.iter().filter_map(Value::as_str).collect::<Vec<_>>());
            }
        }
        for field in ["compaction", "placement"] {
            if item.get(field).map(Value::is_object).unwrap_or(false) {
                row[field] = item[field].clone();
            }
        }
        rows.push(row);
    }
    let mut catalog = json!({
        "protocol": 1,
        "version": s(raw, "version"),
        "issuedAt": raw["issuedAt"],
        "refreshAt": raw["refreshAt"],
        "rows": rows,
        "plansUrl": ({
            let url = s(raw, "plansUrl");
            if url.is_empty() { "https://freebuff.com/plans".to_string() } else { url }
        }),
    });
    for field in ["recommendedKey", "fallbackKey", "fetchId"] {
        if let Some(value) = raw.get(field).and_then(Value::as_str) {
            catalog[field] = json!(value);
        }
    }
    if let Some(sections) = raw.get("sections").and_then(Value::as_array) {
        catalog["sections"] = json!(sections);
    }
    if let Some(ladder) = raw.get("costLadder").filter(|c| c.is_object()) {
        if let Some(stops) = ladder.get("stops").and_then(Value::as_array) {
            let stops: Vec<Value> = stops
                .iter()
                .filter(|stop| {
                    stop.get("stop").and_then(Value::as_str).is_some()
                        && stop.get("label").and_then(Value::as_str).is_some()
                })
                .map(|stop| {
                    let mut out = json!({
                        "stop": s(stop, "stop"), "label": s(stop, "label"),
                        "tooltip": s(stop, "tooltip"),
                        "state": match s(stop, "state").as_str() {
                            "closed" => "closed", "paid" => "paid", _ => "open",
                        },
                    });
                    for field in ["rowKey", "effort"] {
                        if let Some(value) = stop.get(field).and_then(Value::as_str) {
                            out[field] = json!(value);
                        }
                    }
                    out
                })
                .collect();
            catalog["costLadder"] = json!({
                "stops": stops, "top": s(ladder, "top"),
                "newTab": s(ladder, "newTab"), "resetsAt": s(ladder, "resetsAt"),
            });
        }
    }
    Some(catalog)
}
pub fn listable_catalog_rows(catalog: &Value, now: i64) -> Vec<Value> {
    catalog
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| {
                    row.get("opensAt")
                        .and_then(Value::as_i64)
                        .map(|opens| opens <= now)
                        .unwrap_or(true)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}
pub fn is_catalog_stale_error(value: &Value) -> bool {
    fn visit(value: &Value, depth: usize) -> bool {
        match value {
            Value::String(text) => text.contains(FREEBUFF_CATALOG_STALE_ERROR),
            Value::Object(_) if depth <= 3 => [
                "error",
                "errorCode",
                "code",
                "message",
                "responseBody",
                "body",
                "data",
                "cause",
            ]
            .iter()
            .filter_map(|field| value.get(field))
            .any(|inner| visit(inner, depth + 1)),
            _ => false,
        }
    }
    visit(value, 0)
}

#[derive(Default, Clone)]
struct CatalogEntry {
    catalog: Option<Value>,
    fetched_at: i64,
    last_stale_refresh_at: i64,
}
static CATALOGS: Mutex<Option<HashMap<String, CatalogEntry>>> = Mutex::new(None);
static CATALOG_LOCKS: Mutex<Option<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    Mutex::new(None);
fn catalog_lock(account_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut guard = CATALOG_LOCKS.lock().unwrap();
    guard
        .get_or_insert_with(HashMap::new)
        .entry(account_id.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}
pub fn catalog_for_account(account_id: &str) -> Option<Value> {
    CATALOGS
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|map| map.get(account_id))
        .and_then(|entry| entry.catalog.clone())
}
pub fn set_catalog_for_tests(account_id: &str, catalog: Option<Value>) {
    let mut guard = CATALOGS.lock().unwrap();
    let entry = guard
        .get_or_insert_with(HashMap::new)
        .entry(account_id.to_string())
        .or_default();
    entry.catalog = catalog;
    entry.fetched_at = now_ms();
}
pub fn live_catalog_rows(settings: &Value, now: i64) -> Vec<Value> {
    for account in accounts(settings) {
        if let Some(catalog) = catalog_for_account(&s(&account, "id")) {
            return listable_catalog_rows(&catalog, now);
        }
    }
    let guard = CATALOGS.lock().unwrap();
    if let Some(map) = guard.as_ref() {
        for entry in map.values() {
            if let Some(catalog) = &entry.catalog {
                return listable_catalog_rows(catalog, now);
            }
        }
    }
    Vec::new()
}
pub fn catalog_summary(settings: &Value, now: i64) -> Value {
    let guard = CATALOGS.lock().unwrap();
    let mut active: Option<Value> = None;
    let mut account_count = 0;
    if let Some(map) = guard.as_ref() {
        for entry in map.values() {
            if let Some(catalog) = &entry.catalog {
                account_count += 1;
                if active.is_none() {
                    active = Some(catalog.clone());
                }
            }
        }
    }
    let rows = active
        .as_ref()
        .map(|c| listable_catalog_rows(c, now))
        .unwrap_or_default();
    json!({
        "enabled": freebuff_state(settings).get("catalogEnabled").and_then(Value::as_bool) != Some(false),
        "active": active.is_some(),
        "accountCount": account_count,
        "version": active.as_ref().map(|c| s(c, "version")).unwrap_or_default(),
        "issuedAt": active.as_ref().and_then(|c| c.get("issuedAt").cloned()).unwrap_or(json!(0)),
        "refreshAt": active.as_ref().and_then(|c| c.get("refreshAt").cloned()).unwrap_or(json!(0)),
        "fetchIdHint": active.as_ref()
            .and_then(|c| c.get("fetchId").and_then(Value::as_str).map(mask_secret))
            .unwrap_or_default(),
        "plansUrl": active.as_ref().map(|c| s(c, "plansUrl"))
            .filter(|x| !x.is_empty())
            .unwrap_or_else(|| "https://freebuff.com/plans".into()),
        "rowCount": rows.len(),
        "rows": rows,
        "sections": active.as_ref().and_then(|c| c.get("sections").cloned()).unwrap_or_else(|| json!([])),
        "costLadder": active.as_ref().and_then(|c| c.get("costLadder").cloned()).unwrap_or(Value::Null),
    })
}
#[derive(Debug, Clone)]
pub enum CatalogOutcome {
    Ok(Value),
    Unsupported(Option<u16>),
    Error(Option<u16>, Option<String>),
}
pub async fn catalog_fetch_for_account(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    account: &Value,
) -> CatalogOutcome {
    if s(account, "kind") != "bearer" {
        return CatalogOutcome::Unsupported(None);
    }
    let account_id = s(account, "id");
    let lock = catalog_lock(&account_id);
    let _held = lock.lock().await;
    let base = codebuff_base_of(settings);
    let url = format!("{base}{MODEL_CATALOG_PATH}");
    let had_catalog = catalog_for_account(&account_id).is_some();
    let mut headers = vec![
        (
            "authorization".to_string(),
            format!("Bearer {}", s(account, "token")),
        ),
        (CATALOG_PROTOCOL_HEADER.to_string(), "1".to_string()),
        ("x-freebuff-client".to_string(), "cli".to_string()),
    ];
    if freebuff_state(settings)
        .get("deviceSigningEnabled")
        .and_then(Value::as_bool)
        != Some(false)
    {
        headers.extend(
            device_signer_headers(
                client,
                state_dir,
                &s(account, "token"),
                Some(&s(account, "userId"))
                    .filter(|x| !x.is_empty())
                    .map(|x| x.as_str()),
                &base,
                "GET",
                &url,
                None,
                None,
                had_catalog,
            )
            .await,
        );
    }
    let result = http_json(client, "GET", &url, &headers, None, 10_000).await;
    let (status, data, _) = match result {
        Ok(parts) => parts,
        Err(err) => return CatalogOutcome::Error(None, Some(err.message)),
    };
    if status == 408 || status == 429 || status >= 500 {
        return CatalogOutcome::Error(Some(status), None);
    }
    let clear = |account_id: &str| {
        let mut guard = CATALOGS.lock().unwrap();
        if let Some(entry) = guard.get_or_insert_with(HashMap::new).get_mut(account_id) {
            entry.catalog = None;
        }
    };
    if !(200..300).contains(&status) {
        if let Some(error) = data.get("error").and_then(Value::as_str) {
            if is_device_key_unknown_error(Some(error)) {
                forget_device_registration(
                    state_dir,
                    &s(account, "token"),
                    Some(&s(account, "userId"))
                        .filter(|x| !x.is_empty())
                        .map(|x| x.as_str()),
                    &base,
                );
            }
        }
        clear(&account_id);
        return CatalogOutcome::Unsupported(Some(status));
    }
    let parsed = parse_model_catalog(&data);
    match parsed {
        Some(catalog) if !listable_catalog_rows(&catalog, now_ms()).is_empty() => {
            let mut guard = CATALOGS.lock().unwrap();
            let entry = guard
                .get_or_insert_with(HashMap::new)
                .entry(account_id)
                .or_default();
            entry.catalog = Some(catalog.clone());
            entry.fetched_at = now_ms();
            CatalogOutcome::Ok(catalog)
        }
        _ => {
            clear(&account_id);
            CatalogOutcome::Unsupported(Some(status))
        }
    }
}
pub async fn catalog_ensure_fresh(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    account: &Value,
) -> Option<Value> {
    if freebuff_state(settings)
        .get("catalogEnabled")
        .and_then(Value::as_bool)
        == Some(false)
        || s(account, "kind") != "bearer"
    {
        return None;
    }
    let existing = catalog_for_account(&s(account, "id"));
    let stale = existing
        .as_ref()
        .map(|catalog| {
            now_ms()
                >= catalog
                    .get("refreshAt")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
        })
        .unwrap_or(true);
    if stale {
        catalog_fetch_for_account(client, settings, state_dir, account).await;
    }
    catalog_for_account(&s(account, "id"))
}
pub async fn catalog_refresh_after_stale(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    account: &Value,
) -> bool {
    let account_id = s(account, "id");
    let now = now_ms();
    {
        let mut guard = CATALOGS.lock().unwrap();
        let entry = guard
            .get_or_insert_with(HashMap::new)
            .entry(account_id)
            .or_default();
        if now - entry.last_stale_refresh_at < 5000 && entry.last_stale_refresh_at != 0 {
            return false;
        }
        entry.last_stale_refresh_at = now;
    }
    matches!(
        catalog_fetch_for_account(client, settings, state_dir, account).await,
        CatalogOutcome::Ok(_)
    )
}
#[derive(Clone, Default)]
pub struct ResolvedTarget {
    pub wire_model: String,
    pub catalog_key: Option<String>,
    pub fetch_id: Option<String>,
    pub catalog_mode: bool,
    pub row: Option<Value>,
}
pub fn resolve_catalog_target(
    settings: &Value,
    account: &Value,
    requested: &str,
    now: i64,
) -> ResolvedTarget {
    let plain = ResolvedTarget {
        wire_model: requested.to_string(),
        ..Default::default()
    };
    if freebuff_state(settings)
        .get("catalogEnabled")
        .and_then(Value::as_bool)
        == Some(false)
        || s(account, "kind") != "bearer"
    {
        return plain;
    }
    let Some(catalog) = catalog_for_account(&s(account, "id")) else {
        return plain;
    };
    let rows = listable_catalog_rows(&catalog, now);
    let clean = requested.trim();
    let low = clean.to_ascii_lowercase();
    let digest = if clean.is_empty() {
        String::new()
    } else {
        legacy_model_digest(clean)
    };
    let mut matched: Option<Value> = None;
    if !clean.is_empty() {
        matched = rows
            .iter()
            .find(|row| s(row, "key") == clean || s(row, "handle") == clean)
            .cloned()
            .or_else(|| {
                rows.iter()
                    .find(|row| {
                        row.get("replacesKeys")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().any(|k| k.as_str() == Some(clean)))
                            .unwrap_or(false)
                    })
                    .cloned()
            })
            .or_else(|| {
                rows.iter()
                    .find(|row| {
                        row.get("legacyDigests")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter().any(|d| {
                                    d.as_str()
                                        .map(|d| d.to_ascii_lowercase() == digest)
                                        .unwrap_or(false)
                                })
                            })
                            .unwrap_or(false)
                    })
                    .cloned()
            })
            .or_else(|| {
                rows.iter()
                    .find(|row| s(row, "displayName").to_ascii_lowercase() == low)
                    .cloned()
            });
    }
    if matched.is_none() {
        if let Some(recommended) = catalog.get("recommendedKey").and_then(Value::as_str) {
            matched = rows
                .iter()
                .find(|row| s(row, "key") == recommended)
                .cloned();
        }
    }
    if matched.is_none() {
        if let Some(fallback) = catalog.get("fallbackKey").and_then(Value::as_str) {
            matched = rows.iter().find(|row| s(row, "key") == fallback).cloned();
        }
    }
    if matched.is_none() {
        matched = rows
            .iter()
            .find(|row| s(row, "access") == "open")
            .cloned()
            .or_else(|| rows.first().cloned());
    }
    match matched {
        Some(row) => ResolvedTarget {
            wire_model: s(&row, "handle"),
            catalog_key: Some(s(&row, "key")),
            fetch_id: catalog
                .get("fetchId")
                .and_then(Value::as_str)
                .map(str::to_string),
            catalog_mode: true,
            row: Some(row),
        },
        None => plain,
    }
}

// --- clients (freebuff-clients.ts) --------------------------------------------

pub fn web_headers(cookie: &str, json_body: bool) -> Vec<(String, String)> {
    let mut headers = vec![
        ("cookie".into(), cookie.to_string()),
        ("origin".into(), WEB_HOST.to_string()),
        ("referer".into(), format!("{WEB_HOST}/chat")),
        ("accept".into(), "*/*".into()),
        ("user-agent".into(), DESKTOP_UA.to_string()),
        (
            "x-freebuff-instance-id".into(),
            instance_id_for_cookie(cookie),
        ),
    ];
    if json_body {
        headers.push(("content-type".into(), "application/json".into()));
    }
    headers
}
pub fn bearer_headers(
    settings: &Value,
    token: &str,
    extra: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("authorization".into(), format!("Bearer {token}")),
        ("content-type".into(), "application/json".into()),
        ("user-agent".into(), CODEBUFF_HEADER_UA.to_string()),
        ("x-freebuff-client-version".into(), cli_version_of(settings)),
    ];
    headers.extend(timezone_headers());
    headers.push(("x-freebuff-env".into(), client_environment_header()));
    headers.extend(extra);
    headers
}
pub fn new_cli_instance_id() -> String {
    format!("cli:{}", new_uuid())
}
pub fn cli_attempt_id(instance_id: Option<&str>) -> Option<String> {
    instance_id
        .and_then(|id| id.strip_prefix("cli:"))
        .map(str::to_string)
}
pub fn classify_session_gate(
    status: Option<u16>,
    error_code: Option<&str>,
) -> Option<&'static str> {
    match (error_code, status) {
        (Some("session_expired"), None | Some(410)) => Some("session_expired"),
        (Some("waiting_room_required"), None | Some(428)) => Some("waiting_room_required"),
        (Some("session_superseded"), None | Some(409)) => Some("session_superseded"),
        _ => None,
    }
}
pub fn merge_compact_active_session(current: Option<&Value>, next: &Value) -> Option<Value> {
    let current = current?;
    if s(current, "status") != "active" || s(next, "status") != "active" {
        return None;
    }
    let cur_id = current
        .get("instanceId")
        .or_else(|| current.get("instance_id"));
    let next_id = next.get("instanceId").or_else(|| next.get("instance_id"));
    if cur_id != next_id || current.get("model") != next.get("model") {
        return None;
    }
    let mut out = next.clone();
    if out.get("rateLimit").map(Value::is_null).unwrap_or(true) {
        if let Some(value) = current.get("rateLimit") {
            out["rateLimit"] = value.clone();
        }
    }
    let rate_limits = next
        .get("rateLimitsByModel")
        .or_else(|| next.get("rate_limits_by_model"))
        .or_else(|| current.get("rateLimitsByModel"))
        .or_else(|| current.get("rate_limits_by_model"))
        .cloned();
    if let Some(value) = rate_limits {
        out["rateLimitsByModel"] = value;
    }
    if out.get("subscription").map(Value::is_null).unwrap_or(true) {
        if let Some(value) = current.get("subscription") {
            out["subscription"] = value.clone();
        }
    }
    if out.get("freebucks").is_none() {
        if let Some(value) = current.get("freebucks") {
            out["freebucks"] = value.clone();
        }
    }
    Some(out)
}

/// WebStreamEncoder: /api/chat/stream events -> OpenAI chunks.
#[derive(Default)]
pub struct WebStreamEncoder {
    tool_index: HashMap<String, i64>,
    next_tool_index: i64,
    pub has_tool_calls: bool,
    pub last_thread_id: Option<String>,
    pub upstream_error: Option<String>,
}
impl WebStreamEncoder {
    fn tool_slot(&mut self, raw_id: Option<&str>) -> (i64, String) {
        let key = raw_id
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("anon_{}", self.next_tool_index));
        let index = match self.tool_index.get(&key) {
            Some(index) => *index,
            None => {
                let index = self.next_tool_index;
                self.next_tool_index += 1;
                self.tool_index.insert(key.clone(), index);
                index
            }
        };
        (index, format!("call_{key}"))
    }
    pub fn finish_chunk(&self) -> String {
        format!(
            "data: {}\n\n",
            json!({
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0, "delta": {},
                    "finish_reason": if self.has_tool_calls { "tool_calls" } else { "stop" },
                }],
            })
        )
    }
    pub fn encode_block(&mut self, block: &str) -> (String, bool) {
        let mut text_parts: Vec<String> = Vec::new();
        let mut reasoning_parts: Vec<String> = Vec::new();
        let mut tool_parts: Vec<Value> = Vec::new();
        let mut done = false;
        for raw_line in block.lines() {
            let line = raw_line.trim();
            let Some(json_str) = line.strip_prefix("data:").map(str::trim) else {
                continue;
            };
            if json_str.is_empty() || json_str == "[DONE]" {
                continue;
            }
            let Ok(event) = serde_json::from_str::<Value>(json_str) else {
                continue;
            };
            if self.upstream_error.is_none()
                && event.get("error").map(|e| !e.is_null()).unwrap_or(false)
            {
                let message = match &event["error"] {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                self.upstream_error = Some(message.clone());
                return (
                    format!(
                        "data: {}\n\n",
                        json!({ "error": { "message": message, "type": "upstream_error" } })
                    ),
                    true,
                );
            }
            match s(&event, "type").as_str() {
                "delta" | "agent_delta" => {
                    if let Some(text) = event.get("text").and_then(Value::as_str) {
                        text_parts.push(text.to_string());
                    }
                }
                "reasoning_delta" => {
                    if let Some(text) = event.get("text").and_then(Value::as_str) {
                        reasoning_parts.push(text.to_string());
                    }
                }
                "agent_tool" => {
                    let tool_name = s(&event, "toolName");
                    if !tool_name.is_empty() {
                        let (index, id) =
                            self.tool_slot(event.get("toolCallId").and_then(Value::as_str));
                        self.has_tool_calls = true;
                        tool_parts.push(json!({
                            "index": index, "id": id, "type": "function",
                            "function": { "name": tool_name, "arguments": "{}" },
                        }));
                    }
                }
                "meta" | "title" => {
                    let tid = event
                        .get("threadId")
                        .or_else(|| event.get("thread_id"))
                        .and_then(Value::as_str);
                    if let Some(tid) = tid.filter(|x| !x.is_empty()) {
                        self.last_thread_id = Some(tid.to_string());
                    }
                }
                "done" => done = true,
                _ => {}
            }
        }
        let mut out = String::new();
        for part in reasoning_parts {
            out.push_str(&format!(
                "data: {}\n\n",
                json!({ "object": "chat.completion.chunk", "choices": [{
                    "index": 0, "delta": { "reasoning_content": part }, "finish_reason": Value::Null,
                }]})
            ));
        }
        for part in text_parts {
            out.push_str(&format!(
                "data: {}\n\n",
                json!({ "object": "chat.completion.chunk", "choices": [{
                    "index": 0, "delta": { "content": part }, "finish_reason": Value::Null,
                }]})
            ));
        }
        for part in tool_parts {
            out.push_str(&format!(
                "data: {}\n\n",
                json!({ "object": "chat.completion.chunk", "choices": [{
                    "index": 0, "delta": { "tool_calls": [part] }, "finish_reason": Value::Null,
                }]})
            ));
        }
        if done {
            out.push_str(&self.finish_chunk());
            out.push_str("data: [DONE]\n\n");
        }
        (out, done)
    }
}

async fn web_get(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
    path: &str,
    label: &str,
    timeout_ms: u64,
    require_data: bool,
) -> FbResult<Value> {
    let url = format!("{}{}", web_host_of(settings), path);
    let (status, data, raw) = http_json(
        client,
        "GET",
        &url,
        &web_headers(cookie, false),
        None,
        timeout_ms,
    )
    .await?;
    if !(200..300).contains(&status) || (require_data && data.is_null()) {
        return Err(FbError::new(
            gateway_status(status),
            format!(
                "{label} HTTP {status}: {}",
                raw.chars().take(240).collect::<String>()
            ),
        ));
    }
    Ok(data)
}
pub async fn web_freebuff_session(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
) -> FbResult<Value> {
    web_get(
        client,
        settings,
        cookie,
        "/api/web/freebuff-session",
        "Web freebuff-session",
        20_000,
        true,
    )
    .await
}
pub async fn web_auth_session(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
) -> FbResult<Value> {
    web_get(
        client,
        settings,
        cookie,
        "/api/auth/session",
        "Web auth/session",
        15_000,
        true,
    )
    .await
}
pub async fn web_usage_summary(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
) -> FbResult<Value> {
    web_get(
        client,
        settings,
        cookie,
        "/api/web/usage-summary",
        "Web usage-summary",
        15_000,
        false,
    )
    .await
}
pub async fn web_list_threads(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
) -> FbResult<Value> {
    web_get(
        client,
        settings,
        cookie,
        "/api/chat/threads",
        "Web threads",
        15_000,
        false,
    )
    .await
}
pub async fn web_delete_thread(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
    thread_id: &str,
) -> FbResult<bool> {
    let url = format!(
        "{}/api/chat/threads/{}",
        web_host_of(settings),
        percent_encode(thread_id)
    );
    let resp = http_send(
        client,
        "DELETE",
        &url,
        &web_headers(cookie, false),
        None,
        15_000,
    )
    .await?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(true)
    } else if status == 404 {
        Ok(false)
    } else {
        Err(FbError::new(
            gateway_status(status),
            format!("Failed to delete Freebuff thread {thread_id}: HTTP {status}"),
        ))
    }
}
/// POST /api/chat/stream; returns translated SSE byte stream.
pub async fn web_chat_stream(
    client: &RouteClient,
    settings: &Value,
    cookie: &str,
    model: &str,
    content: &str,
    reasoning_effort: Option<&str>,
) -> FbResult<crate::providers::ByteStream> {
    let base = web_host_of(settings);
    let payload = json!({
        "threadId": Value::Null, "content": content, "model": model,
        "reasoningEffort": reasoning_effort,
        "gravity": gravity_context_for_cookie(cookie),
        "images": [], "attachments": [],
    });
    let resp = http_send(
        client,
        "POST",
        &format!("{base}/api/chat/stream"),
        &web_headers(cookie, true),
        Some(payload.to_string().into_bytes()),
        0,
    )
    .await?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        let text = resp.text().await.unwrap_or_default();
        return Err(FbError::new(
            status,
            format!(
                "Freebuff web chat HTTP {status}: {}",
                text.chars().take(400).collect::<String>()
            ),
        ));
    }
    let upstream = resp.bytes_stream();
    let state = (
        upstream,
        WebStreamEncoder::default(),
        Vec::<u8>::new(),
        false,
    );
    let stream = futures::stream::unfold(
        state,
        |(mut upstream, mut encoder, mut buffer, finished)| async move {
            if finished {
                return None;
            }
            loop {
                match upstream.next().await {
                    None => {
                        let mut tail = String::new();
                        let mut tail_done = false;
                        if !buffer.is_empty() {
                            let (out, done) =
                                encoder.encode_block(&String::from_utf8_lossy(&buffer));
                            tail.push_str(&out);
                            tail_done = done;
                            buffer.clear();
                        }
                        if !tail_done && encoder.upstream_error.is_none() {
                            tail.push_str(&encoder.finish_chunk());
                            tail.push_str("data: [DONE]\n\n");
                        }
                        if tail.is_empty() {
                            return None;
                        }
                        return Some((Ok(Bytes::from(tail)), (upstream, encoder, buffer, true)));
                    }
                    Some(Err(err)) => {
                        return Some((Err(err.to_string()), (upstream, encoder, buffer, true)));
                    }
                    Some(Ok(chunk)) => {
                        buffer.extend_from_slice(&chunk);
                        let mut out = String::new();
                        let mut done = false;
                        loop {
                            let lf = find_subslice(&buffer, b"\n\n").map(|idx| idx + 2);
                            let crlf = find_subslice(&buffer, b"\r\n\r\n").map(|idx| idx + 4);
                            let end = match (lf, crlf) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (Some(a), None) => Some(a),
                                (None, Some(b)) => Some(b),
                                (None, None) => None,
                            };
                            let Some(end) = end else { break };
                            let block: Vec<u8> = buffer.drain(..end).collect();
                            let (encoded, block_done) =
                                encoder.encode_block(&String::from_utf8_lossy(&block));
                            out.push_str(&encoded);
                            if block_done {
                                done = true;
                                break;
                            }
                        }
                        if !out.is_empty() || done {
                            return Some((Ok(Bytes::from(out)), (upstream, encoder, buffer, done)));
                        }
                    }
                }
            }
        },
    );
    Ok(Box::pin(stream))
}

fn generate_client_session_id() -> String {
    let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut bytes = [0u8; 13];
    getrandom::fill(&mut bytes).expect("CSPRNG failure");
    bytes
        .iter()
        .map(|b| alphabet[(*b as usize) % alphabet.len()] as char)
        .collect()
}
const NON_2XX_SESSION_STATUSES: &[&str] = &[
    "country_blocked",
    "banned",
    "model_locked",
    "model_unavailable",
    "premium_slot_taken",
    "purchase_claim_released",
    "purchase_in_use",
    "purchase_capacity",
    "rate_limited",
    "spend_limited",
    "ip_capped",
];
#[allow(clippy::too_many_arguments)]
async fn signed_session_headers(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    token: &str,
    user_id: Option<&str>,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    instance_id: Option<&str>,
    model_or_handle: Option<&str>,
    takeover_instance_id: Option<&str>,
    renewal_id: Option<&str>,
    compact: bool,
    catalog_fetch_id: Option<&str>,
    use_catalog: bool,
) -> Vec<(String, String)> {
    let f = freebuff_state(settings);
    let multi_session = f.get("multiSession").and_then(Value::as_bool) != Some(false);
    let attempt_id = cli_attempt_id(instance_id);
    let mut extra: Vec<(String, String)> = Vec::new();
    if multi_session || attempt_id.is_some() {
        extra.push(("x-freebuff-multi-session".into(), "1".into()));
        extra.push(("x-freebuff-purchase-continuity".into(), "1".into()));
        if let Some(attempt) = &attempt_id {
            if method != "GET" {
                extra.push(("x-freebuff-desktop-attempt-id".into(), attempt.clone()));
            }
        }
        if method == "GET" && instance_id.is_some() {
            extra.push(("x-freebuff-heartbeat".into(), "1".into()));
            if !compact {
                extra.push(("x-freebuff-include-unused-rate-limits".into(), "1".into()));
            }
        }
    } else if method == "GET" {
        extra.push(("x-freebuff-include-unused-rate-limits".into(), "1".into()));
    }
    if method == "GET" && compact {
        extra.push(("x-freebuff-compact-session".into(), "1".into()));
    }
    if multi_session || method != "POST" {
        if let Some(instance_id) = instance_id {
            extra.push(("x-freebuff-instance-id".into(), instance_id.to_string()));
        }
    }
    if method == "POST" {
        if let Some(model) = model_or_handle {
            extra.push(("x-freebuff-model".into(), model.to_string()));
        }
        if let Some(takeover) = takeover_instance_id {
            extra.push((
                "x-freebuff-takeover-instance-id".into(),
                takeover.to_string(),
            ));
        }
        if let Some(renewal) = renewal_id {
            extra.push(("x-freebuff-session-renewal-id".into(), renewal.to_string()));
        }
        extra.push(("x-freebuff-wallet-spend-limit".into(), "session".into()));
    }
    if use_catalog {
        extra.push((CATALOG_PROTOCOL_HEADER.into(), "1".into()));
        if let Some(fetch_id) = catalog_fetch_id {
            extra.push((CATALOG_FETCH_HEADER.into(), fetch_id.to_string()));
        }
        if f.get("deviceSigningEnabled").and_then(Value::as_bool) != Some(false) {
            extra.extend(
                device_signer_headers(
                    client,
                    state_dir,
                    token,
                    user_id,
                    &codebuff_base_of(settings),
                    method,
                    url,
                    body,
                    catalog_fetch_id,
                    true,
                )
                .await,
            );
        }
    }
    bearer_headers(settings, token, extra)
}
#[allow(clippy::too_many_arguments)] // bearerGetSession() inputs
pub async fn bearer_get_session(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    token: &str,
    instance_id: Option<&str>,
    user_id: Option<&str>,
    compact: bool,
    catalog_fetch_id: Option<&str>,
    use_catalog: bool,
) -> FbResult<Value> {
    let url = format!("{}/api/v1/freebuff/session", codebuff_base_of(settings));
    let headers = signed_session_headers(
        client,
        settings,
        state_dir,
        token,
        user_id,
        "GET",
        &url,
        None,
        instance_id,
        None,
        None,
        None,
        compact,
        catalog_fetch_id,
        use_catalog,
    )
    .await;
    let (status, data, raw) = http_json(client, "GET", &url, &headers, None, 20_000).await?;
    if status == 404 {
        return Ok(json!({ "status": "none" }));
    }
    if status == 403 && matches!(s(&data, "status").as_str(), "country_blocked" | "banned") {
        return Ok(data);
    }
    if !(200..300).contains(&status) || data.is_null() {
        if let Some(error) = data.get("error").and_then(Value::as_str) {
            if is_device_key_unknown_error(Some(error)) {
                forget_device_registration(state_dir, token, user_id, &codebuff_base_of(settings));
            }
        }
        return Err(FbError::new(
            gateway_status(status),
            format!(
                "Freebuff bearer session HTTP {status}: {}",
                raw.chars().take(240).collect::<String>()
            ),
        ));
    }
    Ok(data)
}
#[allow(clippy::too_many_arguments)]
pub async fn bearer_admit_session(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    account: &Value,
    model: &str,
    instance_id: Option<&str>,
    takeover_instance_id: Option<&str>,
    renewal_id: Option<&str>,
    use_catalog: bool,
) -> FbResult<Value> {
    let base = codebuff_base_of(settings);
    let use_catalog = use_catalog
        && freebuff_state(settings)
            .get("catalogEnabled")
            .and_then(Value::as_bool)
            != Some(false);
    let attempt = |legacy: bool| {
        let client = client.clone();
        let settings = settings.clone();
        let state_dir = state_dir.to_path_buf();
        let account = account.clone();
        let model = model.to_string();
        let instance_id = instance_id.map(str::to_string);
        let takeover = takeover_instance_id.map(str::to_string);
        let renewal = renewal_id.map(str::to_string);
        let base = base.clone();
        async move {
            let catalog = if use_catalog {
                catalog_for_account(&s(&account, "id"))
            } else {
                None
            };
            let target = catalog
                .as_ref()
                .map(|_| resolve_catalog_target(&settings, &account, &model, now_ms()));
            let wire_model = target
                .as_ref()
                .filter(|t| t.catalog_mode)
                .map(|t| t.wire_model.clone())
                .unwrap_or_else(|| model.clone());
            let url = format!(
                "{base}{}",
                if legacy {
                    "/api/v1/freebuff/session"
                } else {
                    "/api/v1/freebuff/session/admission"
                }
            );
            let headers = signed_session_headers(
                &client,
                &settings,
                &state_dir,
                &s(&account, "token"),
                Some(&s(&account, "userId"))
                    .filter(|x| !x.is_empty())
                    .map(|x| x.as_str()),
                "POST",
                &url,
                Some(b"{}"),
                instance_id.as_deref(),
                Some(&wire_model),
                takeover.as_deref(),
                renewal.as_deref(),
                false,
                target.as_ref().and_then(|t| t.fetch_id.as_deref()),
                catalog.is_some(),
            )
            .await;
            http_json(
                &client,
                "POST",
                &url,
                &headers,
                Some(b"{}".to_vec()),
                20_000,
            )
            .await
        }
    };
    let mut result = attempt(false).await?;
    if result.0 == 404 || result.0 == 405 {
        result = attempt(true).await?;
    } else if result.0 == 409
        && use_catalog
        && (s(&result.1, "error") == FREEBUFF_CATALOG_STALE_ERROR
            || is_catalog_stale_error(&result.1))
        && catalog_refresh_after_stale(client, settings, state_dir, account).await
    {
        result = attempt(false).await?;
    }
    let (status, data, raw) = result;
    if NON_2XX_SESSION_STATUSES.contains(&s(&data, "status").as_str()) {
        return Ok(data);
    }
    if !(200..300).contains(&status) || data.is_null() {
        if let Some(error) = data.get("error").and_then(Value::as_str) {
            if is_device_key_unknown_error(Some(error)) {
                forget_device_registration(
                    state_dir,
                    &s(account, "token"),
                    Some(&s(account, "userId"))
                        .filter(|x| !x.is_empty())
                        .map(|x| x.as_str()),
                    &base,
                );
            }
        }
        return Err(FbError::new(
            gateway_status(status),
            format!(
                "Create freebuff session HTTP {status}: {}",
                raw.chars().take(240).collect::<String>()
            ),
        ));
    }
    Ok(data)
}
pub async fn bearer_reuse_session(
    client: &RouteClient,
    settings: &Value,
    token: &str,
    instance_id: &str,
) -> FbResult<Value> {
    let url = format!(
        "{}/api/v1/freebuff/session/reuse",
        codebuff_base_of(settings)
    );
    let headers = bearer_headers(
        settings,
        token,
        vec![
            (
                "x-freebuff-reuse-instance-id".into(),
                instance_id.to_string(),
            ),
            ("x-freebuff-multi-session".into(), "1".into()),
        ],
    );
    let (status, data, raw) =
        http_json(client, "POST", &url, &headers, Some(b"{}".to_vec()), 15_000).await?;
    if !(200..300).contains(&status) || data.is_null() {
        return Err(FbError::new(
            gateway_status(status),
            format!(
                "Reuse freebuff session HTTP {status}: {}",
                raw.chars().take(240).collect::<String>()
            ),
        ));
    }
    Ok(data)
}
pub async fn bearer_heartbeat(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    token: &str,
    instance_id: &str,
    compact: bool,
) -> bool {
    let url = format!("{}/api/v1/freebuff/session", codebuff_base_of(settings));
    let headers = signed_session_headers(
        client,
        settings,
        state_dir,
        token,
        None,
        "GET",
        &url,
        None,
        Some(instance_id),
        None,
        None,
        None,
        compact,
        None,
        false,
    )
    .await;
    match http_send(client, "GET", &url, &headers, None, 15_000).await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}
pub async fn bearer_delete_session(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    token: &str,
    instance_id: &str,
) -> bool {
    let path = if cli_attempt_id(Some(instance_id)).is_some() {
        "/api/v1/freebuff/session/attempt"
    } else {
        "/api/v1/freebuff/session"
    };
    let url = format!("{}{path}", codebuff_base_of(settings));
    let headers = signed_session_headers(
        client,
        settings,
        state_dir,
        token,
        None,
        "DELETE",
        &url,
        None,
        Some(instance_id),
        None,
        None,
        None,
        false,
        None,
        false,
    )
    .await;
    match http_send(client, "DELETE", &url, &headers, None, 15_000).await {
        Ok(resp) => resp.status().is_success() || resp.status().as_u16() == 404,
        Err(_) => false,
    }
}
pub async fn bearer_start_run(
    client: &RouteClient,
    settings: &Value,
    token: &str,
    agent_id: &str,
) -> FbResult<String> {
    let url = format!("{}/api/v1/agent-runs", codebuff_base_of(settings));
    let body = json!({ "action": "START", "agentId": agent_id, "ancestorRunIds": [] });
    let (status, data, raw) = http_json(
        client,
        "POST",
        &url,
        &bearer_headers(settings, token, vec![]),
        Some(body.to_string().into_bytes()),
        15_000,
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(FbError::new(
            gateway_status(status),
            format!(
                "Start agent-run HTTP {status}: {}",
                raw.chars().take(240).collect::<String>()
            ),
        ));
    }
    let run_id = data
        .get("run_id")
        .or_else(|| data.get("runId"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if run_id.is_empty() {
        return Err(FbError::new(502, "Start agent-run response missing runId"));
    }
    Ok(run_id)
}
pub async fn bearer_finish_run(
    client: &RouteClient,
    settings: &Value,
    token: &str,
    run_id: &str,
    total_steps: i64,
) {
    let url = format!("{}/api/v1/agent-runs", codebuff_base_of(settings));
    let body = json!({
        "action": "FINISH", "runId": run_id, "status": "completed",
        "totalSteps": total_steps, "directCredits": 0, "totalCredits": 0,
    });
    let _ = http_send(
        client,
        "POST",
        &url,
        &bearer_headers(settings, token, vec![]),
        Some(body.to_string().into_bytes()),
        10_000,
    )
    .await;
}
static GZIP_REFUSED_UNTIL: AtomicI64 = AtomicI64::new(0);
pub fn reset_gzip_refusal_for_tests() {
    GZIP_REFUSED_UNTIL.store(0, Ordering::SeqCst);
}
/// Buffered non-200 (so chat can classify stale/gate/device errors
/// exactly like the original's clone) or a live SSE stream on 200.
pub struct BearerChatOutcome {
    pub status: u16,
    pub content_type: String,
    pub retry_after: Option<String>,
    pub buffered: Option<String>,
    pub body: crate::providers::ByteStream,
}
async fn outcome_from_resp(resp: reqwest::Response) -> BearerChatOutcome {
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if status == 200 {
        let stream = resp
            .bytes_stream()
            .map(|chunk| chunk.map_err(|e| e.to_string()));
        BearerChatOutcome {
            status,
            content_type,
            retry_after,
            buffered: None,
            body: Box::pin(stream),
        }
    } else {
        let text = resp.text().await.unwrap_or_default();
        let body_text = text.clone();
        BearerChatOutcome {
            status,
            content_type,
            retry_after,
            buffered: Some(text),
            body: Box::pin(futures::stream::once(
                async move { Ok(Bytes::from(body_text)) },
            )),
        }
    }
}
#[allow(clippy::too_many_arguments)]
pub async fn bearer_chat_completions(
    client: &RouteClient,
    settings: &Value,
    state_dir: &Path,
    token: &str,
    body: &Value,
    run_id: &str,
    instance_id: Option<&str>,
    user_id: Option<&str>,
    fetch_id: Option<&str>,
    reasoning_effort: Option<&str>,
    use_catalog: bool,
) -> FbResult<BearerChatOutcome> {
    let f = freebuff_state(settings);
    let attempt_id = cli_attempt_id(instance_id);
    let mut metadata = body
        .get("codebuff_metadata")
        .filter(|m| m.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    metadata["run_id"] = json!(run_id);
    metadata["cost_mode"] = json!("free");
    metadata["client_id"] = json!(generate_client_session_id());
    if let Some(instance) = instance_id {
        metadata["freebuff_instance_id"] = json!(instance);
    }
    if attempt_id.is_some() || f.get("multiSession").and_then(Value::as_bool) != Some(false) {
        metadata["freebuff_multi_session"] = json!("1");
        metadata["surface"] = json!("cli");
    }
    if let Some(effort) = reasoning_effort {
        metadata["freebuff_reasoning_effort"] = json!(effort);
    }
    metadata["freebuff_client_env"] = json!(client_environment_header());
    let mut payload = body.clone();
    payload["codebuff_metadata"] = metadata;
    payload["stream"] = json!(true);
    let json_body = payload.to_string();
    let base = codebuff_base_of(settings);
    let url = format!("{base}/api/v1/chat/completions");
    let mut extra = vec![("x-freebuff-sse-gzip-recovery".to_string(), "1".to_string())];
    if let Some(user_id) = user_id.filter(|x| !x.is_empty()) {
        extra.push(("x-freebuff-acting-user-id".into(), user_id.to_string()));
    }
    if use_catalog {
        if let Some(fetch_id) = fetch_id {
            extra.push((CATALOG_FETCH_HEADER.into(), fetch_id.to_string()));
        }
        if f.get("deviceSigningEnabled").and_then(Value::as_bool) != Some(false) {
            extra.extend(
                device_signer_headers(
                    client,
                    state_dir,
                    token,
                    user_id,
                    &base,
                    "POST",
                    &url,
                    Some(json_body.as_bytes()),
                    fetch_id,
                    true,
                )
                .await,
            );
        }
    }
    let mut headers = bearer_headers(settings, token, extra);
    headers.retain(|(key, _)| key != "x-freebuff-env");
    let plain = json_body.into_bytes();
    let should_compress = f.get("compressRequests").and_then(Value::as_bool) != Some(false)
        && plain.len() >= 1024
        && now_ms() >= GZIP_REFUSED_UNTIL.load(Ordering::SeqCst);
    if should_compress {
        let mut gz_headers = headers.clone();
        gz_headers.push(("content-encoding".into(), "gzip".into()));
        let resp = http_send(
            client,
            "POST",
            &url,
            &gz_headers,
            Some(gzip_compress(&plain)),
            0,
        )
        .await?;
        if resp.status().as_u16() != 400 {
            return Ok(outcome_from_resp(resp).await);
        }
        // Peek: only the exact gzip-refusal body retries plain.
        let outcome = outcome_from_resp(resp).await;
        let text = outcome.buffered.clone().unwrap_or_default();
        let refused = serde_json::from_str::<Value>(&text)
            .map(|v| s(&v, "message") == "Invalid JSON in request body")
            .unwrap_or(false);
        if !refused {
            return Ok(outcome);
        }
        GZIP_REFUSED_UNTIL.store(now_ms() + 10 * 60_000, Ordering::SeqCst);
    }
    let resp = http_send(client, "POST", &url, &headers, Some(plain), 0).await?;
    Ok(outcome_from_resp(resp).await)
}

// --- ads ----------------------------------------------------------------------

#[derive(Default)]
struct AdState {
    requests: i64,
    impressions_confirmed: i64,
    last_error: Option<String>,
    policy: Option<Value>,
    last_policy_at: i64,
}
static ADS: Mutex<Option<AdState>> = Mutex::new(None);
fn with_ads<T>(f: impl FnOnce(&mut AdState) -> T) -> T {
    let mut guard = ADS.lock().unwrap();
    f(guard.get_or_insert_with(AdState::default))
}
pub fn ads_snapshot() -> Value {
    with_ads(|ads| {
        json!({
            "requests": ads.requests,
            "impressionsConfirmed": ads.impressions_confirmed,
            "lastError": ads.last_error,
            "policy": ads.policy,
            "lastPolicyAt": ads.last_policy_at,
        })
    })
}
pub async fn ads_fetch_policy(
    client: &RouteClient,
    settings: &Value,
    token: &str,
) -> FbResult<Value> {
    match fetch_ads_policy(client, settings, token).await {
        Ok(policy) => {
            if policy.is_object() {
                with_ads(|ads| {
                    ads.policy = Some(policy.clone());
                    ads.last_policy_at = now_ms();
                });
            }
            with_ads(|ads| ads.last_error = None);
            Ok(policy)
        }
        Err(err) => {
            let message = redact(settings, &err.message, 200);
            with_ads(|ads| ads.last_error = Some(message));
            Err(err)
        }
    }
}
pub async fn ads_refresh(client: &RouteClient, settings: &Value, token: &str) -> bool {
    with_ads(|ads| ads.requests += 1);
    let platform = if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let ad_session = json!({
        "messages": [
            { "role": "user", "content": "build me a web app from this prompt: hi" },
            { "role": "user", "content": "continue" },
        ],
        "sessionId": format!("gateway-ad-{}", new_uuid()),
        "session_id": format!("gateway-ad-{}", new_uuid()),
        "device": {
            "os": platform,
            "timezone": freebucks_timezone().unwrap_or_else(|| "UTC".into()),
            "locale": "en-US",
        },
        "user_agent": DESKTOP_UA,
        "surface": "cli_chat",
        "placementIds": [DESKTOP_BELOW_CHAT],
        "adSequenceId": format!("agent:{}", new_uuid().replace('-', "")),
    });
    let base = codebuff_base_of(settings);
    let result = http_json(
        client,
        "POST",
        &format!("{base}/api/v1/ads"),
        &bearer_headers(settings, token, vec![]),
        Some(ad_session.to_string().into_bytes()),
        10_000,
    )
    .await;
    let (status, data, raw) = match result {
        Ok(parts) => parts,
        Err(err) => {
            let message = redact(settings, &err.message, 200);
            with_ads(|ads| ads.last_error = Some(message));
            return false;
        }
    };
    if !(200..300).contains(&status) {
        with_ads(|ads| {
            ads.last_error = Some(format!(
                "ad auction HTTP {status}: {}",
                raw.chars().take(160).collect::<String>()
            ))
        });
        return false;
    }
    let ad = data
        .get("ads")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned();
    let imp_url = ad
        .as_ref()
        .and_then(|ad| ad.get("imp_url").or_else(|| ad.get("impUrl")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if imp_url.is_empty() {
        return false;
    }
    let impression = json!({
        "impUrl": imp_url, "mode": "desktop", "userAgent": DESKTOP_UA, "os": platform,
    });
    match http_send(
        client,
        "POST",
        &format!("{base}/api/v1/ads/impression"),
        &bearer_headers(settings, token, vec![]),
        Some(impression.to_string().into_bytes()),
        10_000,
    )
    .await
    {
        Ok(resp) if resp.status().is_success() => {
            with_ads(|ads| {
                ads.impressions_confirmed += 1;
                ads.last_error = None;
            });
            true
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            with_ads(|ads| ads.last_error = Some(format!("impression HTTP {status}")));
            false
        }
        Err(err) => {
            let message = redact(settings, &err.message, 200);
            with_ads(|ads| ads.last_error = Some(message));
            false
        }
    }
}

// --- session manager ------------------------------------------------------------

#[derive(Clone, Default)]
struct ManagedSession {
    status: String,
    instance_id: Option<String>,
    model: Option<String>,
    expires_at_ms: Option<i64>,
    position: Option<i64>,
    queue_depth: Option<i64>,
    poll_after_ms: Option<i64>,
    last_error: Option<String>,
    heartbeat_count: i64,
}
static SESSIONS: Mutex<Option<HashMap<String, ManagedSession>>> = Mutex::new(None);
static SESSION_LOCKS: Mutex<Option<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    Mutex::new(None);
fn session_key(settings: &Value, account_id: &str, model: Option<&str>) -> String {
    let multi = freebuff_state(settings)
        .get("multiSession")
        .and_then(Value::as_bool)
        != Some(false);
    match (multi, model) {
        (true, Some(model)) if !model.is_empty() => format!("{account_id}:{model}"),
        _ => account_id.to_string(),
    }
}
fn sessions_delete_account(account_id: &str) {
    let prefix = format!("{account_id}:");
    let mut guard = SESSIONS.lock().unwrap();
    if let Some(map) = guard.as_mut() {
        map.retain(|key, _| key != account_id && !key.starts_with(&prefix));
    }
}
pub fn sessions_clear_active(account_id: &str) {
    let prefix = format!("{account_id}:");
    let mut guard = SESSIONS.lock().unwrap();
    if let Some(map) = guard.as_mut() {
        for (key, session) in map.iter_mut() {
            if key == account_id || key.starts_with(&prefix) {
                session.status = "ended".into();
                session.instance_id = None;
            }
        }
    }
}
pub fn sessions_has_active(
    settings: &Value,
    account_id: &str,
    model: Option<&str>,
    now: i64,
) -> bool {
    let guard = SESSIONS.lock().unwrap();
    let Some(map) = guard.as_ref() else {
        return false;
    };
    let active = |session: &ManagedSession| {
        session.status == "active"
            && session.instance_id.is_some()
            && session
                .expires_at_ms
                .map(|exp| now + 5000 < exp)
                .unwrap_or(true)
    };
    if let Some(model) = model {
        return map
            .get(&session_key(settings, account_id, Some(model)))
            .map(active)
            .unwrap_or(false);
    }
    let prefix = format!("{account_id}:");
    map.iter()
        .filter(|(key, _)| *key == account_id || key.starts_with(&prefix))
        .any(|(_, session)| active(session))
}
fn absorb_session(key: &str, sess: &Value, model: &str) -> String {
    let raw_status = {
        let status = s(sess, "status").trim().to_ascii_lowercase();
        if status.is_empty() {
            "none".to_string()
        } else {
            status
        }
    };
    let mut guard = SESSIONS.lock().unwrap();
    let entry = guard
        .get_or_insert_with(HashMap::new)
        .entry(key.to_string())
        .or_insert_with(|| ManagedSession {
            status: "none".into(),
            ..Default::default()
        });
    entry.model = Some({
        let from_sess = s(sess, "model");
        if from_sess.is_empty() {
            model.to_string()
        } else {
            from_sess
        }
    });
    entry.last_error = sess
        .get("message")
        .or_else(|| sess.get("error"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let iid = sess
        .get("instance_id")
        .or_else(|| sess.get("instanceId"))
        .and_then(Value::as_str)
        .map(str::to_string);
    match raw_status.as_str() {
        "active" => {
            entry.status = "active".into();
            if iid.is_some() {
                entry.instance_id = iid;
            }
            let expires = sess
                .get("expires_at")
                .or_else(|| sess.get("expiresAt"))
                .and_then(Value::as_str);
            entry.expires_at_ms = expires.and_then(parse_iso_ms);
            entry.position = None;
            entry.queue_depth = None;
        }
        "queued" => {
            entry.status = "queued".into();
            if iid.is_some() {
                entry.instance_id = iid;
            }
            entry.position = sess.get("position").and_then(Value::as_i64);
            entry.queue_depth = sess
                .get("queue_depth")
                .or_else(|| sess.get("queueDepth"))
                .and_then(Value::as_i64)
                .or(entry.position);
            let estimated = sess
                .get("estimated_wait_ms")
                .or_else(|| sess.get("estimatedWaitMs"))
                .and_then(Value::as_i64)
                .filter(|v| *v != 0)
                .unwrap_or(5000);
            let wait = estimated.clamp(1000, SESSION_POLL_INTERVAL_SEC * 1000);
            entry.poll_after_ms = Some(now_ms() + wait);
        }
        "ended" | "superseded" => {
            entry.status = raw_status.clone();
            entry.instance_id = None;
        }
        other => {
            entry.status = other.to_string();
        }
    }
    entry.status.clone()
}
fn session_entry(key: &str) -> ManagedSession {
    let mut guard = SESSIONS.lock().unwrap();
    guard
        .get_or_insert_with(HashMap::new)
        .entry(key.to_string())
        .or_insert_with(|| ManagedSession {
            status: "none".into(),
            ..Default::default()
        })
        .clone()
}
#[allow(clippy::too_many_arguments)]
pub async fn ensure_session(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    account: &Value,
    model: &str,
    takeover_instance_id: Option<&str>,
    renewal_id: Option<&str>,
) -> FbResult<String> {
    let snapshot = settings.lock().unwrap().clone();
    let key = session_key(&snapshot, &s(account, "id"), Some(model));
    // Serialize ensures per key (original inflight promise dedupe).
    let lock = {
        let mut guard = SESSION_LOCKS.lock().unwrap();
        guard
            .get_or_insert_with(HashMap::new)
            .entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _held = lock.lock().await;
    ensure_session_inner(
        client,
        settings,
        state_dir,
        account,
        model,
        &key,
        takeover_instance_id,
        renewal_id,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
async fn ensure_session_inner(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    account: &Value,
    model: &str,
    key: &str,
    takeover_instance_id: Option<&str>,
    renewal_id: Option<&str>,
) -> FbResult<String> {
    let snapshot = settings.lock().unwrap().clone();
    let mut entry = session_entry(key);
    let now = now_ms();
    if renewal_id.is_none() && takeover_instance_id.is_none() && entry.status == "active" {
        let multi = freebuff_state(&snapshot)
            .get("multiSession")
            .and_then(Value::as_bool)
            != Some(false);
        let mismatch = !multi
            && entry
                .model
                .as_deref()
                .map(|m| !m.is_empty() && m != model)
                .unwrap_or(false);
        if !mismatch {
            if let Some(instance) = &entry.instance_id {
                if entry
                    .expires_at_ms
                    .map(|exp| now + 5000 < exp)
                    .unwrap_or(true)
                {
                    return Ok(instance.clone());
                }
            }
        }
        entry.status = "none".into();
        entry.instance_id = None;
        let mut guard = SESSIONS.lock().unwrap();
        if let Some(stored) = guard.get_or_insert_with(HashMap::new).get_mut(key) {
            stored.status = "none".into();
            stored.instance_id = None;
        }
    }
    if takeover_instance_id.is_none() && entry.status == "queued" {
        if let Some(poll_after) = entry.poll_after_ms.filter(|at| now < *at) {
            let wait = ((poll_after - now) as f64 / 1000.0).ceil().max(0.0) as i64;
            return Err(FbError::new(
                429,
                format!(
                    "waiting_room_queued: position {}/{} (retry in {wait}s)",
                    entry.position.unwrap_or(0),
                    entry.queue_depth.unwrap_or(0)
                ),
            ));
        }
    }
    let claim_id = entry
        .instance_id
        .clone()
        .unwrap_or_else(new_cli_instance_id);
    let sess = bearer_admit_session(
        client,
        &snapshot,
        state_dir,
        account,
        model,
        Some(&claim_id),
        takeover_instance_id,
        renewal_id,
        true,
    )
    .await?;
    let account_id = s(account, "id");
    mutate_account(settings, &account_id, |stored| {
        parse_economy_into_account(stored, &sess);
    });
    let status = absorb_session(key, &sess, model);
    let entry = session_entry(key);
    if status == "active" {
        if let Some(instance) = entry.instance_id.clone() {
            let expires = sess
                .get("expires_at")
                .or_else(|| sess.get("expiresAt"))
                .and_then(Value::as_str)
                .map(str::to_string);
            mutate_account(settings, &account_id, |stored| {
                stored["sessionStatus"] = json!("active");
                stored["instanceId"] = json!(instance);
                if let Some(expires) = expires {
                    stored["expiresAt"] = json!(expires);
                }
            });
            return Ok(instance);
        }
    }
    let message = entry
        .last_error
        .clone()
        .unwrap_or_else(|| format!("Freebuff session {status}"));
    match status.as_str() {
        "disabled" | "country_blocked" | "banned" => Err(FbError::new(403, message)),
        "model_locked" | "model_unavailable" => Err(FbError::new(409, message)),
        "premium_slot_taken"
        | "purchase_claim_released"
        | "purchase_in_use"
        | "purchase_capacity" => {
            let current = s(&sess, "currentInstanceId");
            if !current.is_empty()
                && takeover_instance_id.is_none()
                && status != "purchase_claim_released"
            {
                {
                    let mut guard = SESSIONS.lock().unwrap();
                    if let Some(stored) = guard.get_or_insert_with(HashMap::new).get_mut(key) {
                        stored.instance_id = None;
                    }
                }
                return Box::pin(ensure_session_inner(
                    client,
                    settings,
                    state_dir,
                    account,
                    model,
                    key,
                    Some(&current),
                    renewal_id,
                ))
                .await;
            }
            Err(FbError::new(
                409,
                entry
                    .last_error
                    .clone()
                    .unwrap_or_else(|| format!("Freebuff session conflict: {status}")),
            ))
        }
        "rate_limited" | "spend_limited" | "ip_capped" => Err(FbError::new(429, message)),
        "queued" => {
            let wait = entry
                .poll_after_ms
                .map(|at| (((at - now_ms()) as f64) / 1000.0).ceil().max(1.0) as i64)
                .unwrap_or(5);
            Err(FbError::new(
                429,
                format!(
                    "waiting_room_queued: position {}/{} (retry in {wait}s)",
                    entry.position.unwrap_or(0),
                    entry.queue_depth.unwrap_or(0)
                ),
            ))
        }
        _ => Err(FbError::new(
            503,
            entry
                .last_error
                .clone()
                .unwrap_or_else(|| "Freebuff session did not become active".into()),
        )),
    }
}
pub async fn session_renew(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    account: &Value,
    model: &str,
) -> FbResult<String> {
    ensure_session(
        client,
        settings,
        state_dir,
        account,
        model,
        None,
        Some(&new_uuid()),
    )
    .await
}
pub async fn session_takeover(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    account: &Value,
    model: &str,
    takeover_instance_id: &str,
) -> FbResult<String> {
    ensure_session(
        client,
        settings,
        state_dir,
        account,
        model,
        Some(takeover_instance_id),
        None,
    )
    .await
}
pub async fn session_reuse(
    client: &RouteClient,
    settings: &SharedSettings,
    account: &Value,
) -> FbResult<Value> {
    let snapshot = settings.lock().unwrap().clone();
    let key = session_key(&snapshot, &s(account, "id"), None);
    let entry = session_entry(&key);
    let instance = entry
        .instance_id
        .clone()
        .or_else(|| Some(s(account, "instanceId")).filter(|x| !x.is_empty()))
        .ok_or_else(|| FbError::new(400, "No active instance ID to reuse"))?;
    let sess = bearer_reuse_session(client, &snapshot, &s(account, "token"), &instance).await?;
    absorb_session(&key, &sess, entry.model.as_deref().unwrap_or(""));
    mutate_account(settings, &s(account, "id"), |stored| {
        parse_economy_into_account(stored, &sess);
    });
    Ok(sess)
}
pub async fn session_release(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    account: &Value,
) -> bool {
    let snapshot = settings.lock().unwrap().clone();
    let account_id = s(account, "id");
    let prefix = format!("{account_id}:");
    let mut instance_ids: HashSet<String> = HashSet::new();
    {
        let guard = SESSIONS.lock().unwrap();
        if let Some(map) = guard.as_ref() {
            for (key, session) in map.iter() {
                if key == &account_id || key.starts_with(&prefix) {
                    if let Some(instance) = &session.instance_id {
                        instance_ids.insert(instance.clone());
                    }
                }
            }
        }
    }
    if !s(account, "instanceId").is_empty() {
        instance_ids.insert(s(account, "instanceId"));
    }
    if instance_ids.is_empty() {
        sessions_clear_active(&account_id);
        mutate_account(settings, &account_id, |stored| {
            stored["sessionStatus"] = json!("none");
        });
        return true;
    }
    let mut ok = true;
    for instance in &instance_ids {
        ok = bearer_delete_session(client, &snapshot, state_dir, &s(account, "token"), instance)
            .await
            && ok;
    }
    sessions_clear_active(&account_id);
    mutate_account(settings, &account_id, |stored| {
        stored["sessionStatus"] = json!("ended");
        if let Some(obj) = stored.as_object_mut() {
            obj.remove("instanceId");
        }
        stored["expiresAt"] = json!("");
    });
    ok
}
pub async fn sessions_heartbeat_all(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
) {
    let snapshot = settings.lock().unwrap().clone();
    let by_id: HashMap<String, Value> = accounts(&snapshot)
        .into_iter()
        .map(|a| (s(&a, "id"), a))
        .collect();
    let entries: Vec<(String, ManagedSession)> = {
        let guard = SESSIONS.lock().unwrap();
        guard
            .as_ref()
            .map(|map| map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default()
    };
    let mut refreshed_ads: HashSet<String> = HashSet::new();
    for (key, entry) in entries {
        let account_id = key.split(':').next().unwrap_or("").to_string();
        let Some(account) = by_id.get(&account_id) else {
            continue;
        };
        if !truthy(account.get("enabled")) || s(account, "kind") != "bearer" {
            continue;
        }
        let Some(instance) = &entry.instance_id else {
            continue;
        };
        if entry.status != "active" {
            continue;
        }
        if bearer_heartbeat(
            client,
            &snapshot,
            state_dir,
            &s(account, "token"),
            instance,
            true,
        )
        .await
        {
            let mut guard = SESSIONS.lock().unwrap();
            if let Some(stored) = guard.get_or_insert_with(HashMap::new).get_mut(&key) {
                stored.heartbeat_count += 1;
            }
        }
        if !refreshed_ads.contains(&account_id) {
            if let Some(expires) = entry.expires_at_ms {
                let now = now_ms();
                if expires - now < 120_000 && expires > now {
                    refreshed_ads.insert(account_id.clone());
                    ads_refresh(client, &snapshot, &s(account, "token")).await;
                }
            }
        }
    }
}

// --- economy + probe --------------------------------------------------------------

pub fn parse_economy_into_account(account: &mut Value, src: &Value) {
    if !src.is_object() {
        return;
    }
    if let Some(fb) = src.get("freebucks").filter(|v| v.is_object()) {
        let mut prev = account
            .get("freebucks")
            .filter(|v| v.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(daily) = fb.get("daily").filter(|v| v.is_object()) {
            let limit = daily.get("limit").and_then(Value::as_f64).unwrap_or(0.0);
            let spent = daily.get("spent").and_then(Value::as_f64).unwrap_or(0.0);
            let remaining = daily
                .get("remaining")
                .and_then(Value::as_f64)
                .unwrap_or_else(|| (limit - spent).max(0.0));
            let mut parsed = json!({ "limit": limit, "spent": spent, "remaining": remaining });
            if let Some(bonus) = daily.get("streakBonus").and_then(Value::as_f64) {
                parsed["streakBonus"] = json!(bonus);
            }
            for field in ["resetAt", "note"] {
                if let Some(value) = daily.get(field).and_then(Value::as_str) {
                    parsed[field] = json!(value);
                }
            }
            if let Some(hours) = daily.get("openHours").and_then(Value::as_array) {
                parsed["openHours"] = json!(hours);
            }
            prev["daily"] = parsed;
            account["dailyRemaining"] = json!(remaining);
            account["dailyLimit"] = json!(limit);
            if let Some(reset) = daily.get("resetAt").and_then(Value::as_str) {
                account["dailyResetAt"] = json!(reset);
            }
        }
        if let Some(wallet) = fb.get("wallet").filter(|v| v.is_object()) {
            if let Some(balance) = wallet.get("balance").and_then(Value::as_f64) {
                let mut parsed = json!({ "balance": balance });
                if let Some(bonus) = wallet.get("monthlyBonus").and_then(Value::as_f64) {
                    parsed["monthlyBonus"] = json!(bonus);
                }
                if let Some(usage) = wallet.get("monthlyUsage").filter(|v| v.is_object()) {
                    parsed["monthlyUsage"] = usage.clone();
                }
                if let Some(next) = wallet.get("nextBonusAt").and_then(Value::as_str) {
                    parsed["nextBonusAt"] = json!(next);
                }
                prev["wallet"] = parsed;
                account["freebucksBalance"] = json!(balance);
            }
        } else if let Some(balance) = fb.get("balance").and_then(Value::as_f64) {
            account["freebucksBalance"] = json!(balance);
            let mut wallet = prev
                .get("wallet")
                .filter(|v| v.is_object())
                .cloned()
                .unwrap_or_else(|| json!({}));
            wallet["balance"] = json!(balance);
            prev["wallet"] = wallet;
        }
        if let Some(allowance) = fb.get("monthlyAllowance").filter(|v| v.is_object()) {
            let mut parsed = json!({
                "limitUsd": allowance.get("limitUsd").and_then(Value::as_f64).unwrap_or(0.0),
                "spentUsd": allowance.get("spentUsd").and_then(Value::as_f64).unwrap_or(0.0),
                "remainingUsd": allowance.get("remainingUsd").and_then(Value::as_f64).unwrap_or(0.0),
            });
            if let Some(reset) = allowance.get("resetAt").and_then(Value::as_str) {
                parsed["resetAt"] = json!(reset);
            }
            prev["monthlyAllowance"] = parsed;
        }
        if let Some(prices) = fb.get("prices").filter(|v| v.is_object()) {
            prev["prices"] = prices.clone();
        }
        if let Some(refunds) = fb.get("refunds").and_then(Value::as_array) {
            prev["refunds"] = json!(refunds);
        }
        account["freebucks"] = prev;
    }
    if let Some(sub) = src.get("subscription").filter(|v| v.is_object()) {
        let tier = sub.get("tier").or_else(|| sub.get("currentTier"));
        let mut parsed = json!({});
        let tier_id = sub
            .get("tierId")
            .and_then(Value::as_str)
            .or_else(|| tier.and_then(|t| t.get("id")).and_then(Value::as_str));
        if let Some(tier_id) = tier_id {
            parsed["tierId"] = json!(tier_id);
        }
        let display = sub.get("displayName").and_then(Value::as_str).or_else(|| {
            tier.and_then(|t| t.get("displayName"))
                .and_then(Value::as_str)
        });
        if let Some(display) = display {
            parsed["displayName"] = json!(display);
        }
        let active = sub
            .get("active")
            .and_then(Value::as_bool)
            .or_else(|| {
                if s(sub, "status") == "active" {
                    Some(true)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| tier.and_then(|t| t.get("id")).is_some());
        parsed["active"] = json!(active);
        if let Some(usage) = sub.get("usage").filter(|v| v.is_object()) {
            parsed["usage"] = usage.clone();
        }
        account["subscription"] = parsed;
    }
}
pub async fn probe_account(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    account: &Value,
) -> Value {
    let now = now_ms();
    let account_id = s(account, "id");
    let snapshot = settings.lock().unwrap().clone();
    let result: FbResult<Value> = async {
        if s(account, "kind") == "cookie" {
            let fb = web_freebuff_session(client, &snapshot, &s(account, "token")).await?;
            let auth = web_auth_session(client, &snapshot, &s(account, "token")).await.ok();
            let mut updated = account.clone();
            if let Some(email) = auth.as_ref().and_then(|a| a.pointer("/user/email")).and_then(Value::as_str) {
                updated["email"] = json!(email);
            }
            if let Some(user_id) = auth.as_ref().and_then(|a| a.pointer("/user/id")).and_then(Value::as_str) {
                updated["userId"] = json!(user_id);
            }
            if let Some(name) = auth.as_ref().and_then(|a| a.pointer("/user/name")).and_then(Value::as_str) {
                if s(&updated, "name").is_empty() || s(&updated, "name").starts_with("web-") {
                    updated["name"] = json!(name.chars().take(80).collect::<String>());
                }
            }
            if let Some(tier) = fb.get("accessTier").and_then(Value::as_str) {
                updated["accessTier"] = json!(tier);
            }
            if let Some(country) = fb.get("countryCode").and_then(Value::as_str) {
                updated["countryCode"] = json!(country);
            }
            updated["sessionStatus"] = json!(({
                let status = s(&fb, "status");
                if status.is_empty() { "ok".to_string() } else { status }
            }));
            parse_economy_into_account(&mut updated, &fb);
            if let Some(limits) = fb.get("rateLimitsByModel").filter(|v| v.is_object()) {
                updated["rateLimitsByModel"] = limits.clone();
            }
            let blocked = fb.get("countryBlockReason").map(|v| !v.is_null()).unwrap_or(false);
            updated["status"] = json!(if blocked { "error" } else { "ok" });
            updated["lastError"] = json!(if blocked {
                js_string(&fb["countryBlockReason"])
            } else {
                String::new()
            });
            updated["checkedAt"] = json!(now);
            let probe = json!({
                "ok": !blocked, "id": account_id, "kind": "cookie",
                "accessTier": s(&updated, "accessTier"),
                "freebucksBalance": updated.get("freebucksBalance").cloned().unwrap_or(Value::Null),
                "dailyRemaining": updated.get("dailyRemaining").cloned().unwrap_or(Value::Null),
            });
            mutate_account(settings, &account_id, |stored| *stored = updated);
            return Ok(probe);
        }
        let sess = bearer_get_session(
            client, &snapshot, state_dir, &s(account, "token"),
            Some(&s(account, "instanceId")).filter(|x| !x.is_empty()).map(|x| x.as_str()),
            Some(&s(account, "userId")).filter(|x| !x.is_empty()).map(|x| x.as_str()),
            false, None, false,
        )
        .await?;
        let me = get_me(client, &snapshot, &s(account, "token")).await.ok();
        let streak = get_streak(client, &snapshot, &s(account, "token")).await.ok();
        let cloud = check_cloud_turns(client, &snapshot, &s(account, "token")).await.ok();
        let mut updated = account.clone();
        if let Some(me) = &me {
            if let Some(id) = me.get("id").and_then(Value::as_str).filter(|x| !x.is_empty()) {
                updated["userId"] = json!(id);
            }
            if let Some(email) = me.get("email").and_then(Value::as_str).filter(|x| !x.is_empty()) {
                updated["email"] = json!(email);
            }
        }
        if let Some(streak) = &streak {
            if let Some(count) = streak.get("streak").and_then(Value::as_i64) {
                let mut parsed = json!({
                    "streak": count,
                    "todayUsed": truthy(streak.get("todayUsed")),
                    "todayCredited": streak.get("todayCredited").cloned().unwrap_or(Value::Null),
                    "freebucksDailyBonus": streak.get("freebucksDailyBonus").cloned().unwrap_or(Value::Null),
                    "checkedAt": now,
                });
                for field in ["nextResetAt", "timeZone"] {
                    if let Some(value) = streak.get(field).and_then(Value::as_str) {
                        parsed[field] = json!(value);
                    }
                }
                updated["streak"] = parsed;
            }
        }
        if let Some(cloud) = &cloud {
            if let Some(enabled) = cloud.get("cloudTurns").and_then(Value::as_bool) {
                updated["cloudTurns"] = json!({
                    "enabled": enabled,
                    "arm": cloud.get("arm").and_then(Value::as_str),
                    "checkedAt": now,
                });
            }
        }
        let sess_status = s(&sess, "status");
        updated["sessionStatus"] = json!(sess_status);
        let instance = sess
            .get("instance_id")
            .or_else(|| sess.get("instanceId"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| Some(s(account, "instanceId")).filter(|x| !x.is_empty()));
        if let Some(instance) = instance {
            updated["instanceId"] = json!(instance);
        }
        if let Some(expires) = sess
            .get("expires_at")
            .or_else(|| sess.get("expiresAt"))
            .and_then(Value::as_str)
        {
            updated["expiresAt"] = json!(expires);
        }
        if let Some(tier) = sess
            .get("access_tier")
            .or_else(|| sess.get("accessTier"))
            .and_then(Value::as_str)
        {
            updated["accessTier"] = json!(tier);
        }
        if let Some(country) = sess
            .get("country_code")
            .or_else(|| sess.get("countryCode"))
            .and_then(Value::as_str)
        {
            updated["countryCode"] = json!(country);
        }
        parse_economy_into_account(&mut updated, &sess);
        if let Some(limits) = sess
            .get("rate_limits_by_model")
            .or_else(|| sess.get("rateLimitsByModel"))
            .filter(|v| v.is_object())
        {
            updated["rateLimitsByModel"] = limits.clone();
        }
        if freebuff_state(&snapshot).get("catalogEnabled").and_then(Value::as_bool) != Some(false) {
            catalog_fetch_for_account(client, &snapshot, state_dir, &updated).await;
        }
        let low = sess_status.trim().to_ascii_lowercase();
        let bad = matches!(low.as_str(), "disabled" | "country_blocked" | "banned");
        updated["status"] = json!(if bad { "error" } else { "ok" });
        updated["lastError"] = json!(if bad {
            redact(
                &snapshot,
                sess.get("message")
                    .or_else(|| sess.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or(&format!("Freebuff session {low}")),
                300,
            )
        } else {
            String::new()
        });
        updated["checkedAt"] = json!(now);
        let mut probe = json!({
            "ok": !bad, "id": account_id, "kind": s(account, "kind"),
            "accessTier": s(&updated, "accessTier"),
            "sessionStatus": s(&updated, "sessionStatus"),
            "freebucksBalance": updated.get("freebucksBalance").cloned().unwrap_or(Value::Null),
            "dailyRemaining": updated.get("dailyRemaining").cloned().unwrap_or(Value::Null),
        });
        if bad {
            probe["error"] = updated["lastError"].clone();
        }
        mutate_account(settings, &account_id, |stored| *stored = updated);
        Ok(probe)
    }
    .await;
    match result {
        Ok(probe) => probe,
        Err(err) => {
            let clean = redact(&snapshot, &err.message, 300);
            mutate_account(settings, &account_id, |stored| {
                stored["status"] = json!("error");
                stored["lastError"] = json!(clean);
                stored["lastErrAt"] = json!(now);
                stored["checkedAt"] = json!(now);
            });
            json!({
                "ok": false, "id": account_id, "kind": s(account, "kind"),
                "error": clean,
            })
        }
    }
}
pub async fn probe_all_accounts(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
) -> Value {
    let list = accounts(&settings.lock().unwrap().clone());
    let total = list.len();
    let (mut ok, mut failed) = (0i64, 0i64);
    // Concurrency 3 like the original worker pool.
    for chunk in list.chunks(3) {
        let mut handles = Vec::new();
        for account in chunk {
            let client = client.clone();
            let settings = settings.clone();
            let state_dir = state_dir.to_path_buf();
            let account = account.clone();
            handles.push(tokio::spawn(async move {
                probe_account(&client, &settings, &state_dir, &account).await
            }));
        }
        for handle in handles {
            match handle.await {
                Ok(probe) if truthy(probe.get("ok")) => ok += 1,
                _ => failed += 1,
            }
        }
    }
    json!({ "total": total, "ok": ok, "failed": failed })
}

// --- workspace (freebuff-workspace.ts) -----------------------------------------

pub fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(idx, byte)| match idx {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}
pub fn is_project_id(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= 200
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
pub fn default_pending_path(state_dir: &Path) -> PathBuf {
    state_dir.join("freebuff-workspace-pending.json")
}
pub fn resolve_pending_path(state_dir: &Path, raw: Option<&str>) -> FbResult<PathBuf> {
    let clean = raw.unwrap_or("").trim();
    if clean.is_empty() {
        return Ok(default_pending_path(state_dir));
    }
    let invalid = || {
        FbError::new(
            400,
            "workspace.pendingPath must be a relative filename inside the PolyGate state directory",
        )
    };
    if clean.contains('\0')
        || Path::new(clean).is_absolute()
        || clean.starts_with('/')
        || clean.starts_with("\\\\")
        || (clean.len() > 2
            && clean.as_bytes()[1] == b':'
            && clean.as_bytes()[0].is_ascii_alphabetic())
    {
        return Err(invalid());
    }
    // Lexical normalization, confined to state_dir.
    let mut parts: Vec<String> = Vec::new();
    for part in clean.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(FbError::new(
                        400,
                        "workspace.pendingPath must stay inside the PolyGate state directory",
                    ));
                }
            }
            other => parts.push(other.to_string()),
        }
    }
    if parts.is_empty() {
        return Err(FbError::new(
            400,
            "workspace.pendingPath must stay inside the PolyGate state directory",
        ));
    }
    let mut resolved = state_dir.to_path_buf();
    for part in parts {
        resolved.push(part);
    }
    Ok(resolved)
}
pub fn has_secure_session_cookie(cookie: &str) -> bool {
    cookie.split(';').map(str::trim).any(|part| {
        part.strip_prefix("__Secure-next-auth.session-token=")
            .map(|rest| !rest.is_empty())
            .unwrap_or(false)
    })
}
pub fn resolve_workspace_cookie(settings: &Value, cfg: &Value) -> FbResult<String> {
    let from_account = {
        let id = s(cfg, "cookieAccountId");
        if id.is_empty() {
            String::new()
        } else {
            accounts(settings)
                .into_iter()
                .find(|a| s(a, "id") == id && s(a, "kind") == "cookie")
                .map(|a| s(&a, "token"))
                .unwrap_or_default()
        }
    };
    let cookie = if from_account.is_empty() {
        s(cfg, "cookie").trim().to_string()
    } else {
        from_account.trim().to_string()
    };
    if cookie.is_empty() || !has_secure_session_cookie(&cookie) {
        return Err(FbError::new(
            400,
            "Workspace requires a valid __Secure-next-auth.session-token cookie (select a cookie account or paste one)",
        ));
    }
    Ok(cookie)
}
pub fn validate_workspace_config(
    settings: &Value,
    cfg: &Value,
    require_cookie: bool,
) -> FbResult<()> {
    if !truthy(cfg.get("enabled")) {
        return Ok(());
    }
    for name in ["workspaceId", "deviceSessionId", "bindingId", "instanceId"] {
        if !is_uuid(s(cfg, name).trim()) {
            return Err(FbError::new(
                400,
                format!("workspace.{name} must be a UUID"),
            ));
        }
    }
    if !is_project_id(&s(cfg, "projectId")) {
        return Err(FbError::new(
            400,
            "workspace.projectId must be 1–200 alphanumeric/-/_ characters",
        ));
    }
    if s(cfg, "model").trim().is_empty()
        || !matches!(s(cfg, "effort").as_str(), "low" | "medium" | "high")
    {
        return Err(FbError::new(400, "workspace model/effort is invalid"));
    }
    if require_cookie {
        resolve_workspace_cookie(settings, cfg)?;
    }
    Ok(())
}
pub fn validate_prompt(prompt: Option<&Value>) -> FbResult<String> {
    let Some(text) = prompt.and_then(Value::as_str) else {
        return Err(FbError::typed(
            400,
            "invalid_request_error",
            "prompt must contain 1..65536 bytes of text",
        ));
    };
    if text.trim().is_empty() || text.len() > 64 * 1024 {
        return Err(FbError::typed(
            400,
            "invalid_request_error",
            "prompt must contain 1..65536 bytes of text",
        ));
    }
    Ok(text.to_string())
}
pub fn extract_workspace_openai_prompt(
    body: &Value,
    cfg: &Value,
    allow_implicit_workspace_id: bool,
) -> FbResult<String> {
    let Some(obj) = body.as_object() else {
        return Err(FbError::typed(
            400,
            "invalid_request_error",
            "request must be an object",
        ));
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "model" | "messages" | "stream" | "workspace_id"
        ) {
            return Err(FbError::typed(
                400,
                "invalid_request_error",
                format!("unsupported workspace bridge option: {key}"),
            ));
        }
    }
    if (!allow_implicit_workspace_id || body.get("workspace_id").is_some())
        && (s(body, "workspace_id") != s(cfg, "workspaceId")
            || body.get("workspace_id").and_then(Value::as_str).is_none())
    {
        return Err(FbError::typed(
            400,
            "invalid_request_error",
            "workspace_id must match the configured persistent agent",
        ));
    }
    if let Some(model) = body.get("model") {
        let model = js_string(model);
        if model != s(cfg, "model") {
            let bare = model
                .split_once('/')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or_default();
            if bare != s(cfg, "model") {
                return Err(FbError::typed(
                    400,
                    "invalid_request_error",
                    "model must match the configured workspace model",
                ));
            }
        }
    }
    if let Some(stream) = body.get("stream") {
        if !stream.is_boolean() {
            return Err(FbError::typed(
                400,
                "invalid_request_error",
                "stream must be boolean",
            ));
        }
    }
    let narrow = || {
        FbError::typed(
            400,
            "invalid_request_error",
            "workspace bridge accepts one new user text message, not replayed history/system/tools; use /v1/agent/turns",
        )
    };
    let messages = body.get("messages").and_then(Value::as_array);
    let Some(messages) = messages.filter(|list| list.len() == 1) else {
        return Err(narrow());
    };
    let message = &messages[0];
    if !message.is_object()
        || s(message, "role") != "user"
        || message
            .as_object()
            .map(|obj| obj.keys().any(|key| key != "role" && key != "content"))
            .unwrap_or(true)
    {
        return Err(narrow());
    }
    validate_prompt(message.get("content"))
}

#[derive(Default)]
pub struct WorkspaceSseDecoder {
    buffer: Vec<u8>,
    data_lines: Vec<String>,
    frame_bytes: usize,
}
impl WorkspaceSseDecoder {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Value>, String> {
        self.buffer.extend_from_slice(chunk);
        let mut frames = Vec::new();
        let mut consumed = 0usize;
        while let Some(rel) = self.buffer[consumed..].iter().position(|b| *b == b'\n') {
            let line_bytes = &self.buffer[consumed..consumed + rel];
            let line = String::from_utf8_lossy(line_bytes)
                .trim_end_matches('\r')
                .to_string();
            self.frame_bytes += line.len();
            if self.frame_bytes > 1024 * 1024 {
                return Err("SSE frame too large".into());
            }
            if line.is_empty() {
                if !self.data_lines.is_empty() {
                    let joined = self.data_lines.join("\n");
                    self.data_lines.clear();
                    frames.push(
                        serde_json::from_str(&joined)
                            .map_err(|e| format!("invalid SSE frame: {e}"))?,
                    );
                }
                self.frame_bytes = 0;
            } else if let Some(payload) = line.strip_prefix("data:") {
                self.data_lines
                    .push(payload.strip_prefix(' ').unwrap_or(payload).to_string());
            }
            consumed += rel + 1;
        }
        if consumed > 0 {
            self.buffer.drain(..consumed);
        }
        if self.buffer.len() + self.frame_bytes > 1024 * 1024 {
            return Err("SSE frame too large".into());
        }
        Ok(frames)
    }
}
pub fn write_pending_journal(path: &Path, run_id: &str, workspace_id: &str) -> FbResult<()> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let body = json!({
        "runId": run_id, "workspaceId": workspace_id, "createdAt": iso_now(now_ms()),
    })
    .to_string();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(body.as_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|_| {
                    FbError::typed(
                        502,
                        "workspace_error",
                        "failed to lock pending workspace journal",
                    )
                })
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(FbError::typed(
            409,
            "workspace_error",
            "workspace has an unresolved run; reconcile the pending journal before sending again",
        )),
        Err(_) => Err(FbError::typed(
            502,
            "workspace_error",
            "failed to lock pending workspace journal",
        )),
    }
}
pub fn read_pending_journal(path: &Path) -> Option<Value> {
    if !path.exists() {
        return None;
    }
    if let Ok(raw) = std::fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if parsed.get("runId").and_then(Value::as_str).is_some() {
                return Some(parsed);
            }
        }
    }
    Some(json!({ "runId": "", "workspaceId": "", "createdAt": "" }))
}
pub fn clear_pending_journal(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    std::fs::remove_file(path).is_ok()
}
pub fn workspace_usage_to_openai(value: &Value) -> Value {
    json!({
        "prompt_tokens": value.get("inputTokens").and_then(Value::as_i64).unwrap_or(0),
        "completion_tokens": value.get("outputTokens").and_then(Value::as_i64).unwrap_or(0),
        "total_tokens": value.get("totalTokens").and_then(Value::as_i64).unwrap_or(0),
    })
}
pub fn workspace_event_to_openai_chunk(
    event: &Value,
    run_id: &str,
    model: &str,
    created: i64,
) -> Option<Value> {
    let base = |delta: Value, finish: Value| {
        json!({
            "id": format!("chatcmpl-{run_id}"), "object": "chat.completion.chunk",
            "created": created, "model": model,
            "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
        })
    };
    match s(event, "type").as_str() {
        "accepted" => Some(base(json!({ "role": "assistant" }), Value::Null)),
        "text" => Some(base(json!({ "content": s(event, "text") }), Value::Null)),
        "reasoning" => Some(base(
            json!({ "reasoning_content": s(event, "text") }),
            Value::Null,
        )),
        "completed" => {
            let mut chunk = base(json!({}), json!("stop"));
            chunk["usage"] = workspace_usage_to_openai(event.get("usage").unwrap_or(&Value::Null));
            Some(chunk)
        }
        _ => None,
    }
}

#[derive(Default)]
struct WorkspaceEventState {
    seen: HashSet<i64>,
    after: i64,
    usage: Value,
    output_bytes: usize,
}
impl WorkspaceEventState {
    fn apply(&mut self, event: &Value, emit: &mut Vec<Value>) -> Result<(), String> {
        let id = match event.get("id") {
            Some(Value::String(text))
                if !text.is_empty() && text.chars().all(|c| c.is_ascii_digit()) =>
            {
                text.parse::<i64>()
                    .map_err(|_| "event ID missing".to_string())?
            }
            Some(Value::Number(n)) => n.as_i64().filter(|id| *id >= 0).ok_or("event ID missing")?,
            _ => return Err("event ID missing".into()),
        };
        if !self.seen.insert(id) {
            return Ok(());
        }
        if self.seen.len() > 100_000 {
            return Err("too many workspace events".into());
        }
        if id > self.after {
            self.after = id;
        }
        match s(event, "kind").as_str() {
            "chunk" | "reasoning_chunk" => {
                let Some(payload) = event.get("payload").and_then(Value::as_str) else {
                    return Err("invalid text chunk".into());
                };
                self.output_bytes += payload.len();
                if self.output_bytes > 16 * 1024 * 1024 {
                    return Err("workspace output too large".into());
                }
                emit.push(json!({
                    "type": if s(event, "kind") == "chunk" { "text" } else { "reasoning" },
                    "id": id.to_string(), "text": payload,
                }));
            }
            "metrics" => {
                if let Some(usage) = event.pointer("/payload/usage").filter(|u| u.is_object()) {
                    self.usage = usage.clone();
                    emit.push(json!({ "type": "usage", "usage": usage }));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

static WORKSPACE_ACTIVE: AtomicBool = AtomicBool::new(false);
pub fn workspace_is_busy() -> bool {
    WORKSPACE_ACTIVE.load(Ordering::SeqCst)
}
pub struct WorkspaceClient {
    pub cfg: Value,
    cookie: String,
    base_url: String,
    timeout_ms: u64,
    pub pending_file: PathBuf,
}
impl WorkspaceClient {
    pub fn configured(settings: &Value, state_dir: &Path) -> FbResult<Self> {
        let f = freebuff_state(settings);
        let cfg = f.get("workspace").cloned().unwrap_or(Value::Null);
        if !truthy(cfg.get("enabled")) {
            return Err(FbError::typed(
                503,
                "workspace_disabled",
                "Experimental Freebuff workspace backend is disabled",
            ));
        }
        validate_workspace_config(settings, &cfg, true)?;
        let cookie = resolve_workspace_cookie(settings, &cfg)?;
        Ok(WorkspaceClient {
            pending_file: resolve_pending_path(
                state_dir,
                Some(&s(&cfg, "pendingPath"))
                    .filter(|x| !x.is_empty())
                    .map(|x| x.as_str()),
            )?,
            base_url: {
                let host = trim_slash(&s(&f, "webHost"));
                if host.is_empty() {
                    "https://freebuff.com".into()
                } else {
                    host
                }
            },
            timeout_ms: f
                .get("requestTimeoutMs")
                .and_then(Value::as_u64)
                .unwrap_or(120_000)
                .max(1000),
            cfg,
            cookie,
        })
    }
    fn headers(&self, extra: Vec<(String, String)>) -> Vec<(String, String)> {
        let mut headers = vec![
            ("cookie".into(), self.cookie.clone()),
            ("origin".into(), self.base_url.clone()),
            ("x-freebuff-client".into(), "desktop".into()),
            ("x-freebuff-desktop-version".into(), "0.0.199".into()),
            ("x-freebuff-cloud-questions".into(), "1".into()),
            (
                "x-freebuff-workspace-renderer".into(),
                "web-workspace".into(),
            ),
        ];
        headers.extend(extra);
        headers
    }
    async fn get_json(&self, client: &RouteClient, path: &str) -> Result<Value, String> {
        let (status, data, _) = http_json(
            client,
            "GET",
            &format!("{}{path}", self.base_url),
            &self.headers(vec![]),
            None,
            20_000,
        )
        .await
        .map_err(|e| e.message)?;
        if !(200..300).contains(&status) {
            return Err("workspace read failed".into());
        }
        Ok(data)
    }
    async fn fetch_history(
        &self,
        client: &RouteClient,
        run_id: &str,
        state: &mut WorkspaceEventState,
        emit: &mut Vec<Value>,
    ) -> Result<(), String> {
        let mut cursor: Option<String> = None;
        for _ in 0..1000 {
            let mut path = format!(
                "/api/workspace/cloud/history/runs/{}/events?limit=100",
                percent_encode(run_id)
            );
            if let Some(cursor) = &cursor {
                path.push_str(&format!("&cursor={}", percent_encode(cursor)));
            }
            let page = self.get_json(client, &path).await?;
            let Some(items) = page.get("items").and_then(Value::as_array) else {
                return Err("missing event history".into());
            };
            for event in items {
                state.apply(event, emit)?;
            }
            let next = page
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            match next {
                None => return Ok(()),
                Some(next) if Some(&next) == cursor.as_ref() => {
                    return Err("event pagination did not advance".into())
                }
                Some(next) => cursor = Some(next),
            }
        }
        Err("event history too large".into())
    }
    async fn reconcile_run(
        &self,
        client: &RouteClient,
        run_id: &str,
        state: &mut WorkspaceEventState,
        emit: &mut Vec<Value>,
    ) -> Result<bool, String> {
        let status = self
            .get_json(
                client,
                &format!(
                    "/api/workspace/cloud/history/runs/{}",
                    percent_encode(run_id)
                ),
            )
            .await?;
        match s(&status, "status").as_str() {
            "completed" => {
                self.fetch_history(client, run_id, state, emit).await?;
                clear_pending_journal(&self.pending_file);
                emit.push(json!({ "type": "completed", "usage": state.usage }));
                Ok(true)
            }
            "failed" | "cancelled" | "canceled" => {
                clear_pending_journal(&self.pending_file);
                Err("workspace run failed or was canceled".into())
            }
            "" => Err("workspace run status missing".into()),
            _ => Ok(false),
        }
    }
    pub async fn reconcile_pending(&self, client: &RouteClient) -> FbResult<Value> {
        let Some(pending) = read_pending_journal(&self.pending_file) else {
            return Ok(json!({ "pending": false, "status": "none" }));
        };
        let run_id = s(&pending, "runId");
        if run_id.is_empty() {
            return Ok(json!({ "pending": true, "runId": "", "status": "corrupt" }));
        }
        let status = self
            .get_json(
                client,
                &format!(
                    "/api/workspace/cloud/history/runs/{}",
                    percent_encode(&run_id)
                ),
            )
            .await
            .map_err(|message| FbError::typed(502, "workspace_error", message))?;
        let state = {
            let state = s(&status, "status");
            if state.is_empty() {
                "unknown".to_string()
            } else {
                state
            }
        };
        if matches!(
            state.as_str(),
            "completed" | "failed" | "cancelled" | "canceled"
        ) {
            clear_pending_journal(&self.pending_file);
            return Ok(json!({
                "pending": false, "runId": run_id, "status": state, "cleared": true,
            }));
        }
        Ok(json!({
            "pending": true, "runId": run_id,
            "workspaceId": s(&pending, "workspaceId"),
            "status": state, "cleared": false,
        }))
    }
    /// Start a turn; events arrive on the receiver (accepted/text/
    /// reasoning/usage/completed/error shapes from the original).
    pub async fn start_turn(
        self: Arc<Self>,
        client: RouteClient,
        prompt: &str,
    ) -> FbResult<(String, tokio::sync::mpsc::Receiver<Value>)> {
        if WORKSPACE_ACTIVE.swap(true, Ordering::SeqCst) {
            return Err(FbError::typed(
                409,
                "workspace_error",
                "another workspace turn is active",
            ));
        }
        let run_id = new_uuid();
        let outcome = self.start_turn_inner(&client, prompt, &run_id).await;
        let (sender, receiver) = tokio::sync::mpsc::channel::<Value>(64);
        match outcome {
            Ok(()) => {
                let workspace = self.clone();
                let turn_run_id = run_id.clone();
                tokio::spawn(async move {
                    let _ = sender
                        .send(json!({ "type": "accepted", "run_id": turn_run_id }))
                        .await;
                    let follow = tokio::time::timeout(
                        Duration::from_millis(workspace.timeout_ms),
                        workspace.follow(&client, &turn_run_id, &sender),
                    )
                    .await;
                    if !matches!(follow, Ok(Ok(()))) {
                        let _ = sender
                            .send(json!({
                                "type": "error", "run_id": turn_run_id,
                                "message": "Run not completed successfully. Inspect the official client and pending journal before retrying; downstream disconnect does not cancel the upstream run.",
                            }))
                            .await;
                    }
                    WORKSPACE_ACTIVE.store(false, Ordering::SeqCst);
                });
                Ok((run_id, receiver))
            }
            Err(err) => {
                WORKSPACE_ACTIVE.store(false, Ordering::SeqCst);
                Err(err)
            }
        }
    }
    async fn start_turn_inner(
        &self,
        client: &RouteClient,
        prompt: &str,
        run_id: &str,
    ) -> FbResult<()> {
        write_pending_journal(&self.pending_file, run_id, &s(&self.cfg, "workspaceId"))?;
        let body = json!({
            "run": {
                "adTelemetry": true,
                "workspaceId": s(&self.cfg, "workspaceId"),
                "deviceExecution": {
                    "sessionId": s(&self.cfg, "deviceSessionId"),
                    "bindingId": s(&self.cfg, "bindingId"),
                },
                "projectId": s(&self.cfg, "projectId"),
                "runId": run_id,
                "instanceId": s(&self.cfg, "instanceId"),
                "prompt": prompt,
                "model": s(&self.cfg, "model"),
                "agentMode": "build",
                "injectAgentsMd": true,
                "effort": s(&self.cfg, "effort"),
            },
            "admission": {
                "wire": s(&self.cfg, "model"),
                "model": s(&self.cfg, "model"),
                "attemptId": run_id,
                "walletLimit": 0,
                "catalog": false,
            },
        });
        let upstream_err = || {
            FbError::typed(
                502,
                "workspace_error",
                "workspace request failed; check the pending journal before retrying",
            )
        };
        let (status, value, _) = http_json(
            client,
            "POST",
            &format!("{}/api/workspace/cloud/sends", self.base_url),
            &self.headers(vec![("content-type".into(), "application/json".into())]),
            Some(body.to_string().into_bytes()),
            45_000,
        )
        .await
        .map_err(|_| upstream_err())?;
        if !(200..300).contains(&status) || value.is_null() {
            return Err(upstream_err());
        }
        if s(&value, "kind") == "refused" {
            clear_pending_journal(&self.pending_file);
            let raw_status = value
                .pointer("/admission/status")
                .and_then(Value::as_str)
                .unwrap_or("");
            let safe = if !raw_status.is_empty()
                && raw_status.len() <= 64
                && raw_status
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                raw_status
            } else {
                "refused"
            };
            return Err(FbError::typed(
                409,
                "workspace_error",
                format!("workspace admission refused: {safe}"),
            ));
        }
        if s(&value, "kind") != "submitted" {
            return Err(upstream_err());
        }
        Ok(())
    }
    async fn follow(
        &self,
        client: &RouteClient,
        run_id: &str,
        sender: &tokio::sync::mpsc::Sender<Value>,
    ) -> Result<(), String> {
        let mut state = WorkspaceEventState::default();
        let mut emit: Vec<Value> = Vec::new();
        self.fetch_history(client, run_id, &mut state, &mut emit)
            .await?;
        for event in emit.drain(..) {
            let _ = sender.send(event).await;
        }
        for _reconnect in 0..4 {
            let mut emit: Vec<Value> = Vec::new();
            if self
                .reconcile_run(client, run_id, &mut state, &mut emit)
                .await?
            {
                for event in emit {
                    let _ = sender.send(event).await;
                }
                return Ok(());
            }
            for event in emit {
                let _ = sender.send(event).await;
            }
            let stream_path = format!(
                "/api/workspace/cloud/runs/{}/stream?after={}",
                percent_encode(run_id),
                state.after
            );
            let resp = http_send(
                client,
                "GET",
                &format!("{}{stream_path}", self.base_url),
                &self.headers(vec![]),
                None,
                0,
            )
            .await
            .map_err(|e| e.message)?;
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            if !resp.status().is_success() || !content_type.contains("text/event-stream") {
                return Err("invalid workspace event stream".into());
            }
            let mut upstream = resp.bytes_stream();
            let mut decoder = WorkspaceSseDecoder::default();
            loop {
                let tick = tokio::time::sleep(Duration::from_millis(2000));
                tokio::pin!(tick);
                tokio::select! {
                    _ = &mut tick => {
                        let mut emit: Vec<Value> = Vec::new();
                        if self.reconcile_run(client, run_id, &mut state, &mut emit).await? {
                            for event in emit {
                                let _ = sender.send(event).await;
                            }
                            return Ok(());
                        }
                        for event in emit {
                            let _ = sender.send(event).await;
                        }
                    }
                    chunk = upstream.next() => {
                        match chunk {
                            None => break,
                            Some(Err(err)) => return Err(err.to_string()),
                            Some(Ok(bytes)) => {
                                for envelope in decoder.push(&bytes)? {
                                    if envelope.get("error").map(|e| !e.is_null()).unwrap_or(false) {
                                        return Err("workspace stream reported an error".into());
                                    }
                                    if envelope.get("v").and_then(Value::as_i64) != Some(1) {
                                        return Err("unsupported workspace stream version".into());
                                    }
                                    if envelope.get("questions")
                                        .and_then(Value::as_array)
                                        .map(|q| !q.is_empty())
                                        .unwrap_or(false)
                                    {
                                        return Err("workspace requires interactive answers; use the official client".into());
                                    }
                                    if let Some(events) = envelope.get("events").and_then(Value::as_array) {
                                        let mut emit: Vec<Value> = Vec::new();
                                        for event in events {
                                            state.apply(event, &mut emit)?;
                                        }
                                        for event in emit {
                                            let _ = sender.send(event).await;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let mut emit: Vec<Value> = Vec::new();
            self.fetch_history(client, run_id, &mut state, &mut emit)
                .await?;
            for event in emit {
                let _ = sender.send(event).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Err("workspace stream disconnected repeatedly".into())
    }
}
/// workspaceTurnToOpenAiSse()
pub async fn workspace_turn_sse(
    client: RouteClient,
    settings: &Value,
    state_dir: &Path,
    prompt: &str,
) -> FbResult<crate::providers::ByteStream> {
    let workspace = Arc::new(WorkspaceClient::configured(settings, state_dir)?);
    let model = s(&workspace.cfg, "model");
    let (run_id, receiver) = workspace.start_turn(client, prompt).await?;
    let created = now_ms() / 1000;
    let stream = futures::stream::unfold(
        (receiver, run_id, model, created, false),
        |(mut receiver, run_id, model, created, finished)| async move {
            if finished {
                return None;
            }
            loop {
                match receiver.recv().await {
                    None => return None,
                    Some(event) => {
                        if s(&event, "type") == "error" {
                            let body = format!(
                                "data: {}\n\n",
                                json!({ "error": {
                                    "type": "workspace_error",
                                    "message": s(&event, "message"),
                                    "run_id": run_id,
                                }})
                            );
                            return Some((
                                Ok(Bytes::from(body)),
                                (receiver, run_id, model, created, true),
                            ));
                        }
                        let completed = s(&event, "type") == "completed";
                        if let Some(chunk) =
                            workspace_event_to_openai_chunk(&event, &run_id, &model, created)
                        {
                            let mut body = format!("data: {chunk}\n\n");
                            if completed {
                                body.push_str("data: [DONE]\n\n");
                            }
                            return Some((
                                Ok(Bytes::from(body)),
                                (receiver, run_id, model, created, completed),
                            ));
                        }
                    }
                }
            }
        },
    );
    Ok(Box::pin(stream))
}

// --- device worker (freebuff-device-worker.ts) ---------------------------------

pub fn device_identity(hex: &str) -> String {
    let h: Vec<char> = hex.chars().take(32).collect();
    let at = |start: usize, end: usize| h[start..end].iter().collect::<String>();
    format!(
        "{}-{}-4{}-a{}-{}",
        at(0, 8),
        at(8, 12),
        at(13, 16),
        at(17, 20),
        at(20, 32)
    )
}
pub fn derive_device_binding(
    cwd_raw: &str,
    install_id: &str,
    api_base: &str,
    account_key: &str,
) -> FbResult<Value> {
    let cwd_input = cwd_raw.trim();
    if cwd_input.is_empty() {
        return Err(FbError::new(400, "Choose a local project folder first"));
    }
    let resolved = std::fs::canonicalize(cwd_input)
        .map_err(|_| FbError::new(400, format!("Folder does not exist: {cwd_input}")))?;
    if !resolved.is_dir() {
        return Err(FbError::new(400, format!("Not a folder: {cwd_input}")));
    }
    let _meta = std::fs::metadata(&resolved).map_err(|e| FbError::new(400, e.to_string()))?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (json!(_meta.dev()), json!(_meta.ino()))
    };
    #[cfg(not(unix))]
    let (dev, ino) = (json!(""), json!(""));
    let cwd = resolved.to_string_lossy().replace('\\', "/");
    let project_name = resolved
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "project".into());
    let project_id = if is_project_id(&project_name) {
        project_name.clone()
    } else {
        let slug: String = project_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(80)
            .collect();
        if slug.is_empty() {
            "project".into()
        } else {
            slug
        }
    };
    let api_host = {
        let base = if api_base.trim().is_empty() {
            "https://www.codebuff.com"
        } else {
            api_base.trim()
        };
        url_host(base)
    };
    let install = install_id.trim();
    let device_id = if is_uuid(install) {
        install.to_string()
    } else {
        device_identity(&sha256_hex(install.as_bytes()))
    };
    let key = if account_key.trim().is_empty() {
        "polygate-default"
    } else {
        account_key.trim()
    };
    let binding_seed = json!([api_host, key, device_id, cwd, dev, ino]).to_string();
    let binding_id = device_identity(&sha256_hex(binding_seed.as_bytes()));
    Ok(json!({
        "cwd": cwd, "deviceId": device_id, "bindingId": binding_id,
        "projectId": project_id, "projectName": project_name,
    }))
}
pub fn validate_device_worker_config(
    settings: &Value,
    cfg: &Value,
    require_token: bool,
) -> FbResult<()> {
    if !truthy(cfg.get("enabled")) {
        return Ok(());
    }
    if !is_uuid(s(cfg, "deviceId").trim()) || !is_uuid(s(cfg, "bindingId").trim()) {
        return Err(FbError::new(
            400,
            "deviceWorker deviceId/bindingId must be UUIDs (derive them from a folder)",
        ));
    }
    let cwd = s(cfg, "cwd");
    if cwd.trim().is_empty() || !Path::new(&cwd).is_absolute() {
        return Err(FbError::new(
            400,
            "deviceWorker.cwd must be an absolute folder path",
        ));
    }
    match std::fs::metadata(&cwd) {
        Ok(meta) if meta.is_dir() => {}
        _ => {
            return Err(FbError::new(
                400,
                format!("deviceWorker.cwd does not exist: {cwd}"),
            ))
        }
    }
    if !is_project_id(&s(cfg, "projectId")) {
        return Err(FbError::new(400, "deviceWorker.projectId is invalid"));
    }
    if require_token {
        resolve_device_bearer(settings, cfg)?;
    }
    Ok(())
}
pub fn resolve_device_bearer(settings: &Value, cfg: &Value) -> FbResult<String> {
    let from_account = {
        let id = s(cfg, "bearerAccountId");
        if id.is_empty() {
            String::new()
        } else {
            accounts(settings)
                .into_iter()
                .find(|a| s(a, "id") == id && s(a, "kind") == "bearer")
                .map(|a| s(&a, "token"))
                .unwrap_or_default()
        }
    };
    let token = if from_account.is_empty() {
        s(cfg, "bearerToken").trim().to_string()
    } else {
        from_account.trim().to_string()
    };
    if token.chars().count() < 8 {
        return Err(FbError::new(
            400,
            "Device worker requires a Bearer PAT account (select one or paste a token)",
        ));
    }
    Ok(token)
}
const WIN_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];
pub fn resolve_in_cwd(cwd: &Path, input: &str, allow_root: bool) -> Result<PathBuf, String> {
    let raw = input.trim().replace('\\', "/");
    if raw.is_empty() && !allow_root {
        return Err("Empty path".into());
    }
    if raw.chars().count() > 512 {
        return Err("Path too long".into());
    }
    if raw.contains('\0') {
        return Err("Path contains NUL".into());
    }
    if raw.is_empty() || raw == "." {
        return Ok(cwd.to_path_buf());
    }
    if raw.starts_with('/')
        || raw.starts_with("//")
        || (raw.len() > 2 && raw.as_bytes()[1] == b':' && raw.as_bytes()[0].is_ascii_alphabetic())
    {
        return Err(format!("Absolute paths are not allowed: {input}"));
    }
    let mut parts: Vec<String> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!("Unsafe path segment in: {input}"));
        }
        let base = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if WIN_RESERVED.contains(&base.as_str()) {
            return Err(format!("Reserved filename: {part}"));
        }
        parts.push(part.to_string());
    }
    let mut resolved = cwd.to_path_buf();
    for part in &parts {
        resolved.push(part);
    }
    // Symlink escape check through the deepest existing ancestor.
    let mut probe = resolved.clone();
    loop {
        if probe.exists() {
            break;
        }
        if !probe.pop() {
            break;
        }
    }
    if let Ok(real) = std::fs::canonicalize(&probe) {
        let cwd_real = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        if real != cwd_real && !real.starts_with(&cwd_real) {
            return Err(format!("Path escapes project folder: {input}"));
        }
    }
    Ok(resolved)
}
pub fn device_tool_manifest(safety_mode: &str) -> Vec<Value> {
    let mut tools = vec![
        json!({ "name": "read_file", "description": "Read a UTF-8 file inside the project folder.", "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } }),
        json!({ "name": "read_image", "description": "Read an image file inside the project folder.", "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } }, "required": ["path"] } }),
        json!({ "name": "list_directory", "description": "List entries of a directory inside the project folder.", "inputSchema": { "type": "object", "properties": { "path": { "type": "string" } } } }),
        json!({ "name": "glob", "description": "Find files matching a glob pattern inside the project folder.", "inputSchema": { "type": "object", "properties": { "pattern": { "type": "string" } }, "required": ["pattern"] } }),
        json!({ "name": "code_search", "description": "Search file contents inside the project folder.", "inputSchema": { "type": "object", "properties": { "pattern": { "type": "string" } }, "required": ["pattern"] } }),
    ];
    if safety_mode == "full_tools" {
        tools.push(json!({ "name": "write_file", "description": "Write a UTF-8 file inside the project folder.", "inputSchema": { "type": "object", "properties": { "path": { "type": "string" }, "content": { "type": "string" } }, "required": ["path", "content"] } }));
        tools.push(json!({ "name": "str_replace", "description": "Replace an exact string in a file inside the project folder.", "inputSchema": { "type": "object", "properties": { "path": { "type": "string" }, "oldString": { "type": "string" }, "newString": { "type": "string" } }, "required": ["path", "oldString", "newString"] } }));
        tools.push(json!({ "name": "run_terminal_command", "description": "Run a shell command in the project folder.", "inputSchema": { "type": "object", "properties": { "command": { "type": "string" } }, "required": ["command"] } }));
    }
    tools
}
fn walk_files(root: &Path, max: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                if !matches!(
                    name.as_str(),
                    ".git" | "node_modules" | ".next" | "dist" | "build" | "target"
                ) {
                    stack.push(path);
                }
            } else if kind.is_file() {
                out.push(path);
                if out.len() >= max {
                    return out;
                }
            }
        }
    }
    out
}
fn glob_match(pattern: &str, value: &str) -> bool {
    // Recursive wildcard match: ** crosses separators, * and ? do not.
    fn inner(p: &[char], v: &[char]) -> bool {
        if p.is_empty() {
            return v.is_empty();
        }
        if p[0] == '*' {
            if p.len() > 1 && p[1] == '*' {
                let rest = if p.len() > 2 && p[2] == '/' {
                    &p[3..]
                } else {
                    &p[2..]
                };
                for skip in 0..=v.len() {
                    if inner(rest, &v[skip..]) {
                        return true;
                    }
                }
                return false;
            }
            for skip in 0..=v.len() {
                if skip > 0 && v[skip - 1] == '/' {
                    break;
                }
                if inner(&p[1..], &v[skip..]) {
                    return true;
                }
            }
            return false;
        }
        if v.is_empty() || (p[0] == '?' && v[0] == '/') || (p[0] != '?' && p[0] != v[0]) {
            return false;
        }
        inner(&p[1..], &v[1..])
    }
    inner(
        &pattern.chars().collect::<Vec<_>>(),
        &value.chars().collect::<Vec<_>>(),
    )
}
fn relative_slash(cwd: &Path, path: &Path) -> String {
    path.strip_prefix(cwd)
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.to_string_lossy().replace('\\', "/"))
}
pub fn device_read_tools(cwd: &Path, name: &str, input: &Value) -> Result<Value, String> {
    match name {
        "read_file" => {
            let paths: Vec<String> = match input.get("paths") {
                Some(Value::Array(list)) => list.iter().map(js_string).collect(),
                _ => vec![js_string(input.get("path").unwrap_or(&Value::Null))],
            };
            let mut out = Vec::new();
            for path in paths.iter().take(100) {
                let resolved = resolve_in_cwd(cwd, path, false)?;
                match std::fs::metadata(&resolved) {
                    Ok(meta) if meta.is_file() => {}
                    _ => {
                        out.push(json!({ "path": path, "content": Value::Null, "status": "FILE_DOES_NOT_EXIST" }));
                        continue;
                    }
                }
                let raw = std::fs::read(&resolved).map_err(|e| e.to_string())?;
                let slice = &raw[..raw.len().min(1024 * 1024)];
                out.push(json!({
                    "path": path,
                    "content": String::from_utf8_lossy(slice),
                    "truncated": raw.len() > 1024 * 1024,
                }));
            }
            Ok(json!(out))
        }
        "read_image" => {
            let path = js_string(input.get("path").unwrap_or(&Value::Null));
            let resolved = resolve_in_cwd(cwd, &path, false)?;
            let ext = resolved
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let mime = match ext.as_str() {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "gif" => "image/gif",
                "webp" => "image/webp",
                "bmp" => "image/bmp",
                "svg" => "image/svg+xml",
                _ => return Err(format!("Unsupported image type: {path}")),
            };
            let raw =
                std::fs::read(&resolved).map_err(|_| format!("Image does not exist: {path}"))?;
            if raw.len() > 5 * 1024 * 1024 {
                return Err(format!("Image too large: {path}"));
            }
            use base64::Engine;
            Ok(json!({
                "path": path, "mimeType": mime,
                "data": base64::engine::general_purpose::STANDARD.encode(&raw),
            }))
        }
        "list_directory" => {
            let path = js_string(input.get("path").unwrap_or(&json!(".")));
            let resolved = resolve_in_cwd(cwd, &path, true)?;
            let mut entries: Vec<Value> = std::fs::read_dir(&resolved)
                .map_err(|e| e.to_string())?
                .flatten()
                .map(|entry| {
                    let kind = entry.file_type().ok();
                    json!({
                        "name": entry.file_name().to_string_lossy(),
                        "type": if kind.map(|k| k.is_dir()).unwrap_or(false) { "directory" } else { "file" },
                    })
                })
                .collect();
            entries.sort_by_key(|a| s(a, "name"));
            entries.truncate(500);
            Ok(json!({ "path": path, "entries": entries }))
        }
        "glob" => {
            let pattern = js_string(input.get("pattern").unwrap_or(&Value::Null));
            if pattern.is_empty() || pattern.chars().count() > 512 {
                return Err("glob pattern must be 1..512 characters".into());
            }
            let mut matches: Vec<String> = walk_files(cwd, 20_000)
                .iter()
                .map(|path| relative_slash(cwd, path))
                .filter(|rel| glob_match(&pattern, rel))
                .collect();
            matches.sort();
            matches.truncate(500);
            Ok(json!({ "pattern": pattern, "files": matches }))
        }
        "code_search" => {
            let pattern = js_string(input.get("pattern").unwrap_or(&Value::Null));
            if pattern.is_empty() || pattern.chars().count() > 512 {
                return Err("code_search pattern must be 1..512 characters".into());
            }
            // Gap: literal substring search, not JS RegExp semantics.
            let mut hits = Vec::new();
            for path in walk_files(cwd, 20_000) {
                if hits.len() >= 100 {
                    break;
                }
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                if meta.len() > 256 * 1024 {
                    continue;
                }
                let Ok(raw) = std::fs::read(&path) else {
                    continue;
                };
                if raw.contains(&0) {
                    continue;
                }
                let text = String::from_utf8_lossy(&raw);
                for (idx, line) in text.lines().enumerate() {
                    if line.contains(&pattern) {
                        hits.push(json!({
                            "path": relative_slash(cwd, &path),
                            "line": idx + 1,
                            "text": line.chars().take(400).collect::<String>(),
                        }));
                        if hits.len() >= 100 {
                            break;
                        }
                    }
                }
            }
            Ok(json!({ "pattern": pattern, "matches": hits }))
        }
        _ => Err(format!("Unknown read tool: {name}")),
    }
}
fn apply_patch(cwd: &Path, patch: &str) -> Result<Value, String> {
    // Minimal unified-diff applier for *** Begin Patch / @@ hunks.
    let mut files_changed = 0usize;
    let mut current: Option<PathBuf> = None;
    let mut lines: Vec<String> = Vec::new();
    let mut hunks: Vec<(usize, Vec<String>)> = Vec::new();
    let flush = |current: &mut Option<PathBuf>,
                 lines: &mut Vec<String>,
                 hunks: &mut Vec<(usize, Vec<String>)>,
                 changed: &mut usize|
     -> Result<(), String> {
        if let Some(path) = current.take() {
            let mut content: Vec<String> = if path.exists() {
                std::fs::read_to_string(&path)
                    .map_err(|e| e.to_string())?
                    .lines()
                    .map(str::to_string)
                    .collect()
            } else {
                Vec::new()
            };
            if content.is_empty() && !lines.is_empty() {
                content = std::mem::take(lines);
            } else {
                for (start, replacement) in hunks.drain(..) {
                    let at = start.saturating_sub(1).min(content.len());
                    content.splice(at..at, replacement);
                }
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&path, content.join("\n")).map_err(|e| e.to_string())?;
            *changed += 1;
        }
        lines.clear();
        hunks.clear();
        Ok(())
    };
    for line in patch.lines() {
        if let Some(rest) = line
            .strip_prefix("*** Add File: ")
            .or_else(|| line.strip_prefix("*** Update File: "))
        {
            flush(&mut current, &mut lines, &mut hunks, &mut files_changed)?;
            current = Some(resolve_in_cwd(cwd, rest.trim(), false)?);
        } else if line.starts_with("@@") {
            let start = line
                .split_whitespace()
                .nth(1)
                .and_then(|part| {
                    part.trim_start_matches('+')
                        .split(',')
                        .next()
                        .map(str::to_string)
                })
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(1);
            hunks.push((start, Vec::new()));
        } else if let Some(added) = line.strip_prefix('+') {
            if let Some((_, replacement)) = hunks.last_mut() {
                replacement.push(added.to_string());
            } else {
                lines.push(added.to_string());
            }
        }
    }
    flush(&mut current, &mut lines, &mut hunks, &mut files_changed)?;
    Ok(json!({ "filesChanged": files_changed }))
}
fn destructive_command(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let home = std::env::var("HOME").unwrap_or_default();
    let targets_root = lower.split_whitespace().any(|token| {
        let token = token.trim_matches(['"', '\'', ';']);
        token == "/" || token == "/*" || token == "~" || (!home.is_empty() && token == home)
    });
    (lower.contains("rm -rf") || lower.contains("rm -fr") || lower.contains("remove-item"))
        && targets_root
}
static DEVICE_BACKGROUND_PIDS: std::sync::Mutex<Option<HashSet<u32>>> = std::sync::Mutex::new(None);
fn background_pids() -> Vec<u32> {
    DEVICE_BACKGROUND_PIDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|set| set.iter().copied().collect())
        .unwrap_or_default()
}
fn kill_background_pids() {
    let pids = background_pids();
    if let Ok(mut guard) = DEVICE_BACKGROUND_PIDS.lock() {
        if let Some(set) = guard.as_mut() {
            set.clear();
        }
    }
    for pid in pids {
        #[cfg(windows)]
        {
            let mut cmd = std::process::Command::new("taskkill");
            cmd.args(["/T", "/F", "/PID", &pid.to_string()]);
            crate::hide_console_std(&mut cmd);
            let _ = cmd.output();
        }
        #[cfg(not(windows))]
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .output();
    }
}
pub async fn device_full_tools(cwd: &Path, name: &str, input: &Value) -> Result<Value, String> {
    match name {
        "write_file" => {
            let path = js_string(input.get("path").unwrap_or(&Value::Null));
            let content = js_string(input.get("content").unwrap_or(&Value::Null));
            let resolved = resolve_in_cwd(cwd, &path, false)?;
            if let Some(parent) = resolved.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&resolved, &content).map_err(|e| e.to_string())?;
            Ok(json!({ "path": path, "bytes": content.len() }))
        }
        "str_replace" => {
            let path = js_string(input.get("path").unwrap_or(&Value::Null));
            let old = js_string(input.get("oldString").unwrap_or(&Value::Null));
            let new = js_string(input.get("newString").unwrap_or(&Value::Null));
            if old.is_empty() {
                return Err("oldString must not be empty".into());
            }
            let resolved = resolve_in_cwd(cwd, &path, false)?;
            let content = std::fs::read_to_string(&resolved)
                .map_err(|_| format!("File does not exist: {path}"))?;
            let count = content.matches(&old).count();
            if count == 0 {
                return Err("oldString not found".into());
            }
            std::fs::write(&resolved, content.replacen(&old, &new, 1))
                .map_err(|e| e.to_string())?;
            Ok(json!({ "path": path, "replacements": 1, "occurrences": count }))
        }
        "apply_patch" => {
            let patch = js_string(
                input
                    .get("patch")
                    .or_else(|| input.get("content"))
                    .unwrap_or(&Value::Null),
            );
            apply_patch(cwd, &patch)
        }
        "run_terminal_command" => {
            let command = js_string(input.get("command").unwrap_or(&Value::Null));
            if command.trim().is_empty() {
                return Err("command must not be empty".into());
            }
            if destructive_command(&command) {
                return Err("Refusing to delete the filesystem root or home directory".into());
            }
            let timeout_sec = input
                .get("timeoutSec")
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 300);
            #[cfg(windows)]
            let mut cmd = {
                let mut cmd = tokio::process::Command::new("cmd.exe");
                cmd.args(["/d", "/s", "/c", &command]);
                cmd
            };
            #[cfg(not(windows))]
            let mut cmd = {
                let mut cmd = tokio::process::Command::new("/bin/sh");
                cmd.args(["-c", &command]);
                cmd
            };
            crate::hide_console_tokio(&mut cmd);
            let child = cmd
                .current_dir(cwd)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| e.to_string())?;
            if let Some(pid) = child.id() {
                if let Ok(mut guard) = DEVICE_BACKGROUND_PIDS.lock() {
                    guard.get_or_insert_with(HashSet::new).insert(pid);
                }
            }
            let pid = child.id();
            let output =
                tokio::time::timeout(Duration::from_secs(timeout_sec), child.wait_with_output())
                    .await;
            if let Some(pid) = pid {
                if let Ok(mut guard) = DEVICE_BACKGROUND_PIDS.lock() {
                    if let Some(set) = guard.as_mut() {
                        set.remove(&pid);
                    }
                }
            }
            match output {
                Ok(Ok(output)) => Ok(json!({
                    "command": command,
                    "exitCode": output.status.code(),
                    "stdout": String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(1024 * 1024)]),
                    "stderr": String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(1024 * 1024)]),
                })),
                Ok(Err(err)) => Err(err.to_string()),
                Err(_) => Err(format!("Command timed out after {timeout_sec}s")),
            }
        }
        _ => Err(format!("Unknown full tool: {name}")),
    }
}
const DEVICE_READ_TOOLS: &[&str] = &[
    "read_file",
    "read_image",
    "list_directory",
    "glob",
    "code_search",
];
const DEVICE_FULL_TOOLS: &[&str] = &[
    "write_file",
    "str_replace",
    "apply_patch",
    "run_terminal_command",
];
pub async fn execute_device_op(cwd: &Path, safety_mode: &str, op: &Value) -> Value {
    let name = s(op, "tool");
    let input = op.get("input").cloned().unwrap_or(json!({}));
    let result = if DEVICE_READ_TOOLS.contains(&name.as_str()) {
        device_read_tools(cwd, &name, &input)
    } else if DEVICE_FULL_TOOLS.contains(&name.as_str()) {
        if safety_mode != "full_tools" {
            Err(format!("{name} is disabled in read-only safety mode"))
        } else {
            device_full_tools(cwd, &name, &input).await
        }
    } else {
        Err(format!("Unknown device tool: {name}"))
    };
    match result {
        Ok(value) => json!({ "ok": true, "tool": name, "result": value }),
        Err(message) => json!({ "ok": false, "tool": name, "error": message }),
    }
}
pub struct DeviceDispatcher {
    pub cwd: PathBuf,
    pub safety_mode: String,
    pub binding_id: String,
    journal_dir: PathBuf,
}
impl DeviceDispatcher {
    pub fn new(cfg: &Value, state_dir: &Path) -> Self {
        DeviceDispatcher {
            cwd: PathBuf::from(s(cfg, "cwd")),
            safety_mode: {
                let mode = s(cfg, "safetyMode");
                if mode.is_empty() {
                    "read_only".into()
                } else {
                    mode
                }
            },
            binding_id: s(cfg, "bindingId"),
            journal_dir: state_dir.join("freebuff-device-journal"),
        }
    }
    fn receipt_paths(&self, session_id: &str, op_id: &str) -> (PathBuf, PathBuf) {
        let digest = sha256_hex(format!("{session_id}:{}:{op_id}", self.binding_id).as_bytes());
        (
            self.journal_dir.join(format!("{digest}.started")),
            self.journal_dir.join(format!("{digest}.json")),
        )
    }
    pub fn receipt(&self, session_id: &str, op_id: &str, op_digest: &str) -> Value {
        let (started, done) = self.receipt_paths(session_id, op_id);
        if let Ok(raw) = std::fs::read_to_string(&done) {
            if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                if s(&parsed, "digest") != op_digest {
                    return json!({ "state": "unknown", "error": "operation digest mismatch" });
                }
                return json!({
                    "state": "completed",
                    "settled": truthy(parsed.get("settled")),
                    "result": parsed.get("result").cloned().unwrap_or(Value::Null),
                });
            }
            return json!({ "state": "unknown" });
        }
        if started.exists() {
            let digest = std::fs::read_to_string(&started).unwrap_or_default();
            if digest.trim() != op_digest {
                return json!({ "state": "unknown", "error": "operation digest mismatch" });
            }
            return json!({ "state": "running" });
        }
        json!({ "state": "missing" })
    }
    fn write_atomic(path: &Path, body: &str) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, path)
    }
    pub async fn dispatch(&self, session_id: &str, op: &Value) -> Value {
        let op_id = s(op, "id");
        let digest = sha256_hex(op.to_string().as_bytes());
        let receipt = self.receipt(session_id, &op_id, &digest);
        match s(&receipt, "state").as_str() {
            "completed" => {
                return receipt
                    .get("result")
                    .cloned()
                    .unwrap_or(json!({ "ok": false }));
            }
            "running" | "unknown" => {
                return json!({
                    "ok": false, "tool": s(op, "tool"),
                    "error": "operation was interrupted; refusing to replay it (fail closed)",
                });
            }
            _ => {}
        }
        let plan_mode =
            s(op, "mode") == "plan" || truthy(op.get("planMode")) || s(op, "agentMode") == "plan";
        let (started, done) = self.receipt_paths(session_id, &op_id);
        if Self::write_atomic(&started, &digest).is_err() {
            return json!({
                "ok": false, "tool": s(op, "tool"),
                "error": "failed to journal operation; refusing to execute (fail closed)",
            });
        }
        let result = if plan_mode && DEVICE_FULL_TOOLS.contains(&s(op, "tool").as_str()) {
            json!({
                "ok": false, "tool": s(op, "tool"),
                "error": "Plan mode is read-only: file edits and terminal commands are disabled",
            })
        } else {
            execute_device_op(&self.cwd, &self.safety_mode, op).await
        };
        let record = json!({
            "digest": digest, "result": result, "settled": true,
            "completedAt": iso_now(now_ms()),
        });
        let _ = Self::write_atomic(&done, &record.to_string());
        let _ = std::fs::remove_file(&started);
        result
    }
    pub fn prune(&self) {
        let Ok(entries) = std::fs::read_dir(&self.journal_dir) else {
            return;
        };
        let now = std::time::SystemTime::now();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            let age = meta
                .modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .unwrap_or_default();
            let name = entry.file_name().to_string_lossy().to_string();
            let expired = if name.ends_with(".started") {
                age > Duration::from_secs(35 * 24 * 3600)
            } else {
                age > Duration::from_secs(600)
            };
            if expired {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    pub fn journal_count(&self) -> usize {
        std::fs::read_dir(&self.journal_dir)
            .map(|entries| entries.flatten().count())
            .unwrap_or(0)
    }
}

#[derive(Default, Clone)]
pub struct DeviceWorkerStatus {
    pub running: bool,
    pub state: String,
    pub started_at: Option<String>,
    pub session_id: String,
    pub project_id: String,
    pub binding_id: String,
    pub safety_mode: String,
    pub cwd: String,
    pub operations_handled: u64,
    pub last_event_at: Option<String>,
    pub last_error: Option<String>,
}
impl DeviceWorkerStatus {
    pub fn public_json(&self, journal_count: usize) -> Value {
        json!({
            "running": self.running,
            "state": if self.state.is_empty() { "stopped" } else { self.state.as_str() },
            "protocolVersion": 3,
            "safetyMode": if self.safety_mode.is_empty() { "read_only" } else { self.safety_mode.as_str() },
            "startedAt": self.started_at,
            "sessionIdMasked": if self.session_id.is_empty() { Value::Null } else { json!(mask_secret(&self.session_id)) },
            "projectId": if self.project_id.is_empty() { Value::Null } else { json!(self.project_id) },
            "bindingIdMasked": if self.binding_id.is_empty() { Value::Null } else { json!(mask_secret(&self.binding_id)) },
            "operationsHandled": self.operations_handled,
            "activeBackgroundPids": background_pids(),
            "journalCount": journal_count,
            "lastEventAt": self.last_event_at,
            "lastError": self.last_error,
            "cwd": if self.cwd.is_empty() { Value::Null } else { json!(self.cwd) },
        })
    }
}
struct DeviceRuntime {
    generation: u64,
    status: DeviceWorkerStatus,
    journal_count: usize,
}
static DEVICE: std::sync::Mutex<Option<DeviceRuntime>> = std::sync::Mutex::new(None);
fn device_status_update(f: impl FnOnce(&mut DeviceRuntime)) {
    if let Ok(mut guard) = DEVICE.lock() {
        if let Some(runtime) = guard.as_mut() {
            f(runtime);
        }
    }
}
pub fn device_worker_running() -> bool {
    DEVICE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|runtime| runtime.status.running)
        .unwrap_or(false)
}
pub fn device_worker_status() -> Value {
    let guard = DEVICE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(runtime) => runtime.status.public_json(runtime.journal_count),
        None => DeviceWorkerStatus::default().public_json(0),
    }
}
pub fn stop_device_worker() -> bool {
    let was_running = {
        let mut guard = DEVICE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_mut() {
            Some(runtime) => {
                let was = runtime.status.running;
                runtime.generation += 1;
                runtime.status.running = false;
                runtime.status.state = "stopped".into();
                was
            }
            None => false,
        }
    };
    kill_background_pids();
    was_running
}
fn device_headers(token: &str, session_id: &str, project_id: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        ("authorization".into(), format!("Bearer {token}")),
        ("content-type".into(), "application/json".into()),
        ("x-freebuff-client".into(), "desktop".into()),
    ];
    if !session_id.is_empty() {
        headers.push(("x-freebuff-device-session".into(), session_id.into()));
    }
    if !project_id.is_empty() {
        headers.push(("x-freebuff-device-project".into(), project_id.into()));
    }
    headers
}
/// Start (or restart) the device-worker loop. Fails closed: any
/// validation/capability error leaves the worker stopped with lastError.
pub fn start_device_worker(
    client: RouteClient,
    settings: &Value,
    state_dir: &Path,
) -> FbResult<Value> {
    let f = freebuff_state(settings);
    let cfg = f.get("deviceWorker").cloned().unwrap_or(Value::Null);
    if !truthy(cfg.get("enabled")) {
        return Err(FbError::new(400, "Device worker is disabled in settings"));
    }
    validate_device_worker_config(settings, &cfg, true)?;
    let token = resolve_device_bearer(settings, &cfg)?;
    let api_base = {
        let raw = s(&cfg, "apiBase");
        if raw.trim().is_empty() {
            codebuff_base_of(settings)
        } else {
            trim_slash(raw.trim())
        }
    };
    let generation = {
        let mut guard = DEVICE.lock().unwrap_or_else(|e| e.into_inner());
        let runtime = guard.get_or_insert_with(|| DeviceRuntime {
            generation: 0,
            status: DeviceWorkerStatus::default(),
            journal_count: 0,
        });
        runtime.generation += 1;
        runtime.status = DeviceWorkerStatus {
            running: true,
            state: "connecting".into(),
            started_at: Some(iso_now(now_ms())),
            session_id: String::new(),
            project_id: s(&cfg, "projectId"),
            binding_id: s(&cfg, "bindingId"),
            safety_mode: {
                let mode = s(&cfg, "safetyMode");
                if mode.is_empty() {
                    "read_only".into()
                } else {
                    mode
                }
            },
            cwd: s(&cfg, "cwd"),
            operations_handled: 0,
            last_event_at: None,
            last_error: None,
        };
        runtime.generation
    };
    let dispatcher = Arc::new(DeviceDispatcher::new(&cfg, state_dir));
    let state_dir_owned = state_dir.to_path_buf();
    tokio::spawn(async move {
        device_worker_loop(
            client,
            cfg,
            token,
            api_base,
            dispatcher,
            generation,
            state_dir_owned,
        )
        .await;
    });
    Ok(device_worker_status())
}
async fn device_worker_loop(
    client: RouteClient,
    cfg: Value,
    token: String,
    api_base: String,
    dispatcher: Arc<DeviceDispatcher>,
    generation: u64,
    _state_dir: PathBuf,
) {
    let alive = |generation: u64| {
        DEVICE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|runtime| runtime.generation == generation && runtime.status.running)
            .unwrap_or(false)
    };
    let delays = [250u64, 1000, 3000, 10_000, 30_000];
    let mut attempt = 0usize;
    let mut session_id = String::new();
    let mut last_prune = std::time::Instant::now();
    while alive(generation) {
        match device_connect_once(
            &client,
            &cfg,
            &token,
            &api_base,
            &dispatcher,
            generation,
            &mut session_id,
        )
        .await
        {
            Ok(()) => {
                attempt = 0;
            }
            Err(message) => {
                device_status_update(|runtime| {
                    runtime.status.state = "reconnecting".into();
                    runtime.status.last_error = Some(redact_plain(&message));
                });
                if message.contains("capabilities disabled") {
                    device_status_update(|runtime| {
                        runtime.status.running = false;
                        runtime.status.state = "stopped".into();
                    });
                    return;
                }
            }
        }
        if last_prune.elapsed() > Duration::from_secs(3600) {
            dispatcher.prune();
            last_prune = std::time::Instant::now();
            let count = dispatcher.journal_count();
            device_status_update(|runtime| runtime.journal_count = count);
        }
        if !alive(generation) {
            break;
        }
        let delay = delays[attempt.min(delays.len() - 1)];
        attempt += 1;
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}
async fn device_connect_once(
    client: &RouteClient,
    cfg: &Value,
    token: &str,
    api_base: &str,
    dispatcher: &Arc<DeviceDispatcher>,
    generation: u64,
    session_id: &mut String,
) -> Result<(), String> {
    let project_id = s(cfg, "projectId");
    // Capabilities gate.
    let (status, caps, _) = http_json(
        client,
        "GET",
        &format!(
            "{api_base}/api/v1/cloud/device-execution/capabilities?protocolVersion=3&connect=1"
        ),
        &device_headers(token, "", &project_id),
        None,
        20_000,
    )
    .await
    .map_err(|e| e.message)?;
    if (200..300).contains(&status) && caps.get("enabled") == Some(&json!(false)) {
        return Err("device-execution capabilities disabled by upstream".into());
    }
    let platform = if cfg!(windows) {
        "win32"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "linux"
    };
    let registration = json!({
        "protocolVersion": 3,
        "deviceId": s(cfg, "deviceId"),
        "bindingId": s(cfg, "bindingId"),
        "context": {
            "platform": platform,
            "displayName": "PolyGate",
            "nativeTools": device_tool_manifest(&dispatcher.safety_mode),
            "cwd": s(cfg, "cwd"),
            "rg": "",
        },
    });
    let mut connect_body = json!({
        "registration": registration,
        "project": {
            "id": project_id,
            "name": ({
                let name = s(cfg, "projectName");
                if name.is_empty() { project_id.clone() } else { name }
            }),
        },
    });
    if !session_id.is_empty() {
        connect_body["sessionId"] = json!(session_id);
    }
    let resp = http_send(
        client,
        "POST",
        &format!("{api_base}/api/v1/cloud/device-execution/connect"),
        &device_headers(token, session_id, &project_id),
        Some(connect_body.to_string().into_bytes()),
        0,
    )
    .await
    .map_err(|e| e.message)?;
    if resp.status().as_u16() == 410 {
        *session_id = String::new();
        return Err("device session expired (410); will re-register".into());
    }
    if !resp.status().is_success() {
        // Legacy register+events fallback.
        return device_legacy_events(
            client, cfg, token, api_base, dispatcher, generation, session_id,
        )
        .await;
    }
    if let Some(header) = resp.headers().get("x-freebuff-device-session") {
        if let Ok(value) = header.to_str() {
            *session_id = value.to_string();
        }
    }
    device_status_update(|runtime| {
        runtime.status.state = "connected".into();
        runtime.status.session_id = session_id.clone();
        runtime.status.last_error = None;
    });
    device_read_ndjson(
        client, cfg, token, api_base, dispatcher, generation, session_id, resp,
    )
    .await
}
async fn device_legacy_events(
    client: &RouteClient,
    cfg: &Value,
    token: &str,
    api_base: &str,
    dispatcher: &Arc<DeviceDispatcher>,
    generation: u64,
    session_id: &mut String,
) -> Result<(), String> {
    let project_id = s(cfg, "projectId");
    let (status, data, _) = http_json(
        client,
        "POST",
        &format!("{api_base}/api/v1/cloud/device-execution/register"),
        &device_headers(token, "", &project_id),
        Some(
            json!({
                "protocolVersion": 3,
                "deviceId": s(cfg, "deviceId"),
                "bindingId": s(cfg, "bindingId"),
                "project": { "id": project_id },
                "tools": device_tool_manifest(&dispatcher.safety_mode),
            })
            .to_string()
            .into_bytes(),
        ),
        20_000,
    )
    .await
    .map_err(|e| e.message)?;
    if !(200..300).contains(&status) {
        return Err(format!("device register failed ({status})"));
    }
    let new_session = first_string(&data, &["sessionId", "session_id", "id"]);
    if !new_session.is_empty() {
        *session_id = new_session;
    }
    let resp = http_send(
        client,
        "GET",
        &format!(
            "{api_base}/api/v1/cloud/device-execution/{}/events",
            percent_encode(session_id)
        ),
        &device_headers(token, session_id, &project_id),
        None,
        0,
    )
    .await
    .map_err(|e| e.message)?;
    if resp.status().as_u16() == 410 {
        *session_id = String::new();
        return Err("device session expired (410); will re-register".into());
    }
    if !resp.status().is_success() {
        return Err(format!("device events failed ({})", resp.status().as_u16()));
    }
    device_status_update(|runtime| {
        runtime.status.state = "connected".into();
        runtime.status.session_id = session_id.clone();
    });
    device_read_ndjson(
        client, cfg, token, api_base, dispatcher, generation, session_id, resp,
    )
    .await
}
#[allow(clippy::too_many_arguments)] // device worker NDJSON loop state
async fn device_read_ndjson(
    client: &RouteClient,
    cfg: &Value,
    token: &str,
    api_base: &str,
    dispatcher: &Arc<DeviceDispatcher>,
    generation: u64,
    session_id: &mut String,
    resp: reqwest::Response,
) -> Result<(), String> {
    let project_id = s(cfg, "projectId");
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();
    let mut last_seen = std::time::Instant::now();
    loop {
        let alive = DEVICE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|runtime| runtime.generation == generation && runtime.status.running)
            .unwrap_or(false);
        if !alive {
            return Ok(());
        }
        let tick = tokio::time::sleep(Duration::from_millis(5000));
        tokio::pin!(tick);
        tokio::select! {
            _ = &mut tick => {
                if last_seen.elapsed() > Duration::from_secs(30) {
                    return Err("device stream watchdog timeout (30s)".into());
                }
            }
            chunk = stream.next() => {
                let Some(chunk) = chunk else { return Ok(()) };
                let bytes = chunk.map_err(|e| e.to_string())?;
                last_seen = std::time::Instant::now();
                buffer.push_str(&String::from_utf8_lossy(&bytes));
                while let Some(rel) = buffer.find('\n') {
                    let line: String = buffer.drain(..=rel).collect();
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    let Ok(event) = serde_json::from_str::<Value>(line) else { continue };
                    device_status_update(|runtime| {
                        runtime.status.last_event_at = Some(iso_now(now_ms()));
                    });
                    match s(&event, "type").as_str() {
                        "ready" => {
                            let new_session = first_string(&event, &["sessionId", "session_id"]);
                            if !new_session.is_empty() {
                                *session_id = new_session;
                                device_status_update(|runtime| {
                                    runtime.status.session_id = session_id.clone();
                                });
                            }
                        }
                        "operation" => {
                            let op = event.get("operation").cloned().unwrap_or_else(|| event.clone());
                            let op_id = s(&op, "id");
                            // Authorize first (server-side gate), then run.
                            let _ = http_json(
                                client, "POST",
                                &format!(
                                    "{api_base}/api/v1/cloud/device-execution/{}/authorize",
                                    percent_encode(session_id)
                                ),
                                &device_headers(token, session_id, &project_id),
                                Some(json!({ "id": op_id }).to_string().into_bytes()),
                                20_000,
                            ).await;
                            let result = dispatcher.dispatch(session_id, &op).await;
                            device_status_update(|runtime| {
                                runtime.status.operations_handled += 1;
                                runtime.journal_count = dispatcher.journal_count();
                            });
                            let _ = http_json(
                                client, "POST",
                                &format!(
                                    "{api_base}/api/v1/cloud/device-execution/{}/results",
                                    percent_encode(session_id)
                                ),
                                &device_headers(token, session_id, &project_id),
                                Some(json!({ "id": op_id, "result": result }).to_string().into_bytes()),
                                20_000,
                            ).await;
                        }
                        "cancel" => {
                            kill_background_pids();
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn first_string(v: &Value, fields: &[&str]) -> String {
    for field in fields {
        let value = s(v, field);
        if !value.is_empty() {
            return value;
        }
    }
    String::new()
}
fn redact_plain(raw: &str) -> String {
    raw.chars().take(300).collect()
}
fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    rest.split(['/', '?', '#']).next().unwrap_or("").to_string()
}
fn base64url_encode(bytes: &[u8]) -> String {
    base64_url_encode(bytes)
}

// --- auth login helpers (freebuff-auth.ts) --------------------------------------

/// Login poll deadline from the cli/code `expiresAt` value. Live
/// shape is numeric epoch **ms** (+1h, with `expiresInMs: 3600000`),
/// but accept epoch seconds, float/string numerics and ISO strings
/// too: reading seconds as ms (or vice versa) expires the sign-in
/// on the first poll. A parsed deadline already in the past (clock
/// skew / shape change) must not instant-expire either — fall back
/// to the original 10-minute lifetime; the server stays
/// authoritative through the status poll. Capped at 2h.
pub fn login_deadline_ms(expires_at: &Value, now_ms: i64) -> i64 {
    let parsed = match expires_at {
        Value::Number(n) => n.as_f64(),
        Value::String(text) => text
            .trim()
            .parse::<f64>()
            .ok()
            .or_else(|| parse_iso_ms(text).map(|ms| ms as f64)),
        _ => None,
    };
    let Some(raw) = parsed.filter(|v| v.is_finite() && *v > 0.0) else {
        return now_ms + 10 * 60_000;
    };
    // Epoch seconds are ~1.8e9, epoch ms ~1.8e12.
    let ms = if raw < 100_000_000_000.0 {
        (raw * 1000.0) as i64
    } else {
        raw as i64
    };
    if ms <= now_ms + 60_000 {
        return now_ms + 10 * 60_000;
    }
    ms.min(now_ms + 2 * 60 * 60_000)
}
/// Loopback confirm redirect (original `cliLoginConfirmRedirect`
/// over `hostedWithPort`): pathname `/onboard`, hash cleared, the
/// hosted query (auth_code, cli_flow) preserved, plus
/// `loopback_port` and the `cli_bind` proof. Dropping
/// `loopback_port` here left browser approval unbound to the
/// fingerprint, so the status poll stayed 401 until expiry.
pub fn cli_login_confirm_redirect(
    hosted_login_url: &str,
    fingerprint_hash: &str,
    challenge: &str,
    port: u16,
) -> String {
    let proof = cli_bind_proof(fingerprint_hash, challenge);
    let (base, query) = match hosted_login_url.split_once('?') {
        Some((base, query)) => (base, query.split('#').next().unwrap_or("")),
        None => (hosted_login_url, ""),
    };
    let origin = base.split('/').take(3).collect::<Vec<_>>().join("/");
    let mut params: Vec<String> = query
        .split('&')
        .filter(|p| {
            !p.is_empty()
                && !p.starts_with("loopback_port=")
                && !p.starts_with("cli_bind=")
        })
        .map(str::to_string)
        .collect();
    params.push(format!("loopback_port={port}"));
    params.push(format!("cli_bind={proof}"));
    format!("{origin}/onboard?{}", params.join("&"))
}
pub fn cli_bind_proof(fingerprint_hash: &str, challenge: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<Sha256>::new_from_slice(fingerprint_hash.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(format!("freebuff-cli-login-bind:v1\n{challenge}").as_bytes());
    base64url_encode(&mac.finalize().into_bytes())
}
pub fn valid_loopback_host(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}
pub fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
pub struct LoopbackLogin {
    pub port: u16,
    pub token: String,
    hosted_url: Arc<std::sync::Mutex<String>>,
    fingerprint_hash: Arc<std::sync::Mutex<String>>,
    task: tokio::task::JoinHandle<()>,
}
impl LoopbackLogin {
    pub fn set_hosted_url(&self, url: String) {
        *self.hosted_url.lock().unwrap_or_else(|e| e.into_inner()) = url;
    }
    pub fn set_fingerprint_hash(&self, hash: String) {
        *self
            .fingerprint_hash
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = hash;
    }
    pub fn launch_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/auth/login/launch/{}",
            self.port, self.token
        )
    }
    pub fn stop(self) {
        self.task.abort();
    }
}
/// Loopback launch/confirm server. Only started by the caller on
/// Windows/macOS with local management (original gate).
pub async fn start_loopback_login() -> FbResult<LoopbackLogin> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| FbError::new(502, format!("loopback login server failed: {e}")))?;
    let port = listener.local_addr().map(|addr| addr.port()).unwrap_or(0);
    let token = base64url_encode(&{
        let mut raw = [0u8; 32];
        let _ = getrandom::fill(&mut raw);
        raw
    });
    let hosted_url = Arc::new(std::sync::Mutex::new(String::new()));
    let fingerprint_hash = Arc::new(std::sync::Mutex::new(String::new()));
    let task = {
        let hosted_url = hosted_url.clone();
        let fingerprint_hash = fingerprint_hash.clone();
        let token = token.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let hosted_url = hosted_url.clone();
                let fingerprint_hash = fingerprint_hash.clone();
                let token = token.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 8192];
                    let read = socket.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..read]).to_string();
                    let mut lines = request.lines();
                    let request_line = lines.next().unwrap_or("");
                    let path = request_line.split_whitespace().nth(1).unwrap_or("");
                    let host = lines
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("host:")
                                .map(|rest| rest.trim().to_string())
                        })
                        .unwrap_or_default();
                    let respond = |status: u16, location: Option<String>| {
                        let reason = match status {
                            302 => "Found",
                            403 => "Forbidden",
                            410 => "Gone",
                            _ => "OK",
                        };
                        let mut head = format!(
                            "HTTP/1.1 {status} {reason}\r\ncontent-length: 0\r\nconnection: close\r\n"
                        );
                        if let Some(location) = location {
                            head.push_str(&format!("location: {location}\r\n"));
                        }
                        head.push_str("\r\n");
                        head
                    };
                    let response = if !valid_loopback_host(&host, port) {
                        respond(403, None)
                    } else if let Some(launch_token) = path.strip_prefix("/auth/login/launch/") {
                        if launch_token != token {
                            respond(410, None)
                        } else {
                            let hosted =
                                hosted_url.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            let separator = if hosted.contains('?') { '&' } else { '?' };
                            respond(
                                302,
                                Some(format!("{hosted}{separator}loopback_port={port}")),
                            )
                        }
                    } else if path.starts_with("/auth/login/confirm") {
                        let challenge = path
                            .split_once("challenge=")
                            .map(|(_, rest)| rest.split('&').next().unwrap_or("").to_string())
                            .unwrap_or_default();
                        if !valid_challenge(&challenge) {
                            respond(410, None)
                        } else {
                            let hash = fingerprint_hash
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            let hosted =
                                hosted_url.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            respond(
                                302,
                                Some(cli_login_confirm_redirect(
                                    &hosted, &hash, &challenge, port,
                                )),
                            )
                        }
                    } else {
                        respond(410, None)
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        })
    };
    Ok(LoopbackLogin {
        port,
        token,
        hosted_url,
        fingerprint_hash,
        task,
    })
}
pub async fn cli_login_code(client: &RouteClient, settings: &Value) -> FbResult<Value> {
    let fingerprint_id = new_uuid();
    let base = auth_base_of(settings);
    let (status, data, _) = http_json(
        client,
        "POST",
        &format!("{base}/api/auth/cli/code"),
        &[("content-type".into(), "application/json".into())],
        Some(
            json!({ "fingerprintId": fingerprint_id })
                .to_string()
                .into_bytes(),
        ),
        20_000,
    )
    .await?;
    if !(200..300).contains(&status) {
        return Err(FbError::new(
            status,
            format!("Freebuff login code request failed ({status})"),
        ));
    }
    let login_url = s(&data, "loginUrl");
    let fingerprint_hash = s(&data, "fingerprintHash");
    if login_url.is_empty() || fingerprint_hash.is_empty() {
        return Err(FbError::new(
            502,
            "Freebuff login code response was incomplete",
        ));
    }
    let separator = if login_url.contains('?') { '&' } else { '?' };
    Ok(json!({
        "fingerprintId": fingerprint_id,
        "loginUrl": login_url,
        "hostedLoginUrl": format!("{login_url}{separator}cli_flow={}", new_uuid()),
        "fingerprintHash": fingerprint_hash,
        "expiresAt": data.get("expiresAt").cloned().unwrap_or(Value::Null),
    }))
}
/// One poll of cli/status; Ok(Some(user)) when a token arrived.
pub async fn cli_login_poll_once(
    client: &RouteClient,
    settings: &Value,
    fingerprint_id: &str,
    fingerprint_hash: &str,
    expires_at: &Value,
) -> FbResult<Option<Value>> {
    let base = auth_base_of(settings);
    let url = format!(
        "{base}/api/auth/cli/status?fingerprintId={}&fingerprintHash={}&expiresAt={}",
        percent_encode(fingerprint_id),
        percent_encode(fingerprint_hash),
        percent_encode(&js_string(expires_at)),
    );
    let (status, data, _) = http_json(client, "GET", &url, &[], None, 20_000).await?;
    if !(200..300).contains(&status) {
        return Ok(None);
    }
    let user = data.get("user").cloned().unwrap_or(Value::Null);
    let token = first_string(&user, &["authToken", "token", "access_token"]);
    if token.chars().count() >= 8 {
        let mut user = user;
        user["authToken"] = json!(token);
        return Ok(Some(user));
    }
    Ok(None)
}
pub async fn cli_logout(client: &RouteClient, settings: &Value, account: &Value) -> FbResult<()> {
    if s(account, "kind") != "bearer" {
        return Err(FbError::new(
            400,
            "Logout applies only to Bearer PAT accounts",
        ));
    }
    let base = auth_base_of(settings);
    let mut body = json!({});
    for key in ["userId", "fingerprintId", "fingerprintHash"] {
        let value = s(account, key);
        if !value.is_empty() {
            body[key] = json!(value);
        }
    }
    let (status, _, _) = http_json(
        client,
        "POST",
        &format!("{base}/api/auth/cli/logout"),
        &[
            (
                "authorization".into(),
                format!("Bearer {}", s(account, "token")),
            ),
            ("content-type".into(), "application/json".into()),
        ],
        Some(body.to_string().into_bytes()),
        20_000,
    )
    .await?;
    if (200..300).contains(&status) || status == 401 || status == 404 {
        Ok(())
    } else {
        Err(FbError::new(
            status,
            format!("Freebuff logout failed ({status})"),
        ))
    }
}

// --- provider entry (freebuff.ts) ------------------------------------------------

pub fn effective_transport_kind(settings: &Value) -> Option<&'static str> {
    let f = freebuff_state(settings);
    match s(&f, "transportMode").as_str() {
        "workspace" => Some("workspace"),
        "web_cookie" => Some("web_cookie"),
        "bearer" => Some("bearer"),
        _ => {
            if truthy(f.pointer("/workspace/enabled")) {
                Some("workspace")
            } else if accounts(settings)
                .iter()
                .any(|a| truthy(a.get("enabled")) && s(a, "kind") == "cookie")
            {
                Some("web_cookie")
            } else if accounts(settings)
                .iter()
                .any(|a| truthy(a.get("enabled")) && s(a, "kind") == "bearer")
            {
                Some("bearer")
            } else {
                None
            }
        }
    }
}
/// lib.rs stub contract: gateway output allowance.
pub fn transport_kind(settings: &Value) -> String {
    effective_transport_kind(settings)
        .unwrap_or("bearer")
        .to_string()
}
pub fn freebucks_prices(settings: &Value) -> Option<Value> {
    let list = accounts(settings);
    list.iter()
        .filter(|a| truthy(a.get("enabled")))
        .find_map(|a| a.pointer("/freebucks/prices").cloned())
        .or_else(|| {
            list.iter()
                .find_map(|a| a.pointer("/freebucks/prices").cloned())
        })
}
fn state_dir_from_env() -> PathBuf {
    crate::vault::state_dir_from_env(|key| std::env::var(key).ok())
}
fn plan_client(
    route: &Value,
    settings: &Value,
    transport: Option<&str>,
) -> Result<RouteClient, UpstreamError> {
    let target = match transport {
        Some("workspace") | Some("web_cookie") => web_host_of(settings),
        _ => codebuff_base_of(settings),
    };
    RouteClient::planned(route, FREEBUFF_ID, &target)
}
/// lib.rs stub contract / providers.rs dispatch. Sync shape like the
/// original (dynamic rows from the manager cache), with a best-effort
/// refresh first when a bearer account + catalog are enabled.
pub async fn catalog(
    settings: &SharedSettings,
    _provider: &Value,
    route: &Value,
) -> Result<Vec<Value>, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    let transport = effective_transport_kind(&snapshot);
    if transport.is_none() {
        return Ok(Vec::new());
    }
    if transport == Some("workspace") {
        let model = s(
            freebuff_state(&snapshot)
                .get("workspace")
                .unwrap_or(&Value::Null),
            "model",
        );
        return Ok(catalog_entries(Some(&model), &[], now_ms()));
    }
    if transport == Some("bearer")
        && freebuff_state(&snapshot)
            .get("catalogEnabled")
            .and_then(Value::as_bool)
            != Some(false)
    {
        if let Some(account) = accounts(&snapshot)
            .into_iter()
            .find(|a| truthy(a.get("enabled")) && s(a, "kind") == "bearer")
        {
            if let Ok(client) = plan_client(route, &snapshot, transport) {
                let _ =
                    catalog_ensure_fresh(&client, &snapshot, &state_dir_from_env(), &account).await;
            }
        }
    }
    let snapshot = settings.lock().unwrap().clone();
    Ok(catalog_entries(
        None,
        &live_catalog_rows(&snapshot, now_ms()),
        now_ms(),
    ))
}
fn error_response(
    status: u16,
    ty: &str,
    message: &str,
    account_id: Option<String>,
) -> ChatResponse {
    let body = json!({ "error": { "type": ty, "message": message } }).to_string();
    ChatResponse {
        status,
        content_type: "application/json".into(),
        retry_after: None,
        account_id,
        relay: Default::default(),
        body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
    }
}
fn buffered_response(
    status: u16,
    content_type: &str,
    retry_after: Option<String>,
    body: Bytes,
    account_id: Option<String>,
) -> ChatResponse {
    ChatResponse {
        status,
        content_type: content_type.to_string(),
        retry_after,
        account_id,
        relay: Default::default(),
        body: Box::pin(futures::stream::once(async move { Ok(body) })),
    }
}
fn retryable_status(status: u16) -> bool {
    matches!(status, 401 | 403 | 429) || status >= 500
}
fn mark_attempt_failure(settings: &SharedSettings, account_id: &str, status: u16, message: &str) {
    if matches!(status, 401 | 403 | 429) {
        mark_cooldown(settings, account_id, 120, message, now_ms());
    } else {
        mark_failure(settings, account_id, message, now_ms());
    }
}
fn fallback_chain_of(settings: &Value) -> Vec<String> {
    freebuff_state(settings)
        .get("fallbackChain")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
/// lib.rs stub contract / providers.rs dispatch. Mutations land in the
/// shared in-memory settings and persist on the next settings save
/// (the providers_zai/workbuddy split); admin actions persist at once.
pub async fn chat(
    settings: &SharedSettings,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    let transport = effective_transport_kind(&snapshot);
    let client = plan_client(&req.route, &snapshot, transport)?;
    let persist: PersistFn = Arc::new(|| {});
    chat_with(&client, settings, &state_dir_from_env(), &persist, req).await
}
pub async fn chat_with(
    client: &RouteClient,
    settings: &SharedSettings,
    state_dir: &Path,
    persist: &PersistFn,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    {
        let mut guard = settings.lock().unwrap();
        if ensure_state(&mut guard) {
            drop(guard);
            persist();
        }
    }
    let snapshot = settings.lock().unwrap().clone();
    let Some(transport) = effective_transport_kind(&snapshot) else {
        return Ok(error_response(
            503,
            "provider_unavailable",
            "No Freebuff account or enabled Workspace Agent configuration is ready",
            None,
        ));
    };
    let body = if req.raw_body.is_object() && transport == "workspace" {
        req.raw_body.clone()
    } else {
        req.chat.clone()
    };
    let requested_model = {
        let upstream = s(&req.model, "upstreamId");
        if !upstream.is_empty() {
            upstream
        } else {
            let from_body = s(&body, "model");
            if !from_body.is_empty() {
                from_body
            } else {
                s(&req.model, "id")
            }
        }
    };
    match transport {
        "workspace" => {
            let protocol = if req.protocol.is_empty() {
                "chat"
            } else {
                req.protocol.as_str()
            };
            if protocol != "chat" {
                return Ok(error_response(
                    501,
                    "unsupported_protocol",
                    "Freebuff workspace bridge supports only the chat protocol",
                    None,
                ));
            }
            let f = freebuff_state(&snapshot);
            let cfg = f.get("workspace").cloned().unwrap_or(Value::Null);
            let given_workspace = if req.workspace_id.is_empty() {
                None
            } else {
                Some(req.workspace_id.as_str())
            };
            if let Some(given) = given_workspace {
                if given != s(&cfg, "workspaceId") {
                    return Ok(error_response(
                        400,
                        "invalid_request_error",
                        "workspace_id must match the configured persistent agent",
                        None,
                    ));
                }
            }
            let prompt =
                match extract_workspace_openai_prompt(&body, &cfg, given_workspace.is_some()) {
                    Ok(prompt) => prompt,
                    Err(err) => return Ok(error_response(err.status, &err.ty, &err.message, None)),
                };
            if req.client_stream || truthy(body.get("stream")) {
                return match workspace_turn_sse(client.clone(), &snapshot, state_dir, &prompt).await
                {
                    Ok(body_stream) => Ok(ChatResponse {
                        status: 200,
                        content_type: "text/event-stream".into(),
                        retry_after: None,
                        account_id: None,
                        relay: Default::default(),
                        body: body_stream,
                    }),
                    Err(err) => Ok(error_response(err.status, &err.ty, &err.message, None)),
                };
            }
            let workspace = match WorkspaceClient::configured(&snapshot, state_dir) {
                Ok(workspace) => Arc::new(workspace),
                Err(err) => return Ok(error_response(err.status, &err.ty, &err.message, None)),
            };
            let model = s(&workspace.cfg, "model");
            let (run_id, mut receiver) = match workspace.start_turn(client.clone(), &prompt).await {
                Ok(pair) => pair,
                Err(err) => return Ok(error_response(err.status, &err.ty, &err.message, None)),
            };
            let mut text = String::new();
            let mut reasoning = String::new();
            let mut usage = json!({});
            while let Some(event) = receiver.recv().await {
                match s(&event, "type").as_str() {
                    "text" => text.push_str(&s(&event, "text")),
                    "reasoning" => reasoning.push_str(&s(&event, "text")),
                    "usage" => usage = event.get("usage").cloned().unwrap_or(json!({})),
                    "completed" => usage = event.get("usage").cloned().unwrap_or(usage),
                    "error" => {
                        return Ok(error_response(
                            502,
                            "workspace_error",
                            &s(&event, "message"),
                            None,
                        ));
                    }
                    _ => {}
                }
            }
            let completion = json!({
                "id": format!("chatcmpl-{run_id}"),
                "object": "chat.completion",
                "created": now_ms() / 1000,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": text, "reasoning_content": reasoning },
                    "finish_reason": "stop",
                }],
                "usage": workspace_usage_to_openai(&usage),
            });
            return Ok(buffered_response(
                200,
                "application/json",
                None,
                Bytes::from(completion.to_string()),
                None,
            ));
        }
        "web_cookie" => {
            let resolved = resolve_model(&requested_model, &fallback_chain_of(&snapshot), now_ms());
            let (prompt, _images) = messages_to_prompt(&body);
            let effort = {
                let given = s(&body, "reasoning_effort");
                if !given.is_empty()
                    && allowed_efforts(&resolved)
                        .map(|list| list.iter().any(|e| *e == given))
                        .unwrap_or(false)
                {
                    Some(given)
                } else {
                    None
                }
            };
            let mut tried: HashSet<String> = HashSet::new();
            let mut last_error: Option<FbError> = None;
            let mut last_account: Option<String> = None;
            loop {
                let Some(account) = pick_account(settings, "cookie", &tried, now_ms()) else {
                    break;
                };
                let account_id = s(&account, "id");
                tried.insert(account_id.clone());
                last_account = Some(account_id.clone());
                let current = settings.lock().unwrap().clone();
                match web_chat_stream(
                    client,
                    &current,
                    &s(&account, "token"),
                    &resolved,
                    &prompt,
                    effort.as_deref(),
                )
                .await
                {
                    Ok(stream) => {
                        mark_ok(settings, &account_id, now_ms());
                        persist();
                        return Ok(ChatResponse {
                            status: 200,
                            content_type: "text/event-stream".into(),
                            retry_after: None,
                            account_id: Some(account_id),
                            relay: Default::default(),
                            body: stream,
                        });
                    }
                    Err(err) => {
                        mark_attempt_failure(settings, &account_id, err.status, &err.message);
                        persist();
                        let retry = retryable_status(err.status);
                        last_error = Some(err);
                        if !retry {
                            break;
                        }
                    }
                }
            }
            return Ok(match last_error {
                Some(err) => error_response(err.status, &err.ty, &err.message, last_account),
                None => error_response(
                    503,
                    "provider_unavailable",
                    "No Freebuff account or enabled Workspace Agent configuration is ready",
                    None,
                ),
            });
        }
        _ => {}
    }
    // Bearer transport.
    if freebuff_state(&snapshot)
        .get("catalogEnabled")
        .and_then(Value::as_bool)
        != Some(false)
    {
        if let Some(account) = accounts(&snapshot)
            .into_iter()
            .find(|a| truthy(a.get("enabled")) && s(a, "kind") == "bearer")
        {
            let _ = catalog_ensure_fresh(client, &snapshot, state_dir, &account).await;
        }
    }
    let snapshot = settings.lock().unwrap().clone();
    let resolved = resolve_model(&requested_model, &fallback_chain_of(&snapshot), now_ms());
    let output_cap = req
        .model
        .get("output")
        .and_then(Value::as_i64)
        .filter(|cap| *cap > 0)
        .unwrap_or(16_384);
    let mut tried: HashSet<String> = HashSet::new();
    let mut last_response: Option<ChatResponse> = None;
    loop {
        let Some(account) = pick_account(settings, "bearer", &tried, now_ms()) else {
            break;
        };
        let account_id = s(&account, "id");
        let token = s(&account, "token");
        tried.insert(account_id.clone());
        let current = settings.lock().unwrap().clone();
        let had_session = sessions_has_active(&current, &account_id, Some(&resolved), now_ms());
        let mut target = resolve_catalog_target(&current, &account, &resolved, now_ms());
        let build_prepared = |target: &ResolvedTarget| {
            let mut wire_body = body.clone();
            if let Some(obj) = wire_body.as_object_mut() {
                obj.insert("model".into(), json!(target.wire_model));
                for key in ["max_tokens", "max_completion_tokens"] {
                    if let Some(value) = obj.get(key).and_then(Value::as_i64) {
                        if value > output_cap {
                            obj.insert(key.into(), json!(output_cap));
                        }
                    }
                }
                let effort = s(&body, "reasoning_effort");
                if !effort.is_empty()
                    && !allowed_efforts(&resolved)
                        .map(|list| list.iter().any(|e| *e == effort))
                        .unwrap_or(false)
                {
                    obj.remove("reasoning_effort");
                }
            }
            let label = model_meta_for(&resolved, now_ms())
                .map(|meta| s(&meta, "displayName"))
                .filter(|name| !name.is_empty());
            prepare_wire_payload(&wire_body, label.as_deref(), now_ms())
        };
        let (mut prepared, mut plan) = build_prepared(&target);
        let instance_id = match ensure_session(
            client, settings, state_dir, &account, &resolved, None, None,
        )
        .await
        {
            Ok(instance_id) => instance_id,
            Err(err) => {
                mark_attempt_failure(settings, &account_id, err.status, &err.message);
                persist();
                let retry = retryable_status(err.status);
                last_response = Some(error_response(
                    err.status,
                    &err.ty,
                    &err.message,
                    Some(account_id.clone()),
                ));
                if !retry {
                    break;
                }
                continue;
            }
        };
        let agent_id = if target.catalog_mode {
            CATALOG_ROOT_AGENT_ID
        } else {
            ROOT_AGENT_ID
        };
        let run_id = match bearer_start_run(client, &current, &token, agent_id).await {
            Ok(run_id) => run_id,
            Err(err) => {
                mark_attempt_failure(settings, &account_id, err.status, &err.message);
                persist();
                let retry = retryable_status(err.status);
                last_response = Some(error_response(
                    err.status,
                    &err.ty,
                    &err.message,
                    Some(account_id.clone()),
                ));
                if !retry {
                    break;
                }
                continue;
            }
        };
        let effort = s(&prepared, "reasoning_effort");
        let user_id = s(&account, "userId");
        let mut outcome = match bearer_chat_completions(
            client,
            &current,
            state_dir,
            &token,
            &prepared,
            &run_id,
            Some(&instance_id),
            if user_id.is_empty() {
                None
            } else {
                Some(&user_id)
            },
            target.fetch_id.as_deref(),
            if effort.is_empty() {
                None
            } else {
                Some(&effort)
            },
            target.catalog_mode,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                let (c, snap, tok, run) = (
                    client.clone(),
                    current.clone(),
                    token.clone(),
                    run_id.clone(),
                );
                tokio::spawn(async move { bearer_finish_run(&c, &snap, &tok, &run, 0).await });
                mark_attempt_failure(settings, &account_id, err.status, &err.message);
                persist();
                let retry = retryable_status(err.status);
                last_response = Some(error_response(
                    err.status,
                    &err.ty,
                    &err.message,
                    Some(account_id.clone()),
                ));
                if !retry {
                    break;
                }
                continue;
            }
        };
        // Stale catalog: one refresh + retry with the new handle.
        let stale = outcome.status == 409
            && outcome
                .buffered
                .as_deref()
                .and_then(|text| serde_json::from_str::<Value>(text).ok())
                .map(|value| is_catalog_stale_error(&value))
                .unwrap_or(false);
        if stale && catalog_refresh_after_stale(client, &current, state_dir, &account).await {
            target = resolve_catalog_target(&current, &account, &resolved, now_ms());
            let rebuilt = build_prepared(&target);
            prepared = rebuilt.0;
            plan = rebuilt.1;
            if let Ok(retry) = bearer_chat_completions(
                client,
                &current,
                state_dir,
                &token,
                &prepared,
                &run_id,
                Some(&instance_id),
                if user_id.is_empty() {
                    None
                } else {
                    Some(&user_id)
                },
                target.fetch_id.as_deref(),
                if effort.is_empty() {
                    None
                } else {
                    Some(&effort)
                },
                target.catalog_mode,
            )
            .await
            {
                outcome = retry;
            }
        }
        if outcome.status != 200 {
            let text = outcome.buffered.clone().unwrap_or_default();
            let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            let code = [
                parsed.pointer("/error/code").and_then(Value::as_str),
                parsed.get("code").and_then(Value::as_str),
                parsed.get("errorCode").and_then(Value::as_str),
            ]
            .into_iter()
            .flatten()
            .next();
            if is_device_key_unknown_error(code) {
                forget_device_registration(
                    state_dir,
                    &token,
                    Some(&account_id),
                    &url_host(&codebuff_base_of(&current)),
                );
            }
            if classify_session_gate(Some(outcome.status), code).is_some() {
                sessions_clear_active(&account_id);
            }
            if outcome.status == 403 && text.contains("free_mode_cli_required") && !had_session {
                let (c, shared, dir, acct) = (
                    client.clone(),
                    settings.clone(),
                    state_dir.to_path_buf(),
                    account.clone(),
                );
                tokio::spawn(async move {
                    session_release(&c, &shared, &dir, &acct).await;
                });
            }
            let (c, snap, tok, run) = (
                client.clone(),
                current.clone(),
                token.clone(),
                run_id.clone(),
            );
            tokio::spawn(async move { bearer_finish_run(&c, &snap, &tok, &run, 0).await });
            let message = redact(&current, &text, 4096);
            mark_attempt_failure(settings, &account_id, outcome.status, &message);
            persist();
            let retry = retryable_status(outcome.status);
            last_response = Some(buffered_response(
                outcome.status,
                &outcome.content_type,
                outcome.retry_after.clone(),
                Bytes::from(message),
                Some(account_id.clone()),
            ));
            if !retry {
                break;
            }
            continue;
        }
        mark_ok(settings, &account_id, now_ms());
        persist();
        // Pipe through the SSE tool translator; finish the run at the
        // end (or when the downstream disconnects).
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, String>>(32);
        let (finish_client, finish_settings, finish_token, finish_run) = (
            client.clone(),
            current.clone(),
            token.clone(),
            run_id.clone(),
        );
        let upstream_body = outcome.body;
        tokio::spawn(async move {
            let mut translator = SseToolTranslator::new(plan);
            let mut upstream = upstream_body;
            let mut steps: i64 = 0;
            while let Some(chunk) = upstream.next().await {
                match chunk {
                    Ok(bytes) => {
                        steps += 1;
                        let out = translator.push(&bytes);
                        if !out.is_empty() && sender.send(Ok(Bytes::from(out))).await.is_err() {
                            bearer_finish_run(
                                &finish_client,
                                &finish_settings,
                                &finish_token,
                                &finish_run,
                                steps,
                            )
                            .await;
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = sender.send(Err(err)).await;
                        break;
                    }
                }
            }
            let tail = translator.finish();
            if !tail.is_empty() {
                let _ = sender.send(Ok(Bytes::from(tail))).await;
            }
            bearer_finish_run(
                &finish_client,
                &finish_settings,
                &finish_token,
                &finish_run,
                steps,
            )
            .await;
        });
        let stream = futures::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        return Ok(ChatResponse {
            status: 200,
            content_type: "text/event-stream".into(),
            retry_after: None,
            account_id: Some(account_id),
            relay: Default::default(),
            body: Box::pin(stream),
        });
    }
    Ok(last_response.unwrap_or_else(|| {
        error_response(
            503,
            "provider_unavailable",
            "No Freebuff account or enabled Workspace Agent configuration is ready",
            None,
        )
    }))
}
pub fn messages_to_prompt(body: &Value) -> (String, Vec<Value>) {
    let mut parts: Vec<String> = Vec::new();
    let mut images: Vec<Value> = Vec::new();
    if let Some(messages) = body.get("messages").and_then(Value::as_array) {
        for message in messages {
            let role = s(message, "role");
            let mut text = String::new();
            match message.get("content") {
                Some(Value::String(content)) => text = content.clone(),
                Some(Value::Array(list)) => {
                    for part in list {
                        match s(part, "type").as_str() {
                            "text" => text.push_str(&s(part, "text")),
                            "image_url" => {
                                if let Some(url) = part.pointer("/image_url/url") {
                                    images.push(json!({ "url": url }));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            if text.trim().is_empty() {
                continue;
            }
            match role.as_str() {
                "system" | "developer" => parts.push(format!("[system]\n{text}")),
                "assistant" => parts.push(format!("[assistant]\n{text}")),
                _ => parts.push(text),
            }
        }
    }
    (parts.join("\n\n"), images)
}
/// Hosted tool routes (/v1/freebuff/tools/*, title, quick-status):
/// pick a bearer account, dispatch, mark health. Gateway owns auth.
pub async fn handle_tool_http(
    client: &RouteClient,
    settings: &SharedSettings,
    persist: &PersistFn,
    tool: &str,
    input: &Value,
) -> FbResult<Value> {
    let snapshot = settings.lock().unwrap().clone();
    let account = peek_account(&snapshot, "bearer", &HashSet::new(), now_ms())
        .or_else(|| {
            accounts(&snapshot)
                .into_iter()
                .find(|a| truthy(a.get("enabled")) && s(a, "kind") == "bearer")
        })
        .ok_or_else(|| {
            FbError::typed(
                503,
                "provider_unavailable",
                "Add or enable a Freebuff Bearer PAT account first",
            )
        })?;
    let account_id = s(&account, "id");
    match dispatch_tool(client, &snapshot, &s(&account, "token"), tool, input).await {
        Ok(value) => {
            mark_ok(settings, &account_id, now_ms());
            persist();
            Ok(value)
        }
        Err(err) => {
            mark_attempt_failure(settings, &account_id, err.status, &err.message);
            persist();
            Err(err)
        }
    }
}
/// lib.rs stub contract: transport route tests.
pub async fn route_check(settings: &SharedSettings, route: &Value) -> Result<Value, UpstreamError> {
    let snapshot = settings.lock().unwrap().clone();
    let client = plan_client(route, &snapshot, effective_transport_kind(&snapshot))?;
    Ok(route_check_with(&client, &snapshot, &state_dir_from_env()).await)
}
pub async fn route_check_with(client: &RouteClient, settings: &Value, state_dir: &Path) -> Value {
    let Some(transport) = effective_transport_kind(settings) else {
        return json!({
            "ok": false, "status": "unknown",
            "message": "No Freebuff account or enabled Workspace Agent configuration is ready",
        });
    };
    let refused = |message: String| json!({ "ok": false, "status": "refused", "message": message });
    let busy = |message: String| json!({ "ok": false, "status": "busy", "message": message });
    let unknown = |message: String| json!({ "ok": false, "status": "unknown", "message": message });
    match transport {
        "workspace" => {
            let cfg = freebuff_state(settings)
                .get("workspace")
                .cloned()
                .unwrap_or(Value::Null);
            match resolve_workspace_cookie(settings, &cfg) {
                Ok(cookie) => match web_auth_session(client, settings, &cookie).await {
                    Ok(_) => {
                        json!({ "ok": true, "status": "ok", "message": "Workspace cookie accepted" })
                    }
                    Err(err) if matches!(err.status, 401 | 403) => refused(err.message),
                    Err(err) if err.status == 429 => busy(err.message),
                    Err(err) => unknown(err.message),
                },
                Err(err) => unknown(err.message),
            }
        }
        "web_cookie" => {
            let Some(account) = peek_account(settings, "cookie", &HashSet::new(), now_ms()) else {
                return unknown("No enabled cookie account".into());
            };
            match web_auth_session(client, settings, &s(&account, "token")).await {
                Ok(_) => {
                    json!({ "ok": true, "status": "ok", "message": "Cookie session accepted" })
                }
                Err(err) if matches!(err.status, 401 | 403) => refused(err.message),
                Err(err) if err.status == 429 => busy(err.message),
                Err(err) => unknown(err.message),
            }
        }
        _ => {
            let Some(account) = peek_account(settings, "bearer", &HashSet::new(), now_ms()) else {
                return unknown("No enabled bearer account".into());
            };
            match bearer_get_session(
                client,
                settings,
                state_dir,
                &s(&account, "token"),
                None,
                None,
                true,
                None,
                false,
            )
            .await
            {
                Ok(session) => {
                    let status = s(&session, "status");
                    if matches!(status.as_str(), "country_blocked" | "banned") {
                        refused(format!("Freebuff session status: {status}"))
                    } else if matches!(status.as_str(), "waiting_room" | "queued") {
                        busy(format!("Freebuff session status: {status}"))
                    } else {
                        json!({ "ok": true, "status": "ok", "message": "Bearer session accepted" })
                    }
                }
                Err(err) if matches!(err.status, 401 | 403) => refused(err.message),
                Err(err) if err.status == 429 => busy(err.message),
                Err(err) => unknown(err.message),
            }
        }
    }
}
pub async fn cleanup_threads_once(client: &RouteClient, settings: &Value) -> usize {
    let mut deleted = 0usize;
    for account in accounts(settings)
        .into_iter()
        .filter(|a| truthy(a.get("enabled")) && s(a, "kind") == "cookie")
    {
        let cookie = s(&account, "token");
        if let Ok(threads) = web_list_threads(client, settings, &cookie).await {
            let list = threads
                .get("threads")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_else(|| threads.as_array().cloned().unwrap_or_default());
            for thread in list.iter().take(10) {
                let id = first_string(thread, &["id", "threadId"]);
                if !id.is_empty()
                    && web_delete_thread(client, settings, &cookie, &id)
                        .await
                        .unwrap_or(false)
                {
                    deleted += 1;
                }
            }
        }
    }
    deleted
}
/// POST /v1/agent/turns backend: start a workspace turn; events on the
/// receiver. Gateway owns auth/paused/disabled/modelAllowed gates.
pub async fn agent_turn(
    client: RouteClient,
    settings: &Value,
    state_dir: &Path,
    prompt: &str,
) -> FbResult<(String, tokio::sync::mpsc::Receiver<Value>)> {
    let workspace = Arc::new(WorkspaceClient::configured(settings, state_dir)?);
    workspace.start_turn(client, prompt).await
}

// --- maintenance (freebuff.ts startFreebuffMaintenance) --------------------------

static MAINTENANCE_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Called on boot, settings save, provider save. `client` is the
/// planned RouteClient for the freebuff provider route.
pub fn start_maintenance(
    client: RouteClient,
    settings: SharedSettings,
    state_dir: PathBuf,
    persist: PersistFn,
) {
    let generation = MAINTENANCE_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    tokio::spawn(async move {
        let snapshot = settings.lock().unwrap().clone();
        let provider_enabled = provider_of(&snapshot)
            .map(|p| truthy(p.get("enabled")))
            .unwrap_or(false);
        if !provider_enabled {
            stop_device_worker();
            return;
        }
        let f = freebuff_state(&snapshot);
        let workspace_active = truthy(f.pointer("/workspace/enabled"));
        if workspace_active && truthy(f.pointer("/deviceWorker/enabled")) {
            let _ = start_device_worker(client.clone(), &snapshot, &state_dir);
        } else {
            stop_device_worker();
        }
        let keepalive = truthy(f.get("keepalive")) && !workspace_active;
        let cleanup_sec = f
            .get("threadCleanupIntervalSec")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cleanup_every = if cleanup_sec > 0 && !workspace_active {
            Some(Duration::from_secs(cleanup_sec.max(30)))
        } else {
            None
        };
        if !keepalive && cleanup_every.is_none() {
            return;
        }
        let mut last_cleanup = std::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(45)).await;
            if MAINTENANCE_GENERATION.load(Ordering::SeqCst) != generation {
                return;
            }
            let snapshot = settings.lock().unwrap().clone();
            if keepalive {
                sessions_heartbeat_all(&client, &settings, &state_dir).await;
                if freebuff_state(&snapshot)
                    .get("catalogEnabled")
                    .and_then(Value::as_bool)
                    != Some(false)
                {
                    for account in accounts(&snapshot)
                        .into_iter()
                        .filter(|a| truthy(a.get("enabled")) && s(a, "kind") == "bearer")
                    {
                        let _ =
                            catalog_ensure_fresh(&client, &snapshot, &state_dir, &account).await;
                    }
                    persist();
                }
            }
            if let Some(every) = cleanup_every {
                if last_cleanup.elapsed() >= every {
                    last_cleanup = std::time::Instant::now();
                    cleanup_threads_once(&client, &snapshot).await;
                }
            }
        }
    });
}
pub fn stop_maintenance() {
    MAINTENANCE_GENERATION.fetch_add(1, Ordering::SeqCst);
}
pub fn stop_runtime() {
    stop_maintenance();
    stop_device_worker();
}
