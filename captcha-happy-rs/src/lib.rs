//! Rust replacement for `vendor/captcha-mint/captcha-happy.ts` (2,471 lines),
//! per ADR-016 (Bob: port captcha-happy too, overriding the earlier
//! keep-happy-dom-as-JS-sidecar recommendation).
//!
//! # Production backend (2026-12-19)
//!
//! Bob decided: "Proceed with chromiumoxide as captcha backend"
//! (turbo-dom no-go as primary; happy-dom sidecar rejected).
//! [`chromium::ChromiumBackend`] is the production solve backend: CDP
//! via chromiumoxide 0.7 driving a pinned Chrome-for-Testing
//! headless-shell that is **downloaded at runtime on the user's machine
//! from Google** (SHA-256 pinned, never bundled/redistributed — see
//! [`chromium::acquire`]), with a CDP Fetch funnel preserving the
//! original header/cookie/CDN-cache shaping and explicit-route egress
//! ([`chromium::funnel`]). Live solve success is unproven until run on
//! real egress (Bob's Windows machine); the spike proved build +
//! offline Aliyun SDK execution only.
//!
//! The pure/logic port below remains the shared decision layer
//! (fingerprint constants, header injection, CDN cache, stall/cookie/
//! reuse state machines, interceptor decisions, priming sequence,
//! solve orchestration over [`CaptchaBackend`] with deadline + lease),
//! and [`ShimBackend`] remains as the explicit cannot-solve backend
//! for tests. Nothing here fakes a ticket.

pub mod chromium;
pub mod codec;
pub mod cookies;
pub mod dom;
pub mod sync_worker;

pub use chromium::ChromiumBackend;

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use captcha_deadline_rs::{parse_js_number, CaptchaDeadline, CaptchaError, Result};
use captcha_lease_rs::CaptchaLease;
use serde_json::{json, Value};

// ---------------------------------------------------------------------------
// Fingerprint (generateFingerprint)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Fingerprint {
    pub user_agent: &'static str,
    pub ua_major: &'static str,
    pub ua_full: &'static str,
    pub platform: &'static str,
    pub screen_w: u32,
    pub screen_h: u32,
    pub screen_aw: u32,
    pub screen_ah: u32,
    pub webgl_unmasked_vendor: &'static str,
    pub webgl_unmasked_renderer: &'static str,
    pub canvas_image: &'static str,
}

pub fn generate_fingerprint() -> Fingerprint {
    Fingerprint {
        user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36",
        ua_major: "127",
        ua_full: "127.0.0.0",
        platform: "Linux x86_64",
        screen_w: 1280,
        screen_h: 720,
        screen_aw: 1280,
        screen_ah: 720,
        webgl_unmasked_vendor: "Google Inc. (Google)",
        webgl_unmasked_renderer: "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
        canvas_image: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
    }
}

/// The fixed solver page (`HTML` const).
pub const SOLVER_HTML: &str = "<!DOCTYPE html><html><head></head><body>\n<div id=\"cap\"></div><button id=\"btn\"></button>\n<script src=\"https://o.alicdn.com/captcha-frontend/aliyunCaptcha/AliyunCaptcha.js\"></script>\n</body></html>";

pub const ORIGIN: &str = "https://zcode.z.ai";
pub const MEM_CDN_CACHE_CAP: usize = 16;
pub const REQUEST_LOG_CAP: usize = 256;
pub const COOKIE_CACHE_TTL_MS: f64 = 5.0 * 60.0 * 1000.0;
pub const SYNC_FETCH_BUF_BYTES: usize = 8 * 1024 * 1024;
pub const SYNC_FETCH_HEADER_BYTES: usize = 64;

/// `diskPathFor(url)`: `<cache_dir>/<sha1(url)>`.
pub fn disk_path_for(cache_dir: &std::path::Path, url: &str) -> PathBuf {
    cache_dir.join(codec::sha1_hex(url.as_bytes()))
}

/// `sniffMime(url)`.
pub fn sniff_mime(url: &str) -> &'static str {
    let lower = url.to_ascii_lowercase();
    let has_ext = |ext: &str| {
        lower
            .split(['?', '#'])
            .next()
            .is_some_and(|path| path.ends_with(ext))
    };
    if has_ext(".js") {
        "application/javascript"
    } else if has_ext(".css") {
        "text/css"
    } else if has_ext(".png") {
        "image/png"
    } else if has_ext(".jpg") || has_ext(".jpeg") {
        "image/jpeg"
    } else if has_ext(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn is_pe_bundle_url(url: &str) -> bool {
    // /dynamicJS\/[^/]*\/pe\.\d+\./
    let Some(idx) = url.find("dynamicJS/") else {
        return false;
    };
    let rest = &url[idx + "dynamicJS/".len()..];
    let Some(slash) = rest.find('/') else {
        return false;
    };
    let file = &rest[slash + 1..];
    let Some(after_pe) = file.strip_prefix("pe.") else {
        return false;
    };
    let digits: usize = after_pe.chars().take_while(|c| c.is_ascii_digit()).count();
    digits > 0 && after_pe[digits..].starts_with('.')
}

fn is_alicdn_url(url: &str) -> bool {
    // /\balicdn\.com/i — host contains alicdn.com at a word boundary.
    let lower = url.to_ascii_lowercase();
    lower.contains("alicdn.com")
}

/// `patchPeBundle(buf, url)`: injects the `__DBT` btoa/atob tracer hook into
/// the pe bytecode VM call site. `patch_enabled` is `process.env.PE_PATCH !==
/// "off"`. The regex is hand-scanned:
/// `55==A?(f=r[n++],l=e.pop(),h=e.pop(),o=[],\w+(f).forEach(function(){o.unshift(e.pop())}),p=null===h?l.apply((\w+),o):h[l].apply(h,o),r[n++]&&e.push(p)):`
pub fn patch_pe_bundle(buf: &[u8], url: &str, patch_enabled: bool) -> Vec<u8> {
    if !patch_enabled || !is_pe_bundle_url(url) {
        return buf.to_vec();
    }
    let src = String::from_utf8_lossy(buf);
    if src.contains("__DBT") {
        return buf.to_vec();
    }
    const PREFIX: &str = "55==A?(f=r[n++],l=e.pop(),h=e.pop(),o=[],";
    const MID: &str = "(f).forEach(function(){o.unshift(e.pop())}),p=null===h?l.apply(";
    const SUFFIX: &str = ",o):h[l].apply(h,o),r[n++]&&e.push(p)):";
    let mut search_from = 0;
    while let Some(rel) = src[search_from..].find(PREFIX) {
        let start = search_from + rel;
        let after_prefix = start + PREFIX.len();
        // \w+ then MID
        let word_len: usize = src[after_prefix..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .map(|c| c.len_utf8())
            .sum();
        if word_len > 0 && src[after_prefix + word_len..].starts_with(MID) {
            let locals_start = after_prefix + word_len + MID.len();
            let locals_len: usize = src[locals_start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .map(|c| c.len_utf8())
                .sum();
            if locals_len > 0 && src[locals_start + locals_len..].starts_with(SUFFIX) {
                let locals = &src[locals_start..locals_start + locals_len];
                let end = locals_start + locals_len + SUFFIX.len();
                let hook = format!(
                    "55==A?(f=r[n++],l=e.pop(),h=e.pop(),o=[],v(f).forEach(function(){{o.unshift(e.pop())}}),p=null===h?l.apply({locals},o):h[l].apply(h,o),r[n++]&&e.push(p),function(){{try{{if(l===window.btoa||l===window.atob){{window.__DBT=window.__DBT||[];var __sav=[];for(var __i=0;__i<e.length;__i++){{var __vv=e[__i];if(typeof __vv===\"string\"){{__sav.push(\"s:\"+__vv)}}else if(typeof __vv===\"number\"){{__sav.push(\"n:\"+__vv)}}else if(typeof __vv===\"boolean\"){{__sav.push(\"b:\"+__vv)}}else if(__vv&&typeof __vv.length===\"number\"){{__sav.push(\"a:\"+__vv.length)}}else{{__sav.push(\"t:\"+typeof __vv)}}}}var __ls={{}};for(var __k2 in {locals}){{if(__k2!==\"_\"&&__k2!==\"*\"&&__k2!==\"arguments\"){{try{{var __lv={locals}[__k2];if(typeof __lv===\"string\"){{__ls[__k2]=\"s:\"+__lv}}else if(typeof __lv===\"number\"){{__ls[__k2]=\"n:\"+__lv}}else if(__lv&&typeof __lv.length===\"number\"){{__ls[__k2]=\"a:\"+__lv.length}}else{{__ls[__k2]=\"t:\"+typeof __lv}}}}catch(_e){{}}}}}}window.__DBT.push({{call:\"btoa\",ip:n,args:o.map(function(__a){{return typeof __a===\"string\"?\"s:\"+__a:typeof __a===\"number\"?\"n:\"+__a:typeof __a===\"function\"?\"fn:\"+(__a.name||\"?\"):typeof __a===\"object\"&&__a?\"obj\":typeof __a}}),stack:__sav,locals:__ls,rlen:r.length,r:r}})}}}}catch(_e){{}}}}()):"
                );
                let mut out = String::with_capacity(src.len() + hook.len());
                out.push_str(&src[..start]);
                out.push_str(&hook);
                out.push_str(&src[end..]);
                return out.into_bytes();
            }
        }
        search_from = start + PREFIX.len();
    }
    buf.to_vec()
}

// ---------------------------------------------------------------------------
// Header injection (injectRequestHeaders)
// ---------------------------------------------------------------------------

/// Headers injected on every frame request, in TS set order. Origin is set
/// when cross-origin or method is not GET/HEAD.
pub fn inject_request_headers(fp: &Fingerprint, method: &str, url: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        (
            "sec-ch-ua".to_string(),
            format!(
                "\"Chromium\";v=\"{}\", \"Not)A;Brand\";v=\"24\"",
                fp.ua_major
            ),
        ),
        ("sec-ch-ua-mobile".to_string(), "?0".to_string()),
        ("sec-ch-ua-platform".to_string(), "\"Linux\"".to_string()),
        ("user-agent".to_string(), fp.user_agent.to_string()),
        ("accept-language".to_string(), "en-US,en;q=0.9".to_string()),
        ("referer".to_string(), "https://zcode.z.ai/".to_string()),
    ];
    if let Some(origin) = url_origin(url) {
        let method = method.to_ascii_uppercase();
        if origin != ORIGIN || (method != "GET" && method != "HEAD") {
            headers.push(("origin".to_string(), ORIGIN.to_string()));
        }
    }
    headers
}

/// `new URL(url).origin` for http/https/ws/wss/file-ish URLs; None when the
/// URL does not parse (TS swallows that and sets no origin).
pub fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let hostport = authority.rsplit('@').next()?;
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), hostport))
}

// ---------------------------------------------------------------------------
// Verify param / result handling
// ---------------------------------------------------------------------------

fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            // JS String(number): integers without ".0".
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                if f == f.trunc() && f.abs() < 1e21 {
                    format!("{}", f as i64)
                } else {
                    format!("{f}")
                }
            }
        }
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|v| {
                if v.is_null() {
                    String::new()
                } else {
                    js_string(v)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// `extractVerifyParam(param)` with exact error strings. Input is the JSON
/// value the SDK success callback produced.
pub fn extract_verify_param(param: &Value) -> Result<String> {
    let mut verify_param = param.clone();
    if let Value::Object(map) = param {
        for key in ["verifyParam", "data", "param"] {
            if let Some(v) = map.get(key) {
                if js_truthy(v) {
                    verify_param = v.clone();
                    break;
                }
            }
        }
        // If none truthy, TS leaves verifyParam = param.verifyParam ||
        // param.data || param.param (the last falsy value / undefined).
        if verify_param == *param {
            verify_param = ["verifyParam", "data", "param"]
                .iter()
                .filter_map(|k| map.get(*k))
                .next_back()
                .cloned()
                .unwrap_or(Value::Null);
        }
    }
    if !js_truthy(&verify_param) || js_string(&verify_param).len() < 20 {
        return Err(CaptchaError::new(format!(
            "solver returned empty param: {}",
            serde_json::to_string(param).unwrap_or_else(|_| "undefined".to_string())
        )));
    }
    let s = js_string(&verify_param);
    if s.len() < 200 {
        return Err(CaptchaError::new(format!(
            "verify param too short ({} chars) -- degraded result, refusing: {}",
            s.len(),
            &s[..s.len().min(80)]
        )));
    }
    let decoded = codec::base64_decode_lenient(&s);
    let parsed: std::result::Result<Value, _> = serde_json::from_slice::<Value>(&decoded);
    match parsed {
        Ok(Value::Object(map)) => {
            let sec_tok = ["securityToken", "SecurityToken"]
                .iter()
                .filter_map(|k| map.get(*k))
                .find(|v| js_truthy(v));
            match sec_tok {
                Some(tok) if js_string(tok).len() >= 50 => Ok(s),
                _ => Err(CaptchaError::new(format!(
                    "verify param missing securityToken -- refusing degraded result: {}",
                    &s[..s.len().min(80)]
                ))),
            }
        }
        Ok(_) => Err(CaptchaError::new(format!(
            "verify param missing securityToken -- refusing degraded result: {}",
            &s[..s.len().min(80)]
        ))),
        Err(_) => Err(CaptchaError::new(format!(
            "verify param not base64-JSON: {}",
            &s[..s.len().min(80)]
        ))),
    }
}

/// `handleCaptchaResult(result)`.
pub fn handle_captcha_result(result: &Value) -> Result<Value> {
    if let Value::Object(map) = result {
        if map.get("verifyResult") == Some(&Value::Bool(false)) {
            let detail = json!({
                "verifyCode": map.get("verifyCode").cloned().unwrap_or(Value::Null),
                "certifyId": map.get("certifyId").cloned().unwrap_or(Value::Null),
            });
            return Err(CaptchaError::new(format!(
                "verify rejected: {}",
                serde_json::to_string(&detail).unwrap()
            )));
        }
    }
    Ok(result.clone())
}

/// `safeJson(x)` for guest-console formatting.
pub fn safe_json(value: &Value) -> String {
    match serde_json::to_string(value) {
        Ok(s) if s.len() < 3000 => s,
        _ => js_string(value),
    }
}

// ---------------------------------------------------------------------------
// Guest error log (GUEST_EVAL_PATCH __capRecord + guestErrorSummary)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct GuestError {
    pub kind: String,
    pub message: String,
    pub stack: String,
    pub count: u64,
}

#[derive(Debug, Default)]
pub struct GuestErrorLog {
    pub errors: Vec<GuestError>,
}

impl GuestErrorLog {
    /// `__capRecord`: dedupe consecutive, cap 8, stack truncated to 2 lines.
    pub fn record(&mut self, kind: &str, message: &str, stack: &str) {
        let stack = stack.lines().take(2).collect::<Vec<_>>().join(" | ");
        if let Some(last) = self.errors.last_mut() {
            if last.kind == kind && last.message == message {
                last.count += 1;
                return;
            }
        }
        self.errors.push(GuestError {
            kind: kind.to_string(),
            message: message.to_string(),
            stack,
            count: 1,
        });
        if self.errors.len() > 8 {
            self.errors.remove(0);
        }
    }
    pub fn clear(&mut self) {
        self.errors.clear();
    }
    /// `guestErrorSummary(w, max=4)`.
    pub fn summary(&self, max: usize) -> String {
        if self.errors.is_empty() {
            return String::new();
        }
        let total: u64 = self.errors.iter().map(|e| e.count).sum();
        let parts: Vec<String> = self
            .errors
            .iter()
            .take(max)
            .map(|e| {
                let n = if e.count > 1 {
                    format!("x{}", e.count)
                } else {
                    String::new()
                };
                format!(
                    "{}{}: {}",
                    e.kind,
                    n,
                    &e.message[..e.message.len().min(120)]
                )
            })
            .collect();
        format!(" guestErrors({total}): {}", parts.join(" || "))
    }
}

// ---------------------------------------------------------------------------
// Request log / CDN cache / stall tracker / cookie cache
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct RequestLogEntry {
    pub at_ms: f64,
    pub method: String,
    pub url: String,
    pub sync: bool,
}

/// `_requestLog` ring buffer (cap 256, oldest spliced out).
#[derive(Debug, Default)]
pub struct RequestLog {
    entries: VecDeque<RequestLogEntry>,
}

impl RequestLog {
    pub fn note(&mut self, entry: RequestLogEntry) {
        self.entries.push_back(entry);
        while self.entries.len() > REQUEST_LOG_CAP {
            self.entries.pop_front();
        }
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn last(&self) -> Option<&RequestLogEntry> {
        self.entries.back()
    }
    /// Clone of all retained entries (funnel -> caller log merge).
    pub fn snapshot_entries(&self) -> Vec<RequestLogEntry> {
        self.entries.iter().cloned().collect()
    }
    /// The `reqs=` diagnostic slice used by timeout/stall errors: entries
    /// since solve start, last 12, `"<ms>ms <METHOD> <url sans scheme, 60ch>"`.
    pub fn diagnostic_since(&self, solve_start_ms: f64) -> Vec<String> {
        let mut reqs: Vec<String> = self
            .entries
            .iter()
            .filter(|r| r.at_ms >= solve_start_ms)
            .map(|r| {
                let url = r
                    .url
                    .strip_prefix("https://")
                    .or_else(|| r.url.strip_prefix("http://"))
                    .unwrap_or(&r.url);
                format!(
                    "{}ms {} {}",
                    (r.at_ms - solve_start_ms) as i64,
                    r.method,
                    &url[..url.len().min(60)]
                )
            })
            .collect();
        if reqs.len() > 12 {
            reqs.drain(..reqs.len() - 12);
        }
        reqs
    }
}

/// `_memCdnCache` (cap 16, insertion-order FIFO; re-setting an existing key
/// updates in place without reordering — JS Map semantics) + disk cache.
pub struct CdnCache {
    mem: VecDeque<(String, Vec<u8>)>,
    pub cache_dir: PathBuf,
}

impl CdnCache {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            mem: VecDeque::new(),
            cache_dir,
        }
    }
    /// `rememberCdnBody`.
    pub fn remember(&mut self, url: &str, body: Vec<u8>) {
        if let Some(slot) = self.mem.iter_mut().find(|(k, _)| k == url) {
            slot.1 = body;
        } else {
            self.mem.push_back((url.to_string(), body));
        }
        while self.mem.len() > MEM_CDN_CACHE_CAP {
            self.mem.pop_front();
        }
    }
    pub fn mem_len(&self) -> usize {
        self.mem.len()
    }
    /// `getCachedBody`: memory, then disk (promoting to memory).
    pub fn get_cached_body(&mut self, url: &str) -> Option<Vec<u8>> {
        if let Some((_, body)) = self.mem.iter().find(|(k, _)| k == url) {
            return Some(body.clone());
        }
        let path = disk_path_for(&self.cache_dir, url);
        let body = std::fs::read(path).ok()?;
        self.remember(url, body.clone());
        Some(body)
    }
    /// Disk half of `fetchAndStore`: write + verify size, rewrite once if
    /// short. Errors are swallowed by the caller in TS; here they are
    /// returned for logging.
    pub fn store_body(&mut self, url: &str, body: &[u8]) -> std::io::Result<()> {
        if !body.is_empty() {
            self.remember(url, body.to_vec());
            std::fs::create_dir_all(&self.cache_dir)?;
            let path = disk_path_for(&self.cache_dir, url);
            std::fs::write(&path, body)?;
            let stat = std::fs::metadata(&path)?;
            if stat.len() != body.len() as u64 {
                std::fs::write(&path, body)?;
            }
        }
        Ok(())
    }
    pub fn evict(&mut self, url: &str) {
        self.mem.retain(|(k, _)| k != url);
        let _ = std::fs::remove_file(disk_path_for(&self.cache_dir, url));
    }
}

/// Consecutive-stall tracker (`noteStallAndMaybeEvict` + `_bypassPeCacheOnce`).
#[derive(Debug, Default)]
pub struct StallTracker {
    counts: HashMap<String, u64>,
    pub bypass_pe_cache_once: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StallAction {
    Ignored,
    /// First stall on this pe URL: bypass cache next solve.
    BypassNext,
    /// Second consecutive stall: evict mem+disk cache entry.
    Evict(String),
}

impl StallTracker {
    pub fn note_stall(&mut self, pe_url: Option<&str>) -> StallAction {
        let Some(pe_url) = pe_url.filter(|u| u.contains("dynamicJS/")) else {
            return StallAction::Ignored;
        };
        self.bypass_pe_cache_once = true;
        let n = {
            let entry = self.counts.entry(pe_url.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };
        if n >= 2 {
            self.counts.remove(pe_url);
            StallAction::Evict(pe_url.to_string())
        } else {
            StallAction::BypassNext
        }
    }
    /// Success clears this pe's stall history.
    pub fn note_success(&mut self, pe_url: Option<&str>) {
        if let Some(url) = pe_url {
            self.counts.remove(url);
        }
    }
    pub fn take_bypass(&mut self) -> bool {
        std::mem::take(&mut self.bypass_pe_cache_once)
    }
}

/// `_cookieCache` with 5-minute TTL.
#[derive(Debug, Default)]
pub struct CookieCache {
    pub cookies: Vec<String>,
    pub ts_ms: f64,
}

impl CookieCache {
    pub fn fresh_cookies(&self, now_ms: f64) -> Option<&[String]> {
        if self.ts_ms > 0.0 && now_ms - self.ts_ms < COOKIE_CACHE_TTL_MS {
            Some(&self.cookies)
        } else {
            None
        }
    }
    pub fn store(&mut self, cookies: Vec<String>, now_ms: f64) {
        self.cookies = cookies;
        self.ts_ms = now_ms;
    }
}

// ---------------------------------------------------------------------------
// Interceptor routing decisions (makeInterceptor)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum InterceptorDecision {
    /// Serve from CDN cache (body already pe-patched by caller), 200 OK.
    ServeCached { content_type: &'static str },
    /// Async passthrough via the deadline route (never ambient proxy).
    Passthrough,
    /// Sync XHR: blocking fetch via worker (Rust: blocking thread/channel).
    SyncBlocking,
}

/// Decision logic shared by beforeAsyncRequest/beforeSyncRequest, minus the
/// actual fetch. `cached_body_present` is after the bad-JS cache validation
/// (which needs a JS parser — see ANALYSIS.md gap; callers pass the result of
/// whatever syntax check their backend provides).
pub fn interceptor_decision(
    url: &str,
    sync: bool,
    bypass_pe_cache: bool,
    cached_body_present: bool,
) -> InterceptorDecision {
    let skip_pe_cache = bypass_pe_cache && url.contains("dynamicJS/") && is_pe_bundle_url(url);
    if is_alicdn_url(url) && cached_body_present && !skip_pe_cache {
        return InterceptorDecision::ServeCached {
            content_type: sniff_mime(url),
        };
    }
    if sync {
        InterceptorDecision::SyncBlocking
    } else {
        InterceptorDecision::Passthrough
    }
}

// ---------------------------------------------------------------------------
// Guest scope source wrapping (wrapGuestSource / makeScopedFunction)
// ---------------------------------------------------------------------------

pub const GUEST_SCOPE_ROOT: &str = "__capGuestScopes";
pub const GUEST_TIMER_PROPS: [&str; 4] =
    ["setTimeout", "setInterval", "clearTimeout", "clearInterval"];

/// `wrapGuestSource(code, filename, scopeId)`.
pub fn wrap_guest_source(code: &str, filename: Option<&str>, scope_id: &str) -> String {
    let source_url = match filename {
        Some(f) if f.starts_with("http://") || f.starts_with("https://") => {
            format!("\n//# sourceURL={f}")
        }
        _ => String::new(),
    };
    format!(
        "with(globalThis.{GUEST_SCOPE_ROOT}[{}]){{\n{code}\n}}{source_url}",
        serde_json::to_string(scope_id).unwrap()
    )
}

/// Source `makeScopedFunction` compiles for `new Function(params..., body)`.
pub fn scoped_function_source(params: &[&str], body: &str, scope_id: &str) -> String {
    format!(
        "return function({}){{with(globalThis.{GUEST_SCOPE_ROOT}[{}]){{\n{body}\n}}}}",
        params.join(","),
        serde_json::to_string(scope_id).unwrap()
    )
}

// ---------------------------------------------------------------------------
// Polyfill manifest (applyPolyfills + createNavigatorPlugins)
// ---------------------------------------------------------------------------

/// The data surface applyPolyfills installs, as JSON, so a future CDP/JS
/// backend can inject exactly these values (and tests can pin them).
/// Function-valued polyfills are listed by name in `stubFunctions`.
pub fn polyfill_manifest(fp: &Fingerprint) -> Value {
    json!({
        "navigator": {
            "userAgent": fp.user_agent,
            "platform": fp.platform,
            "language": "en-US",
            "languages": ["en-US", "en"],
            "vendor": "Google Inc.",
            "webdriver": false,
            "hardwareConcurrency": 12,
            "deviceMemory": 8,
            "maxTouchPoints": 0,
            "cookieEnabled": true,
            "appVersion": fp.user_agent.strip_prefix("Mozilla/").unwrap_or(fp.user_agent),
            "appName": "Netscape",
            "appCodeName": "Mozilla",
            "product": "Gecko",
            "productSub": "20030107",
            "vendorSub": "",
            "doNotTrack": null,
            "connection": {"effectiveType": "4g", "rtt": 50, "downlink": 10, "saveData": false},
            "userAgentData": {
                "brands": [
                    {"brand": "Chromium", "version": fp.ua_major},
                    {"brand": "Not)A;Brand", "version": "24"}
                ],
                "mobile": false,
                "platform": "Linux",
                "highEntropy": {
                    "platformVersion": "6.5.0",
                    "architecture": "x86",
                    "model": "",
                    "uaFullVersion": fp.ua_full,
                    "fullVersionList": [
                        {"brand": "Chromium", "version": fp.ua_full},
                        {"brand": "Not)A;Brand", "version": "24.0.0.0"}
                    ]
                }
            },
            "plugins": [
                {"name": "PDF Viewer", "filename": "internal-pdf-viewer", "description": "Portable Document Format"},
                {"name": "Chrome PDF Viewer", "filename": "mhjfbmdgcfjbbpaeojofohoefgiehjai", "description": ""},
                {"name": "Chromium PDF Viewer", "filename": "mhjfbmdgcfjbbpaeojofohoefgiehjai", "description": ""}
            ],
            "mimeTypesLength": 0
        },
        "screen": {
            "width": fp.screen_w, "height": fp.screen_h,
            "availWidth": fp.screen_aw, "availHeight": fp.screen_ah,
            "availLeft": 0, "availTop": 0, "colorDepth": 24, "pixelDepth": 24,
            "orientation": {"angle": 0, "type": "landscape-primary"}
        },
        "window": {
            "outerWidth": fp.screen_w, "outerHeight": fp.screen_h - 40,
            "innerWidth": fp.screen_w - 16, "innerHeight": fp.screen_h - 120,
            "devicePixelRatio": 1,
            "visualViewport": {"width": fp.screen_w - 16, "height": fp.screen_h - 120, "scale": 1}
        },
        "webgl": {
            "7937": "WebKit WebGL",
            "7938": "WebGL 1.0 (OpenGL ES 2.0 Chromium)",
            "35724": "WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)",
            "unmaskedVendor": fp.webgl_unmasked_vendor,
            "unmaskedRenderer": fp.webgl_unmasked_renderer
        },
        "canvasImage": fp.canvas_image,
        "document": {"hidden": false, "visibilityState": "visible"},
        "stubGlobals": [
            "Option", "Video", "alert", "prompt", "confirm", "open", "close",
            "print", "stop", "moveTo", "moveBy", "showModalDialog", "find",
            "EventSource", "Beacon", "RTCPeerConnection", "MessageChannel",
            "IntersectionObserver", "ResizeObserver", "DeviceOrientationEvent",
            "DeviceMotionEvent", "requestIdleCallback", "cancelIdleCallback",
            "matchMedia", "visualViewport", "indexedDB", "speechSynthesis",
            "Worker", "Notification", "OffscreenCanvas", "AudioContext",
            "OfflineAudioContext", "requestAnimationFrame",
            "cancelAnimationFrame", "chrome"
        ]
    })
}

// ---------------------------------------------------------------------------
// Behavioral priming (simulateBehavior) — deterministic sequence generator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct BehaviorEvent {
    pub event: dom::DomEvent,
    /// Delay before this event in the move chain (ms); 0 for the first and
    /// for the terminal mousedown/mouseup/click/keyup burst.
    pub delay_ms: u64,
}

/// The event sequence simulateBehavior fires, with randomness injected
/// (`rand` yields [0,1) like Math.random) so cases are deterministic.
/// Duration cutoff is modelled by elapsed delay sum vs `duration_ms`
/// (TS uses wall clock; with injected delays this is the deterministic
/// equivalent).
pub fn behavior_sequence(duration_ms: f64, rand: &mut dyn FnMut() -> f64) -> Vec<BehaviorEvent> {
    let mut x = 140.0 + rand() * 30.0;
    let mut y = 110.0 + rand() * 20.0;
    let target_x = 540.0 + rand() * 40.0;
    let target_y = 380.0 + rand() * 30.0;
    let steps = 22;
    let mut events = Vec::new();
    let mut elapsed = 0.0f64;
    let mut delay = 0u64;
    for i in 0..=steps {
        x += (target_x - x) * 0.16 + (rand() - 0.5) * 5.0;
        y += (target_y - y) * 0.16 + (rand() - 0.5) * 4.0;
        let mut ev = dom::DomEvent::new("mousemove");
        ev.bubbles = true;
        ev.cancelable = true;
        ev.screen_x = x.round() as i64;
        ev.screen_y = y.round() as i64;
        ev.client_x = x.round() as i64;
        ev.client_y = y.round() as i64;
        ev.button = 0;
        ev.buttons = 1;
        events.push(BehaviorEvent {
            event: ev,
            delay_ms: delay,
        });
        let done = elapsed >= duration_ms;
        if i < steps && !done {
            delay = 26 + (rand() * 32.0).floor() as u64;
            elapsed += delay as f64;
        } else {
            for (kind, buttons) in [("mousedown", 1), ("mouseup", 0), ("click", 0)] {
                let mut ev = dom::DomEvent::new(kind);
                ev.bubbles = true;
                ev.cancelable = true;
                ev.client_x = x.round() as i64;
                ev.client_y = y.round() as i64;
                ev.button = 0;
                ev.buttons = buttons;
                events.push(BehaviorEvent {
                    event: ev,
                    delay_ms: 0,
                });
            }
            let mut ev = dom::DomEvent::new("keyup");
            ev.bubbles = true;
            ev.cancelable = true;
            ev.key = Some("a".to_string());
            ev.code = Some("KeyA".to_string());
            ev.key_code = 65;
            events.push(BehaviorEvent {
                event: ev,
                delay_ms: 0,
            });
            break;
        }
    }
    events
}

// ---------------------------------------------------------------------------
// waitFor / stall & timeout errors / reuse pool
// ---------------------------------------------------------------------------

/// `waitFor(cond, deadline, intervalMs=40)`: poll until cond or abort.
/// (TS checks only on interval ticks, never immediately; preserved.)
pub async fn wait_for<F: FnMut() -> bool>(
    mut cond: F,
    deadline: &CaptchaDeadline,
    interval: Duration,
) -> Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = deadline.token.cancelled() => {
                return Err(CaptchaError::exceeded());
            }
            _ = tokio::time::sleep(interval) => {
                deadline.remaining()?;
                if cond() {
                    return Ok(());
                }
            }
        }
    }
}

/// Stall detector predicate: last request older than `stall_ms`.
pub fn is_stalled(log: &RequestLog, now_ms: f64, stall_ms: f64) -> bool {
    log.last()
        .is_some_and(|last| now_ms - last.at_ms > stall_ms)
}

fn pe_basename(pe_url: &str) -> &str {
    pe_url.rsplit('/').next().unwrap_or(pe_url)
}

/// `captcha solve timeout pe=... reqs=[...]` (onAbort error).
pub fn solve_timeout_error(pe_url: &str, log: &RequestLog, solve_start_ms: f64) -> CaptchaError {
    CaptchaError::new(format!(
        "captcha solve timeout pe={} reqs={}",
        pe_basename(pe_url),
        serde_json::to_string(&log.diagnostic_since(solve_start_ms)).unwrap()
    ))
}

/// `captcha solve stall pe=... lastXhr=<ms>ms reqs=[...]`.
pub fn solve_stall_error(pe_url: &str, log: &RequestLog, solve_start_ms: f64) -> CaptchaError {
    let last_ms = log
        .last()
        .map(|l| (l.at_ms - solve_start_ms) as i64)
        .unwrap_or(0);
    CaptchaError::new(format!(
        "captcha solve stall pe={} lastXhr={}ms reqs={}",
        pe_basename(pe_url),
        last_ms,
        serde_json::to_string(&log.diagnostic_since(solve_start_ms)).unwrap()
    ))
}

/// Window reuse pool state machine (`_reusePool`), generic over the pooled
/// window type so a CDP backend can pool pages the same way.
pub struct ReusePool<W> {
    window: Option<W>,
    solves: u64,
    last_used_at_ms: f64,
    pub max_solves: u64,
    pub max_idle_ms: f64,
}

impl<W> ReusePool<W> {
    pub fn new(max_solves: u64, max_idle_ms: f64) -> Self {
        Self {
            window: None,
            solves: 0,
            last_used_at_ms: 0.0,
            max_solves,
            max_idle_ms,
        }
    }
    /// `takeReusableWindow`: returns (window, solves-so-far) or discards.
    /// Discarded windows are returned via the second tuple element so the
    /// caller can destroy them (TS destroyDom inside discard).
    pub fn take(&mut self, now_ms: f64) -> (Option<(W, u64)>, Option<W>) {
        if self.window.is_none() {
            return (None, None);
        }
        if self.solves >= self.max_solves || now_ms - self.last_used_at_ms > self.max_idle_ms {
            let discarded = self.window.take();
            self.solves = 0;
            return (None, discarded);
        }
        let window = self.window.take().unwrap();
        let solves = self.solves;
        self.solves = 0;
        (Some((window, solves)), None)
    }
    /// `stageReusableWindow`: returns a displaced different window to destroy.
    pub fn stage(&mut self, window: W, solves: u64, now_ms: f64) -> Option<W> {
        let displaced = self.window.take();
        self.window = Some(window);
        self.solves = solves;
        self.last_used_at_ms = now_ms;
        displaced
    }
    pub fn discard(&mut self) -> Option<W> {
        self.solves = 0;
        self.window.take()
    }
    pub fn is_staged(&self) -> bool {
        self.window.is_some()
    }
}

// ---------------------------------------------------------------------------
// Solve options / env config / orchestration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SolveOptions {
    pub scene: String,
    pub region: String,
    pub prefix: String,
    pub timeout_ms: Option<f64>,
    pub deadline_at: Option<f64>,
    pub stall_ms: Option<f64>,
    pub reuse_window: Option<bool>,
}

impl Default for SolveOptions {
    fn default() -> Self {
        Self {
            scene: "11xygtvd".to_string(),
            region: "sgp".to_string(),
            prefix: "no8xfe".to_string(),
            timeout_ms: None,
            deadline_at: None,
            stall_ms: None,
            reuse_window: None,
        }
    }
}

/// Env-derived config with JS `Number(env || default)` semantics; `get_env`
/// injected for deterministic cases.
pub struct EnvConfig {
    pub solve_timeout_ms: f64,
    pub stall_ms: f64,
    pub sync_fetch_timeout_ms: f64,
    pub reuse_max_solves: f64,
    pub reuse_max_idle_ms: f64,
    pub window_reuse: bool,
    pub debug: bool,
}

pub fn env_config(get_env: &dyn Fn(&str) -> Option<String>) -> EnvConfig {
    let num = |key: &str, default: f64| match get_env(key) {
        Some(v) if !v.is_empty() => parse_js_number(&v),
        _ => default,
    };
    let debug_raw = get_env("CAPTCHA_DEBUG")
        .filter(|v| !v.is_empty())
        .or_else(|| get_env("CAPTCHA_DEBUG_BODIES"))
        .unwrap_or_default();
    EnvConfig {
        solve_timeout_ms: num("CAPTCHA_SOLVE_TIMEOUT_MS", 20_000.0),
        stall_ms: num("CAPTCHA_STALL_MS", 6_000.0),
        sync_fetch_timeout_ms: num("CAPTCHA_SYNC_FETCH_TIMEOUT_MS", 12_000.0),
        reuse_max_solves: num("CAPTCHA_REUSE_MAX_SOLVES", 8.0),
        reuse_max_idle_ms: num("CAPTCHA_REUSE_MAX_IDLE_MS", 120_000.0),
        window_reuse: get_env("CAPTCHA_WINDOW_REUSE").as_deref() != Some("0"),
        debug: matches!(
            debug_raw.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        ),
    }
}

/// A solve backend: runs the guest SDK and returns the raw success-callback
/// value (before `extract_verify_param`). Implementations must honour the
/// deadline (abort/stall) and record requests into `log` for diagnostics.
pub trait CaptchaBackend {
    fn name(&self) -> &'static str;
    fn solve_param<'a>(
        &'a mut self,
        opts: &'a SolveOptions,
        deadline: &'a CaptchaDeadline,
        log: &'a Mutex<RequestLog>,
        solve_start_ms: f64,
    ) -> impl Future<Output = Result<Value>> + Send + 'a;
}

/// The shim backend: no JS engine, so no solve. Explicit error, never a
/// fabricated param.
pub struct ShimBackend;

impl CaptchaBackend for ShimBackend {
    fn name(&self) -> &'static str {
        "shim"
    }
    async fn solve_param(
        &mut self,
        _opts: &SolveOptions,
        deadline: &CaptchaDeadline,
        _log: &Mutex<RequestLog>,
        _solve_start_ms: f64,
    ) -> Result<Value> {
        deadline.remaining()?;
        Err(CaptchaError::new(
            "captcha-happy shim backend cannot solve: guest SDK requires JavaScript execution \
             with DOM/browser networking (Chromium/CDP backend or happy-dom sidecar); \
             see rust/captcha-happy-rs/ANALYSIS.md",
        ))
    }
}

/// `solveTraceless` orchestration: deadline + in-process lease + backend +
/// verify-param extraction, with guest-error summary attached on failure.
/// Window reuse / destroyDom live inside real backends (they own the window);
/// the pool state machine above is provided for them.
pub async fn solve_traceless_with_backend<B: CaptchaBackend>(
    backend: &mut B,
    lease: &CaptchaLease,
    opts: &SolveOptions,
    guest_errors: &GuestErrorLog,
) -> Result<String> {
    let timeout_ms = opts
        .timeout_ms
        .unwrap_or_else(|| env_config(&|k| std::env::var(k).ok()).solve_timeout_ms);
    let deadline = CaptchaDeadline::with_timeout(timeout_ms, opts.deadline_at)?;
    let solve_start_ms = now_epoch_ms();
    let log = Mutex::new(RequestLog::default());
    let result = async {
        let mut guard = lease.acquire(&deadline).await?;
        let outcome = async {
            deadline.remaining()?;
            let param = backend
                .solve_param(opts, &deadline, &log, solve_start_ms)
                .await?;
            let param = handle_captcha_result(&param)?;
            deadline.remaining()?;
            extract_verify_param(&param)
        }
        .await;
        guard.release();
        outcome
    }
    .await;
    deadline.dispose();
    match result {
        Ok(out) => Ok(out),
        Err(err) => {
            let summary = guest_errors.summary(4);
            if summary.is_empty() {
                Err(err)
            } else {
                Err(CaptchaError::new(format!("{} |{}", err.0, summary)))
            }
        }
    }
}

pub fn now_epoch_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

// ---------------------------------------------------------------------------
// Chromium availability probe (CDP backend feasibility)
// ---------------------------------------------------------------------------

/// Locate a Chromium/Chrome binary for a future CDP backend: explicit env
/// (`POLYGATE_CHROMIUM_PATH`, `CHROME_PATH`) then PATH. Deliberately does
/// *not* consider agent/browser installs outside PATH — Polygate cannot ship
/// or depend on those.
pub fn find_chromium(get_env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    for key in ["POLYGATE_CHROMIUM_PATH", "CHROME_PATH"] {
        if let Some(p) = get_env(key).filter(|v| !v.is_empty()) {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let path_var = get_env("PATH")?;
    for dir in path_var.split(':') {
        for name in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
            "chrome",
        ] {
            let candidate = PathBuf::from(dir).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// `__captchaMemStats` shape, from the state machines above.
pub fn mem_stats(log: &RequestLog, cache: &CdnCache, reuse_max_solves: f64) -> Value {
    json!({
        "requestLogLength": log.len(),
        "requestLogCap": REQUEST_LOG_CAP,
        "cdnCacheSize": cache.mem_len(),
        "cdnCacheCap": MEM_CDN_CACHE_CAP,
        "reuseMaxSolves": reuse_max_solves,
    })
}
