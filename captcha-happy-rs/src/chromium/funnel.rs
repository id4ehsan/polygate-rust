//! CDP Fetch request funnel: every http(s) request the solver page makes
//! is paused by Chromium (`Fetch.enable` with http/https patterns),
//! shaped exactly like the original happy-dom interceptor
//! (`makeInterceptor` in `captcha-happy.ts`), fetched by Rust, and
//! fulfilled back into the page. Chromium itself therefore never dials
//! the network directly — egress is whatever this funnel's reqwest
//! client does, which makes the exit auditable and fail-closed.
//!
//! Shaping preserved from the original:
//! - `injectRequestHeaders` on every request (sec-ch-ua / UA /
//!   accept-language / referer / origin rules) — see
//!   [`crate::inject_request_headers`], with the UA re-pinned to the
//!   actual Chromium major version (see `super::ChromiumFingerprint`).
//! - Cookie container: primed zcode cookies + synthetic visitor/device
//!   cookies, `Cookie` header from the jar, `Set-Cookie` stored back
//!   (and also forwarded to Chromium so `document.cookie` agrees).
//! - alicdn CDN cache (memory + disk, pe-bundle patch, stall bypass /
//!   eviction hooks in the backend): cache hits are fulfilled locally
//!   with `sniff_mime` content type; misses are fetched and stored.
//! - Passthrough failures become a synthetic `503 passthrough failed`
//!   response, as in the original async interceptor, not a network
//!   error. Response bodies are capped at 8 MiB
//!   (`MAX_RESPONSE_BYTES` in `captcha-transport.ts`).
//!
//! Egress semantics (original, deliberately preserved):
//! - `ZAI_CAPTCHA_PROXY` (snapshotted into the deadline's route) is the
//!   only solve-egress proxy. Empty = direct. HTTP/HTTPS proxies only;
//!   SOCKS or malformed values fail closed with the original error
//!   strings — never a silent direct dial. (The original sidecar
//!   stripped ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` from the
//!   mint environment for exactly this reason.)
//! - Operator escape hatch: `POLYGATE_CAPTCHA_USE_ENV_PROXY=1` makes the
//!   funnel honour ambient env proxies instead (corporate-proxy
//!   machines). Default off. An explicit `ZAI_CAPTCHA_PROXY` still wins.
//! - Non-direct Polygate exits (WARP/Psiphon/relay routes) are not wired
//!   into captcha mint in the current backend; nothing here pretends
//!   otherwise. If a future caller requires such an exit it must pass
//!   an explicit HTTP proxy URL (e.g. a local bridge) via
//!   `ZAI_CAPTCHA_PROXY`, or minting fails closed.
//!
//! Known divergences from the happy-dom funnel:
//! - Redirects are followed by reqwest (max 10) and only the final
//!   response is fulfilled; intermediate `Set-Cookie`s on redirect hops
//!   are not captured (undici exposed them via getSetCookie on the
//!   final response only too, but happy-dom saw each hop through its
//!   own loader in some paths). The SDK endpoints do not rely on
//!   redirect cookies in the recorded behaviour.
//! - Sync XHR in Chromium is just a paused request like any other; the
//!   original's blocking-worker sync fetch (and its 12 s cap) has no
//!   analogue because CDP pausing does not block a host thread. The
//!   solve deadline bounds everything instead.
//! - Cached-JS validation is a cheap HTML-error-page check, not the
//!   original `new Function` parse (no JS parser on the host side).
//!   A syntactically corrupt cached bundle would surface as a solve
//!   stall, which triggers the bypass/evict path.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use captcha_deadline_rs::{validate_captcha_proxy, CaptchaError, Result as CapResult};
use chromiumoxide::cdp::browser_protocol::fetch::{
    EnableParams, EventRequestPaused, FulfillRequestParams, HeaderEntry, RequestPattern,
};
use chromiumoxide::Page;
use futures::StreamExt;

use crate::cookies::{cookie_header, prime_window_cookies, store_set_cookies, CookieJar};
use crate::{
    inject_request_headers, now_epoch_ms, patch_pe_bundle, CdnCache, Fingerprint,
    InterceptorDecision, RequestLog, RequestLogEntry,
};

/// `MAX_RESPONSE_BYTES` from `captcha-transport.ts`.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Solve egress decision, resolved once per solve from the deadline
/// route (which snapshots `ZAI_CAPTCHA_PROXY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Egress {
    Direct,
    /// Explicit HTTP/HTTPS proxy URL (validated, original semantics).
    Proxy(String),
    /// Honour ambient env proxies (explicit operator opt-in only).
    EnvProxy,
}

impl Egress {
    /// Resolve from the deadline route's proxy URL + env opt-in flag.
    /// Invalid/SOCKS proxy values are an explicit error (fail closed).
    pub fn resolve(route_proxy_url: &str, use_env_proxy: bool) -> CapResult<Egress> {
        let validated = validate_captcha_proxy(route_proxy_url)?;
        if !validated.is_empty() {
            return Ok(Egress::Proxy(validated));
        }
        if use_env_proxy {
            return Ok(Egress::EnvProxy);
        }
        Ok(Egress::Direct)
    }

    pub fn from_env(route_proxy_url: &str) -> CapResult<Egress> {
        let opt_in = std::env::var("POLYGATE_CAPTCHA_USE_ENV_PROXY")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        Self::resolve(route_proxy_url, opt_in)
    }

    fn build_client(&self) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            // Hard per-request cap: a hung passthrough must surface as
            // the synthetic 503, never wedge the solve (the solve
            // deadline/stall detector is the outer bound).
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::limited(10));
        builder = match self {
            // Original: never ambient proxy state. `no_proxy()` also
            // strips any proxy a library default might add.
            Egress::Direct => builder.no_proxy(),
            Egress::EnvProxy => builder,
            Egress::Proxy(url) => {
                let proxy = reqwest::Proxy::all(url)
                    .map_err(|e| format!("invalid ZAI_CAPTCHA_PROXY: {e}"))?;
                builder.no_proxy().proxy(proxy)
            }
        };
        builder
            .build()
            .map_err(|e| format!("captcha funnel client: {e}"))
    }
}

/// Headers that must never be forwarded from the page's request to the
/// real fetch (hop-by-hop, or replaced by injection / the cookie jar).
const STRIP_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "cookie",
    // Replaced by inject_request_headers (original overwrote these keys).
    "user-agent",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "accept-language",
    "referer",
    "origin",
];

/// Pure header shaping (unit-tested): keep the SDK's own headers minus
/// hop-by-hop/replaced ones, then append the injected fingerprint
/// headers and the jar's Cookie header.
pub fn shape_request_headers(
    fp: &Fingerprint,
    method: &str,
    url: &str,
    original: &[(String, String)],
    cookie: Option<&str>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (name, value) in original {
        let lower = name.to_ascii_lowercase();
        if STRIP_REQUEST_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if !seen.insert(lower) {
            continue;
        }
        out.push((name.clone(), value.clone()));
    }
    for (name, value) in inject_request_headers(fp, method, url) {
        out.push((name, value));
    }
    if let Some(cookie) = cookie.filter(|c| !c.is_empty()) {
        out.push(("cookie".to_string(), cookie.to_string()));
    }
    out
}

/// Response headers forwarded into the page. The original async
/// interceptor forwarded only `content-type`; we additionally forward
/// `set-cookie` (so Chromium's own jar / `document.cookie` stay in sync
/// with ours) and cache validators are deliberately dropped (the CDN
/// cache above is authoritative, and a 304 would break fulfilment).
pub fn shape_response_headers(
    original: &[(String, String)],
    body_len: usize,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (name, value) in original {
        let lower = name.to_ascii_lowercase();
        if lower == "content-type" || lower == "set-cookie" {
            out.push((lower, value.clone()));
        }
    }
    out.push(("content-length".to_string(), body_len.to_string()));
    out
}

/// Cheap cached-JS sanity check replacing `new Function(body)`:
/// an HTML error page cached under a .js URL is the realistic poison.
pub fn cached_js_looks_valid(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    !trimmed.is_empty() && !trimmed.starts_with('<')
}

/// Shared per-backend funnel state (survives across solves, like the
/// original module-level caches).
pub struct FunnelShared {
    pub cdn: Mutex<CdnCache>,
    pub cookie_cache: Mutex<crate::CookieCache>,
    pub stall: Mutex<crate::StallTracker>,
    pub last_pe_url: Mutex<Option<String>>,
}

impl FunnelShared {
    pub fn new(cdn_cache_dir: std::path::PathBuf) -> Self {
        Self {
            cdn: Mutex::new(CdnCache::new(cdn_cache_dir)),
            cookie_cache: Mutex::new(crate::CookieCache::default()),
            stall: Mutex::new(crate::StallTracker::default()),
            last_pe_url: Mutex::new(None),
        }
    }
}

/// Per-solve funnel: owns the HTTP client, cookie jar and request log
/// for one solve; shares CDN/stall state with the backend.
pub struct Funnel {
    client: reqwest::Client,
    fp: Fingerprint,
    jar: Mutex<CookieJar>,
    pub log: Arc<Mutex<RequestLog>>,
    shared: Arc<FunnelShared>,
    bypass_pe_cache: bool,
    pe_patch_enabled: bool,
}

impl Funnel {
    pub fn new(
        egress: &Egress,
        fp: Fingerprint,
        shared: Arc<FunnelShared>,
        bypass_pe_cache: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            client: egress.build_client()?,
            fp,
            jar: Mutex::new(CookieJar::default()),
            log: Arc::new(Mutex::new(RequestLog::default())),
            shared,
            bypass_pe_cache,
            pe_patch_enabled: std::env::var("PE_PATCH").as_deref() != Ok("off"),
        })
    }

    /// Cookie priming (original `createDom` + `primeWindowCookies`):
    /// GET https://zcode.z.ai/ through the same egress (5-minute cache),
    /// then prime the jar with those cookies + synthetic visitor/device
    /// cookies. Failures are swallowed like the original (empty prime).
    pub async fn prime_cookies(&self, visitor_id: &str, device_mid: &str) {
        let now = now_epoch_ms();
        let cached = {
            let cache = self.shared.cookie_cache.lock().unwrap();
            cache.fresh_cookies(now).map(|c| c.to_vec())
        };
        let cookies = match cached {
            Some(cookies) => cookies,
            None => {
                let fetched = self.fetch_priming_cookies().await;
                if let Some(cookies) = &fetched {
                    let mut cache = self.shared.cookie_cache.lock().unwrap();
                    cache.store(cookies.clone(), now_epoch_ms());
                }
                fetched.unwrap_or_default()
            }
        };
        let mut jar = self.jar.lock().unwrap();
        let _ = prime_window_cookies(
            &mut jar,
            &cookies,
            visitor_id,
            device_mid,
            now_epoch_ms() as i64,
        );
    }

    async fn fetch_priming_cookies(&self) -> Option<Vec<String>> {
        let response = tokio::time::timeout(
            Duration::from_secs(15),
            self.client
                .get("https://zcode.z.ai/")
                .header("user-agent", self.fp.user_agent)
                .header(
                    "sec-ch-ua",
                    format!(
                        "\"Chromium\";v=\"{}\", \"Not)A;Brand\";v=\"24\"",
                        self.fp.ua_major
                    ),
                )
                .header("sec-ch-ua-mobile", "?0")
                .header("sec-ch-ua-platform", "\"Linux\"")
                .header("accept-language", "en-US,en;q=0.9")
                .send(),
        )
        .await
        .ok()?
        .ok()?;
        let cookies: Vec<String> = response
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        Some(cookies)
    }

    /// Enable Fetch interception on the page and spawn the handler loop.
    /// Returns a handle that aborts the loop when dropped/aborted.
    pub async fn attach(
        self: Arc<Self>,
        page: &Page,
    ) -> Result<tokio::task::JoinHandle<()>, String> {
        let mut events = page
            .event_listener::<EventRequestPaused>()
            .await
            .map_err(|e| format!("captcha funnel event listener: {e}"))?;
        let patterns = vec![
            RequestPattern::builder().url_pattern("http://*").build(),
            RequestPattern::builder().url_pattern("https://*").build(),
        ];
        page.execute(
            EnableParams::builder()
                .patterns(patterns)
                .handle_auth_requests(false)
                .build(),
        )
        .await
        .map_err(|e| format!("Fetch.enable: {e}"))?;
        let page = page.clone();
        Ok(tokio::spawn(async move {
            while let Some(event) = events.next().await {
                let funnel = self.clone();
                let page = page.clone();
                // Concurrent: SDK fires parallel XHRs; serialising them
                // would change timing and could stall the solve.
                tokio::spawn(async move {
                    funnel.handle(&page, &event).await;
                });
            }
        }))
    }

    async fn handle(&self, page: &Page, event: &EventRequestPaused) {
        let request = &event.request;
        let url = request.url.clone();
        let method = request.method.clone();
        self.log.lock().unwrap().note(RequestLogEntry {
            at_ms: now_epoch_ms(),
            method: method.clone(),
            url: url.clone(),
            sync: false,
        });

        // --- alicdn CDN cache (original interceptor decision) ---
        let cached = {
            let mut cdn = self.shared.cdn.lock().unwrap();
            let body = cdn.get_cached_body(&url);
            match body {
                Some(body)
                    if url.to_ascii_lowercase().contains(".js")
                        && !cached_js_looks_valid(&body) =>
                {
                    cdn.evict(&url);
                    None
                }
                other => other,
            }
        };
        let decision =
            crate::interceptor_decision(&url, false, self.bypass_pe_cache, cached.is_some());
        if let InterceptorDecision::ServeCached { content_type } = decision {
            if let Some(body) = cached {
                self.note_pe_url(&url);
                let patched = patch_pe_bundle(&body, &url, self.pe_patch_enabled);
                self.fulfill(
                    page,
                    event,
                    200,
                    "OK",
                    &[("content-type".into(), content_type.to_string())],
                    &patched,
                )
                .await;
                return;
            }
        }

        // --- passthrough fetch ---
        match self.passthrough(event).await {
            Ok((status, headers, body)) => {
                if status == 200 && url.to_ascii_lowercase().contains("alicdn.com") {
                    let mut cdn = self.shared.cdn.lock().unwrap();
                    let _ = cdn.store_body(&url, &body);
                    drop(cdn);
                    self.note_pe_url(&url);
                }
                let shaped = shape_response_headers(&headers, body.len());
                self.fulfill(page, event, status, "", &shaped, &body).await;
            }
            Err(_message) => {
                // Original: synthetic 503, SDK sees an HTTP failure.
                self.fulfill(page, event, 503, "passthrough failed", &[], &[])
                    .await;
            }
        }
    }

    fn note_pe_url(&self, url: &str) {
        if url.contains("dynamicJS/") {
            *self.shared.last_pe_url.lock().unwrap() = Some(url.to_string());
        }
    }

    async fn passthrough(
        &self,
        event: &EventRequestPaused,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String> {
        let request = &event.request;
        let url = &request.url;
        let method: reqwest::Method = request
            .method
            .parse()
            .map_err(|_| format!("unsupported method {}", request.method))?;
        // Original request headers arrive as a JSON object.
        let original_headers: Vec<(String, String)> = match request.headers.inner() {
            serde_json::Value::Object(map) => map
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect(),
            _ => Vec::new(),
        };
        let cookie = {
            let mut jar = self.jar.lock().unwrap();
            cookie_header(&mut jar, url, false, now_epoch_ms() as i64)
        };
        let shaped = shape_request_headers(
            &self.fp,
            &request.method,
            url,
            &original_headers,
            cookie.as_deref(),
        );
        let mut builder = self.client.request(method, url);
        for (name, value) in &shaped {
            builder = builder.header(name, value);
        }
        if let Some(entries) = &request.post_data_entries {
            let mut body: Vec<u8> = Vec::new();
            for entry in entries {
                if let Some(bytes) = &entry.bytes {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(<chromiumoxide::Binary as AsRef<str>>::as_ref(bytes))
                        .map_err(|e| format!("post data decode: {e}"))?;
                    body.extend_from_slice(&decoded);
                }
            }
            if !body.is_empty() {
                builder = builder.body(body);
            }
        } else if request.has_post_data == Some(true) {
            // CDP omitted the body (too long): fail explicitly rather
            // than sending a truncated/empty POST the SDK would misread.
            return Err("request post data omitted by CDP (too large)".to_string());
        }
        let response = builder
            .send()
            .await
            .map_err(|e| format!("passthrough fetch {url}: {e}"))?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|s| (k.as_str().to_string(), s.to_string()))
            })
            .collect();
        let set_cookies: Vec<String> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        if !set_cookies.is_empty() {
            let mut jar = self.jar.lock().unwrap();
            store_set_cookies(&mut jar, url, &set_cookies, now_epoch_ms() as i64);
        }
        // Bounded body read (8 MiB cap, original readBoundedBody).
        let mut body: Vec<u8> = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| format!("passthrough body {url}: {e}"))?;
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err("captcha response exceeds byte limit".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, headers, body))
    }

    async fn fulfill(
        &self,
        page: &Page,
        event: &EventRequestPaused,
        status: u16,
        phrase: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) {
        let mut builder = FulfillRequestParams::builder()
            .request_id(event.request_id.clone())
            .response_code(status as i64)
            .body(base64::engine::general_purpose::STANDARD.encode(body));
        if !phrase.is_empty() {
            builder = builder.response_phrase(phrase);
        }
        let entries: Vec<HeaderEntry> = headers
            .iter()
            .map(|(k, v)| HeaderEntry::new(k.clone(), v.clone()))
            .collect();
        if !entries.is_empty() {
            builder = builder.response_headers(entries);
        }
        if let Ok(params) = builder.build() {
            // A failed fulfil (page navigated/closed mid-solve) is
            // not actionable here; the solve loop's deadline/stall
            // handling surfaces it.
            let _ = page.execute(params).await;
        }
    }
}

/// Map a funnel/egress error into the captcha error type.
pub fn egress_error(message: String) -> CaptchaError {
    CaptchaError::new(message)
}
