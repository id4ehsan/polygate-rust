//! Native in-process port of the 15 `identity.js` exports that stayed in
//! JS under the napi scaffold because record/diff cannot hold
//! env/clock/network/CSPRNG/void behaviour to recorded cases:
//! `selectVersion`, `sourceRef`, `resolveRelease`, `writeCachedSource`,
//! `refresh`, `ensureFresh`, `getToolList`, `__reset`,
//! `__setLastCheckTime`, `__setSessionPrefix`, `__setToolProfile`,
//! `extractCatalog`, `onGateRejection`, `createId`, `createSessionId`
//! (identity.js:363-2667). With the 30 recorded exports in the sibling
//! slices this is 45/45.
//!
//! The JS functions are `async` where they fetch; these are synchronous
//! Rust over an injectable [`Fetcher`] (the production one is reqwest
//! blocking). Callers on an async runtime should run `refresh` /
//! `resolve_release` / `extract_catalog` / `on_gate_rejection` via
//! `spawn_blocking`, exactly as with the synchronous server-rs core.
//! `ensure_fresh` spawns its own background thread, like the JS
//! fire-and-forget `refresh().catch(() => {})`.
//!
//! Everything nondeterministic is injected through [`Deps`]: [`Env`]
//! (process env + home dir + pid), [`Clock`] (`Date.now`), [`Fetcher`]
//! (`proxy.netFetch`), [`Rng`] (`crypto.randomFillSync`). The
//! `*_with(&Deps, ...)` forms are the testable core; the bare forms use
//! [`Deps::production`] (real env/time, reqwest+rustls, getrandom
//! CSPRNG). Tests must use mocks / `127.0.0.1:9`, never live endpoints.
//!
//! State is the shared module state in [`super::State`], so these exports
//! observe and mutate exactly what the 30 recorded exports see
//! (`getState`, `getModelFacts`, `getTools`, ...), and vice versa.
//!
//! Fidelity notes / deliberate divergences:
//! - JS captures `UPDATE_API_BASE`/`ATOM_URL`/`SOURCE_BASE`/`CHANNEL`/
//!   `DISTRIBUTION`/TTLs/timeouts/`GITHUB_API`/`REPO`/`CATALOG_URL` at
//!   module load; here they are re-read from the injected env per call
//!   (the precedent `getState`'s ttl/updateMode and `readCachedSource`'s
//!   cache dir already set). Env is immutable in production, so this is
//!   observable only to tests that mutate it mid-process — which is the
//!   point of injecting it.
//! - The boot warm-start (identity.js:2669-2685) runs once, on the first
//!   cutover export or explicit [`boot_warm_start`], mirroring JS import.
//!   The 30 recorded exports do not trigger it, preserving their
//!   recorded (cache-off) behaviour byte-for-byte; a cutover caller
//!   should call [`boot_warm_start`] at startup. `__reset` marks boot
//!   done without re-running it, as in JS.
//! - `proxy.netFetch` honours the panel-configured proxy; the production
//!   [`ReqwestFetcher`] is direct egress (system proxy disabled, like a
//!   bare `fetch`). A caller that needs panel-proxy egress injects a
//!   fetcher that applies it — that is the seam, not a silent default.
//! - Source files are fetched sequentially, not `Promise.allSettled`
//!   parallel; the resulting `fetchedFiles` map (and every downstream
//!   extraction) is identical, only wall-clock differs.
//! - Fetch/JSON error *messages* differ where JS surfaces runtime
//!   wording (`fetch failed`, V8/Bun `SyntaxError` text, abort
//!   `TimeoutError`): HTTP status errors keep the exact `HTTP <status>`
//!   form, timeouts map to `TimeoutError: The operation timed out.`,
//!   other transport failures to `TypeError: fetch failed`.
//! - Returned objects are clones; JS returns live references
//!   (`lastRelease`, tool profile entries) whose caller mutation would
//!   leak into module state. No in-tree caller relies on that.
//! - Refresh coalescing mirrors the `refreshInFlight` promise: a
//!   concurrent non-forced call waits and returns the same result; a
//!   forced call marks the in-flight refresh forced, waits, and only
//!   starts its own if the pending one neither updated nor read source.

#![forbid(unsafe_code)]

use super::recipe::{
    entries_of, get_prop, get_tool_names_from, get_tools_from, js_lower, js_trim, keys_of,
    read_prop, resolve_arg, spread_value, with_dynamic_description,
};
use super::versions::{
    cache_dir_from, cached_source_version, is_chat_catalog_model, is_valid_price,
    is_version_string, read_cached_catalog_at, read_cached_source_at, read_catalog_prices,
};
use super::*;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};

// --- Injectable dependencies -------------------------------------------------

/// `process.env` + `os.homedir()` + `process.pid`.
pub trait Env: Send + Sync {
    fn get(&self, key: &str) -> Option<String>;
    fn home_dir(&self) -> Option<PathBuf> {
        std::env::home_dir()
    }
    fn pid(&self) -> u32 {
        std::process::id()
    }
}

/// The real process environment.
pub struct SystemEnv;
impl Env for SystemEnv {
    fn get(&self, key: &str) -> Option<String> {
        // Node exposes env values as strings, lossily decoding non-UTF-8.
        std::env::var_os(key).map(|v| v.to_string_lossy().into_owned())
    }
}

/// `Date.now()` in milliseconds.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// The real wall clock.
pub struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// `crypto.randomFillSync`.
pub trait Rng: Send + Sync {
    fn fill_bytes(&self, buf: &mut [u8]) -> Result<(), String>;
}

/// OS CSPRNG via getrandom.
pub struct Csprng;
impl Rng for Csprng {
    fn fill_bytes(&self, buf: &mut [u8]) -> Result<(), String> {
        getrandom::fill(buf).map_err(|e| format!("Error: {e}"))
    }
}

/// One completed HTTP response (`res.ok` is `200..300`, as in JS).
#[derive(Clone, Debug)]
pub struct FetchResponse {
    pub status: u16,
    pub body: String,
}

impl FetchResponse {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// `proxy.netFetch(url, { signal: AbortSignal.timeout(timeoutMs), headers })`.
/// Implementations must honour `timeout_ms` (a non-positive/NaN timeout
/// from a malformed env value is passed through as `<= 0`; production
/// treats it as an immediate timeout, as `AbortSignal.timeout` would
/// fire at once). Errors are the JS rejection's `message`.
pub trait Fetcher: Send + Sync {
    fn fetch(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_ms: i64,
    ) -> Result<FetchResponse, String>;

    /// True for the fetcher the process booted with. JS guards the disk
    /// source cache with `global.fetch === BOOT_FETCH` so a test that
    /// replaced `fetch` does not silently read a cache written for the
    /// real network; an injected mock is therefore not a boot fetch.
    fn is_boot_fetch(&self) -> bool {
        false
    }
}

/// Bun `fetch` environment proxies (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY,
/// NO_PROXY bypass, non-http(s) values ignored). Without this, a
/// machine whose only egress is an env proxy works in the original
/// and fails every catalog fetch in the port.
pub fn apply_env_proxies(
    mut builder: reqwest::blocking::ClientBuilder,
) -> reqwest::blocking::ClientBuilder {
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .filter_map(|k| std::env::var(k).ok())
            .map(|v| v.trim().to_string())
            .find(|v| !v.is_empty())
    };
    let no_proxy = pick(&["no_proxy", "NO_PROXY"]);
    let all = pick(&["all_proxy", "ALL_PROXY"]);
    for (https, keys) in [
        (false, ["http_proxy", "HTTP_PROXY"].as_slice()),
        (true, ["https_proxy", "HTTPS_PROXY"].as_slice()),
    ] {
        let Some(url) = pick(keys).or_else(|| all.clone()) else {
            continue;
        };
        let lower = url.to_ascii_lowercase();
        let url = if lower.starts_with("http://") || lower.starts_with("https://") {
            url
        } else if url.contains("://") {
            continue;
        } else {
            format!("http://{url}")
        };
        let proxy = if https {
            reqwest::Proxy::https(url.as_str())
        } else {
            reqwest::Proxy::http(url.as_str())
        };
        if let Ok(mut proxy) = proxy {
            if let Some(np) = no_proxy.as_deref() {
                proxy = proxy.no_proxy(reqwest::NoProxy::from_string(np));
            }
            builder = builder.proxy(proxy);
        }
    }
    builder
}

/// `TypeError: fetch failed` plus kind/host/cause chain, so one log
/// line distinguishes DNS, proxy, TLS and reset failures.
pub fn fetch_error_detail(e: &reqwest::Error, url: &str) -> String {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else if e.is_request() {
        "request"
    } else {
        "transport"
    };
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    let mut causes: Vec<String> = Vec::new();
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(err) = source {
        let text = err.to_string();
        if !text.is_empty() && causes.last() != Some(&text) {
            causes.push(text);
        }
        source = err.source();
        if causes.len() >= 4 {
            break;
        }
    }
    let detail = if causes.is_empty() {
        e.to_string()
    } else {
        causes.join(": ")
    };
    if host.is_empty() {
        format!("TypeError: fetch failed ({kind}: {detail})")
    } else {
        format!("TypeError: fetch failed ({kind} to {host}: {detail})")
    }
}

/// Production fetcher: reqwest blocking + rustls, Bun-style env
/// proxies, native + webpki roots, redirects followed (reqwest
/// default). Bun's TLS fingerprint is not reproduced (same gap
/// server-rs records); if the gate fingerprints the handshake, this
/// is where it shows.
pub struct ReqwestFetcher;
impl Fetcher for ReqwestFetcher {
    fn fetch(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_ms: i64,
    ) -> Result<FetchResponse, String> {
        if timeout_ms <= 0 {
            return Err("TimeoutError: The operation timed out.".to_string());
        }
        let client = apply_env_proxies(
            reqwest::blocking::Client::builder()
                .no_proxy()
                .user_agent("Bun/1.4.4"),
        )
        .build()
        .map_err(|e| fetch_error_detail(&e, url))?;
        let mut request = client
            .get(url)
            .timeout(std::time::Duration::from_millis(timeout_ms as u64));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().map_err(|e| fetch_error_detail(&e, url))?;
        let status = response.status().as_u16();
        // `res.text()` / `res.json()` decode UTF-8 lossily.
        let body = response
            .bytes()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .map_err(|e| fetch_error_detail(&e, url))?;
        Ok(FetchResponse { status, body })
    }

    fn is_boot_fetch(&self) -> bool {
        true
    }
}

/// The injected environment/clock/fetcher/RNG bundle. Clone is cheap
/// (four `Arc`s); clones share fetcher identity, which the
/// `lastSyncedSource.fetchRef` check relies on — reuse one `Deps`
/// (or its clones) per process, as JS has one `global.fetch`.
#[derive(Clone)]
pub struct Deps {
    pub env: Arc<dyn Env>,
    pub clock: Arc<dyn Clock>,
    pub fetcher: Arc<dyn Fetcher>,
    pub rng: Arc<dyn Rng>,
}

impl Deps {
    pub fn new(
        env: Arc<dyn Env>,
        clock: Arc<dyn Clock>,
        fetcher: Arc<dyn Fetcher>,
        rng: Arc<dyn Rng>,
    ) -> Self {
        Deps {
            env,
            clock,
            fetcher,
            rng,
        }
    }

    /// Real env/time, reqwest fetcher, OS CSPRNG. Cached so fetcher
    /// identity (and therefore `lastSyncedSource` reuse) is stable.
    pub fn production() -> Self {
        static PRODUCTION: OnceLock<Deps> = OnceLock::new();
        PRODUCTION
            .get_or_init(|| {
                Deps::new(
                    Arc::new(SystemEnv),
                    Arc::new(SystemClock),
                    Arc::new(ReqwestFetcher),
                    Arc::new(Csprng),
                )
            })
            .clone()
    }

    fn fetch_id(&self) -> usize {
        Arc::as_ptr(&self.fetcher) as *const () as usize
    }

    fn now(&self) -> i64 {
        self.clock.now_ms()
    }
}

// --- Env-derived configuration (identity.js:46-108) ---------------------------

struct Config {
    update_api_base: String,
    atom_url: String,
    source_base: String,
    channel: String,
    distribution: String,
    ttl_ms: f64,
    handshake_timeout_ms: f64,
    source_timeout_ms: f64,
    gate_cooldown_ms: f64,
    github_api: String,
    repo: String,
    catalog_url: String,
    /// True when `OPENCODE_CATALOG_URL` pinned the catalog: the 2.6.3
    /// v2.0 -> legacy fallback must not second-guess an explicit URL.
    catalog_url_from_env: bool,
}

/// JS `parseInt(s, 10)`: leading whitespace/sign/digits, NaN if none.
fn parse_int10(s: &str) -> f64 {
    let t = s.trim_start_matches(|c: char| {
        matches!(
            c,
            '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{feff}'
        )
    });
    let (sign, digits) = match t.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, t.strip_prefix('+').unwrap_or(t)),
    };
    let taken: String = digits.chars().take_while(char::is_ascii_digit).collect();
    if taken.is_empty() {
        return f64::NAN;
    }
    sign * taken.parse::<f64>().unwrap_or(f64::NAN)
}

impl Config {
    fn from_env(env: &dyn Env) -> Self {
        // `process.env.X || default`: empty string is falsy and falls through.
        let pick = |keys: &[&str], default: &str| -> String {
            for key in keys {
                if let Some(v) = env.get(key)
                    && !v.is_empty()
                {
                    return v;
                }
            }
            default.to_string()
        };
        Config {
            update_api_base: pick(
                &["OPENCODE_UPDATE_API_BASE"],
                "https://opencode.ai/update/api",
            ),
            atom_url: pick(
                &["OPENCODE_RELEASES_ATOM_URL"],
                "https://github.com/anomalyco/opencode/releases.atom",
            ),
            source_base: pick(
                &["OPENCODE_SOURCE_BASE"],
                "https://raw.githubusercontent.com/anomalyco/opencode",
            ),
            channel: pick(&["OPENCODE_CHANNEL"], "latest"),
            distribution: pick(&["OPENCODE_DISTRIBUTION"], "npm"),
            ttl_ms: parse_int10(&pick(&["IDENTITY_TTL_MS"], "900000")),
            handshake_timeout_ms: parse_int10(&pick(
                &["HANDSHAKE_TIMEOUT_MS", "IDENTITY_FETCH_TIMEOUT_MS"],
                "6000",
            )),
            source_timeout_ms: parse_int10(&pick(&["IDENTITY_SOURCE_TIMEOUT_MS"], "8000")),
            gate_cooldown_ms: parse_int10(&pick(&["GATE_REFRESH_COOLDOWN_MS"], "30000")),
            github_api: pick(&["OPENCODE_GITHUB_API"], "https://api.github.com"),
            repo: pick(&["OPENCODE_REPO"], "anomalyco/opencode"),
            catalog_url: pick(&["OPENCODE_CATALOG_URL"], DEFAULT_CATALOG_URL),
            catalog_url_from_env: env
                .get("OPENCODE_CATALOG_URL")
                .is_some_and(|v| !v.is_empty()),
        }
    }
}

/// `getUpdateMode()` (identity.js:76-82) over the injected env.
fn update_mode(env: &dyn Env) -> &'static str {
    let mode = env.get("UPDATE_MODE").unwrap_or_default();
    let mode = if mode.is_empty() {
        "reactive".to_string()
    } else {
        mode
    };
    if js_trim(&js_lower(&mode)) == "always" {
        "always"
    } else {
        "reactive"
    }
}

/// JS `encodeURIComponent`.
fn encode_uri_component(s: &str) -> String {
    let mut out = String::new();
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn timeout_i64(ms: f64) -> i64 {
    if ms.is_nan() {
        0
    } else if ms >= i64::MAX as f64 {
        i64::MAX
    } else if ms <= i64::MIN as f64 {
        i64::MIN
    } else {
        ms as i64
    }
}

// --- Cache paths over injected env (identity.js:114-133) ----------------------

fn cache_dir(deps: &Deps) -> Option<PathBuf> {
    cache_dir_from(deps.env.get("OPENCODE_CACHE_DIR"), deps.env.home_dir())
}
fn catalog_cache_file(deps: &Deps) -> Option<PathBuf> {
    cache_dir(deps).map(|dir| dir.join("catalog.json"))
}
fn source_cache_file(deps: &Deps) -> Option<PathBuf> {
    cache_dir(deps).map(|dir| dir.join("source-recipe.json"))
}

fn read_cached_catalog(deps: &Deps) -> Value {
    read_cached_catalog_at(catalog_cache_file(deps))
}
fn read_cached_source(deps: &Deps, expected_ref: &Value) -> Value {
    read_cached_source_at(source_cache_file(deps), expected_ref)
}

/// `writeCachedCatalog` (identity.js:1171-1186): tmp file + rename,
/// every failure swallowed.
fn write_cached_catalog(deps: &Deps, json: &Value) {
    let (Some(dir), Some(file)) = (cache_dir(deps), catalog_cache_file(deps)) else {
        return;
    };
    let tmp = PathBuf::from(format!("{}.tmp.{}", file.display(), deps.env.pid()));
    let body = json_stringify(json).unwrap_or_else(|| "undefined".to_string());
    if std::fs::create_dir_all(&dir).is_ok()
        && std::fs::write(&tmp, body).is_ok()
        && std::fs::rename(&tmp, &file).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
}

// --- Fetch helpers (identity.js:391-434) ---------------------------------------

fn fetch_json(deps: &Deps, url: &str, timeout_ms: f64) -> Result<Value, String> {
    // Bridge 2.6.3: `accept: */*` plus the CLI user-agent, on every
    // fetchJson (update API and catalog alike).
    let user_agent = super::recipe::get_user_agent()
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "opencode/latest/2.6.3/cli".to_string());
    let res = deps.fetcher.fetch(
        url,
        &[
            ("accept".to_string(), "*/*".to_string()),
            ("user-agent".to_string(), user_agent),
        ],
        timeout_i64(timeout_ms),
    )?;
    if !res.ok() {
        return Err(format!("HTTP {}", res.status));
    }
    // `res.json()`: V8/Bun SyntaxError wording is not reproduced.
    let mut de = serde_json::Deserializer::from_str(&res.body);
    de.disable_recursion_limit();
    let value = <Value as serde::Deserialize>::deserialize(&mut de)
        .map_err(|e| format!("SyntaxError: {e}"))?;
    de.end().map_err(|e| format!("SyntaxError: {e}"))?;
    Ok(value)
}

fn fetch_text(deps: &Deps, url: &str, timeout_ms: f64) -> Result<String, String> {
    let res = deps.fetcher.fetch(url, &[], timeout_i64(timeout_ms))?;
    if !res.ok() {
        return Err(format!("HTTP {}", res.status));
    }
    Ok(res.body)
}

/// `listSourceDir` (identity.js:415-434): every failure is `[]`.
fn list_source_dir(deps: &Deps, cfg: &Config, dir: &str, ref_: &str) -> Vec<String> {
    let url = format!(
        "{}/repos/{}/contents/{}?ref={}",
        cfg.github_api,
        cfg.repo,
        dir,
        encode_uri_component(ref_)
    );
    let Ok(res) = deps.fetcher.fetch(
        &url,
        &[(
            "accept".to_string(),
            "application/vnd.github+json".to_string(),
        )],
        timeout_i64(cfg.source_timeout_ms),
    ) else {
        return Vec::new();
    };
    if !res.ok() {
        return Vec::new();
    }
    let Ok(json) = serde_json::from_str::<Value>(&res.body) else {
        return Vec::new();
    };
    let Value::Array(entries) = json else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in &entries {
        if !truthy(entry) || get_prop(entry, "type").as_str() != Some("file") {
            continue;
        }
        let name = get_prop(entry, "name");
        // `/^[a-z0-9-]+\.ts$/i.test(e.name)` coerces; `.replace` then
        // throws on a non-string, which the outer catch turns into [].
        let coerced = js_string(&name);
        let stem = coerced.strip_suffix(".ts").or_else(|| {
            coerced
                .get(coerced.len().saturating_sub(3)..)
                .filter(|tail| tail.eq_ignore_ascii_case(".ts"))
                .map(|_| &coerced[..coerced.len() - 3])
        });
        let Some(stem) = stem.filter(|stem| {
            !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }) else {
            continue;
        };
        if !name.is_string() {
            return Vec::new();
        }
        out.push(stem.to_string());
    }
    out
}

// --- Boot warm-start (identity.js:2669-2685) -----------------------------------

/// Run the module-load warm-start once: apply the cached catalog, then
/// the cached source recipe. Later calls are no-ops (JS runs it at
/// import only). Returns whether this call ran it.
pub fn boot_warm_start_with(deps: &Deps) -> bool {
    let already = with_state(|s| {
        let done = s.boot_done;
        s.boot_done = true;
        done
    });
    if already {
        return false;
    }
    let boot_catalog = read_cached_catalog(deps);
    if truthy(&boot_catalog)
        && let Ok(parsed) = super::versions::parse_catalog_data(boot_catalog)
    {
        let _ = super::recipe::apply_recipe(parsed, Value::Null, undefined());
    }
    let boot_source = read_cached_source(deps, &Value::Null);
    if truthy(&boot_source) {
        let extracted = get_prop(&boot_source, "extracted");
        if truthy(&extracted) {
            let ref_ = get_prop(&boot_source, "ref");
            let _ = super::recipe::apply_recipe(
                extracted.clone(),
                ref_.clone(),
                json!({
                    "toolsVersion": cached_source_version(&boot_source),
                    "toolsRef": ref_,
                }),
            );
            if let Some(ref_str) = ref_.as_str() {
                with_state(|s| {
                    s.last_synced_source = Some(SyncedSource {
                        ref_: ref_str.to_string(),
                        extracted,
                        fetch_id: deps.fetch_id(),
                    });
                });
            }
        }
    }
    true
}

/// [`boot_warm_start_with`] over [`Deps::production`].
pub fn boot_warm_start() -> bool {
    boot_warm_start_with(&Deps::production())
}

/// Test hook (not a JS export): forget that boot ran, so a test can
/// simulate a fresh process import against a fixture cache. Production
/// code must not call this; JS has no equivalent.
pub fn reset_boot_flag_for_tests() {
    with_state(|s| s.boot_done = false);
}

fn ensure_boot(deps: &Deps) {
    boot_warm_start_with(deps);
}

// --- selectVersion / sourceRef (identity.js:363-390) ---------------------------

/// `selectVersion(versions)`: first version, or first in the
/// `OPENCODE_MAJOR`-pinned major; `null` when none.
pub fn select_version_with(deps: &Deps, versions: Value) -> Result<Value, String> {
    ensure_boot(deps);
    let Value::Array(versions) = &versions else {
        return Ok(Value::Null);
    };
    if versions.is_empty() {
        return Ok(Value::Null);
    }
    if let Some(pinned) = deps.env.get("OPENCODE_MAJOR")
        && !pinned.is_empty()
        && pinned.bytes().all(|b| b.is_ascii_digit())
    {
        for version in versions {
            let Some(text) = version.as_str() else {
                // `v.split(".")` on a non-string.
                return Err(format!(
                    "TypeError: {}.split is not a function",
                    js_string(version)
                ));
            };
            if text.split('.').next() == Some(pinned.as_str()) {
                return Ok(version.clone());
            }
        }
        return Ok(Value::Null);
    }
    Ok(versions[0].clone())
}

/// [`select_version_with`] over [`Deps::production`].
pub fn select_version(versions: Value) -> Result<Value, String> {
    select_version_with(&Deps::production(), versions)
}

/// `sourceRef(release)`: sha, else `v<version>`, else
/// `OPENCODE_SOURCE_REF` or `"dev"`.
pub fn source_ref_with(deps: &Deps, release: Value) -> Result<Value, String> {
    ensure_boot(deps);
    if truthy(&release) {
        let sha = get_prop(&release, "sha");
        if truthy(&sha) {
            return Ok(sha);
        }
        let version = get_prop(&release, "version");
        if truthy(&version) {
            return Ok(Value::String(format!("v{}", js_string(&version))));
        }
    }
    Ok(Value::String(
        deps.env
            .get("OPENCODE_SOURCE_REF")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "dev".to_string()),
    ))
}

/// [`source_ref_with`] over [`Deps::production`].
pub fn source_ref(release: Value) -> Result<Value, String> {
    source_ref_with(&Deps::production(), release)
}

// --- resolveRelease (identity.js:436-496) ---------------------------------------

/// `resolveRelease(currentVersion = recipe.version)`: update-API
/// handshake, Atom-feed fallback, stale last-known release. Never
/// rejects; failure is reported in the returned object.
pub fn resolve_release_with(deps: &Deps, current_version: Value) -> Result<Value, String> {
    ensure_boot(deps);
    let cfg = Config::from_env(deps.env.as_ref());
    let current_version = if is_undefined(&current_version) {
        with_state(|s| get_prop(&s.recipe, "version"))
    } else {
        current_version
    };
    let channel = deps
        .env
        .get("OPENCODE_CHANNEL")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| cfg.channel.clone());
    let current = if truthy(&current_version) {
        js_string(&current_version)
    } else {
        "0.0.0".to_string()
    };
    let url = format!(
        "{}/{}/cli/{}?current={}",
        cfg.update_api_base,
        encode_uri_component(&channel),
        encode_uri_component(&cfg.distribution),
        encode_uri_component(&current)
    );
    let primary = fetch_json(deps, &url, cfg.handshake_timeout_ms).and_then(|data| {
        let version = get_prop(&data, "version");
        let Some(version) = version.as_str().map(str::to_string) else {
            return Err("update service returned no version".to_string());
        };
        let github = get_prop(&get_prop(&data, "metadata"), "github");
        let github = if truthy(&github) { github } else { json!({}) };
        let sha = get_prop(&github, "sha");
        let sha = match sha.as_str() {
            Some(text)
                if (7..=40).contains(&text.len())
                    && text.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                Value::String(text.to_string())
            }
            _ => Value::Null,
        };
        let release_channel = get_prop(&data, "channel");
        let mut release = Map::new();
        release.insert("version".to_string(), Value::String(version));
        release.insert("sha".to_string(), sha);
        release.insert(
            "minimum".to_string(),
            Value::Bool(get_prop(&data, "minimum") == Value::Bool(true)),
        );
        release.insert(
            "active".to_string(),
            Value::Bool(get_prop(&data, "active") != Value::Bool(false)),
        );
        release.insert(
            "channel".to_string(),
            if truthy(&release_channel) {
                release_channel
            } else {
                Value::String(channel.clone())
            },
        );
        release.insert("source".to_string(), json!("update-api"));
        release.insert("resolvedAt".to_string(), Value::from(deps.now()));
        release.insert("stale".to_string(), Value::Bool(false));
        Ok(Value::Object(release))
    });
    match primary {
        Ok(release) => {
            with_state(|s| s.last_release = release.clone());
            Ok(release)
        }
        Err(primary_err) => {
            let feed = fetch_text(deps, &cfg.atom_url, cfg.handshake_timeout_ms).and_then(|text| {
                let versions = super::versions::parse_versions(Value::String(text))?;
                let version = select_version_with(deps, versions)?;
                if !truthy(&version) {
                    return Err("no version found in release feed".to_string());
                }
                Ok(version)
            });
            match feed {
                Ok(version) => {
                    let mut release = Map::new();
                    release.insert("version".to_string(), version);
                    release.insert("sha".to_string(), Value::Null);
                    release.insert("minimum".to_string(), Value::Bool(false));
                    release.insert("active".to_string(), Value::Bool(true));
                    release.insert("channel".to_string(), Value::String(channel));
                    release.insert("source".to_string(), json!("atom-feed"));
                    release.insert("resolvedAt".to_string(), Value::from(deps.now()));
                    release.insert("stale".to_string(), Value::Bool(false));
                    release.insert(
                        "degraded".to_string(),
                        Value::String(format!("update-api: {primary_err}")),
                    );
                    let release = Value::Object(release);
                    with_state(|s| s.last_release = release.clone());
                    Ok(release)
                }
                Err(feed_err) => {
                    let error = format!("update-api: {primary_err}; atom-feed: {feed_err}");
                    let last = with_state(|s| s.last_release.clone());
                    if truthy(&last) {
                        // `{ ...lastRelease, stale: true, error }` — the
                        // stored release itself is not updated.
                        let mut stale = match spread_value(&last) {
                            Value::Object(map) => map,
                            _ => Map::new(),
                        };
                        stale.insert("stale".to_string(), Value::Bool(true));
                        stale.insert("error".to_string(), Value::String(error));
                        Ok(Value::Object(stale))
                    } else {
                        Ok(json!({
                            "version": null,
                            "sha": null,
                            "minimum": false,
                            "active": true,
                            "channel": channel,
                            "source": "none",
                            "resolvedAt": null,
                            "stale": true,
                            "error": error,
                        }))
                    }
                }
            }
        }
    }
}

/// [`resolve_release_with`] over [`Deps::production`].
pub fn resolve_release(current_version: Value) -> Result<Value, String> {
    resolve_release_with(&Deps::production(), current_version)
}

// --- writeCachedSource (identity.js:1215-1230) -----------------------------------

/// `writeCachedSource(ref, extracted, version = null)`: tmp file +
/// rename into the cache dir; every failure swallowed; returns
/// `undefined`.
pub fn write_cached_source_with(
    deps: &Deps,
    ref_: Value,
    extracted: Value,
    version: Value,
) -> Result<Value, String> {
    ensure_boot(deps);
    if !truthy(&ref_) || !truthy(&extracted) || type_of(&extracted) != "object" {
        return Ok(undefined());
    }
    let (Some(dir), Some(file)) = (cache_dir(deps), source_cache_file(deps)) else {
        return Ok(undefined());
    };
    let release = match version.as_str() {
        Some(text) if is_version_string(text) => Some(text.to_string()),
        _ => None,
    };
    let mut payload = Map::new();
    payload.insert("cacheVersion".to_string(), json!(1));
    payload.insert("ref".to_string(), ref_);
    if let Some(release) = release {
        payload.insert("version".to_string(), Value::String(release));
    }
    payload.insert("extracted".to_string(), extracted);
    payload.insert("savedAt".to_string(), Value::from(deps.now()));
    let body = json_stringify(&Value::Object(payload)).unwrap_or_else(|| "undefined".to_string());
    let tmp = PathBuf::from(format!("{}.tmp.{}", file.display(), deps.env.pid()));
    if std::fs::create_dir_all(&dir).is_ok()
        && std::fs::write(&tmp, body).is_ok()
        && std::fs::rename(&tmp, &file).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(undefined())
}

/// [`write_cached_source_with`] over [`Deps::production`].
pub fn write_cached_source(ref_: Value, extracted: Value, version: Value) -> Result<Value, String> {
    write_cached_source_with(&Deps::production(), ref_, extracted, version)
}

// --- extractCatalog (identity.js:1326-1367) ---------------------------------------

/// Destructure an options argument the way JS does: `undefined` takes
/// the `{}` default, `null` throws, anything else reads properties.
fn destructure_opts(opts: Value, prop: &str) -> Result<Value, String> {
    let opts = resolve_arg(opts, json!({}));
    if opts.is_null() {
        return Err(format!(
            "TypeError: Cannot destructure property '{prop}' of 'object null' as it is null."
        ));
    }
    Ok(opts)
}

/// `fetchCatalogJson` (bridge 2.6.3): the v2.0 catalog, falling back
/// to the legacy catalog only on HTTP 404/410 and only when the URL
/// was not pinned via `OPENCODE_CATALOG_URL`. The error text keeps the
/// `HTTP <status>` prefix (plus any diagnostics cause chain the
/// fetcher appended), so the match is on that prefix shape, exactly
/// as the JS `/\bHTTP (?:404|410)\b/` test on the message.
fn fetch_catalog_json(deps: &Deps, cfg: &Config) -> Result<Value, String> {
    match fetch_json(deps, &cfg.catalog_url, cfg.source_timeout_ms) {
        Ok(json) => Ok(json),
        Err(err) => {
            let gone = ["HTTP 404", "HTTP 410"].iter().any(|needle| {
                err.match_indices(needle).any(|(i, _)| {
                    let before_ok = i == 0
                        || !err.as_bytes()[i - 1].is_ascii_alphanumeric()
                            && err.as_bytes()[i - 1] != b'_';
                    let after = i + needle.len();
                    let after_ok = after >= err.len()
                        || !err.as_bytes()[after].is_ascii_alphanumeric()
                            && err.as_bytes()[after] != b'_';
                    before_ok && after_ok
                })
            });
            if !cfg.catalog_url_from_env && gone {
                fetch_json(deps, CATALOG_FALLBACK_URL, cfg.source_timeout_ms)
            } else {
                Err(err)
            }
        }
    }
}

/// `extractCatalog({ strict = false } = {})`: fetch + cache the provider
/// catalog, falling back to the cached copy offline. Strict mode
/// rethrows and validates pricing; non-strict never rejects.
pub fn extract_catalog_with(deps: &Deps, opts: Value) -> Result<Value, String> {
    ensure_boot(deps);
    let opts = destructure_opts(opts, "strict")?;
    let strict = truthy(&get_prop(&opts, "strict"));
    let cfg = Config::from_env(deps.env.as_ref());
    let fetched = fetch_catalog_json(deps, &cfg).and_then(|json| {
        if strict {
            let parsed = super::versions::parse_catalog_data(json.clone())?;
            if !truthy(&get_prop(&parsed, "catalogAuthoritative")) {
                return Err("Catalog response has no valid opencode.models map".to_string());
            }
            let models = get_prop(&get_prop(&json, "opencode"), "models");
            if let Value::Object(models) = &models {
                for model in models.values() {
                    // 2.6.3: non-chat models are skipped, and pricing
                    // is read from the v2.0 nested shape when present.
                    if !is_chat_catalog_model(model) {
                        continue;
                    }
                    if get_prop(model, "status").as_str() == Some("deprecated") {
                        continue;
                    }
                    let (input, output) = read_catalog_prices(model);
                    if !is_valid_price(&input) || !is_valid_price(&output) {
                        return Err("Catalog response contains invalid model pricing".to_string());
                    }
                }
            }
        }
        write_cached_catalog(deps, &json);
        Ok(json)
    });
    let (json, from_cache) = match fetched {
        Ok(json) => (json, false),
        Err(err) => {
            if strict {
                return Err(err);
            }
            let cached = read_cached_catalog(deps);
            if !truthy(&cached) {
                return Ok(json!({}));
            }
            (cached, true)
        }
    };
    let mut out = super::versions::parse_catalog_data(json)?;
    if from_cache && let Value::Object(map) = &mut out {
        map.insert("fromCache".to_string(), Value::Bool(true));
    }
    Ok(out)
}

/// [`extract_catalog_with`] over [`Deps::production`].
pub fn extract_catalog(opts: Value) -> Result<Value, String> {
    extract_catalog_with(&Deps::production(), opts)
}

// --- refresh (identity.js:1889-2145) ---------------------------------------------

const SOURCE_FILES: [(&str, &str); 4] = [
    ("identifier", "packages/schema/src/identifier.ts"),
    ("sessionId", "packages/schema/src/session-id.ts"),
    ("app", "packages/core/src/app.ts"),
    ("modelRequest", "packages/core/src/session/model-request.ts"),
];
const PLUGIN_DIR: &str = "packages/core/src/tool/plugin";
const CODEMODE_TOOL_FILE: &str = "packages/core/src/codemode/tool.ts";

/// Refresh coalescing, the `refreshInFlight` promise analogue.
struct RefreshSync {
    running: bool,
    claim: u64,
    result: Option<Value>,
}

fn refresh_sync() -> &'static (Mutex<RefreshSync>, Condvar) {
    static SYNC: OnceLock<(Mutex<RefreshSync>, Condvar)> = OnceLock::new();
    SYNC.get_or_init(|| {
        (
            Mutex::new(RefreshSync {
                running: false,
                claim: 0,
                result: None,
            }),
            Condvar::new(),
        )
    })
}

fn assign_all(target: &mut Map<String, Value>, source: &Value) {
    if let Ok(entries) = entries_of(source) {
        for (key, value) in entries {
            if key != "__proto__" {
                target.insert(key, value);
            }
        }
    }
}

/// `new URL(rel, "https://x/<dir>/").pathname` without the leading `/`:
/// resolve `.`/`..` segments against the directory, clamped at root.
fn resolve_url_path(dir: &str, rel: &str) -> String {
    let mut segments: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for segment in rel.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    segments.join("/")
}

/// JS `String.replace` `$-substitution` for a regex match, first match
/// only, with the fancy-regex lookahead the txt-description rewrite
/// needs (`\b<var>\b(?!\s+from)`, identity.js:2078-2081).
fn replace_var_with_literal(source: &str, var_name: &str, literal: &str) -> String {
    let pattern = format!(r"\b{}\b(?!\s+from)", regex::escape(var_name));
    // JS interpolates varName unescaped; it is an identifier extracted
    // from source, so escaping only differs for non-identifier names,
    // which extractToolFromSource cannot produce.
    let Ok(re) = fancy_regex::Regex::new(&pattern) else {
        return source.to_string();
    };
    let Ok(Some(m)) = re.find(source) else {
        return source.to_string();
    };
    let mut replacement = String::new();
    let mut chars = literal.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            match chars.peek() {
                Some('$') => {
                    chars.next();
                    replacement.push('$');
                }
                Some('&') => {
                    chars.next();
                    replacement.push_str(m.as_str());
                }
                Some('`') => {
                    chars.next();
                    replacement.push_str(&source[..m.start()]);
                }
                Some('\'') => {
                    chars.next();
                    replacement.push_str(&source[m.end()..]);
                }
                _ => replacement.push('$'),
            }
        } else {
            replacement.push(c);
        }
    }
    format!(
        "{}{}{}",
        &source[..m.start()],
        replacement,
        &source[m.end()..]
    )
}

/// The refresh body (the async IIFE assigned to `refreshInFlight`).
/// Errors are returned as the JS catch result, never as `Err`, except
/// for port-internal failures JS would also surface through that catch.
fn refresh_body(deps: &Deps, cfg: &Config, force: bool, recheck: bool, my_gen: i64) -> Value {
    match refresh_body_inner(deps, cfg, force, recheck, my_gen) {
        Ok(result) => result,
        Err(message) => {
            with_state(|s| {
                if s.refresh_gen == my_gen {
                    s.last_refresh_error = Value::String(message.clone());
                }
            });
            json!({ "updated": false, "error": message })
        }
    }
}

/// identity.js fetches the source set with `Promise.allSettled`
/// (parallel, order preserved). Sequential fetching made a forced
/// refresh take minutes on a slow egress (~30 files × per-file
/// latency/timeout) where the original takes seconds, so a stale
/// identity effectively never healed. Fetch in parallel threads,
/// results in input order.
fn fetch_texts_parallel(
    deps: &Deps,
    cfg: &Config,
    ref_: &str,
    files: &[(String, String)],
) -> Vec<Result<String, String>> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|(_, file_path)| {
                let url = format!("{}/{}/{}", cfg.source_base, ref_, file_path);
                let timeout = cfg.source_timeout_ms;
                scope.spawn(move || fetch_text(deps, &url, timeout))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("fetch thread panicked".into())))
            .collect()
    })
}

fn gen_is_current(my_gen: i64) -> bool {
    with_state(|s| s.refresh_gen == my_gen)
}

fn refresh_body_inner(
    deps: &Deps,
    cfg: &Config,
    force: bool,
    recheck: bool,
    my_gen: i64,
) -> Result<Value, String> {
    let recipe_version = with_state(|s| get_prop(&s.recipe, "version"));
    let release = resolve_release_with(deps, recipe_version)?;
    let latest = get_prop(&release, "version");
    if !truthy(&latest) {
        let error = get_prop(&release, "error");
        return Err(if truthy(&error) {
            js_string(&error)
        } else {
            "handshake resolved no version".to_string()
        });
    }
    if !gen_is_current(my_gen) {
        return Ok(json!({ "updated": false, "reason": "reset" }));
    }
    let (current_version, free_empty, in_flight_forced) = with_state(|s| {
        s.last_check_time = Value::from(deps.now());
        s.last_refresh_error = if truthy(&get_prop(&release, "stale")) {
            let error = get_prop(&release, "error");
            if truthy(&error) {
                error
            } else {
                json!("handshake stale")
            }
        } else {
            Value::Null
        };
        (
            get_prop(&s.recipe, "version"),
            s.free_models.is_empty(),
            s.refresh_in_flight_forced,
        )
    });
    let cmp = js_number(&super::versions::compare_versions(
        latest.clone(),
        current_version.clone(),
    )?);
    if cmp < 0.0 {
        return Ok(json!({
            "updated": false,
            "version": current_version,
            "reason": format!("newer-local:{}", js_string(&current_version)),
        }));
    }
    let mode = update_mode(deps.env.as_ref());
    let forced_by_upstream = get_prop(&release, "minimum") == Value::Bool(true);
    let is_forced = force || in_flight_forced;
    let should_adopt = cmp > 0.0 && (is_forced || mode == "always" || forced_by_upstream);

    if cmp == 0.0 && !is_forced {
        if recheck || free_empty {
            let catalog = extract_catalog_with(deps, undefined())?;
            if !gen_is_current(my_gen) {
                return Ok(json!({ "updated": false, "reason": "reset" }));
            }
            let _ = super::recipe::apply_recipe(catalog, Value::Null, undefined());
        }
        return Ok(json!({
            "updated": false,
            "version": with_state(|s| get_prop(&s.recipe, "version")),
            "reason": "up-to-date",
        }));
    }
    if cmp > 0.0 && !should_adopt {
        if recheck || free_empty {
            let catalog = extract_catalog_with(deps, undefined())?;
            if !gen_is_current(my_gen) {
                return Ok(json!({ "updated": false, "reason": "reset" }));
            }
            let _ = super::recipe::apply_recipe(catalog, Value::Null, undefined());
        }
        with_state(|s| s.last_available = latest.clone());
        return Ok(json!({
            "updated": false,
            "version": with_state(|s| get_prop(&s.recipe, "version")),
            "available": latest,
            "reason": format!("available-not-adopted:{mode}"),
        }));
    }
    with_state(|s| s.last_available = Value::Null);

    let ref_value = source_ref_with(deps, release.clone())?;
    let ref_ = js_string(&ref_value);
    let mut update = Map::new();
    update.insert("version".to_string(), latest.clone());
    let mut source_read = false;
    let mut tools_origin = json!({});

    let disk_cached = if deps.fetcher.is_boot_fetch()
        || deps
            .env
            .get("OPENCODE_CACHE_DIR")
            .is_some_and(|v| !v.is_empty())
    {
        read_cached_source(deps, &Value::String(ref_.clone()))
    } else {
        Value::Null
    };
    let synced = with_state(|s| {
        s.last_synced_source.as_ref().and_then(|synced| {
            (synced.ref_ == ref_ && synced.fetch_id == deps.fetch_id())
                .then(|| synced.extracted.clone())
        })
    });
    if let Some(extracted) = synced {
        assign_all(&mut update, &extracted);
        source_read = true;
    } else if truthy(&disk_cached) && truthy(&get_prop(&disk_cached, "extracted")) {
        let extracted = get_prop(&disk_cached, "extracted");
        assign_all(&mut update, &extracted);
        with_state(|s| {
            s.last_synced_source = Some(SyncedSource {
                ref_: ref_.clone(),
                extracted,
                fetch_id: deps.fetch_id(),
            });
        });
        source_read = true;
    } else {
        let discovered = list_source_dir(deps, cfg, PLUGIN_DIR, &ref_);
        let known_plugins = with_state(|s| {
            if !discovered.is_empty() {
                s.known_plugins = discovered;
            }
            s.known_plugins.clone()
        });
        let mut files_to_fetch: Vec<(String, String)> = SOURCE_FILES
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        files_to_fetch.push(("codemode".to_string(), CODEMODE_TOOL_FILE.to_string()));
        for name in &known_plugins {
            files_to_fetch.push((format!("tool:{name}"), format!("{PLUGIN_DIR}/{name}.ts")));
        }
        let mut fetched = Map::new();
        let mut settled_ok: HashMap<String, bool> = HashMap::new();
        let results = fetch_texts_parallel(deps, cfg, &ref_, &files_to_fetch);
        for ((key, _), result) in files_to_fetch.iter().zip(results) {
            match result {
                Ok(text) => {
                    fetched.insert(key.clone(), Value::String(text));
                    settled_ok.insert(key.clone(), true);
                    source_read = true;
                }
                Err(_) => {
                    settled_ok.insert(key.clone(), false);
                }
            }
        }
        // Cross-file schema references (identity.js:2027-2055).
        let mut ref_files: Vec<(String, String)> = Vec::new();
        let mut references_complete = true;
        let import_re = regex::Regex::new(r#"import\s+\{[^}]+\}\s+from\s+"(\.\.?/[^"]+)\.js""#)
            .map_err(|e| e.to_string())?;
        let workspace_re = regex::Regex::new(r#"from\s+"@opencode/([a-z-]+)/([a-z0-9-]+)""#)
            .map_err(|e| e.to_string())?;
        for (key, source) in fetched.clone() {
            if !key.starts_with("tool:") {
                continue;
            }
            let Some(source) = source.as_str() else {
                continue;
            };
            for captures in import_re.captures_iter(source) {
                let rel = captures.get(1).map_or("", |m| m.as_str());
                let stripped = rel
                    .strip_prefix("../")
                    .or_else(|| rel.strip_prefix("./"))
                    .unwrap_or(rel);
                let resolved = resolve_url_path(PLUGIN_DIR, &format!("{rel}.ts"));
                let map_key = format!("ref:{}", stripped.replace('/', "-"));
                if let Some(slot) = ref_files.iter_mut().find(|(k, _)| *k == map_key) {
                    slot.1 = resolved;
                } else {
                    ref_files.push((map_key, resolved));
                }
            }
            for captures in workspace_re.captures_iter(source) {
                let pkg = captures.get(1).map_or("", |m| m.as_str());
                let module = captures.get(2).map_or("", |m| m.as_str());
                let map_key = format!("ref:{pkg}-{module}");
                let resolved = format!("packages/{pkg}/src/{module}.ts");
                if let Some(slot) = ref_files.iter_mut().find(|(k, _)| *k == map_key) {
                    slot.1 = resolved;
                } else {
                    ref_files.push((map_key, resolved));
                }
            }
        }
        let ref_results = fetch_texts_parallel(deps, cfg, &ref_, &ref_files);
        for ((key, _), result) in ref_files.iter().zip(ref_results) {
            match result {
                Ok(text) => {
                    fetched.insert(key.clone(), Value::String(text));
                }
                Err(_) => references_complete = false,
            }
        }
        // Sibling `.txt` descriptions (identity.js:2057-2090).
        let mut txt_refs: Vec<(String, String, String)> = Vec::new();
        for (key, source) in fetched.clone() {
            if !key.starts_with("tool:") || !source.is_string() {
                continue;
            }
            let fallback = key.strip_prefix("tool:").unwrap_or(&key).to_string();
            let probe = super::schema::extract_tool_from_source(source, Value::String(fallback))?;
            if truthy(&probe) && truthy(&get_prop(&probe, "descriptionFile")) {
                txt_refs.push((
                    key,
                    js_string(&get_prop(&probe, "descriptionFile")),
                    js_string(&get_prop(&probe, "descriptionVar")),
                ));
            }
        }
        let txt_files: Vec<(String, String)> = txt_refs
            .iter()
            .map(|(key, file, _)| (key.clone(), resolve_url_path(PLUGIN_DIR, file)))
            .collect();
        let txt_results = fetch_texts_parallel(deps, cfg, &ref_, &txt_files);
        for ((key, _, var_name), result) in txt_refs.iter().zip(txt_results) {
            match result {
                Ok(text) => {
                    if let Some(Value::String(source)) = fetched.get(key).cloned() {
                        let literal = json_stringify(&Value::String(js_trim(&text).to_string()))
                            .unwrap_or_else(|| "\"\"".to_string());
                        fetched.insert(
                            key.clone(),
                            Value::String(replace_var_with_literal(&source, var_name, &literal)),
                        );
                    }
                }
                Err(_) => references_complete = false,
            }
        }

        if source_read {
            let extracted = super::recipe::extract_recipe(Value::Object(fetched.clone()))?;
            assign_all(&mut update, &extracted);
            let all_core_fetched = SOURCE_FILES.iter().all(|(key, _)| {
                fetched
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(|text| !text.is_empty())
            });
            let all_settled_ok = files_to_fetch
                .iter()
                .all(|(key, _)| settled_ok.get(key).copied().unwrap_or(false));
            if all_core_fetched && all_settled_ok && references_complete {
                with_state(|s| {
                    s.last_synced_source = Some(SyncedSource {
                        ref_: ref_.clone(),
                        extracted: extracted.clone(),
                        fetch_id: deps.fetch_id(),
                    });
                });
                let tools = get_prop(&extracted, "tools");
                if truthy(&tools) && keys_of(&tools).is_ok_and(|keys| !keys.is_empty()) {
                    write_cached_source_with(
                        deps,
                        Value::String(ref_.clone()),
                        extracted,
                        latest.clone(),
                    )?;
                }
            }
        } else {
            let fallback = {
                let by_ref = read_cached_source(deps, &Value::String(ref_.clone()));
                if truthy(&by_ref) {
                    by_ref
                } else {
                    read_cached_source(deps, &Value::Null)
                }
            };
            if truthy(&fallback) && truthy(&get_prop(&fallback, "extracted")) {
                assign_all(&mut update, &get_prop(&fallback, "extracted"));
                if get_prop(&fallback, "ref").as_str() != Some(ref_.as_str()) {
                    tools_origin = json!({
                        "toolsVersion": cached_source_version(&fallback),
                        "toolsRef": get_prop(&fallback, "ref"),
                    });
                }
            }
        }
    }

    let catalog = extract_catalog_with(deps, undefined())?;
    assign_all(&mut update, &catalog);
    if !gen_is_current(my_gen) {
        return Ok(json!({ "updated": false, "reason": "reset" }));
    }
    let changed = super::recipe::apply_recipe(
        Value::Object(update),
        Value::String(ref_.clone()),
        tools_origin,
    )?;
    if is_forced && source_read && !truthy(&get_prop(&release, "stale")) {
        with_state(|s| s.last_forced_refresh_time = Value::from(deps.now()));
    }
    let changed_len = match &changed {
        Value::Array(items) => items.len(),
        _ => 0,
    };
    Ok(json!({
        "updated": changed_len > 0,
        "changed": changed,
        "version": with_state(|s| get_prop(&s.recipe, "version")),
        "tag": ref_,
        "sourceRead": source_read,
        "release": {
            "version": get_prop(&release, "version"),
            "sha": get_prop(&release, "sha"),
            "source": get_prop(&release, "source"),
            "minimum": get_prop(&release, "minimum"),
        },
    }))
}

/// `refresh({ force = false, recheck = false } = {})`
/// (identity.js:1889-2145). See the module docs for coalescing.
pub fn refresh_with(deps: &Deps, opts: Value) -> Result<Value, String> {
    ensure_boot(deps);
    let opts = destructure_opts(opts, "force")?;
    let force = truthy(&get_prop(&opts, "force"));
    let recheck = truthy(&get_prop(&opts, "recheck"));
    if deps
        .env
        .get("OPENCODE_USER_AGENT")
        .is_some_and(|v| !v.is_empty())
    {
        return Ok(json!({ "updated": false, "reason": "pinned" }));
    }
    let cfg = Config::from_env(deps.env.as_ref());
    if !force && !recheck {
        let last_check = with_state(|s| js_number(&s.last_check_time));
        if (deps.now() as f64) - last_check < cfg.ttl_ms {
            return Ok(json!({ "updated": false, "reason": "fresh" }));
        }
    }

    let (lock, condvar) = refresh_sync();
    let claim = {
        let mut sync = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if !sync.running {
                sync.running = true;
                sync.claim += 1;
                break sync.claim;
            }
            if force {
                with_state(|s| s.refresh_in_flight_forced = true);
            }
            sync = condvar.wait(sync).unwrap_or_else(|e| e.into_inner());
            if !sync.running
                && let Some(result) = &sync.result
            {
                if !force {
                    return Ok(result.clone());
                }
                let pending = result.clone();
                if truthy(&get_prop(&pending, "updated"))
                    || truthy(&get_prop(&pending, "sourceRead"))
                {
                    return Ok(pending);
                }
                // Forced and the pending refresh did nothing: start our
                // own (loop re-checks `running`, another waiter may win).
            }
        }
    };

    let my_gen = with_state(|s| {
        s.refresh_in_flight = true;
        s.refresh_in_flight_forced = force;
        s.refresh_gen += 1;
        s.refresh_gen
    });
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        refresh_body(deps, &cfg, force, recheck, my_gen)
    }))
    .unwrap_or_else(|_| json!({ "updated": false, "error": "Rust panic in refresh" }));
    with_state(|s| {
        if s.refresh_gen == my_gen {
            s.refresh_in_flight = false;
            s.refresh_in_flight_forced = false;
        }
    });
    {
        let mut sync = lock.lock().unwrap_or_else(|e| e.into_inner());
        if sync.claim == claim {
            sync.running = false;
            sync.result = Some(result.clone());
        }
        condvar.notify_all();
    }
    Ok(result)
}

/// [`refresh_with`] over [`Deps::production`].
pub fn refresh(opts: Value) -> Result<Value, String> {
    refresh_with(&Deps::production(), opts)
}

/// `ensureFresh()` (identity.js:2146-2160): non-blocking freshness
/// check; kicks a background refresh when due.
pub fn ensure_fresh_with(deps: &Deps) -> Result<Value, String> {
    ensure_boot(deps);
    let cfg = Config::from_env(deps.env.as_ref());
    let last_check = with_state(|s| js_number(&s.last_check_time));
    if (deps.now() as f64) - last_check < cfg.ttl_ms {
        return Ok(json!({ "updated": false, "reason": "fresh" }));
    }
    if update_mode(deps.env.as_ref()) == "reactive" && last_check > 0.0 {
        return Ok(json!({ "updated": false, "reason": "reactive-idle" }));
    }
    let deps = deps.clone();
    std::thread::spawn(move || {
        let _ = refresh_with(&deps, undefined());
    });
    Ok(json!({ "updated": false, "reason": "refreshing-in-background" }))
}

/// [`ensure_fresh_with`] over [`Deps::production`].
pub fn ensure_fresh() -> Result<Value, String> {
    ensure_fresh_with(&Deps::production())
}

/// `onGateRejection(status, errType, errMsg, attempted = false)`
/// (identity.js:2186-2247): reactive self-heal on a gate rejection.
pub fn on_gate_rejection_with(
    deps: &Deps,
    status: Value,
    err_type: Value,
    err_msg: Value,
    attempted: Value,
) -> Result<Value, String> {
    ensure_boot(deps);
    let attempted = if is_undefined(&attempted) {
        false
    } else {
        truthy(&attempted)
    };
    if attempted {
        return Ok(json!({ "retry": false, "reason": "already-retried" }));
    }
    if super::versions::is_ip_abuse_rejection(status.clone(), err_msg.clone())? == Value::Bool(true)
    {
        return Ok(json!({ "retry": false, "reason": "ip-abuse", "terminal": true }));
    }
    let version_before = with_state(|s| get_prop(&s.recipe, "version"));
    let tools_before = stable_stringify(&super::recipe::get_tools()?);
    let floor = super::versions::parse_version_floor(err_msg)?;
    if truthy(&floor) {
        with_state(|s| s.version_floor = floor.clone());
        let current = with_state(|s| get_prop(&s.recipe, "version"));
        let cmp = js_number(&super::versions::compare_versions(current, floor.clone())?);
        if cmp < 0.0 {
            let tag = with_state(|s| s.last_source_tag.clone());
            let _ = super::recipe::apply_recipe(json!({ "version": floor }), tag, undefined());
        }
    }
    let cfg = Config::from_env(deps.env.as_ref());
    let last_forced = with_state(|s| js_number(&s.last_forced_refresh_time));
    if !truthy(&floor)
        && last_forced > 0.0
        && (deps.now() as f64) - last_forced < cfg.gate_cooldown_ms
    {
        return Ok(json!({
            "retry": false,
            "reason": "no-change",
            "cooldown": true,
            "status": status,
            "errType": err_type,
        }));
    }
    let result = refresh_with(deps, json!({ "force": true }))?;
    let tools_after = stable_stringify(&super::recipe::get_tools()?);
    let version_now = with_state(|s| get_prop(&s.recipe, "version"));
    let changed = get_prop(&result, "changed");
    let learned = version_now != version_before
        || tools_after != tools_before
        || matches!(&changed, Value::Array(items) if !items.is_empty());
    let reason = if truthy(&floor) {
        format!("version-floor:{}", js_string(&floor))
    } else if learned {
        let result_version = get_prop(&result, "version");
        format!(
            "updated:{}",
            js_string(if truthy(&result_version) {
                &result_version
            } else {
                &version_now
            })
        )
    } else {
        "no-change".to_string()
    };
    Ok(json!({
        "retry": learned,
        "reason": reason,
        "status": status,
        "errType": err_type,
    }))
}

/// [`on_gate_rejection_with`] over [`Deps::production`].
pub fn on_gate_rejection(
    status: Value,
    err_type: Value,
    err_msg: Value,
    attempted: Value,
) -> Result<Value, String> {
    on_gate_rejection_with(&Deps::production(), status, err_type, err_msg, attempted)
}

// --- getToolList (identity.js:2454-2522) ------------------------------------------

const CORE_TOOL_NAMES: [&str; 3] = ["read", "shell", "bash"];
const GATE_ANCHOR_TOOL_NAMES: [&str; 1] = ["read"];

/// `getToolList(flat = false, scope = null, modelId = null)`: the wire
/// tool list, `core` (minimum proven set) or `full` (derived profile),
/// with the gate anchor pinned last.
pub fn get_tool_list_with(
    deps: &Deps,
    flat: Value,
    scope: Value,
    model_id: Value,
) -> Result<Value, String> {
    ensure_boot(deps);
    let flat = resolve_arg(flat, Value::Bool(false));
    let scope = resolve_arg(scope, Value::Null);
    let model_id = resolve_arg(model_id, Value::Null);
    let (profile, dynamic_descriptions, tool_names) = with_state(|s| {
        (
            get_tools_from(s),
            s.dynamic_descriptions.clone(),
            get_tool_names_from(s),
        )
    });
    let available = keys_of(&profile)?;
    let mode = if truthy(&scope) {
        scope.clone()
    } else if let Some(env_scope) = deps.env.get("TOOL_PROFILE_SCOPE").filter(|v| !v.is_empty()) {
        Value::String(env_scope)
    } else {
        json!("core")
    };
    let in_profile = |name: &str| truthy(&get_prop(&profile, name));
    let mut ordered: Vec<String> = if mode.as_str() == Some("full") {
        let names = super::recipe::apply_tool_overrides(tool_names, model_id)?;
        let names: Vec<String> = match &names {
            Value::Array(items) => items.iter().map(js_string).collect(),
            _ => Vec::new(),
        };
        let filtered: Vec<String> = names.into_iter().filter(|n| in_profile(n)).collect();
        if filtered.is_empty() {
            available.clone()
        } else {
            filtered
        }
    } else {
        let core: Vec<String> = CORE_TOOL_NAMES
            .iter()
            .filter(|name| in_profile(name))
            .map(|name| name.to_string())
            .collect();
        if core.is_empty() {
            available.clone()
        } else {
            core
        }
    };
    for anchor in GATE_ANCHOR_TOOL_NAMES {
        if !ordered.iter().any(|name| name == anchor) {
            ordered.push(anchor.to_string());
        }
    }
    let defaults = default_tools();
    let mut out = Vec::new();
    for name in &ordered {
        let def = get_prop(&profile, name);
        let def = if truthy(&def) {
            def
        } else {
            get_prop(&defaults, name)
        };
        // `def.description` throws when neither profile nor defaults
        // carry the name (only reachable via a stale toolNames entry
        // that survived the profile filter as a truthy non-object).
        let description = read_prop(&def, "description")?;
        let description = with_dynamic_description(&dynamic_descriptions, name, description);
        let parameters = get_prop(&def, "parameters");
        if truthy(&flat) {
            out.push(json!({
                "type": "function",
                "name": name,
                "description": description,
                "parameters": parameters,
                "strict": false,
            }));
        } else {
            out.push(json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": description,
                    "parameters": parameters,
                    "strict": false,
                },
            }));
        }
    }
    Ok(Value::Array(out))
}

/// [`get_tool_list_with`] over [`Deps::production`].
pub fn get_tool_list(flat: Value, scope: Value, model_id: Value) -> Result<Value, String> {
    get_tool_list_with(&Deps::production(), flat, scope, model_id)
}

// --- createId / createSessionId (identity.js:2249-2301, 2572-2580) -----------------

/// `nextRandomChars(chars, count)`: pooled CSPRNG bytes, `byte % len`
/// indexing into the charset's UTF-16 units (JS string indexing).
fn next_random_chars(deps: &Deps, chars: &[String], count: usize) -> Result<String, String> {
    with_state(|s| -> Result<String, String> {
        if s.rand_pool_offset + count > RAND_POOL_SIZE {
            deps.rng.fill_bytes(&mut s.rand_pool)?;
            s.rand_pool_offset = 0;
        }
        let mut out = String::new();
        for i in 0..count {
            let byte = s.rand_pool[s.rand_pool_offset + i];
            if chars.is_empty() {
                // `chars[byte % 0]` is `chars[NaN]` = undefined, and
                // `out += undefined` appends the literal text.
                out.push_str("undefined");
            } else {
                out.push_str(&chars[byte as usize % chars.len()]);
            }
        }
        s.rand_pool_offset += count;
        Ok(out)
    })
}

/// `createId(descending = true, timestamp = Date.now())`: 12 hex chars
/// of the (optionally bit-flipped) `timestamp * multiplier + counter`
/// value masked to 48 bits, plus 14 charset chars from the CSPRNG pool.
/// Body length is pinned at 26 regardless of the derived recipe (see
/// the JS comment at identity.js:2266-2275).
pub fn create_id_with(deps: &Deps, descending: Value, timestamp: Value) -> Result<Value, String> {
    ensure_boot(deps);
    let descending = resolve_arg(descending, Value::Bool(true));
    let timestamp = if is_undefined(&timestamp) {
        Value::from(deps.now())
    } else {
        timestamp
    };
    let (chars_value, mult_value) = with_state(|s| {
        (
            get_prop(&s.recipe, "sessionCharset"),
            get_prop(&s.recipe, "sessionMultiplier"),
        )
    });
    let chars: Vec<String> = match chars_value.as_str() {
        Some(text) => text
            .encode_utf16()
            .map(|unit| String::from_utf16_lossy(&[unit]))
            .collect(),
        // A non-string charset cannot survive applyRecipe validation;
        // JS would index whatever it is. Treat as empty (the
        // `undefined`-appending path) rather than inventing semantics.
        None => Vec::new(),
    };
    // `BigInt(mult)` / `BigInt(timestamp + extraMs)`: non-integer
    // numbers throw RangeError, non-numeric throw TypeError.
    let mult = js_number(&mult_value);
    if !mult.is_finite() || mult.fract() != 0.0 {
        return Err(format!(
            "RangeError: The number {} cannot be converted to a BigInt because it is not an integer",
            js_string(&mult_value)
        ));
    }
    let timestamp_num = js_number(&timestamp);
    let (extra_ms, effective_counter) = with_state(|s| {
        if timestamp != s.last_timestamp {
            s.last_timestamp = timestamp.clone();
            s.counter = 0;
        }
        s.counter += 1;
        ((s.counter - 1) / 16, ((s.counter - 1) % 16) + 1)
    });
    let stamp = timestamp_num + extra_ms as f64;
    if !stamp.is_finite() || stamp.fract() != 0.0 {
        return Err(format!(
            "RangeError: The number {} cannot be converted to a BigInt because it is not an integer",
            crate::js::number_to_string(stamp)
        ));
    }
    let current = (stamp as i128) * (mult as i128) + effective_counter as i128;
    let value = if truthy(&descending) {
        !current
    } else {
        current
    };
    let mask: i128 = (1i128 << 48) - 1;
    let hex = format!("{:012x}", value & mask);
    let random = next_random_chars(deps, &chars, 14)?;
    Ok(Value::String(format!("{hex}{random}")))
}

/// [`create_id_with`] over [`Deps::production`].
pub fn create_id(descending: Value, timestamp: Value) -> Result<Value, String> {
    create_id_with(&Deps::production(), descending, timestamp)
}

/// `createSessionId(descending = true, timestamp = Date.now())`:
/// session prefix + [`create_id_with`].
pub fn create_session_id_with(
    deps: &Deps,
    descending: Value,
    timestamp: Value,
) -> Result<Value, String> {
    ensure_boot(deps);
    let prefix = super::recipe::get_session_prefix()?;
    let id = create_id_with(deps, descending, timestamp)?;
    Ok(Value::String(format!(
        "{}{}",
        js_string(&prefix),
        js_string(&id)
    )))
}

/// [`create_session_id_with`] over [`Deps::production`].
pub fn create_session_id(descending: Value, timestamp: Value) -> Result<Value, String> {
    create_session_id_with(&Deps::production(), descending, timestamp)
}

// --- Test hooks (identity.js:2616-2667) ---------------------------------------------

/// `__reset()`: restore shipped defaults. Deliberately does not reset
/// `knownPlugins`, the schema corpus/vars/modules, or the RNG pool —
/// matching JS. Also releases any refresh coalescing waiters, as JS
/// nulling `refreshInFlight` lets a new refresh start immediately; an
/// in-flight body then observes the generation bump and returns
/// `{ updated: false, reason: "reset" }` at its next checkpoint.
pub fn __reset() -> Result<Value, String> {
    with_state(|s| {
        let recipe = default_recipe();
        let version = get_prop(&recipe, "version");
        s.recipe = recipe;
        s.tool_profile = Value::Null;
        s.tool_profile_source = "default".to_string();
        s.tool_profile_version = version;
        s.tool_profile_ref = Value::Null;
        s.tool_names = Vec::new();
        s.model_endpoints = Map::new();
        s.free_models = Vec::new();
        s.catalog_verdicts = Map::new();
        s.model_families = Map::new();
        s.model_facts = Map::new();
        s.tool_overrides = Value::Null;
        s.dynamic_descriptions = Value::Null;
        s.last_release = Value::Null;
        s.last_available = Value::Null;
        s.last_check_time = Value::from(0);
        s.last_forced_refresh_time = Value::from(0);
        s.state_epoch += 1;
        s.refresh_in_flight = false;
        s.refresh_in_flight_forced = false;
        s.refresh_gen += 1;
        s.last_synced_source = None;
        s.version_floor = Value::Null;
        s.last_refresh_error = Value::Null;
        s.last_source_tag = Value::Null;
        s.optional_headers = Vec::new();
        s.last_timestamp = Value::from(0);
        s.counter = 0;
        // Boot already ran at JS import; reset does not re-run it.
        s.boot_done = true;
    });
    let (lock, condvar) = refresh_sync();
    let mut sync = lock.lock().unwrap_or_else(|e| e.into_inner());
    sync.running = false;
    sync.claim += 1;
    sync.result = None;
    condvar.notify_all();
    Ok(undefined())
}

/// `__setLastCheckTime(v)`.
pub fn __set_last_check_time(v: Value) -> Result<Value, String> {
    ensure_boot(&Deps::production());
    with_state(|s| {
        s.last_check_time = v;
        s.last_forced_refresh_time = Value::from(0);
        s.state_epoch += 1;
    });
    Ok(undefined())
}

/// `__setSessionPrefix(prefix)`: stage a prefix without recipe
/// validation (`String(prefix)`).
pub fn __set_session_prefix(prefix: Value) -> Result<Value, String> {
    ensure_boot(&Deps::production());
    with_state(|s| {
        let mut recipe = match spread_value(&s.recipe) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        recipe.insert(
            "sessionPrefix".to_string(),
            Value::String(js_string(&prefix)),
        );
        s.recipe = Value::Object(recipe);
        s.last_forced_refresh_time = Value::from(0);
        s.state_epoch += 1;
    });
    Ok(undefined())
}

/// `__setToolProfile(tools, source = "test")`.
pub fn __set_tool_profile(tools: Value, source: Value) -> Result<Value, String> {
    ensure_boot(&Deps::production());
    let source = resolve_arg(source, json!("test"));
    with_state(|s| {
        s.tool_profile = tools;
        s.tool_profile_source = js_string(&source);
        s.tool_profile_version = get_prop(&s.recipe, "version");
        s.tool_profile_ref = Value::Null;
        s.last_forced_refresh_time = Value::from(0);
        s.state_epoch += 1;
    });
    Ok(undefined())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Module state is global; serialize (with the schema slice tests)
    // and reset around each test.
    struct Guard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = __reset();
        }
    }
    fn lock() -> Guard {
        let guard = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = __reset();
        Guard(guard)
    }

    struct TestEnv {
        vars: HashMap<String, String>,
        home: Option<PathBuf>,
    }
    impl Env for TestEnv {
        fn get(&self, key: &str) -> Option<String> {
            self.vars.get(key).cloned()
        }
        fn home_dir(&self) -> Option<PathBuf> {
            self.home.clone()
        }
        fn pid(&self) -> u32 {
            4242
        }
    }

    struct TestClock(Mutex<i64>);
    impl Clock for TestClock {
        fn now_ms(&self) -> i64 {
            *self.0.lock().unwrap()
        }
    }

    type MockHandler = Box<dyn Fn(&str) -> Result<FetchResponse, String> + Send + Sync>;
    struct MockFetcher {
        handler: MockHandler,
        calls: Mutex<Vec<String>>,
        headers: Mutex<Vec<Vec<(String, String)>>>,
    }
    impl Fetcher for MockFetcher {
        fn fetch(
            &self,
            url: &str,
            headers: &[(String, String)],
            _timeout_ms: i64,
        ) -> Result<FetchResponse, String> {
            self.calls.lock().unwrap().push(url.to_string());
            self.headers.lock().unwrap().push(headers.to_vec());
            (self.handler)(url)
        }
    }

    struct SeqRng(Mutex<u8>);
    impl Rng for SeqRng {
        fn fill_bytes(&self, buf: &mut [u8]) -> Result<(), String> {
            let mut next = self.0.lock().unwrap();
            for byte in buf {
                *byte = *next;
                *next = next.wrapping_add(1);
            }
            Ok(())
        }
    }

    fn ok(body: &str) -> Result<FetchResponse, String> {
        Ok(FetchResponse {
            status: 200,
            body: body.to_string(),
        })
    }
    fn status(code: u16) -> Result<FetchResponse, String> {
        Ok(FetchResponse {
            status: code,
            body: String::new(),
        })
    }
    fn unreachable() -> Result<FetchResponse, String> {
        Err("TypeError: fetch failed".to_string())
    }

    const CATALOG: &str = r#"{"opencode":{"api":"https://opencode.ai/inference/v1","models":{"muse-free":{"cost":{"input":0,"output":0},"reasoning":true,"limit":{"output":8192},"family":"muse"},"paid-one":{"cost":{"input":1,"output":2},"reasoning":false}}}}"#;

    fn test_deps(
        extra_env: &[(&str, &str)],
        handler: impl Fn(&str) -> Result<FetchResponse, String> + Send + Sync + 'static,
    ) -> (Deps, Arc<MockFetcher>, Arc<TestClock>) {
        let mut vars: HashMap<String, String> = [
            ("OPENCODE_CACHE_DIR", "off"),
            ("OPENCODE_UPDATE_API_BASE", "http://127.0.0.1:9/update"),
            (
                "OPENCODE_RELEASES_ATOM_URL",
                "http://127.0.0.1:9/releases.atom",
            ),
            ("OPENCODE_SOURCE_BASE", "http://127.0.0.1:9/source"),
            ("OPENCODE_GITHUB_API", "http://127.0.0.1:9/github"),
            ("OPENCODE_CATALOG_URL", "http://127.0.0.1:9/catalog.json"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (key, value) in extra_env {
            // An empty override removes the default, so a test can
            // exercise the unpinned (production-default) config.
            if value.is_empty() {
                vars.remove(*key);
            } else {
                vars.insert(key.to_string(), value.to_string());
            }
        }
        let fetcher = Arc::new(MockFetcher {
            handler: Box::new(handler),
            calls: Mutex::new(Vec::new()),
            headers: Mutex::new(Vec::new()),
        });
        let clock = Arc::new(TestClock(Mutex::new(1_700_000_000_000)));
        let deps = Deps::new(
            Arc::new(TestEnv { vars, home: None }),
            clock.clone(),
            fetcher.clone(),
            Arc::new(SeqRng(Mutex::new(0))),
        );
        (deps, fetcher, clock)
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("identity-cutover-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn select_version_and_source_ref() {
        let _g = lock();
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        assert_eq!(
            select_version_with(&deps, json!(["2.5.1", "1.9.0"])).unwrap(),
            json!("2.5.1")
        );
        assert_eq!(select_version_with(&deps, json!([])).unwrap(), json!(null));
        assert_eq!(
            select_version_with(&deps, json!("2.5.1")).unwrap(),
            json!(null)
        );
        let (pinned, _, _) = test_deps(&[("OPENCODE_MAJOR", "1")], |_| unreachable());
        assert_eq!(
            select_version_with(&pinned, json!(["2.5.1", "1.9.0", "1.10.0"])).unwrap(),
            json!("1.9.0")
        );
        assert_eq!(
            select_version_with(&pinned, json!(["2.5.1"])).unwrap(),
            json!(null)
        );
        assert!(select_version_with(&pinned, json!([42])).is_err());
        let (bad_pin, _, _) = test_deps(&[("OPENCODE_MAJOR", "x")], |_| unreachable());
        assert_eq!(
            select_version_with(&bad_pin, json!(["2.5.1"])).unwrap(),
            json!("2.5.1")
        );

        assert_eq!(
            source_ref_with(&deps, json!({"sha": "abc1234", "version": "2.4.0"})).unwrap(),
            json!("abc1234")
        );
        assert_eq!(
            source_ref_with(&deps, json!({"version": "2.4.0"})).unwrap(),
            json!("v2.4.0")
        );
        assert_eq!(source_ref_with(&deps, json!(null)).unwrap(), json!("dev"));
        let (env_ref, _, _) = test_deps(&[("OPENCODE_SOURCE_REF", "main")], |_| unreachable());
        assert_eq!(source_ref_with(&env_ref, json!({})).unwrap(), json!("main"));
    }

    #[test]
    fn resolve_release_update_api_atom_and_stale() {
        let _g = lock();
        let (deps, fetcher, _) = test_deps(&[], |url| {
            if url.contains("/update/") {
                ok(r#"{"version":"2.4.0","minimum":true,"metadata":{"github":{"sha":"abc1234"}}}"#)
            } else {
                unreachable()
            }
        });
        let release = resolve_release_with(&deps, undefined()).unwrap();
        assert_eq!(release["version"], json!("2.4.0"));
        assert_eq!(release["sha"], json!("abc1234"));
        assert_eq!(release["minimum"], json!(true));
        assert_eq!(release["active"], json!(true));
        assert_eq!(release["source"], json!("update-api"));
        assert_eq!(release["resolvedAt"], json!(1_700_000_000_000i64));
        assert_eq!(release["stale"], json!(false));
        let calls = fetcher.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec!["http://127.0.0.1:9/update/latest/cli/npm?current=2.6.3"]
        );
        assert_eq!(
            super::super::recipe::get_state().unwrap()["release"]["version"],
            json!("2.4.0")
        );

        // Atom fallback, then stale last-known on total failure.
        let (deps, _, _) = test_deps(&[], |url| {
            if url.contains("releases.atom") {
                ok("<title>v2.5.1</title><title>2.4.0</title>")
            } else {
                status(500)
            }
        });
        let release = resolve_release_with(&deps, json!("2.3.0")).unwrap();
        assert_eq!(release["version"], json!("2.5.1"));
        assert_eq!(release["source"], json!("atom-feed"));
        assert_eq!(release["degraded"], json!("update-api: HTTP 500"));
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        let stale = resolve_release_with(&deps, json!("2.3.0")).unwrap();
        assert_eq!(stale["version"], json!("2.5.1"));
        assert_eq!(stale["stale"], json!(true));
        assert!(
            stale["error"]
                .as_str()
                .unwrap()
                .starts_with("update-api: TypeError: fetch failed; atom-feed:")
        );
        // Stored release is not overwritten by the stale copy.
        assert_eq!(
            super::super::recipe::get_state().unwrap()["release"]["stale"],
            json!(false)
        );

        let _ = __reset();
        let none = resolve_release_with(&deps, json!("2.3.0")).unwrap();
        assert_eq!(none["version"], json!(null));
        assert_eq!(none["source"], json!("none"));
        assert_eq!(none["resolvedAt"], json!(null));
    }

    #[test]
    fn write_cached_source_round_trip_and_guards() {
        let _g = lock();
        let dir = temp_dir("write-source");
        let dir_str = dir.to_string_lossy().into_owned();
        let (deps, _, _) = test_deps(&[("OPENCODE_CACHE_DIR", &dir_str)], |_| unreachable());
        write_cached_source_with(
            &deps,
            json!("abc1234"),
            json!({"tools": {"read": {"description": "d", "parameters": {}}}}),
            json!("2.4.0"),
        )
        .unwrap();
        let raw = std::fs::read_to_string(dir.join("source-recipe.json")).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["cacheVersion"], json!(1));
        assert_eq!(parsed["ref"], json!("abc1234"));
        assert_eq!(parsed["version"], json!("2.4.0"));
        assert_eq!(parsed["savedAt"], json!(1_700_000_000_000i64));
        assert!(parsed["extracted"]["tools"]["read"].is_object());
        // Guards: falsy ref / non-object extracted write nothing.
        std::fs::remove_file(dir.join("source-recipe.json")).unwrap();
        write_cached_source_with(&deps, json!(null), json!({}), json!(null)).unwrap();
        write_cached_source_with(&deps, json!("x"), json!("nope"), json!(null)).unwrap();
        assert!(!dir.join("source-recipe.json").exists());
        // Invalid version is omitted, not stored.
        write_cached_source_with(&deps, json!("x"), json!({}), json!("banana")).unwrap();
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("source-recipe.json")).unwrap())
                .unwrap();
        assert!(parsed.get("version").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_catalog_v2_strict_fallback_and_headers() {
        let _g = lock();
        // Strict v2.0 catalog: nested prices, non-chat skipped even
        // with invalid pricing, facts carry name/images/lane.
        let v2 = r#"{"opencode":{"models":{
            "deepseek-v4.1-flash-free":{"type":"chat","name":"DeepSeek V4.1 Flash 1214 Free","modalities":{"input":["text","image/png"]},"capabilities":{"tools":{"supported":true},"reasoning":{"supported":true}},"limit":{"context":200000,"output":32000},"cost":{"text":{"input":{"price":0},"output":{"price":0}}},"api":{"chat-completions":{"base_url":"https://opencode.ai/inference/openai/v1","sdk":{"aisdk":"@ai-sdk/openai-compatible"}}},"recommended_api":"chat-completions"},
            "speech-model":{"type":"speech","cost":{"text":{"input":{"price":"bogus"}}}}
        }}}"#;
        let (deps, fetcher, _) = test_deps(&[], move |_| ok(v2));
        let out = extract_catalog_with(&deps, json!({"strict": true})).unwrap();
        assert_eq!(out["freeModels"], json!(["deepseek-v4.1-flash-free"]));
        assert_eq!(
            out["modelsUrl"],
            json!("https://opencode.ai/inference/openai/v1/models")
        );
        assert_eq!(
            out["modelFacts"]["deepseek-v4.1-flash-free"]["name"],
            json!("DeepSeek V4.1 Flash 1214 Free")
        );
        assert_eq!(
            out["modelFacts"]["deepseek-v4.1-flash-free"]["images"],
            json!(true)
        );
        // fetchJson headers: accept */* + CLI user-agent.
        let headers = fetcher.headers.lock().unwrap().clone();
        assert_eq!(
            headers[0],
            vec![
                ("accept".to_string(), "*/*".to_string()),
                (
                    "user-agent".to_string(),
                    "opencode/latest/2.6.3/cli".to_string()
                ),
            ]
        );

        // Broken v2.0 chat pricing is a strict error.
        let (deps, _, _) = test_deps(&[], |_| {
            ok(
                r#"{"opencode":{"models":{"broken-v2-chat":{"type":"chat","cost":{"text":{"input":{"price":0},"output":{}}}}}}}"#,
            )
        });
        assert_eq!(
            extract_catalog_with(&deps, json!({"strict": true})).unwrap_err(),
            "Catalog response contains invalid model pricing"
        );

        // Unpinned catalog URL: v2.0 default first, legacy fallback
        // on 404 only.
        let (deps, fetcher, _) = test_deps(&[("OPENCODE_CATALOG_URL", "")], |url| {
            if url.contains("experimental/v2.0") {
                status(404)
            } else if url == CATALOG_FALLBACK_URL {
                ok(CATALOG)
            } else {
                unreachable()
            }
        });
        let out = extract_catalog_with(&deps, json!({"strict": true})).unwrap();
        assert_eq!(out["freeModels"], json!(["muse-free"]));
        let calls = fetcher.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], DEFAULT_CATALOG_URL);
        assert_eq!(calls[1], CATALOG_FALLBACK_URL);

        // A pinned catalog URL never falls back, even on 404.
        let (deps, fetcher, _) = test_deps(&[], |_| status(404));
        assert_eq!(
            extract_catalog_with(&deps, json!({"strict": true})).unwrap_err(),
            "HTTP 404"
        );
        assert_eq!(fetcher.calls.lock().unwrap().len(), 1);

        // Non-404 failures do not fall back either.
        let (deps, fetcher, _) = test_deps(&[("OPENCODE_CATALOG_URL", "")], |_| status(500));
        assert_eq!(
            extract_catalog_with(&deps, json!({"strict": true})).unwrap_err(),
            "HTTP 500"
        );
        assert_eq!(fetcher.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn extract_catalog_fetch_cache_fallback_and_strict() {
        let _g = lock();
        let dir = temp_dir("catalog");
        let dir_str = dir.to_string_lossy().into_owned();
        let (deps, _, _) = test_deps(&[("OPENCODE_CACHE_DIR", &dir_str)], |url| {
            if url.contains("catalog.json") {
                ok(CATALOG)
            } else {
                unreachable()
            }
        });
        let out = extract_catalog_with(&deps, undefined()).unwrap();
        assert_eq!(out["freeModels"], json!(["muse-free"]));
        assert_eq!(out["modelFacts"]["muse-free"]["reasoning"], json!(true));
        assert_eq!(out["modelFacts"]["muse-free"]["maxOutput"], json!(8192));
        assert!(out.get("fromCache").is_none());
        assert!(dir.join("catalog.json").exists());

        // Offline: cached copy, flagged.
        let (deps, _, _) = test_deps(&[("OPENCODE_CACHE_DIR", &dir_str)], |_| unreachable());
        let out = extract_catalog_with(&deps, json!({})).unwrap();
        assert_eq!(out["fromCache"], json!(true));
        assert_eq!(out["freeModels"], json!(["muse-free"]));

        // Strict: no models map, invalid pricing, and fetch failure throw.
        let (deps, _, _) = test_deps(&[], |_| ok(r#"{"opencode":{}}"#));
        assert_eq!(
            extract_catalog_with(&deps, json!({"strict": true})).unwrap_err(),
            "Catalog response has no valid opencode.models map"
        );
        let (deps, _, _) = test_deps(&[], |_| {
            ok(r#"{"opencode":{"models":{"m":{"cost":{"input":-1,"output":0}}}}}"#)
        });
        assert_eq!(
            extract_catalog_with(&deps, json!({"strict": true})).unwrap_err(),
            "Catalog response contains invalid model pricing"
        );
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        assert!(extract_catalog_with(&deps, json!({"strict": true})).is_err());
        // Non-strict with no cache: empty, never throws.
        assert_eq!(extract_catalog_with(&deps, undefined()).unwrap(), json!({}));
        assert!(extract_catalog_with(&deps, Value::Null).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_up_to_date_then_fresh_and_ensure_fresh() {
        let _g = lock();
        let (deps, fetcher, _) = test_deps(&[], |url| {
            if url.contains("/update/") {
                ok(r#"{"version":"2.6.3"}"#)
            } else if url.contains("catalog.json") {
                ok(CATALOG)
            } else {
                unreachable()
            }
        });
        let result = refresh_with(&deps, undefined()).unwrap();
        assert_eq!(result["updated"], json!(false));
        assert_eq!(result["reason"], json!("up-to-date"));
        assert_eq!(result["version"], json!("2.6.3"));
        // Catalog applied even though the CLI version did not move.
        assert_eq!(
            super::super::recipe::get_free_models().unwrap(),
            json!(["muse-free"])
        );
        assert_eq!(
            super::super::recipe::get_model_facts(json!("MUSE-FREE")).unwrap()["reasoning"],
            json!(true)
        );
        let calls_before = fetcher.calls.lock().unwrap().len();
        let fresh = refresh_with(&deps, undefined()).unwrap();
        assert_eq!(fresh["reason"], json!("fresh"));
        assert_eq!(fetcher.calls.lock().unwrap().len(), calls_before);
        assert_eq!(ensure_fresh_with(&deps).unwrap()["reason"], json!("fresh"));
    }

    #[test]
    fn refresh_pinned_newer_local_and_handshake_error() {
        let _g = lock();
        let (deps, fetcher, _) =
            test_deps(&[("OPENCODE_USER_AGENT", "opencode/x")], |_| unreachable());
        assert_eq!(
            refresh_with(&deps, json!({"force": true})).unwrap()["reason"],
            json!("pinned")
        );
        assert!(fetcher.calls.lock().unwrap().is_empty());

        let (deps, _, _) = test_deps(&[], |url| {
            if url.contains("/update/") {
                ok(r#"{"version":"2.0.0"}"#)
            } else {
                unreachable()
            }
        });
        let result = refresh_with(&deps, json!({"force": true})).unwrap();
        assert_eq!(result["reason"], json!("newer-local:2.6.3"));

        let _ = __reset();
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        let result = refresh_with(&deps, json!({"force": true})).unwrap();
        assert_eq!(result["updated"], json!(false));
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .contains("update-api: TypeError: fetch failed")
        );
        assert_eq!(
            super::super::recipe::get_state().unwrap()["lastRefreshError"],
            result["error"]
        );
    }

    const READ_SOURCE: &str = "export const name = \"read\"\nexport const description = \"Read a file or directory from disk.\"\nconst Input = Schema.Struct({ path: Schema.String })\nfunction f(editor) {\n  editor.add({\n    name,\n    codemode: false,\n    input: Input,\n  });\n}\n";

    fn adopt_handler(url: &str) -> Result<FetchResponse, String> {
        if url.contains("/update/") {
            ok(r#"{"version":"2.7.0","metadata":{"github":{"sha":"abc1234"}}}"#)
        } else if url.contains("catalog.json") {
            ok(CATALOG)
        } else if url.contains("/contents/") {
            ok(r#"[{"type":"file","name":"read.ts"},{"type":"dir","name":"sub"}]"#)
        } else if url.contains("identifier.ts") {
            ok(
                "const chars = \"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\"\nconst length = 26\nconst x = BigInt(timestamp) * 0x1000n\n",
            )
        } else if url.contains("session-id.ts") {
            ok("return make(\"ses_\" + descending())")
        } else if url.contains("app.ts") {
            ok("return `opencode/${app.channel}/${app.version}/${app.name}`")
        } else if url.contains("model-request.ts") {
            ok("// headers live elsewhere")
        } else if url.contains("codemode/tool.ts") {
            ok("// no execute tool here")
        } else if url.contains("plugin/read.ts") {
            ok(READ_SOURCE)
        } else {
            status(404)
        }
    }

    #[test]
    fn refresh_reactive_not_adopted_then_gate_rejection_forces() {
        let _g = lock();
        let (deps, _, _) = test_deps(&[], adopt_handler);
        let result = refresh_with(&deps, json!({"recheck": true})).unwrap();
        assert_eq!(result["reason"], json!("available-not-adopted:reactive"));
        assert_eq!(result["available"], json!("2.7.0"));
        assert_eq!(result["version"], json!("2.6.3"));
        assert_eq!(
            super::super::recipe::get_state().unwrap()["available"],
            json!("2.7.0")
        );

        let gate = on_gate_rejection_with(
            &deps,
            json!(403),
            json!("FreeTierError"),
            json!("can only be used from within OpenCode"),
            undefined(),
        )
        .unwrap();
        assert_eq!(gate["retry"], json!(true));
        assert_eq!(gate["reason"], json!("updated:2.7.0"));
        assert_eq!(gate["status"], json!(403));
        let state = super::super::recipe::get_state().unwrap();
        assert_eq!(state["recipe"]["version"], json!("2.7.0"));
        assert_eq!(state["tools"]["source"], json!("source"));
        assert_eq!(state["tools"]["ref"], json!("abc1234"));
        assert_eq!(state["toolNames"], json!(["read"]));
        assert_eq!(state["lastSourceTag"], json!("abc1234"));
        assert_eq!(state["lastForcedRefreshTime"], json!(1_700_000_000_000i64));
        assert_eq!(state["inFlight"], json!(false));

        // Cooldown: a second rejection does not refresh again.
        let gate = on_gate_rejection_with(
            &deps,
            json!(403),
            json!("FreeTierError"),
            json!("again"),
            json!(false),
        )
        .unwrap();
        assert_eq!(gate["retry"], json!(false));
        assert_eq!(gate["cooldown"], json!(true));
        // Already-retried and IP-abuse short-circuit before any refresh.
        assert_eq!(
            on_gate_rejection_with(&deps, json!(403), json!("x"), json!("y"), json!(true)).unwrap()
                ["reason"],
            json!("already-retried")
        );
        let abuse = on_gate_rejection_with(
            &deps,
            json!(403),
            json!("FreeTierError"),
            json!("detected abusive traffic from this IP"),
            undefined(),
        )
        .unwrap();
        assert_eq!(abuse["reason"], json!("ip-abuse"));
        assert_eq!(abuse["terminal"], json!(true));
    }

    #[test]
    fn gate_rejection_version_floor_applies_without_network() {
        let _g = lock();
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        let gate = on_gate_rejection_with(
            &deps,
            json!(426),
            json!("UpgradeRequired"),
            json!("Please upgrade to 2.9.0 or newer"),
            undefined(),
        )
        .unwrap();
        assert_eq!(gate["retry"], json!(true));
        assert_eq!(gate["reason"], json!("version-floor:2.9.0"));
        let state = super::super::recipe::get_state().unwrap();
        assert_eq!(state["recipe"]["version"], json!("2.9.0"));
        assert_eq!(state["versionFloor"], json!("2.9.0"));
    }

    #[test]
    fn refresh_uses_disk_cached_source_without_source_fetch() {
        let _g = lock();
        let dir = temp_dir("disk-source");
        let dir_str = dir.to_string_lossy().into_owned();
        let (deps, fetcher, _) = test_deps(&[("OPENCODE_CACHE_DIR", &dir_str)], |url| {
            if url.contains("/update/") {
                ok(r#"{"version":"2.7.0","metadata":{"github":{"sha":"abc1234"}}}"#)
            } else if url.contains("catalog.json") {
                ok(CATALOG)
            } else {
                unreachable()
            }
        });
        write_cached_source_with(
            &deps,
            json!("abc1234"),
            json!({
                "tools": {"read": {"description": "Cached read tool.", "parameters": {"type": "object"}}},
                "toolNames": ["read"]
            }),
            json!("2.7.0"),
        )
        .unwrap();
        let result = refresh_with(&deps, json!({"force": true})).unwrap();
        assert_eq!(result["sourceRead"], json!(true));
        assert_eq!(result["version"], json!("2.7.0"));
        assert_eq!(result["tag"], json!("abc1234"));
        let calls = fetcher.calls.lock().unwrap().clone();
        assert!(
            calls.iter().all(|url| !url.contains("/source/")),
            "no source fetch expected, got {calls:?}"
        );
        assert_eq!(
            super::super::recipe::get_tools().unwrap()["read"]["description"],
            json!("Cached read tool.")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_fresh_reactive_idle_and_background() {
        let _g = lock();
        let (deps, _, clock) = test_deps(&[], |url| {
            if url.contains("/update/") {
                ok(r#"{"version":"2.6.3"}"#)
            } else if url.contains("catalog.json") {
                ok(CATALOG)
            } else {
                unreachable()
            }
        });
        // Reactive with a previous check: stays idle past the TTL.
        __set_last_check_time(json!(1)).unwrap();
        *clock.0.lock().unwrap() = 1_700_000_000_000 + 3_600_000;
        assert_eq!(
            ensure_fresh_with(&deps).unwrap()["reason"],
            json!("reactive-idle")
        );
        // No previous check: background refresh runs and lands.
        let _ = __reset();
        let result = ensure_fresh_with(&deps).unwrap();
        assert_eq!(result["reason"], json!("refreshing-in-background"));
        // lastCheckTime is stamped before the catalog fetch lands, so
        // poll the catalog effect itself.
        for _ in 0..200 {
            if super::super::recipe::get_free_models().unwrap() == json!(["muse-free"]) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_ne!(
            super::super::recipe::get_state().unwrap()["lastCheckTime"],
            json!(0)
        );
        assert_eq!(
            super::super::recipe::get_free_models().unwrap(),
            json!(["muse-free"])
        );
    }

    #[test]
    fn get_tool_list_core_full_flat_and_anchor() {
        let _g = lock();
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        let core = get_tool_list_with(&deps, undefined(), undefined(), undefined()).unwrap();
        let names: Vec<&str> = core
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["function"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["read", "shell"]);
        assert_eq!(core[0]["type"], json!("function"));
        assert_eq!(core[0]["function"]["strict"], json!(false));
        assert!(core[0]["function"]["description"].as_str().unwrap().len() > 20);

        let flat = get_tool_list_with(&deps, json!(true), json!("core"), json!(null)).unwrap();
        assert_eq!(flat[0]["name"], json!("read"));
        assert_eq!(flat[0]["strict"], json!(false));
        assert!(flat[0].get("function").is_none());

        // Full scope over a custom profile: anchor `read` is pinned from
        // the shipped defaults even though the profile dropped it.
        __set_tool_profile(
            json!({"custom": {"description": "A custom tool.", "parameters": {"type": "object"}}}),
            undefined(),
        )
        .unwrap();
        let full = get_tool_list_with(&deps, json!(true), json!("full"), json!(null)).unwrap();
        let names: Vec<&str> = full
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["custom", "read"]);
        assert!(
            full[1]["description"]
                .as_str()
                .unwrap()
                .starts_with("Read the contents")
        );
        // Env scope applies when no scope argument is given.
        let (env_deps, _, _) = test_deps(&[("TOOL_PROFILE_SCOPE", "full")], |_| unreachable());
        let via_env = get_tool_list_with(&env_deps, json!(true), json!(null), json!(null)).unwrap();
        assert_eq!(via_env.as_array().unwrap().len(), 2);
    }

    #[test]
    fn create_id_format_counter_pool_and_session_prefix() {
        let _g = lock();
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        let timestamp = 1_700_000_000_000i64;
        let expected_hex = |counter: i128, descending: bool| {
            let current = timestamp as i128 * 4096 + counter;
            let value = if descending { !current } else { current };
            format!("{:012x}", value & ((1i128 << 48) - 1))
        };
        let first = create_id_with(&deps, undefined(), json!(timestamp)).unwrap();
        assert_eq!(
            first,
            json!(format!("{}0123456789ABCD", expected_hex(1, true)))
        );
        assert_eq!(first.as_str().unwrap().len(), 26);
        // Same timestamp: counter increments, pool offset advances.
        let second = create_id_with(&deps, json!(true), json!(timestamp)).unwrap();
        assert_eq!(
            second,
            json!(format!("{}EFGHIJKLMNOPQR", expected_hex(2, true)))
        );
        // Ascending flips the hex, pool keeps advancing.
        let third = create_id_with(&deps, json!(false), json!(timestamp)).unwrap();
        assert_eq!(
            third,
            json!(format!("{}STUVWXYZabcdef", expected_hex(3, false)))
        );
        // Session id: prefix + body, 30 total with the shipped prefix.
        let session = create_session_id_with(&deps, undefined(), json!(timestamp)).unwrap();
        assert_eq!(session.as_str().unwrap().len(), 30);
        assert!(session.as_str().unwrap().starts_with("ses_"));
        __set_session_prefix(json!("xyz_")).unwrap();
        let session = create_session_id_with(&deps, undefined(), json!(timestamp)).unwrap();
        assert!(session.as_str().unwrap().starts_with("xyz_"));
        // __reset resets the counter but not the RNG pool (JS-faithful):
        // the next id reuses counter 1 with fresh pool bytes.
        let _ = __reset();
        let after_reset = create_id_with(&deps, undefined(), json!(timestamp)).unwrap();
        assert!(
            after_reset
                .as_str()
                .unwrap()
                .starts_with(&expected_hex(1, true))
        );
        assert_ne!(after_reset, first);
        // Non-integer timestamp is a BigInt RangeError in JS.
        assert!(create_id_with(&deps, undefined(), json!(1.5)).is_err());
    }

    #[test]
    fn reset_and_setters_share_state_with_recorded_exports() {
        let _g = lock();
        let (deps, _, _) = test_deps(&[], |_| unreachable());
        __set_last_check_time(json!(12345)).unwrap();
        __set_tool_profile(
            json!({"read": {"description": "Staged.", "parameters": {}}}),
            json!("staged"),
        )
        .unwrap();
        let state = super::super::recipe::get_state().unwrap();
        assert_eq!(state["lastCheckTime"], json!(12345));
        assert_eq!(state["tools"]["source"], json!("staged"));
        assert_eq!(state["tools"]["version"], json!("2.6.3"));
        let epoch_before = state["epoch"].as_i64().unwrap();
        __reset().unwrap();
        let state = super::super::recipe::get_state().unwrap();
        assert_eq!(state["lastCheckTime"], json!(0));
        assert_eq!(state["tools"]["source"], json!("default"));
        assert_eq!(state["recipe"]["version"], json!("2.6.3"));
        assert_eq!(state["epoch"].as_i64().unwrap(), epoch_before + 1);
        // Setters are visible to the recorded accessors and vice versa.
        __set_session_prefix(json!("abc_")).unwrap();
        assert_eq!(
            super::super::recipe::get_session_prefix().unwrap(),
            json!("abc_")
        );
        let _ = deps;
    }

    #[test]
    fn boot_warm_start_applies_cached_catalog_and_source_once() {
        let _g = lock();
        let dir = temp_dir("boot");
        std::fs::write(dir.join("catalog.json"), CATALOG).unwrap();
        std::fs::write(
            dir.join("source-recipe.json"),
            r#"{"cacheVersion":1,"ref":"abc1234","version":"2.4.0","extracted":{"tools":{"read":{"description":"Boot read.","parameters":{"type":"object"}}},"toolNames":["read"]},"savedAt":1}"#,
        )
        .unwrap();
        let dir_str = dir.to_string_lossy().into_owned();
        let (deps, _, _) = test_deps(&[("OPENCODE_CACHE_DIR", &dir_str)], |_| unreachable());
        reset_boot_flag_for_tests();
        assert!(boot_warm_start_with(&deps));
        assert!(!boot_warm_start_with(&deps));
        assert_eq!(
            super::super::recipe::get_free_models().unwrap(),
            json!(["muse-free"])
        );
        assert_eq!(
            super::super::recipe::get_model_facts(json!("muse-free")).unwrap()["maxOutput"],
            json!(8192)
        );
        let state = super::super::recipe::get_state().unwrap();
        assert_eq!(state["tools"]["version"], json!("2.4.0"));
        assert_eq!(state["tools"]["ref"], json!("abc1234"));
        assert_eq!(
            super::super::recipe::get_tools().unwrap()["read"]["description"],
            json!("Boot read.")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_coalesces_concurrent_callers() {
        let _g = lock();
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let update_calls = Arc::new(AtomicUsize::new(0));
        let (entered2, release2, calls2) =
            (entered.clone(), release_gate.clone(), update_calls.clone());
        let (deps, _, _) = test_deps(&[], move |url| {
            if url.contains("/update/") {
                calls2.fetch_add(1, Ordering::SeqCst);
                {
                    let (lock, condvar) = &*entered2;
                    *lock.lock().unwrap() = true;
                    condvar.notify_all();
                }
                let (lock, condvar) = &*release2;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = condvar.wait(released).unwrap();
                }
                ok(r#"{"version":"2.6.3"}"#)
            } else if url.contains("catalog.json") {
                ok(CATALOG)
            } else {
                unreachable()
            }
        });
        let deps1 = deps.clone();
        let first = std::thread::spawn(move || refresh_with(&deps1, json!({"force": true})));
        {
            let (lock, condvar) = &*entered;
            let mut seen = lock.lock().unwrap();
            while !*seen {
                seen = condvar.wait(seen).unwrap();
            }
        }
        let deps2 = deps.clone();
        let second = std::thread::spawn(move || refresh_with(&deps2, json!({"force": true})));
        std::thread::sleep(std::time::Duration::from_millis(50));
        {
            let (lock, condvar) = &*release_gate;
            *lock.lock().unwrap() = true;
            condvar.notify_all();
        }
        let first = first.join().unwrap().unwrap();
        let second = second.join().unwrap().unwrap();
        assert_eq!(first, second);
        // Forced at the current version still syncs source + catalog.
        assert_eq!(first["version"], json!("2.6.3"));
        assert_eq!(first["tag"], json!("v2.6.3"));
        // One handshake served both callers.
        assert_eq!(update_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn production_fetcher_and_csprng_offline() {
        let _g = lock();
        let fetcher = ReqwestFetcher;
        assert!(fetcher.is_boot_fetch());
        // 127.0.0.1:9 is the offline endpoint; no live network.
        let err = fetcher
            .fetch("http://127.0.0.1:9/catalog.json", &[], 2000)
            .unwrap_err();
        // Diagnostics: original prefix kept, cause chain appended
        // (2026-12-19 catalog fetch-failure fix).
        assert!(
            err.starts_with("TypeError: fetch failed (connect to 127.0.0.1:"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fetcher.fetch("http://127.0.0.1:9/", &[], 0).unwrap_err(),
            "TimeoutError: The operation timed out."
        );
        let mut buf = [0u8; 32];
        Csprng.fill_bytes(&mut buf).unwrap();
        assert!(buf.iter().any(|byte| *byte != 0));
    }
}
