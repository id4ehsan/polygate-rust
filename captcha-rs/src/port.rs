//! The Rust port of `original/vendor/captcha-mint/captcha.ts`.
//!
//! Only `getCaptchaToken` crosses the bridge; `detectCaptchaChallenge`
//! (takes a `Response`), `shutdownCaptcha` (returns nothing) and
//! `startCaptchaPool` (reads `process.env`) stay in TypeScript.
//!
//! `getCaptchaToken` is ported as written: bootstrap the captcha route
//! (proxy validation errors propagate), serve the 60 s config cache /
//! 15 s negative cache, otherwise fetch the client config under the
//! `CAPTCHA_CONFIG_TIMEOUT_MS` deadline (default 5 s), failing open to
//! `Error: Captcha config unavailable` on any fetch/parse failure.
//! The success path delegates to `takeCaptchaToken` in
//! `captcha-pool.ts`, whose solver is `captcha-happy.ts` (blocked:
//! happy-dom has no Rust equivalent, see ADR-008). That pool is a
//! separate, not-yet-ported unit, so a valid enabled config currently
//! returns an explicit not-ported error instead of a minted token.

#![forbid(unsafe_code)]

use serde_json::Value;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONFIGS_API: &str = "https://zcode.z.ai/api/v1/client/configs";
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

struct Cache {
    value: Option<Value>,
    expires_at: i64,
    neg_until: i64,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache {
    value: None,
    expires_at: 0,
    neg_until: 0,
});
/// `bootstrapCaptchaRoute`'s snapshot: set once, on first success only.
static ROUTE: Mutex<Option<String>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// JS truthiness for a JSON value.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// JS property access on a JSON value (`undefined` when absent).
fn prop<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}

fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(
            c,
            '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200a}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202f}'
                    | '\u{205f}'
                    | '\u{3000}'
                    | '\u{feff}'
        )
    })
}

/// `validateCaptchaProxy` from `captcha-transport.ts`, errors verbatim.
fn validate_captcha_proxy(value: &str) -> Result<String, String> {
    let raw = js_trim(value);
    if raw.is_empty() {
        return Ok(String::new());
    }
    let url =
        url::Url::parse(raw).map_err(|_| "Error: invalid ZAI_CAPTCHA_PROXY URL".to_string())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(
            "Error: unsupported ZAI_CAPTCHA_PROXY scheme: only HTTP/HTTPS proxies are \
             supported; SOCKS cannot fall back to direct"
                .to_string(),
        );
    }
    let has_hash = url.fragment().is_some_and(|f| !f.is_empty());
    let has_search = url.query().is_some_and(|q| !q.is_empty());
    if url.host_str().is_none_or(|h| h.is_empty()) || has_hash || has_search || url.path() != "/" {
        return Err(
            "Error: invalid ZAI_CAPTCHA_PROXY: expected an HTTP/HTTPS proxy origin".to_string(),
        );
    }
    Ok(url.to_string())
}

/// `bootstrapCaptchaRoute`: snapshot `ZAI_CAPTCHA_PROXY` before any I/O.
/// Route errors are contract failures and propagate to the caller.
fn bootstrap_captcha_route() -> Result<String, String> {
    let mut route = lock(&ROUTE);
    if let Some(proxy_url) = &*route {
        return Ok(proxy_url.clone());
    }
    let env = std::env::var_os("ZAI_CAPTCHA_PROXY")
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default();
    let proxy_url = validate_captcha_proxy(&env)?;
    *route = Some(proxy_url.clone());
    Ok(proxy_url)
}

/// JS `Number(string)` for the shapes an env var can hold.
fn js_number(s: &str) -> f64 {
    let t = js_trim(s);
    if t.is_empty() {
        return 0.0;
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0o", 8),
        ("0O", 8),
        ("0b", 2),
        ("0B", 2),
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return i64::from_str_radix(rest, radix).map_or(f64::NAN, |n| n as f64);
        }
    }
    // Rust's parser also accepts "inf"/"infinity"/"NaN" spellings that JS
    // rejects; every such result is non-finite either way, and the only
    // caller treats non-finite as an invalid deadline.
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// JS `encodeURIComponent`.
fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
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
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// One uncached config fetch. Every failure collapses to `Err(())`:
/// the original catches them all and fails open with a negative cache.
async fn fetch_config_uncached(proxy_url: &str, app_version: &str) -> Result<Option<Value>, ()> {
    let timeout_ms = match std::env::var_os("CAPTCHA_CONFIG_TIMEOUT_MS") {
        Some(v) if !v.is_empty() => js_number(&v.to_string_lossy()),
        _ => 5_000.0,
    };
    // `new CaptchaDeadline(timeoutMs)` rejects non-finite / non-positive.
    if !timeout_ms.is_finite() || timeout_ms <= 0.0 {
        return Err(());
    }
    // Node clamps a setTimeout delay above 2^31-1 ms to 1 ms.
    let budget = if timeout_ms > 2_147_483_647.0 {
        Duration::from_millis(1)
    } else {
        Duration::from_secs_f64(timeout_ms / 1_000.0)
    };
    let url = format!(
        "{CONFIGS_API}?app_version={}&platform=win32-x64",
        encode_uri_component(app_version)
    );
    // Never the ambient HTTP(S)_PROXY: direct, or the explicit route.
    let mut builder = reqwest::Client::builder().no_proxy();
    if !proxy_url.is_empty() {
        builder = builder.proxy(reqwest::Proxy::all(proxy_url).map_err(|_| ())?);
    }
    let client = builder.build().map_err(|_| ())?;
    let fetch = async {
        let mut resp = client.get(&url).send().await.map_err(|_| ())?;
        if !resp.status().is_success() {
            return Err(());
        }
        if resp
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(());
        }
        let mut body: Vec<u8> = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| ())? {
            if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
                return Err(());
            }
            body.extend_from_slice(&chunk);
        }
        let json: Value = serde_json::from_slice(&body).map_err(|_| ())?;
        // `json?.data?.configs?.captcha ?? null`
        let cfg = prop(&json, "data")
            .and_then(|d| prop(d, "configs"))
            .and_then(|c| prop(c, "captcha"))
            .filter(|c| !c.is_null())
            .cloned();
        Ok(cfg)
    };
    tokio::time::timeout(budget, fetch).await.map_err(|_| ())?
}

/// `fetchCaptchaConfig`: cached, fail-open. Only route errors escape.
async fn fetch_captcha_config(app_version: &str) -> Result<Option<Value>, String> {
    let proxy_url = bootstrap_captcha_route()?;
    {
        let cache = lock(&CACHE);
        if let Some(value) = &cache.value
            && truthy(value)
            && cache.expires_at > now_ms()
        {
            return Ok(Some(value.clone()));
        }
        if now_ms() < cache.neg_until {
            return Ok(None);
        }
    }
    match fetch_config_uncached(&proxy_url, app_version).await {
        Ok(cfg) => {
            let mut cache = lock(&CACHE);
            cache.expires_at = now_ms() + 60_000;
            if !cfg.as_ref().is_some_and(truthy) {
                cache.neg_until = now_ms() + 15_000;
            }
            cache.value = cfg.clone();
            Ok(cfg)
        }
        Err(()) => {
            lock(&CACHE).neg_until = now_ms() + 15_000;
            Ok(None)
        }
    }
}

/// Port of `getCaptchaToken` (`original/vendor/captcha-mint/captcha.ts:80`).
pub async fn get_captcha_token(app_version: String) -> Result<Value, String> {
    let cfg = fetch_captcha_config(&app_version).await?;
    let usable = cfg.as_ref().is_some_and(|c| {
        truthy(c)
            && prop(c, "enabled").is_some_and(truthy)
            && prop(c, "prefix").is_some_and(truthy)
            && prop(c, "sceneId").is_some_and(truthy)
    });
    if !usable {
        return Err("Error: Captcha config unavailable".to_string());
    }
    // `takeCaptchaToken(cfg)` lives in captcha-pool.ts and mints via the
    // happy-dom solver (captcha-happy.ts, blocked per ADR-008). Neither
    // is ported yet, so the success path cannot mint a token in Rust.
    Err(
        "Error: captcha token pool is not ported yet (captcha-pool/captcha-happy stay in JS)"
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn proxy_validation_matches_original() {
        assert_eq!(validate_captcha_proxy("  "), Ok(String::new()));
        assert_eq!(
            validate_captcha_proxy(" http://127.0.0.1:8080 "),
            Ok("http://127.0.0.1:8080/".to_string())
        );
        assert_eq!(
            validate_captcha_proxy("not a url"),
            Err("Error: invalid ZAI_CAPTCHA_PROXY URL".to_string())
        );
        assert_eq!(
            validate_captcha_proxy("socks5://127.0.0.1:1080"),
            Err(
                "Error: unsupported ZAI_CAPTCHA_PROXY scheme: only HTTP/HTTPS proxies are \
                 supported; SOCKS cannot fall back to direct"
                    .to_string()
            )
        );
        for bad in ["http://127.0.0.1:8080/path", "http://h/?q=1", "http://h/#f"] {
            assert_eq!(
                validate_captcha_proxy(bad),
                Err(
                    "Error: invalid ZAI_CAPTCHA_PROXY: expected an HTTP/HTTPS proxy origin"
                        .to_string()
                ),
                "{bad}"
            );
        }
        // Bare "?" / "#" give empty search/hash in JS and pass.
        assert!(validate_captcha_proxy("http://127.0.0.1:8080/?").is_ok());
        assert!(validate_captcha_proxy("http://127.0.0.1:8080/#").is_ok());
    }

    #[test]
    fn js_conversions() {
        assert_eq!(encode_uri_component("a b&c=d?e"), "a%20b%26c%3Dd%3Fe");
        assert_eq!(encode_uri_component("~!'()*-._"), "~!'()*-._");
        assert_eq!(js_number(" 5000 "), 5_000.0);
        assert_eq!(js_number(""), 0.0);
        assert_eq!(js_number("0x10"), 16.0);
        assert!(js_number("abc").is_nan());
        assert_eq!(js_number("Infinity"), f64::INFINITY);
    }

    #[test]
    fn truthiness_and_prop() {
        for v in [json!(null), json!(false), json!(0), json!("")] {
            assert!(!truthy(&v), "{v}");
        }
        for v in [json!(true), json!(1), json!("x"), json!([]), json!({})] {
            assert!(truthy(&v), "{v}");
        }
        assert_eq!(prop(&json!({"a": 1}), "a"), Some(&json!(1)));
        assert_eq!(prop(&json!([1]), "a"), None);
        assert_eq!(prop(&json!("s"), "enabled"), None);
    }
}
