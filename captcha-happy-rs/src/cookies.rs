//! Native port of `vendor/captcha-mint/captcha-cookies.ts` (17 lines) plus
//! the happy-dom `CookieStringUtility` / `CookieContainer` semantics it
//! relies on (happy-dom 20.14.6, per the wrapper's own comment).
//!
//! Call sites in `captcha-happy.ts` (traced):
//! - `primeWindowCookies`: stores primed `https://zcode.z.ai/` cookies plus
//!   synthetic `zcode_visitor_id` / `zcode_device_mid` / `visitor_id`
//!   (`Path=/`, the last `HttpOnly`) into the frame container.
//! - `storeSetCookies`: stores every response `Set-Cookie` (async and sync
//!   interceptor paths) against the request URL; errors swallowed.
//! - `cookieHeader`: serializes the container for the request URL into the
//!   outgoing `cookie` header, unless `credentials === "omit"`; errors
//!   swallowed, empty string becomes `null`.
//!
//! Semantics implemented (RFC 6265 storage model, happy-dom-shaped):
//! - Parse: first `key=value` pair (`=` may recur in the value), then
//!   case-insensitive attributes `Domain`, `Path`, `Expires`, `Max-Age`,
//!   `Secure`, `HttpOnly`, `SameSite`; unknown attributes ignored.
//!   `Max-Age` wins over `Expires`. No domain attribute => origin host;
//!   no/invalid path attribute => RFC default-path of the origin URL.
//!   A `Domain` attribute the origin host does not domain-match is
//!   rejected. A cookie with no key or no `=` in the first pair is dropped.
//! - The wrapper quirk is preserved exactly: a parsed cookie whose expiry
//!   is `<= now` is forced to the epoch before storing, because happy-dom
//!   20.14.6 compares expiry with `<` and a `Max-Age=0` cookie could
//!   otherwise survive the tick. Storing an expired cookie deletes any
//!   existing cookie with the same (key, domain, path) and stores nothing.
//! - Replacement identity is (key, domain, path); replacement keeps the
//!   original insertion position. Serialization is insertion order,
//!   `key=value` joined with `"; "` (`cookiesToString`).
//! - Matching for a URL: host equals the cookie domain or is a subdomain
//!   of it, request path starts with the cookie path, expired cookies are
//!   pruned and never sent. `HttpOnly` cookies ARE serialized (the primed
//!   `visitor_id` must reach the wire; this is a header jar, not
//!   `document.cookie`).
//! - `serialize_cookies` passes `is_secure = false` to the container
//!   exactly as the original wrapper does
//!   (`container.getCookies(new URL(url), false)`), so `Secure` cookies
//!   are not serialized through that entry point. Callers that know the
//!   transport is secure can use [`CookieJar::get_cookies`] with
//!   `is_secure = true`.
//!
//! Divergences / unverifiable offline (happy-dom is not installed here, so
//! its source could not be diffed; these follow RFC 6265 + the wrapper):
//! - No host-only flag: a cookie set without `Domain` by `zcode.z.ai` is
//!   also sent to subdomains (happy-dom's `Cookie` carries only `domain`).
//!   RFC 6265 host-only cookies would not be.
//! - Path matching is a plain prefix test, not the RFC 6265 §5.1.4
//!   boundary rule (`/foo` also matches `/foobar`).
//! - `SameSite` is parsed and stored but not enforced (the original
//!   manual header injection does not enforce it either; there is no
//!   site-for-cookies context in the interceptor).
//! - Quoted values keep their quotes; `Expires` accepts IMF-fixdate,
//!   RFC 850 and asctime formats (JS `Date` parsing is more lenient).
//! - Clock is injected (`now_ms`) instead of `Date.now()`.

/// One stored cookie (happy-dom `Cookie` shape, minus JS `Date`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    pub key: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    /// Epoch milliseconds; `None` = session cookie.
    pub expires_ms: Option<i64>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

/// Minimal URL decomposition the jar needs (`new URL(url)` equivalent for
/// http/https/ws/wss-style absolute URLs). Returns
/// `(scheme, host, path)` with host lowercased, port/userinfo stripped and
/// path defaulting to `/`.
pub fn parse_cookie_url(url: &str) -> Result<(String, String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid URL: {url}"))?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return Err(format!("invalid URL: {url}"));
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(at) if rest.as_bytes()[at] == b'/' => {
            let tail = &rest[at..];
            let end = tail.find(['?', '#']).unwrap_or(tail.len());
            (&rest[..at], &tail[..end])
        }
        Some(at) => (&rest[..at], "/"),
        None => (rest, "/"),
    };
    let hostport = authority.rsplit('@').next().unwrap_or("");
    // Strip port (keep bracketed IPv6 intact).
    let host = if let Some(close) = hostport.find(']') {
        &hostport[..=close]
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(format!("invalid URL: {url}"));
    }
    Ok((
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
    ))
}

/// RFC 6265 §5.1.4 default-path.
fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(at) => request_path[..at].to_string(),
    }
}

/// Host equals domain or is a subdomain of it.
fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// `CookieStringUtility.stringToCookie(originURL, raw)` equivalent.
/// `now_ms` resolves `Max-Age`. Returns `None` for a cookie happy-dom
/// would drop (no key, no `=`, foreign `Domain`).
pub fn string_to_cookie(origin_url: &str, raw: &str, now_ms: i64) -> Option<Cookie> {
    let (_scheme, origin_host, origin_path) = parse_cookie_url(origin_url).ok()?;
    let mut parts = raw.split(';');
    let first = parts.next()?.trim();
    let (key, value) = first.split_once('=')?;
    let key = key.trim();
    if key.is_empty()
        || key
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || ";=,".contains(c))
    {
        return None;
    }
    let mut cookie = Cookie {
        key: key.to_string(),
        value: value.trim().to_string(),
        domain: origin_host.clone(),
        path: default_path(&origin_path),
        expires_ms: None,
        secure: false,
        http_only: false,
        same_site: None,
    };
    let mut expires_attr: Option<i64> = None;
    let mut max_age_attr: Option<i64> = None;
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, attr_value) = match part.split_once('=') {
            Some((n, v)) => (n.trim().to_ascii_lowercase(), v.trim()),
            None => (part.to_ascii_lowercase(), ""),
        };
        match name.as_str() {
            "domain" => {
                let domain = attr_value.trim_start_matches('.').to_ascii_lowercase();
                if domain.is_empty() {
                    // Empty Domain attribute is ignored (RFC 6265 §5.2.3).
                } else if domain_matches(&origin_host, &domain) {
                    cookie.domain = domain;
                } else {
                    return None;
                }
            }
            "path" => {
                if attr_value.starts_with('/') {
                    cookie.path = attr_value.to_string();
                }
            }
            "expires" => {
                if let Some(ms) = parse_cookie_date(attr_value) {
                    expires_attr = Some(ms);
                }
            }
            "max-age" => {
                if let Ok(secs) = attr_value.parse::<i64>() {
                    max_age_attr = Some(secs);
                }
            }
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "samesite" if !attr_value.is_empty() => {
                cookie.same_site = Some(attr_value.to_string());
            }
            _ => {}
        }
    }
    cookie.expires_ms = match max_age_attr {
        Some(secs) => Some(now_ms.saturating_add(secs.saturating_mul(1000))),
        None => expires_attr,
    };
    Some(cookie)
}

/// The frame's cookie container (`CookieContainer` equivalent).
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    pub fn cookies(&self) -> &[Cookie] {
        &self.cookies
    }

    /// `addCookies`: expired cookies delete their (key, domain, path)
    /// twin and are not stored; live cookies replace their twin in place
    /// or append. Expiry comparison is `< now` (happy-dom 20.14.6), which
    /// is why the wrapper forces `<= now` expiries to the epoch first.
    pub fn add_cookies(&mut self, cookies: Vec<Cookie>, now_ms: i64) {
        for cookie in cookies {
            let existing = self.cookies.iter().position(|c| {
                c.key == cookie.key && c.domain == cookie.domain && c.path == cookie.path
            });
            if cookie.expires_ms.is_some_and(|exp| exp < now_ms) {
                if let Some(at) = existing {
                    self.cookies.remove(at);
                }
                continue;
            }
            match existing {
                Some(at) => self.cookies[at] = cookie,
                None => self.cookies.push(cookie),
            }
        }
    }

    /// `getCookies(url, isSecure)`: prune expired, then domain/path/secure
    /// matching in insertion order.
    pub fn get_cookies(
        &mut self,
        url: &str,
        is_secure: bool,
        now_ms: i64,
    ) -> Result<Vec<Cookie>, String> {
        let (_scheme, host, path) = parse_cookie_url(url)?;
        self.cookies
            .retain(|c| !c.expires_ms.is_some_and(|exp| exp < now_ms));
        Ok(self
            .cookies
            .iter()
            .filter(|c| {
                domain_matches(&host, &c.domain)
                    && path.starts_with(&c.path)
                    && (!c.secure || is_secure)
            })
            .cloned()
            .collect())
    }
}

/// `storeCookieStrings(container, url, values)` — including the epoch
/// forcing for `expires <= now`. The original throws on an invalid URL
/// (`new URL(url)`); callers that swallow (`storeSetCookies`) use
/// [`store_set_cookies`].
pub fn store_cookie_strings(
    jar: &mut CookieJar,
    url: &str,
    values: &[String],
    now_ms: i64,
) -> Result<(), String> {
    parse_cookie_url(url)?;
    for raw in values {
        if let Some(mut cookie) = string_to_cookie(url, raw, now_ms) {
            // 20.14.6 compares expiry with '<', so Max-Age=0 can survive
            // this tick — force it to the epoch (original comment).
            if cookie.expires_ms.is_some_and(|exp| exp <= now_ms) {
                cookie.expires_ms = Some(0);
            }
            jar.add_cookies(vec![cookie], now_ms);
        }
    }
    Ok(())
}

/// `serializeCookies(container, url)`:
/// `cookiesToString(container.getCookies(new URL(url), false))`.
pub fn serialize_cookies(jar: &mut CookieJar, url: &str, now_ms: i64) -> Result<String, String> {
    let cookies = jar.get_cookies(url, false, now_ms)?;
    Ok(cookies_to_string(&cookies))
}

/// `CookieStringUtility.cookiesToString`.
pub fn cookies_to_string(cookies: &[Cookie]) -> String {
    cookies
        .iter()
        .map(|c| format!("{}={}", c.key, c.value))
        .collect::<Vec<_>>()
        .join("; ")
}

/// `cookieHeader(request, window)` decision: `None` when credentials are
/// omitted, the URL does not parse, or no cookies match (empty string
/// becomes `null` in the original).
pub fn cookie_header(
    jar: &mut CookieJar,
    url: &str,
    credentials_omit: bool,
    now_ms: i64,
) -> Option<String> {
    if credentials_omit {
        return None;
    }
    match serialize_cookies(jar, url, now_ms) {
        Ok(s) if !s.is_empty() => Some(s),
        _ => None,
    }
}

/// `storeSetCookies(res, url, window)`: store a response's `Set-Cookie`
/// list, swallowing every error.
pub fn store_set_cookies(jar: &mut CookieJar, url: &str, set_cookie: &[String], now_ms: i64) {
    let _ = store_cookie_strings(jar, url, set_cookie, now_ms);
}

/// `primeWindowCookies(w, cookies)`: primed cookies plus the synthetic
/// visitor/device cookies. UUID generation is injected (the original uses
/// `crypto.randomUUID()` twice: visitor id is shared by
/// `zcode_visitor_id` and `visitor_id`).
pub fn prime_window_cookies(
    jar: &mut CookieJar,
    cookies: &[String],
    visitor_id: &str,
    device_mid: &str,
    now_ms: i64,
) -> Result<(), String> {
    store_cookie_strings(jar, "https://zcode.z.ai/", cookies, now_ms)?;
    store_cookie_strings(
        jar,
        "https://zcode.z.ai/",
        &[
            format!("zcode_visitor_id={visitor_id}; Path=/"),
            format!("zcode_device_mid={device_mid}; Path=/"),
            format!("visitor_id={visitor_id}; Path=/; HttpOnly"),
        ],
        now_ms,
    )
}

// ---------------------------------------------------------------------------
// Cookie date parsing (Expires): IMF-fixdate, RFC 850, asctime.
// ---------------------------------------------------------------------------

fn month_number(name: &str) -> Option<i64> {
    match name.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's days-from-civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse an `Expires` date to epoch milliseconds (UTC). Accepts
/// `Wed, 21 Oct 2015 07:28:00 GMT`, `Wednesday, 21-Oct-15 07:28:00 GMT`
/// and `Wed Oct 21 07:28:00 2015`. Two-digit years follow RFC 6265
/// §5.1.1 (70-99 => 19xx, 00-69 => 20xx).
pub fn parse_cookie_date(raw: &str) -> Option<i64> {
    let tokens: Vec<&str> = raw
        .split(|c: char| c.is_whitespace() || c == ',' || c == '-')
        .filter(|t| !t.is_empty())
        .collect();
    let mut day: Option<i64> = None;
    let mut month: Option<i64> = None;
    let mut year: Option<i64> = None;
    let mut time: Option<(i64, i64, i64)> = None;
    for token in tokens {
        if let Some(m) = month_number(token) {
            month = Some(m);
        } else if token.contains(':') {
            let mut it = token.split(':');
            let h: i64 = it.next()?.parse().ok()?;
            let min: i64 = it.next()?.parse().ok()?;
            let s: i64 = it.next().unwrap_or("0").parse().ok()?;
            if h > 23 || min > 59 || s > 60 {
                return None;
            }
            time = Some((h, min, s));
        } else if let Ok(n) = token.parse::<i64>() {
            if token.len() == 4 || n > 31 {
                year = Some(n);
            } else if day.is_none() {
                day = Some(n);
            } else {
                year = Some(n);
            }
        }
        // Weekday names and "GMT"/"UTC" are ignored.
    }
    let (day, month, mut year, (h, min, s)) = (day?, month?, year?, time?);
    if !(1..=31).contains(&day) {
        return None;
    }
    if year < 100 {
        year += if year >= 70 { 1900 } else { 2000 };
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 24 + h) * 3600 + min * 60 + s) * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000_000; // 2023-11-14T22:13:20Z

    fn store(jar: &mut CookieJar, url: &str, values: &[&str]) {
        let owned: Vec<String> = values.iter().map(|v| v.to_string()).collect();
        store_cookie_strings(jar, url, &owned, NOW).unwrap();
    }

    #[test]
    fn priming_and_header_round_trip() {
        let mut jar = CookieJar::new();
        prime_window_cookies(
            &mut jar,
            &["session=abc; Path=/".to_string()],
            "visitor-uuid",
            "device-uuid",
            NOW,
        )
        .unwrap();
        // HttpOnly visitor_id is serialized (header jar, not document.cookie).
        assert_eq!(
            cookie_header(&mut jar, "https://zcode.z.ai/api", false, NOW).as_deref(),
            Some(
                "session=abc; zcode_visitor_id=visitor-uuid; \
                 zcode_device_mid=device-uuid; visitor_id=visitor-uuid"
            )
        );
        assert_eq!(
            cookie_header(&mut jar, "https://zcode.z.ai/api", true, NOW),
            None
        );
        assert_eq!(
            cookie_header(&mut jar, "https://other.example/", false, NOW),
            None
        );
        assert_eq!(cookie_header(&mut jar, "not a url", false, NOW), None);
    }

    #[test]
    fn domain_and_path_matching() {
        let mut jar = CookieJar::new();
        store(
            &mut jar,
            "https://zcode.z.ai/login/page",
            &[
                "hostonly=1",                           // default domain + default path /login
                "wide=2; Domain=.z.ai; Path=/",         // leading dot stripped
                "foreign=3; Domain=evil.com; Path=/",   // rejected
                "sub=4; Domain=api.zcode.z.ai; Path=/", // subdomain of origin: rejected
            ],
        );
        assert_eq!(jar.len(), 2);
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/login/next", NOW).unwrap(),
            "hostonly=1; wide=2"
        );
        // No host-only flag: default-domain cookie reaches subdomains whose
        // path matches; the /login default-path still gates it.
        assert_eq!(
            serialize_cookies(&mut jar, "https://api.zcode.z.ai/login/x", NOW).unwrap(),
            "hostonly=1; wide=2"
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://api.zcode.z.ai/other", NOW).unwrap(),
            "wide=2"
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://notz.ai/", NOW).unwrap(),
            ""
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://fakez.ai/", NOW).unwrap(),
            ""
        );
    }

    #[test]
    fn expiry_max_age_and_deletion_quirk() {
        let mut jar = CookieJar::new();
        store(
            &mut jar,
            "https://zcode.z.ai/",
            &[
                "a=1; Path=/; Max-Age=3600",
                "b=2; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
                "c=3; Path=/; Max-Age=0", // deleted in the same tick (epoch forcing)
                "d=4; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                // Max-Age wins over a past Expires.
                "e=5; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=60",
                // Max-Age=0 wins over a future Expires.
                "f=6; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT; Max-Age=0",
            ],
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/", NOW).unwrap(),
            "a=1; b=2; e=5"
        );
        // Deleting an existing cookie via Max-Age=0.
        store(
            &mut jar,
            "https://zcode.z.ai/",
            &["a=gone; Path=/; Max-Age=0"],
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/", NOW).unwrap(),
            "b=2; e=5"
        );
        // Pruned once past expiry ('<' comparison: still live at == expiry
        // when stored directly, but the wrapper never stores those).
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/", NOW + 61_000).unwrap(),
            "b=2"
        );
    }

    #[test]
    fn replacement_identity_and_order() {
        let mut jar = CookieJar::new();
        store(
            &mut jar,
            "https://zcode.z.ai/",
            &["a=1; Path=/", "b=2; Path=/", "a=3; Path=/x", "a=9; Path=/"],
        );
        // (a,/) replaced in place, (a,/x) is a distinct cookie.
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/x/y", NOW).unwrap(),
            "a=9; b=2; a=3"
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/", NOW).unwrap(),
            "a=9; b=2"
        );
    }

    #[test]
    fn secure_flag_and_serialize_false_quirk() {
        let mut jar = CookieJar::new();
        store(
            &mut jar,
            "https://zcode.z.ai/",
            &["s=1; Path=/; Secure", "p=2; Path=/"],
        );
        // serializeCookies passes isSecure=false, exactly as the original.
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/", NOW).unwrap(),
            "p=2"
        );
        let secure = jar.get_cookies("https://zcode.z.ai/", true, NOW).unwrap();
        assert_eq!(cookies_to_string(&secure), "s=1; p=2");
    }

    #[test]
    fn parse_edge_cases() {
        let mut jar = CookieJar::new();
        store(
            &mut jar,
            "https://zcode.z.ai/",
            &[
                "noequals",
                "=novalue; Path=/",
                "empty=; Path=/",
                "eq=a=b=c; Path=/",
                "  spaced  =  v  ;  Path=/  ;  HttpOnly ; SameSite=Lax",
                "badpath=1; Path=relative", // invalid Path attr: default-path /
            ],
        );
        assert_eq!(
            serialize_cookies(&mut jar, "https://zcode.z.ai/", NOW).unwrap(),
            "empty=; eq=a=b=c; spaced=v; badpath=1"
        );
        let spaced = jar
            .cookies()
            .iter()
            .find(|c| c.key == "spaced")
            .unwrap()
            .clone();
        assert!(spaced.http_only);
        assert_eq!(spaced.same_site.as_deref(), Some("Lax"));
        assert!(store_cookie_strings(&mut jar, "not a url", &[], NOW).is_err());
        // storeSetCookies swallows.
        store_set_cookies(&mut jar, "not a url", &["x=1".to_string()], NOW);
    }

    #[test]
    fn cookie_date_formats() {
        // 2015-10-21T07:28:00Z
        let expected = 1_445_412_480_000;
        assert_eq!(
            parse_cookie_date("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(expected)
        );
        assert_eq!(
            parse_cookie_date("Wednesday, 21-Oct-15 07:28:00 GMT"),
            Some(expected)
        );
        assert_eq!(
            parse_cookie_date("Wed Oct 21 07:28:00 2015"),
            Some(expected)
        );
        assert_eq!(parse_cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_cookie_date("garbage"), None);
        assert_eq!(parse_cookie_date("Wed, 21 Foo 2015 07:28:00 GMT"), None);
    }
}
