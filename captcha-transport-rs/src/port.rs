//! The Rust port of `original/vendor/captcha-mint/captcha-transport.ts`.
//!
//! Only `validateCaptchaProxy` crosses the bridge. The other five exports
//! stay in TypeScript: `createCaptchaRoute` (returns a `CaptchaRoute`
//! holding an undici `Dispatcher`), `bootstrapCaptchaRoute` (reads
//! `process.env`), `__setCaptchaTransportForTest` (takes a function),
//! `captchaFetch` (`RequestInit`) and `readBoundedBody` (`Response`).
//! `MAX_RESPONSE_BYTES` is a plain constant, not a bridged export.

#![forbid(unsafe_code)]

/// JS `String.prototype.trim`: WhiteSpace + LineTerminator code points.
/// Not Rust's `trim` (which also strips U+0085 and misses U+FEFF).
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

/// Port of `validateCaptchaProxy` (`original/vendor/captcha-mint/captcha-transport.ts:9`).
///
/// Empty (after JS trim) means no proxy. Otherwise the value must parse as
/// a WHATWG URL (the `url` crate, same standard as Node's `URL`), use
/// http/https, and be a bare origin: a hostname, no query, no fragment,
/// pathname exactly `/`. Returns the normalized `url.href`, so default
/// ports drop, scheme/host lowercase, IDN hosts punycodes, and an empty
/// `?`/`#` survives (JS `url.search`/`url.hash` are `""` for those, so
/// they pass the origin check). Errors are the original's, verbatim.
pub fn validate_captcha_proxy(value: String) -> Result<String, String> {
    let raw = js_trim(&value);
    if raw.is_empty() {
        return Ok(String::new());
    }
    let url =
        url::Url::parse(raw).map_err(|_| "Error: invalid ZAI_CAPTCHA_PROXY URL".to_string())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(
            "Error: unsupported ZAI_CAPTCHA_PROXY scheme: only HTTP/HTTPS proxies \
                    are supported; SOCKS cannot fall back to direct"
                .to_string(),
        );
    }
    // JS `url.hash` / `url.search` are "" when absent *or* empty (`#`, `?`).
    let has_hash = url.fragment().is_some_and(|f| !f.is_empty());
    let has_search = url.query().is_some_and(|q| !q.is_empty());
    if url.host_str().is_none_or(|h| h.is_empty()) || has_hash || has_search || url.path() != "/" {
        return Err(
            "Error: invalid ZAI_CAPTCHA_PROXY: expected an HTTP/HTTPS proxy origin".to_string(),
        );
    }
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_captcha_proxy as v;

    #[test]
    fn empty_and_js_whitespace_mean_no_proxy() {
        for s in ["", " ", "\t\n\r", "\u{a0}", "\u{feff}", "\u{3000}\u{2028}"] {
            assert_eq!(v(s.to_string()), Ok(String::new()), "{s:?}");
        }
        // U+0085 is Rust whitespace but not JS trim: it reaches the URL parser.
        assert_eq!(
            v("\u{85}http://example.com".to_string()),
            Err("Error: invalid ZAI_CAPTCHA_PROXY URL".to_string())
        );
    }

    #[test]
    fn valid_origins_return_normalized_href() {
        let cases = [
            ("http://example.com", "http://example.com/"),
            (
                "  https://proxy.example.com:8443  ",
                "https://proxy.example.com:8443/",
            ),
            ("HTTP://EXAMPLE.COM:80", "http://example.com/"),
            (
                "http://user:pass@[::1]:3128",
                "http://user:pass@[::1]:3128/",
            ),
            ("http://münchen.de", "http://xn--mnchen-3ya.de/"),
            ("http://example.com?", "http://example.com/?"),
            ("http://example.com#", "http://example.com/#"),
            ("http://example.com/foo/..", "http://example.com/"),
        ];
        for (input, want) in cases {
            assert_eq!(v(input.to_string()), Ok(want.to_string()), "{input}");
        }
    }

    #[test]
    fn exact_errors_in_original_order() {
        // Scheme is checked before the origin shape.
        assert_eq!(
            v("socks5://example.com/path?x=1#frag".to_string()),
            Err(
                "Error: unsupported ZAI_CAPTCHA_PROXY scheme: only HTTP/HTTPS proxies \
                 are supported; SOCKS cannot fall back to direct"
                    .to_string()
            )
        );
        for s in ["example.com", "http://example.com:99999", "http://"] {
            assert_eq!(
                v(s.to_string()),
                Err("Error: invalid ZAI_CAPTCHA_PROXY URL".to_string()),
                "{s}"
            );
        }
        for s in [
            "http://example.com/proxy",
            "http://example.com/?x=1",
            "http://example.com/#frag",
        ] {
            assert_eq!(
                v(s.to_string()),
                Err(
                    "Error: invalid ZAI_CAPTCHA_PROXY: expected an HTTP/HTTPS proxy origin"
                        .to_string()
                ),
                "{s}"
            );
        }
    }
}
