//! Port of `captcha-token.ts`: JS `/i` without `u` folds ASCII only
//! (`(?i-u)`); JS `\s` and `.` are spelled out below where Rust differs.

#![forbid(unsafe_code)]

use base64::Engine;
use regex::Regex;
use std::sync::OnceLock;

/// JS `\s` class: Rust's differs at U+FEFF (JS yes) and U+0085 (JS no).
const JS_WS: &str = "[\\t\\n\\x0b\\x0c\\r \\u{a0}\\u{1680}\\u{2000}-\\u{200a}\
    \\u{2028}\\u{2029}\\u{202f}\\u{205f}\\u{3000}\\u{feff}]";

/// Node base64 is lenient: drop from first `=`, ignore non-alphabet
/// chars, accept both alphabets, drop a trailing single sextet and
/// leftover bits. Normalize to canonical form, then let `base64` decode.
fn decode_base64(param: &str) -> Vec<u8> {
    let head = &param[..param.find('=').unwrap_or(param.len())];
    let mut s: String = head
        .chars()
        .filter_map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' => Some(c),
            '-' => Some('+'),
            '_' => Some('/'),
            _ => None,
        })
        .collect();
    if s.len() % 4 == 1 {
        s.pop();
    }
    while !s.len().is_multiple_of(4) {
        s.push('=');
    }
    let config = base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
    let engine = base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, config);
    // INFALLIBLE: the filtered, padded input above always decodes.
    engine.decode(s).unwrap_or_default()
}

/// `parseCertifyId`: every failure is `null`, as in the original.
pub fn parse_certify_id(param: String) -> Result<Option<String>, String> {
    let text = String::from_utf8_lossy(&decode_base64(&param)).into_owned();
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Ok(None);
    };
    Ok(json
        .get("certifyId")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned))
}

fn regex(slot: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    // INFALLIBLE: patterns are compile-time constants covered by tests.
    slot.get_or_init(|| Regex::new(pattern).expect("static regex pattern"))
}

/// `isCaptchaDuplicateError`; its `"verifyCode"\s*:\s*"F008"` alternative
/// is subsumed by the plain `F008` alternative.
pub fn is_captcha_duplicate_error(message: String) -> Result<bool, String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    Ok(regex(&RE, r"(?i-u)f008").is_match(&message))
}

/// `isCaptchaIpBlockError`.
pub fn is_captcha_ip_block_error(message: String) -> Result<bool, String> {
    if is_captcha_duplicate_error(message.clone())? {
        return Ok(false);
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let pattern = format!(
        r"(?i-u:too many|request was denied|risk control|frequent|denied due to|retry later)|(?i-u:rate){JS_WS}*(?i-u:limit)|(?i-u:ip){JS_WS}*(?i-u:suspicious)|(?i-u:exceeded)[^\n\r\u{{2028}}\u{{2029}}]*(?i-u:request|limit)"
    );
    Ok(regex(&RE, &pattern).is_match(&message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certify_id() {
        let ok = Ok(Some("abc123".to_owned()));
        assert_eq!(
            parse_certify_id("eyJjZXJ0aWZ5SWQiOiJhYmMxMjMifQ==".into()),
            ok
        );
        assert_eq!(
            parse_certify_id("!!eyJjZXJ0aWZ5SWQiOiJhYmMxMjMifQ==junk".into()),
            ok
        );
        assert_eq!(
            parse_certify_id("eyJjZXJ0aWZ5SWQiOiIifQ==".into()),
            Ok(None)
        );
        assert_eq!(parse_certify_id("bnVsbA==".into()), Ok(None));
        assert_eq!(parse_certify_id("not json".into()), Ok(None));
        assert_eq!(decode_base64("Zh=="), b"f");
    }

    #[test]
    fn regex_traps() {
        assert_eq!(is_captcha_duplicate_error("f008".into()), Ok(true));
        assert_eq!(is_captcha_duplicate_error("\u{ff26}008".into()), Ok(false));
        assert_eq!(
            is_captcha_ip_block_error("rate\u{feff}limit".into()),
            Ok(true)
        );
        assert_eq!(
            is_captcha_ip_block_error("rate\u{85}limit".into()),
            Ok(false)
        );
        assert_eq!(
            is_captcha_ip_block_error("R\u{130}SK CONTROL".into()),
            Ok(false)
        );
        assert_eq!(
            is_captcha_ip_block_error("exceeded\nrequest".into()),
            Ok(false)
        );
        assert_eq!(is_captcha_ip_block_error("F008 too many".into()), Ok(false));
    }
}
