//! The Rust port of `original/vendor/bridge/proxy.js`.
//!
//! The original keeps one piece of module state, `current` (`{url, source, error}`),
//! read by `getProxyUrl`/`describe`/`withProxy`/`netFetch` and written by
//! `setProxyUrl` and by `loadFromDisk()` at require time. This port keeps the same
//! state in a process-wide `Mutex`, lazily initialised by the same `loadFromDisk`
//! rules on first use. `__reload` (re-reading the environment and the file) stays
//! in JS, as `bridge` decided: the shadow module re-exports the original there.
//!
//! `testProxy` can only probe through Bun's `fetch` with a `proxy:` option; under
//! Node (where this napi module runs) the original returns the "only runs in Bun"
//! result without touching the network, so the port does the same. The live probe
//! path behind the Bun check is not reachable from this harness.
//!
//! `netFetch` returns a `Response` in JS; the recorder encodes a `Response` as
//! `{}` (it has no own enumerable properties), so a successful fetch returns an
//! empty object here, and a failed one returns the undici message
//! `TypeError: fetch failed`, exactly as Node reports it.

#![forbid(unsafe_code)]

use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};

const CONFIG_FILE_NAME: &str = "proxy.json";
const ENV_OVERRIDE: &str = "UPSTREAM_PROXY_URL";
const STATE_DIR_ENV: &str = "OPENCODE_BRIDGE_STATE_DIR";
const STATE_DIR_NAME: &str = ".opencode-free-bridge";

const ERR_INVALID: &str = "URL proxy tidak valid. Contoh: http://user:pass@host:8080";
const ERR_EMPTY_HOST: &str = "Host proxy kosong.";
const ERR_EXTRA_PARTS: &str = "URL proxy hanya boleh berisi skema, kredensial, host, dan port.";
const ERR_BUN_ONLY: &str =
    "Proxy egress hanya berjalan di Bun; runtime Node tidak mendukung opsi proxy.";

/// `testProxy`'s default probe (bridge 2.6.3): the shipped wire
/// endpoint, `/inference/openai/v1/models`. The probe itself only
/// runs under Bun in the original; the constant is kept in sync so
/// callers that probe for real (server-rs adapters) share it.
pub const DEFAULT_PROBE_URL: &str = "https://opencode.ai/inference/openai/v1/models";

// ---------------------------------------------------------------------------
// JS value semantics (String(), truthiness) for serde_json::Value arguments
// ---------------------------------------------------------------------------

/// JS `String(value)`.
fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => crate::js::number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(js_string_element)
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(map) => {
            if map.len() == 1 {
                if map.contains_key("$undefined") {
                    return "undefined".to_string();
                }
                if let Some(n) = map.get("$num").and_then(crate::js::as_number) {
                    return crate::js::number_to_string(n);
                }
                if let Some(digits) = map.get("$bigint").and_then(Value::as_str) {
                    return digits.to_string();
                }
                if let Some(units) = map.get("$utf16").and_then(crate::js::string_units) {
                    return String::from_utf16_lossy(&units);
                }
                if let Some(date) = map.get("$date").and_then(Value::as_str) {
                    // JS `String(date)` is the locale `Date#toString` form, which no
                    // recorded case reaches; the ISO text is the closest stable form.
                    return if date == "Invalid" {
                        "Invalid Date".to_string()
                    } else {
                        date.to_string()
                    };
                }
                if let Some(re) = map.get("$regexp")
                    && let Some(source) = re.get("source").and_then(Value::as_str)
                {
                    let flags = re.get("flags").and_then(Value::as_str).unwrap_or("");
                    return format!("/{source}/{flags}");
                }
                if let Some(bytes) = map
                    .get("$bytes")
                    .or_else(|| map.get("$buffer"))
                    .and_then(Value::as_array)
                {
                    return bytes
                        .iter()
                        .map(js_string_element)
                        .collect::<Vec<_>>()
                        .join(",");
                }
                if map.contains_key("$map") {
                    return "[object Map]".to_string();
                }
                if map.contains_key("$set") {
                    return "[object Set]".to_string();
                }
                if map.contains_key("$object") {
                    return "[object Object]".to_string();
                }
            }
            "[object Object]".to_string()
        }
    }
}

/// One element of `String(array)`: `null` and `undefined` become `""`.
fn js_string_element(value: &Value) -> String {
    if value.is_null() || crate::js::is_undefined(value) {
        String::new()
    } else {
        js_string(value)
    }
}

/// JS truthiness.
fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(_) => crate::js::as_number(value).is_some_and(|n| n != 0.0 && !n.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(map) => {
            if map.len() == 1 {
                if map.contains_key("$undefined") {
                    return false;
                }
                if let Some(n) = map.get("$num").and_then(crate::js::as_number) {
                    return n != 0.0 && !n.is_nan();
                }
                if let Some(digits) = map.get("$bigint").and_then(Value::as_str) {
                    let digits = digits.strip_prefix('-').unwrap_or(digits);
                    return !digits.trim_start_matches('0').is_empty();
                }
                if let Some(units) = map.get("$utf16").and_then(Value::as_array) {
                    return !units.is_empty();
                }
            }
            true
        }
    }
}

// ---------------------------------------------------------------------------
// Module state: `current`, loaded once by `loadFromDisk()`
// ---------------------------------------------------------------------------

struct Current {
    url: String,
    source: String,
    error: Option<String>,
}

static STATE: OnceLock<Mutex<Current>> = OnceLock::new();

fn state() -> std::sync::MutexGuard<'static, Current> {
    let mutex = STATE.get_or_init(|| Mutex::new(load_from_disk()));
    match mutex.lock() {
        Ok(guard) => guard,
        // Poisoning needs a panic while the lock is held; this port never panics
        // in a state-holding path, so this only recovers the lock.
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// `stateDir()`: `$OPENCODE_BRIDGE_STATE_DIR` when set and non-blank, else
/// `~/.opencode-free-bridge`.
fn state_dir() -> PathBuf {
    if let Ok(raw) = std::env::var(STATE_DIR_ENV)
        && !raw.trim().is_empty()
    {
        return PathBuf::from(raw.trim());
    }
    home::home_dir().unwrap_or_default().join(STATE_DIR_NAME)
}

/// `configFile()`.
fn config_file_path() -> PathBuf {
    state_dir().join(CONFIG_FILE_NAME)
}

fn config_file_string() -> String {
    config_file_path().to_string_lossy().into_owned()
}

/// `loadFromDisk()`: env override wins over the file; a missing or unreadable
/// file means direct egress; a corrupt file means direct egress with `error`
/// set, so the bridge still starts.
fn load_from_disk() -> Current {
    if let Ok(raw) = std::env::var(ENV_OVERRIDE) {
        let env = raw.trim().to_string();
        if !env.is_empty() {
            return match parse_proxy_url_inner(&Value::String(env)) {
                Ok(url) => Current {
                    url,
                    source: "env".to_string(),
                    error: None,
                },
                Err(message) => Current {
                    url: String::new(),
                    source: "env".to_string(),
                    error: Some(format!("{ENV_OVERRIDE}: {message}")),
                },
            };
        }
    }
    let path = config_file_path();
    // `readFileSync(path, "utf8")` replaces invalid UTF-8 with U+FFFD instead
    // of failing, so read bytes and decode lossily like it does.
    let raw = match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => {
            return Current {
                url: String::new(),
                source: "none".to_string(),
                error: None,
            };
        }
    };
    let parsed = match parse_json_unbounded(&raw) {
        Ok(value) => value,
        Err(serde_message) => {
            // The panel surfaces this message, so it needs V8's wording;
            // serde's is only the fallback when the input parses in V8 but
            // not in serde (e.g. a lone-surrogate escape).
            let message = v8_json_error(&raw).unwrap_or(serde_message);
            return Current {
                url: String::new(),
                source: "none".to_string(),
                error: Some(format!("proxy.json tidak terbaca: {message}")),
            };
        }
    };
    // `JSON.parse(raw).url`: `null` throws here; any other non-object reads
    // `.url` as `undefined`, which parses as "direct".
    match &parsed {
        Value::Null => Current {
            url: String::new(),
            source: "none".to_string(),
            error: Some(
                "proxy.json tidak terbaca: Cannot read properties of null (reading 'url')"
                    .to_string(),
            ),
        },
        Value::Object(map) => {
            let raw_url = map.get("url").cloned().unwrap_or_else(crate::js::undefined);
            match parse_proxy_url_inner(&raw_url) {
                Ok(url) => Current {
                    url,
                    source: "file".to_string(),
                    error: None,
                },
                Err(message) => Current {
                    url: String::new(),
                    source: "none".to_string(),
                    error: Some(format!("proxy.json tidak terbaca: {message}")),
                },
            }
        }
        _ => Current {
            url: String::new(),
            source: "file".to_string(),
            error: None,
        },
    }
}

/// `JSON.parse` without serde's recursion limit (Node has none either).
/// On failure the caller reports the error with `v8_json_error`, since
/// serde's wording differs from V8's.
fn parse_json_unbounded(text: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    let value = <Value as serde::Deserialize>::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(value)
}

/// V8's `JSON.parse` error wording, for the corrupt-`proxy.json` path.
/// serde reports the same failures with different words, and the panel
/// surfaces this message, so a corrupt file needs V8's text, not serde's.
/// A small recursive-descent validator over UTF-16 code units (JS strings are
/// UTF-16, so positions, lines and columns count code units), mirroring the
/// messages V8's JSON parser produces. Returns `None` when the input parses
/// — callers then fall back to serde's message (e.g. a lone-surrogate escape,
/// which V8 accepts and serde rejects).
fn v8_json_error(input: &str) -> Option<String> {
    // The whole input, exactly `NaN`, `Infinity` or `undefined`, is reported
    // as `"X" is not valid JSON`; any surrounding whitespace changes it to
    // `Unexpected token`.
    if input == "NaN" || input == "Infinity" || input == "undefined" {
        return Some(format!(
            "{} is not valid JSON",
            serde_json::to_string(input).unwrap_or_default()
        ));
    }
    let units: Vec<u16> = input.encode_utf16().collect();
    let mut parser = V8JsonParser {
        units: &units,
        input,
        pos: 0,
    };
    parser.parse_top().err()
}

struct V8JsonParser<'a> {
    units: &'a [u16],
    input: &'a str,
    pos: usize,
}

fn is_digit(c: u16) -> bool {
    (0x30..=0x39).contains(&c)
}

fn is_hex_digit(c: u16) -> bool {
    matches!(c, 0x30..=0x39 | 0x41..=0x46 | 0x61..=0x66)
}

impl<'a> V8JsonParser<'a> {
    fn len(&self) -> usize {
        self.units.len()
    }

    /// 0 past the end: it matches none of the characters the parser looks for.
    fn peek(&self) -> u16 {
        if self.pos < self.len() {
            self.units[self.pos]
        } else {
            0
        }
    }

    /// JSON whitespace is only space, tab, `\n` and `\r`.
    fn skip_ws(&mut self) {
        while self.pos < self.len() && matches!(self.peek(), 0x20 | 0x09 | 0x0A | 0x0D) {
            self.pos += 1;
        }
    }

    /// ` at position N (line L column C)`: lines break on `\n`, `\r` or
    /// `\r\n` (one break for the pair), columns count code units.
    fn at(&self) -> String {
        self.at_pos(self.pos)
    }

    fn at_pos(&self, pos: usize) -> String {
        let mut line = 1;
        let mut line_start = 0;
        let mut i = 0;
        while i < pos {
            match self.units[i] {
                0x0D => {
                    line += 1;
                    i += 1;
                    if i < pos && self.units[i] == 0x0A {
                        i += 1;
                    }
                    line_start = i;
                }
                0x0A => {
                    line += 1;
                    i += 1;
                    line_start = i;
                }
                _ => i += 1,
            }
        }
        format!(
            " at position {} (line {} column {})",
            pos,
            line,
            pos - line_start + 1
        )
    }

    fn unexpected_token(&self, c: u16) -> String {
        self.unexpected_token_at(c, self.pos)
    }

    /// `Unexpected token 'c', "snippet" is not valid JSON`: the snippet is the
    /// whole input up to 20 code units, else the 10 code units either side of
    /// the offending character. The `...` follow the unclamped window: a
    /// leading one once the error is at least 10 in, a trailing one while
    /// more than 10 code units follow it. The snippet is the raw text between
    /// quotes — V8 does not escape it.
    fn unexpected_token_at(&self, c: u16, at_pos: usize) -> String {
        // A lone surrogate has no Rust `char`; U+FFFD is the closest display.
        let shown = char::from_u32(u32::from(c))
            .map(|c| c.to_string())
            .unwrap_or_else(|| "\u{FFFD}".to_string());
        let snippet = if self.len() <= 20 {
            format!("\"{}\"", self.input)
        } else {
            let start = at_pos.saturating_sub(10);
            let end = (at_pos + 10).min(self.len());
            let text = String::from_utf16_lossy(&self.units[start..end]);
            // The ellipses follow the unclamped window: a leading one once
            // the error is at least 10 in, a trailing one while more than 10
            // code units follow it.
            let lead = if at_pos >= 10 { "..." } else { "" };
            let trail = if self.len() - at_pos > 10 { "..." } else { "" };
            format!("{lead}\"{text}\"{trail}")
        };
        format!("Unexpected token '{shown}', {snippet} is not valid JSON")
    }

    fn parse_top(&mut self) -> Result<(), String> {
        self.skip_ws();
        self.parse_value()?;
        self.skip_ws();
        if self.pos < self.len() {
            return Err(format!(
                "Unexpected non-whitespace character after JSON{}",
                self.at()
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<(), String> {
        if self.pos >= self.len() {
            return Err("Unexpected end of JSON input".to_string());
        }
        match self.peek() {
            0x7B => self.parse_object(),
            0x5B => self.parse_array(),
            0x22 => {
                self.parse_string()?;
                Ok(())
            }
            0x74 => self.parse_literal("true"),
            0x66 => self.parse_literal("false"),
            0x6E => self.parse_literal("null"),
            0x2D | 0x30..=0x39 => self.parse_number(),
            c => Err(self.unexpected_token(c)),
        }
    }

    fn parse_literal(&mut self, expected: &str) -> Result<(), String> {
        for (i, ch) in expected.chars().enumerate() {
            let j = self.pos + i;
            if j >= self.len() {
                return Err("Unexpected end of JSON input".to_string());
            }
            if self.units[j] != ch as u16 {
                let c = self.units[j];
                // A mismatching character that could start another value is
                // reported as that value's kind, not as an unexpected token.
                if c == 0x2D || is_digit(c) {
                    return Err(format!("Unexpected number in JSON{}", self.at_pos(j)));
                }
                if c == 0x22 {
                    return Err(format!("Unexpected string in JSON{}", self.at_pos(j)));
                }
                return Err(self.unexpected_token_at(c, j));
            }
        }
        self.pos += expected.len();
        Ok(())
    }

    fn parse_number(&mut self) -> Result<(), String> {
        if self.peek() == 0x2D {
            self.pos += 1;
            if self.pos >= self.len() || !is_digit(self.peek()) {
                return Err(format!("No number after minus sign in JSON{}", self.at()));
            }
        }
        if self.peek() == 0x30 {
            self.pos += 1;
            if self.pos < self.len() && is_digit(self.peek()) {
                return Err(format!("Unexpected number in JSON{}", self.at()));
            }
        } else {
            while self.pos < self.len() && is_digit(self.peek()) {
                self.pos += 1;
            }
        }
        if self.pos < self.len() && self.peek() == 0x2E {
            self.pos += 1;
            if self.pos >= self.len() || !is_digit(self.peek()) {
                return Err(format!(
                    "Unterminated fractional number in JSON{}",
                    self.at()
                ));
            }
            while self.pos < self.len() && is_digit(self.peek()) {
                self.pos += 1;
            }
        }
        if self.pos < self.len() && matches!(self.peek(), 0x65 | 0x45) {
            self.pos += 1;
            if self.pos < self.len() && matches!(self.peek(), 0x2B | 0x2D) {
                self.pos += 1;
            }
            if self.pos >= self.len() || !is_digit(self.peek()) {
                return Err(format!(
                    "Exponent part is missing a number in JSON{}",
                    self.at()
                ));
            }
            while self.pos < self.len() && is_digit(self.peek()) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<(), String> {
        self.pos += 1; // opening quote
        loop {
            if self.pos >= self.len() {
                return Err(format!("Unterminated string in JSON{}", self.at()));
            }
            let c = self.peek();
            if c == 0x22 {
                self.pos += 1;
                return Ok(());
            }
            if c == 0x5C {
                self.pos += 1;
                if self.pos >= self.len() {
                    return Err("Unexpected end of JSON input".to_string());
                }
                match self.peek() {
                    0x22 | 0x5C | 0x2F | 0x62 | 0x66 | 0x6E | 0x72 | 0x74 => {
                        self.pos += 1;
                    }
                    0x75 => {
                        self.pos += 1;
                        for _ in 0..4 {
                            if self.pos >= self.len() || !is_hex_digit(self.peek()) {
                                return Err(format!("Bad Unicode escape in JSON{}", self.at()));
                            }
                            self.pos += 1;
                        }
                    }
                    _ => {
                        return Err(format!("Bad escaped character in JSON{}", self.at()));
                    }
                }
            } else if c < 0x20 {
                return Err(format!(
                    "Bad control character in string literal in JSON{}",
                    self.at()
                ));
            } else {
                self.pos += 1;
            }
        }
    }

    fn parse_array(&mut self) -> Result<(), String> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos >= self.len() {
            return Err("Unexpected end of JSON input".to_string());
        }
        if self.peek() == 0x5D {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                0x2C => {
                    self.pos += 1;
                    self.skip_ws();
                }
                0x5D => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or ']' after array element in JSON{}",
                        self.at()
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<(), String> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.pos < self.len() && self.peek() == 0x7D {
            self.pos += 1;
            return Ok(());
        }
        let mut first = true;
        loop {
            if self.peek() != 0x22 {
                return Err(if first {
                    format!("Expected property name or '}}' in JSON{}", self.at())
                } else {
                    format!("Expected double-quoted property name in JSON{}", self.at())
                });
            }
            self.parse_string()?;
            self.skip_ws();
            if self.peek() != 0x3A {
                return Err(format!(
                    "Expected ':' after property name in JSON{}",
                    self.at()
                ));
            }
            self.pos += 1;
            self.skip_ws();
            self.parse_value()?;
            self.skip_ws();
            match self.peek() {
                0x2C => {
                    self.pos += 1;
                    self.skip_ws();
                    first = false;
                }
                0x7D => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or '}}' after property value in JSON{}",
                        self.at()
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// URL helpers
// ---------------------------------------------------------------------------

/// `parseProxyUrl` without the `{ok, ...}` wrapper: the canonical URL, or the
/// refusal reason.
fn parse_proxy_url_inner(raw: &Value) -> Result<String, String> {
    let value = if raw.is_null() || crate::js::is_undefined(raw) {
        String::new()
    } else {
        js_string(raw)
    };
    let value = value.trim().to_string();
    if value.is_empty() {
        return Ok(String::new());
    }
    let u = url::Url::parse(&value).map_err(|_| ERR_INVALID.to_string())?;
    let scheme = u.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!(
            "Skema {scheme}: tidak didukung. Bun fetch hanya mendukung proxy http:// dan https:// (tunnel CONNECT). SOCKS5 ditolak runtime, jadi tidak bisa dipakai di sini."
        ));
    }
    let host = u.host_str().unwrap_or("");
    if host.is_empty() {
        return Err(ERR_EMPTY_HOST.to_string());
    }
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return Err(ERR_EXTRA_PARTS.to_string());
    }
    // `u.username`/`u.password` stay percent-encoded exactly as typed; the
    // rebuild drops the trailing slash `URL` normalisation adds.
    let username = u.username();
    let password = u.password().unwrap_or("");
    let auth = if !username.is_empty() || !password.is_empty() {
        if password.is_empty() {
            format!("{username}@")
        } else {
            format!("{username}:{password}@")
        }
    } else {
        String::new()
    };
    let port = match u.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    Ok(format!("{scheme}://{auth}{host}{port}"))
}

/// `displayHost`: `host:port` for display, `null` for a falsy value,
/// `"configured"` when the value is not a parseable URL.
fn display_host_inner(url: &Value) -> Value {
    if !js_truthy(url) {
        return Value::Null;
    }
    match url::Url::parse(&js_string(url)) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("");
            match u.port() {
                Some(p) => Value::String(format!("{host}:{p}")),
                None => Value::String(host.to_string()),
            }
        }
        Err(_) => Value::String("configured".to_string()),
    }
}

/// The `/\/\/[^/@]+@/` test in `describe()`: credentials are present when a
/// `//` is followed by at least one non-`/` non-`@` character and then `@`.
fn has_credentials(url: &str) -> bool {
    let Some(rest) = url.split("//").nth(1) else {
        return false;
    };
    // The first `@` or `/` after `//` must be an `@` with at least one
    // non-`/` non-`@` character before it.
    match rest.find(['@', '/']) {
        Some(i) => rest.as_bytes()[i] == b'@' && i > 0,
        None => false,
    }
}

fn describe_inner(current: &Current) -> Value {
    json!({
        "mode": if current.url.is_empty() { "direct" } else { "proxy" },
        "proxy": display_host_inner(&Value::String(current.url.clone())),
        "hasCredentials": has_credentials(&current.url),
        "source": current.source,
        "locked": current.source == "env",
        "configPath": config_file_string(),
        "error": current.error,
    })
}

/// `{ok: true, ...describe()}` with `ok` first, as the original spreads it.
fn ok_with_describe(current: &Current) -> Value {
    let mut map = Map::new();
    map.insert("ok".to_string(), Value::Bool(true));
    if let Value::Object(desc) = describe_inner(current) {
        for (k, v) in desc {
            map.insert(k, v);
        }
    }
    Value::Object(map)
}

/// `withProxy` over the current URL: add `proxy:` unless one is configured
/// already or the init pins its own.
fn with_proxy_inner(current_url: &str, init: Value) -> Value {
    if current_url.is_empty() {
        return init;
    }
    let has_proxy = match &init {
        Value::Object(map) => map.get("proxy").is_some_and(js_truthy),
        _ => false,
    };
    if has_proxy {
        return init;
    }
    // `{...(init || {}), proxy: current.url}`: spreading a primitive gives its
    // indices (string) or nothing (number/boolean/null).
    let mut out = match &init {
        Value::Object(map) => map.clone(),
        Value::Array(items) => {
            let mut map = Map::new();
            for (i, item) in items.iter().enumerate() {
                map.insert(i.to_string(), item.clone());
            }
            map
        }
        Value::String(s) => {
            let mut map = Map::new();
            for (i, c) in s.chars().enumerate() {
                map.insert(i.to_string(), Value::String(c.to_string()));
            }
            map
        }
        _ => Map::new(),
    };
    out.insert("proxy".to_string(), Value::String(current_url.to_string()));
    Value::Object(out)
}

// ---------------------------------------------------------------------------
// Node-style fs errors: `EACCES: permission denied, unlink '/path'`
// ---------------------------------------------------------------------------

fn errno_name_message(code: i32) -> Option<(&'static str, &'static str)> {
    Some(match code {
        1 => ("EPERM", "operation not permitted"),
        2 => ("ENOENT", "no such file or directory"),
        13 => ("EACCES", "permission denied"),
        17 => ("EEXIST", "file already exists"),
        20 => ("ENOTDIR", "not a directory"),
        21 => ("EISDIR", "illegal operation on a directory"),
        22 => ("EINVAL", "invalid argument"),
        24 => ("EMFILE", "too many open files"),
        26 => ("ETXTBSY", "text file is busy"),
        28 => ("ENOSPC", "no space left on device"),
        30 => ("EROFS", "read-only file system"),
        36 => ("ENAMETOOLONG", "file name too long"),
        40 => ("ELOOP", "too many levels of symbolic links"),
        _ => return None,
    })
}

fn node_io_message(err: &std::io::Error, syscall: &str, path: &Path) -> String {
    match err.raw_os_error() {
        Some(code) => match errno_name_message(code) {
            Some((name, message)) => {
                format!("{name}: {message}, {syscall} '{}'", path.display())
            }
            None => err.to_string(),
        },
        None => err.to_string(),
    }
}

/// `JSON.stringify({url}, null, 2) + "\n"` written with mode `0o600`, then
/// `chmod 0o600` so a file created by an older release is not left readable.
fn write_proxy_file(path: &Path, url: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| node_io_message(&e, "mkdir", dir))?;
    }
    let data = format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({ "url": url })).map_err(|e| e.to_string())?
    );
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|e| node_io_message(&e, "open", path))?;
        file.write_all(data.as_bytes())
            .map_err(|e| node_io_message(&e, "write", path))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| node_io_message(&e, "chmod", path))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// fetch
// ---------------------------------------------------------------------------

/// A blocking fetch through `reqwest`, standing in for Bun/Node `fetch`:
/// any HTTP status resolves (to `{}`), a transport failure rejects with the
/// same `TypeError: fetch failed` undici reports. `data:` URLs resolve
/// without a network round trip, as undici does; any other non-HTTP(S)
/// scheme fails.
fn fetch_blocking(parsed: &url::Url, init: &Value) -> Result<Value, String> {
    const FAILED: &str = "TypeError: fetch failed";
    if parsed.scheme() == "data" {
        return Ok(Value::Object(Map::new()));
    }
    let mut builder = reqwest::blocking::Client::builder();
    if let Some(proxy) = init.get("proxy").and_then(Value::as_str)
        && !proxy.is_empty()
    {
        match reqwest::Proxy::all(proxy) {
            Ok(p) => builder = builder.proxy(p),
            Err(_) => return Err(FAILED.to_string()),
        }
    }
    let client = builder.build().map_err(|_| FAILED.to_string())?;
    let method = init.get("method").and_then(Value::as_str).unwrap_or("GET");
    let mut request = client.request(
        method
            .parse::<reqwest::Method>()
            .map_err(|_| FAILED.to_string())?,
        parsed.clone(),
    );
    if let Some(headers) = init.get("headers") {
        match headers {
            Value::Object(map) => {
                for (name, value) in map {
                    if let Some(value) = value.as_str()
                        && let (Ok(name), Ok(value)) = (
                            reqwest::header::HeaderName::from_str(name),
                            reqwest::header::HeaderValue::from_str(value),
                        )
                    {
                        request = request.header(name, value);
                    }
                }
            }
            Value::Array(pairs) => {
                for pair in pairs {
                    if let Value::Array(pair) = pair
                        && pair.len() >= 2
                        && let (Some(name), Some(value)) = (pair[0].as_str(), pair[1].as_str())
                        && let (Ok(name), Ok(value)) = (
                            reqwest::header::HeaderName::from_str(name),
                            reqwest::header::HeaderValue::from_str(value),
                        )
                    {
                        request = request.header(name, value);
                    }
                }
            }
            _ => {}
        }
    }
    // String body, or a binary `{"$buffer": [bytes]}` body (bridge
    // 2.6.3 gzip POSTs arrive as a Buffer in JS).
    let body_bytes: Option<Vec<u8>> = match init.get("body") {
        Some(Value::String(body)) => Some(body.clone().into_bytes()),
        Some(Value::Object(map)) => map
            .get("$buffer")
            .or_else(|| map.get("$bytes"))
            .and_then(Value::as_array)
            .and_then(|bytes| {
                bytes
                    .iter()
                    .map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                    .collect::<Option<Vec<u8>>>()
            }),
        _ => None,
    };
    if let Some(body) = body_bytes {
        request = request.body(body);
    }
    let response = request.send().map_err(|_| FAILED.to_string())?;
    let _ = response;
    Ok(Value::Object(Map::new()))
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

/// Port of `configFile` (`original/vendor/bridge/proxy.js:34`).
pub fn config_file() -> Result<serde_json::Value, String> {
    Ok(Value::String(config_file_string()))
}

/// Port of `parseProxyUrl` (`original/vendor/bridge/proxy.js:44`).
pub fn parse_proxy_url(raw: serde_json::Value) -> Result<serde_json::Value, String> {
    match parse_proxy_url_inner(&raw) {
        Ok(url) => Ok(json!({ "ok": true, "url": url })),
        Err(error) => Ok(json!({ "ok": false, "error": error })),
    }
}

/// Port of `displayHost` (`original/vendor/bridge/proxy.js:77`).
pub fn display_host(url: serde_json::Value) -> Result<serde_json::Value, String> {
    Ok(display_host_inner(&url))
}

/// Port of `getProxyUrl` (`original/vendor/bridge/proxy.js:119`).
pub fn get_proxy_url() -> Result<serde_json::Value, String> {
    Ok(Value::String(state().url.clone()))
}

/// Port of `describe` (`original/vendor/bridge/proxy.js:123`).
pub fn describe() -> Result<serde_json::Value, String> {
    Ok(describe_inner(&state()))
}

/// Port of `setProxyUrl` (`original/vendor/bridge/proxy.js:141`).
pub fn set_proxy_url(raw: serde_json::Value) -> Result<serde_json::Value, String> {
    let mut current = state();
    if current.source == "env" {
        return Ok(json!({
            "ok": false,
            "error": "UPSTREAM_PROXY_URL diset di environment. Ubah variabel itu lalu restart service."
        }));
    }
    let parsed = match parse_proxy_url_inner(&raw) {
        Ok(url) => url,
        Err(error) => return Ok(json!({ "ok": false, "error": error })),
    };
    if parsed.is_empty() {
        let path = config_file_path();
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Ok(json!({
                "ok": false,
                "error": format!("Gagal menghapus {}: {}", path.display(), node_io_message(&e, "unlink", &path))
            }));
        }
        *current = Current {
            url: String::new(),
            source: "none".to_string(),
            error: None,
        };
        return Ok(ok_with_describe(&current));
    }
    let path = config_file_path();
    if let Err(message) = write_proxy_file(&path, &parsed) {
        return Ok(json!({
            "ok": false,
            "error": format!("Gagal menulis {}: {}", path.display(), message)
        }));
    }
    *current = Current {
        url: parsed,
        source: "file".to_string(),
        error: None,
    };
    Ok(ok_with_describe(&current))
}

/// Port of `withProxy` (`original/vendor/bridge/proxy.js:181`).
pub fn with_proxy(init: serde_json::Value) -> Result<serde_json::Value, String> {
    let url = state().url.clone();
    Ok(with_proxy_inner(&url, init))
}

/// Port of `netFetch` (`original/vendor/bridge/proxy.js:187`).
pub fn net_fetch(
    url: serde_json::Value,
    init: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // undici validates the init before the URL: a non-object init rejects
    // with this error even for an unparseable URL.
    if !init.is_null() && !crate::js::is_undefined(&init) && !init.is_object() && !init.is_array() {
        return Err(format!(
            "TypeError: undefined: Expected {} to be one of: Null, Undefined, Object.",
            js_string(&init)
        ));
    }
    let current_url = state().url.clone();
    let effective = with_proxy_inner(&current_url, init);
    let url_str = js_string(&url);
    let parsed = url::Url::parse(&url_str)
        .map_err(|_| format!("TypeError: Failed to parse URL from {url_str}"))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" && parsed.scheme() != "data" {
        return Err("TypeError: fetch failed".to_string());
    }
    fetch_blocking(&parsed, &effective)
}

/// Port of `testProxy` (`original/vendor/bridge/proxy.js:198`;
/// default probe [`DEFAULT_PROBE_URL`]).
pub async fn test_proxy(
    url: serde_json::Value,
    arg1: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let _ = &url;
    // Destructuring `{timeoutMs, probeUrl} = null` throws before the body runs;
    // a missing or `undefined` second argument takes the `{}` default. The
    // binding passes `None` exactly when JS passed `null`.
    if arg1.is_none() {
        return Err("TypeError: Cannot read properties of null (reading 'timeoutMs')".to_string());
    }
    // The body returns here under Node: `typeof Bun === "undefined"`.
    Ok(json!({ "ok": false, "error": ERR_BUN_ONLY }))
}

#[cfg(test)]
mod port_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_probe_url_is_bridge_2_6_3_endpoint() {
        assert_eq!(
            DEFAULT_PROBE_URL,
            "https://opencode.ai/inference/openai/v1/models"
        );
    }

    #[test]
    fn parse_keeps_auth_and_drops_default_port_and_slash() {
        assert_eq!(
            parse_proxy_url_inner(&json!("HTTP://User:pa%20ss@EXAMPLE.COM:8080/")),
            Ok("http://User:pa%20ss@example.com:8080".to_string())
        );
        assert_eq!(
            parse_proxy_url_inner(&json!("http://host:80")),
            Ok("http://host".to_string())
        );
        assert_eq!(
            parse_proxy_url_inner(&json!("http://host:0")),
            Ok("http://host:0".to_string())
        );
        assert_eq!(
            parse_proxy_url_inner(&json!("http://[::1]:8080")),
            Ok("http://[::1]:8080".to_string())
        );
        assert_eq!(parse_proxy_url_inner(&json!(null)), Ok(String::new()));
        assert_eq!(parse_proxy_url_inner(&json!([])), Ok(String::new()));
    }

    #[test]
    fn parse_refuses_scheme_path_and_bad_url() {
        assert_eq!(
            parse_proxy_url_inner(&json!("socks5://host:1080")),
            Err("Skema socks5: tidak didukung. Bun fetch hanya mendukung proxy http:// dan https:// (tunnel CONNECT). SOCKS5 ditolak runtime, jadi tidak bisa dipakai di sini.".to_string())
        );
        assert_eq!(
            parse_proxy_url_inner(&json!("http://host:8080/path")),
            Err(ERR_EXTRA_PARTS.to_string())
        );
        assert_eq!(
            parse_proxy_url_inner(&json!("http://host:8080?x=1")),
            Err(ERR_EXTRA_PARTS.to_string())
        );
        assert_eq!(
            parse_proxy_url_inner(&json!("x")),
            Err(ERR_INVALID.to_string())
        );
    }

    #[test]
    fn display_host_falsy_null_configured_or_host_port() {
        assert_eq!(display_host_inner(&json!(0)), Value::Null);
        assert_eq!(display_host_inner(&json!("")), Value::Null);
        assert_eq!(
            display_host_inner(&json!("x")),
            Value::String("configured".to_string())
        );
        assert_eq!(
            display_host_inner(&json!("http://user:pass@host:8080")),
            Value::String("host:8080".to_string())
        );
        assert_eq!(
            display_host_inner(&json!("http://host:80")),
            Value::String("host".to_string())
        );
    }

    #[test]
    fn credentials_need_a_user_before_the_at() {
        assert!(has_credentials("http://user:pass@host:8080"));
        assert!(has_credentials("http://user@host"));
        assert!(!has_credentials("http://host:8080"));
        assert!(!has_credentials("http://@host"));
        assert!(!has_credentials(""));
    }

    #[test]
    fn with_proxy_adds_proxy_only_when_missing() {
        let init = json!({"method": "GET"});
        assert_eq!(
            with_proxy_inner("http://proxy:8080", init),
            json!({"method": "GET", "proxy": "http://proxy:8080"})
        );
        assert_eq!(
            with_proxy_inner("http://proxy:8080", json!({"proxy": "http://other:1"})),
            json!({"proxy": "http://other:1"})
        );
        assert_eq!(with_proxy_inner("", json!({"a": 1})), json!({"a": 1}));
    }

    #[test]
    fn js_string_matches_js_for_the_recorded_shapes() {
        assert_eq!(js_string(&json!([1, null, "x"])), "1,,x");
        assert_eq!(js_string(&json!({"a": 1})), "[object Object]");
        assert_eq!(js_string(&json!(1e21)), "1e+21");
        assert_eq!(js_string(&json!(-0.0)), "0");
        assert!(js_truthy(&json!([1])));
        assert!(!js_truthy(&json!(0)));
        assert!(!js_truthy(&json!("")));
    }

    #[test]
    fn v8_json_errors_match_node() {
        // Probed against Node v24.22.1 (V8 13.6) `JSON.parse` messages.
        for (input, expected) in [
            ("", "Unexpected end of JSON input"),
            (" ", "Unexpected end of JSON input"),
            (
                "{",
                "Expected property name or '}' in JSON at position 1 (line 1 column 2)",
            ),
            ("[", "Unexpected end of JSON input"),
            ("[1,", "Unexpected end of JSON input"),
            (
                "not json{{{",
                "Unexpected token 'o', \"not json{{{\" is not valid JSON",
            ),
            ("x", "Unexpected token 'x', \"x\" is not valid JSON"),
            (
                "01",
                "Unexpected number in JSON at position 1 (line 1 column 2)",
            ),
            (
                "{\"a\":}",
                "Unexpected token '}', \"{\"a\":}\" is not valid JSON",
            ),
            (
                "{\"a\" 1}",
                "Expected ':' after property name in JSON at position 5 (line 1 column 6)",
            ),
            (
                "[1 2]",
                "Expected ',' or ']' after array element in JSON at position 3 (line 1 column 4)",
            ),
            ("tru", "Unexpected end of JSON input"),
            ("nul", "Unexpected end of JSON input"),
            (
                "{'a':1}",
                "Expected property name or '}' in JSON at position 1 (line 1 column 2)",
            ),
            (
                "\"unterminated",
                "Unterminated string in JSON at position 13 (line 1 column 14)",
            ),
            (
                "1 2",
                "Unexpected non-whitespace character after JSON at position 2 (line 1 column 3)",
            ),
            ("NaN", "\"NaN\" is not valid JSON"),
            ("Infinity", "\"Infinity\" is not valid JSON"),
            ("undefined", "\"undefined\" is not valid JSON"),
            ("NaN ", "Unexpected token 'N', \"NaN \" is not valid JSON"),
            (
                "{,}",
                "Expected property name or '}' in JSON at position 1 (line 1 column 2)",
            ),
            ("[,]", "Unexpected token ',', \"[,]\" is not valid JSON"),
            (
                "{a:1}",
                "Expected property name or '}' in JSON at position 1 (line 1 column 2)",
            ),
            (
                "{\"url\": }",
                "Unexpected token '}', \"{\"url\": }\" is not valid JSON",
            ),
            (
                "{\"url\": \"http://x\" ",
                "Expected ',' or '}' after property value in JSON at position 19 (line 1 column 20)",
            ),
            (
                "--1",
                "No number after minus sign in JSON at position 1 (line 1 column 2)",
            ),
            ("+1", "Unexpected token '+', \"+1\" is not valid JSON"),
            (".5", "Unexpected token '.', \".5\" is not valid JSON"),
            (
                "0x10",
                "Unexpected non-whitespace character after JSON at position 1 (line 1 column 2)",
            ),
            (
                "\"a\\x\"",
                "Bad escaped character in JSON at position 3 (line 1 column 4)",
            ),
            (
                "\"a\u{1}b\"",
                "Bad control character in string literal in JSON at position 2 (line 1 column 3)",
            ),
            (
                "\"a\\u12\"",
                "Bad Unicode escape in JSON at position 6 (line 1 column 7)",
            ),
            (
                "-",
                "No number after minus sign in JSON at position 1 (line 1 column 2)",
            ),
            (
                "-x",
                "No number after minus sign in JSON at position 1 (line 1 column 2)",
            ),
            (
                "-.5",
                "No number after minus sign in JSON at position 1 (line 1 column 2)",
            ),
            (
                "-01",
                "Unexpected number in JSON at position 2 (line 1 column 3)",
            ),
            (
                "1.",
                "Unterminated fractional number in JSON at position 2 (line 1 column 3)",
            ),
            (
                "1e",
                "Exponent part is missing a number in JSON at position 2 (line 1 column 3)",
            ),
            (
                "1e+",
                "Exponent part is missing a number in JSON at position 3 (line 1 column 4)",
            ),
            ("[1,]", "Unexpected token ']', \"[1,]\" is not valid JSON"),
            (
                "[true,]",
                "Unexpected token ']', \"[true,]\" is not valid JSON",
            ),
            (
                "{\"a\":1,}",
                "Expected double-quoted property name in JSON at position 7 (line 1 column 8)",
            ),
            (
                "{\"a\"}",
                "Expected ':' after property name in JSON at position 4 (line 1 column 5)",
            ),
            (
                "{\"a\":1 \"b\":2}",
                "Expected ',' or '}' after property value in JSON at position 7 (line 1 column 8)",
            ),
            (
                "{\"a\":01}",
                "Unexpected number in JSON at position 6 (line 1 column 7)",
            ),
            (
                "{\"a\":-}",
                "No number after minus sign in JSON at position 6 (line 1 column 7)",
            ),
            (
                "[\"a\" \"b\"]",
                "Expected ',' or ']' after array element in JSON at position 5 (line 1 column 6)",
            ),
            (
                "\"a\"\"b\"",
                "Unexpected non-whitespace character after JSON at position 3 (line 1 column 4)",
            ),
            (
                "{\"a\":1",
                "Expected ',' or '}' after property value in JSON at position 6 (line 1 column 7)",
            ),
            (
                "[1",
                "Expected ',' or ']' after array element in JSON at position 2 (line 1 column 3)",
            ),
            ("{\"a\":", "Unexpected end of JSON input"),
            (
                "{\"a\"",
                "Expected ':' after property name in JSON at position 4 (line 1 column 5)",
            ),
            (
                "{\"a\":1,",
                "Expected double-quoted property name in JSON at position 7 (line 1 column 8)",
            ),
            ("[1, ", "Unexpected end of JSON input"),
            (
                "[\"a\",\n\"b\" \"c\"]",
                "Expected ',' or ']' after array element in JSON at position 10 (line 2 column 5)",
            ),
            (
                "[1,\r\n2 3]",
                "Expected ',' or ']' after array element in JSON at position 7 (line 2 column 3)",
            ),
            (
                "{\r\"a\": 1,\r\"b\" 2}",
                "Expected ':' after property name in JSON at position 14 (line 3 column 5)",
            ),
            ("\"a\\", "Unexpected end of JSON input"),
            (
                "\"a\\u12",
                "Bad Unicode escape in JSON at position 6 (line 1 column 7)",
            ),
            (
                "[1e]",
                "Exponent part is missing a number in JSON at position 3 (line 1 column 4)",
            ),
            (
                "[1a]",
                "Expected ',' or ']' after array element in JSON at position 2 (line 1 column 3)",
            ),
            (
                "{]",
                "Expected property name or '}' in JSON at position 1 (line 1 column 2)",
            ),
            ("[}", "Unexpected token '}', \"[}\" is not valid JSON"),
            ("nan", "Unexpected token 'a', \"nan\" is not valid JSON"),
            (
                "tru-e",
                "Unexpected number in JSON at position 3 (line 1 column 4)",
            ),
            (
                "tru\"",
                "Unexpected string in JSON at position 3 (line 1 column 4)",
            ),
            (
                "fals-",
                "Unexpected number in JSON at position 4 (line 1 column 5)",
            ),
            (
                "nul\"",
                "Unexpected string in JSON at position 3 (line 1 column 4)",
            ),
            ("nulL", "Unexpected token 'L', \"nulL\" is not valid JSON"),
            ("truX", "Unexpected token 'X', \"truX\" is not valid JSON"),
            ("tr ue", "Unexpected token ' ', \"tr ue\" is not valid JSON"),
            ("abc", "Unexpected token 'a', \"abc\" is not valid JSON"),
            (
                "truee",
                "Unexpected non-whitespace character after JSON at position 4 (line 1 column 5)",
            ),
            (
                "123abc",
                "Unexpected non-whitespace character after JSON at position 3 (line 1 column 4)",
            ),
            ("[NaN]", "Unexpected token 'N', \"[NaN]\" is not valid JSON"),
            (
                "{\"a\":NaN}",
                "Unexpected token 'N', \"{\"a\":NaN}\" is not valid JSON",
            ),
        ] {
            assert_eq!(
                v8_json_error(input).as_deref(),
                Some(expected),
                "input {input:?}"
            );
        }
        // Valid inputs report no error.
        for valid in [
            "{}",
            "[]",
            "null",
            "true",
            "1e999",
            "\"a\\ud800\"",
            "  {\"url\": \"http://x\"}  ",
        ] {
            assert_eq!(v8_json_error(valid), None, "input {valid:?}");
        }
        // Over 20 code units the snippet is the 10 either side of the error.
        let long = format!("x{}", "a".repeat(29));
        assert_eq!(
            v8_json_error(&long).as_deref(),
            Some("Unexpected token 'x', \"xaaaaaaaaa\"... is not valid JSON")
        );
        let mid = format!("{}x{}", " ".repeat(10), " ".repeat(29));
        assert_eq!(
            v8_json_error(&mid).as_deref(),
            Some("Unexpected token 'x', ...\"          x         \"... is not valid JSON")
        );
        let late = format!("{}x{}", " ".repeat(30), " ".repeat(9));
        assert_eq!(
            v8_json_error(&late).as_deref(),
            Some("Unexpected token 'x', ...\"          x         \" is not valid JSON")
        );
        let end = format!("{}x", " ".repeat(39));
        assert_eq!(
            v8_json_error(&end).as_deref(),
            Some("Unexpected token 'x', ...\"          x\" is not valid JSON")
        );
        // Exactly at the window edge: start 0, yet a leading `...`, because
        // the error is 10 in.
        let edge = format!("{}x{}", " ".repeat(10), " ".repeat(10));
        assert_eq!(
            v8_json_error(&edge).as_deref(),
            Some("Unexpected token 'x', ...\"          x         \"... is not valid JSON")
        );
        // 20 code units: the whole input, no ellipses whatever the position.
        let whole = format!("{}x{}", " ".repeat(15), " ".repeat(4));
        assert_eq!(
            v8_json_error(&whole).as_deref(),
            Some("Unexpected token 'x', \"               x    \" is not valid JSON")
        );
    }
}
