//! Port of the version / catalog / cache slice of `identity.js`:
//! `getCatalogCacheDir/File`, `getSourceCacheFile` (114-133),
//! `sortVersions`, `parseVersions`, `compareVersions`, `parseVersionFloor`
//! (341-390; `stableStringify`/`clampString` live in `super`),
//! `readCachedCatalog`, `readCachedSource`, `cachedSourceVersion`,
//! `isTrustedCatalogBaseUrl`, `parseCatalogData` (1158-1368;
//! `extractCatalog` and the cache writers stay in JS), and
//! `isIpAbuseRejection` (2172-2186).
//!
//! The JS regexes in this slice are ported as hand-written scanners rather
//! than with the `regex` crate, because every pattern here is anchored /
//! ASCII-only in ways the crate's defaults would silently widen: JS `\d`
//! is `[0-9]`, `/i` without `/u` folds ASCII only, JS `$` (no `/m`) is
//! end-of-input only (never before a trailing newline), and JS `\s` is a
//! fixed set that includes U+FEFF but not U+0085 (the crate's Unicode `\s`
//! is the opposite on both). The scanners below spell those sets out.

use super::*;
use serde_json::{Map, Value};
use std::path::PathBuf;

// --- JS primitive helpers local to this slice --------------------------------

/// JS `WhiteSpace` + `LineTerminator`: the `\s` class and the set
/// `String.prototype.trim` strips. Note U+FEFF is in, U+0085 is out.
fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000D}'
            | ' '
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

/// JS `String.prototype.trim` (the shared helpers' `str::trim` differs on
/// U+FEFF / U+0085).
pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
}

/// JS `Number(string)`: `StrNumericLiteral`. Empty/whitespace-only is 0,
/// unsigned `0x`/`0b`/`0o` radix forms are accepted (a sign makes them
/// NaN), otherwise a strict decimal literal or `Infinity`.
fn js_number_str(s: &str) -> f64 {
    let t = js_trim(s);
    if t.is_empty() {
        return 0.0;
    }
    for (prefix, radix) in [
        ("0x", 16u32),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(digits) = t.strip_prefix(prefix) {
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return f64::NAN;
            }
            // Accumulate in f64 like the JS conversion to a double; exact
            // for any value a version component or cost field can hold, and
            // saturates to Infinity for absurdly long digit strings.
            let mut v = 0.0f64;
            for c in digits.chars() {
                v = v * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0));
            }
            return v;
        }
    }
    if !is_js_decimal_literal(t) {
        return f64::NAN;
    }
    // Rust's parser accepts every JS decimal form except a bare trailing
    // dot before an exponent ("5.e3"); normalise that one shape.
    let normalised;
    let text = if t.contains(".e") || t.contains(".E") {
        normalised = t.replace(".e", ".0e").replace(".E", ".0E");
        normalised.as_str()
    } else {
        t
    };
    text.parse::<f64>().unwrap_or(f64::NAN)
}

/// `[+-]? ( Infinity | Digits [. Digits?] [Exp] | . Digits [Exp] )`, whole
/// string. (JS also allows `Digits .` with no fraction, e.g. `"5."`.)
fn is_js_decimal_literal(t: &str) -> bool {
    let b = t.as_bytes();
    let mut i = 0usize;
    if matches!(b.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    if t.get(i..) == Some("Infinity") {
        return true;
    }
    let digits = |b: &[u8], mut i: usize| -> (usize, usize) {
        let start = i;
        while matches!(b.get(i), Some(c) if c.is_ascii_digit()) {
            i += 1;
        }
        (i, i - start)
    };
    let (next, int_digits) = digits(b, i);
    i = next;
    let mut frac_digits = 0usize;
    if b.get(i) == Some(&b'.') {
        let (next, n) = digits(b, i + 1);
        i = next;
        frac_digits = n;
    }
    if int_digits == 0 && frac_digits == 0 {
        return false;
    }
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let (next, exp_digits) = digits(b, i);
        i = next;
        if exp_digits == 0 {
            return false;
        }
    }
    i == b.len()
}

/// JS `Number(v)` for plain data. Differs from `super::js_number` where JS
/// goes through `toString`: `Number([undefined])` is 0 (the join is `""`),
/// `Number([[0]])` is 0, `Number({})` is NaN via `"[object Object]"`.
fn js_number_of(v: &Value) -> f64 {
    match v {
        Value::Null => 0.0,
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => js_number_str(s),
        // Array -> join(",") -> Number(string); plain object ->
        // "[object Object]" -> NaN. `js_string` already spells both.
        Value::Array(_) => js_number_str(&js_string(v)),
        Value::Object(_) => as_f64(v).unwrap_or(f64::NAN),
    }
}

/// `v?.key`: undefined when `v` is null/undefined, else `v[key]`.
fn opt_get(v: &Value, key: &str) -> Value {
    if v.is_null() || is_undefined(v) {
        undefined()
    } else {
        get(v, key)
    }
}

/// Own properties of `Object.prototype`, which a plain `{}` inherits.
/// Reading one of these keys off a fresh object yields the inherited
/// (truthy) value, not `undefined`.
const OBJECT_PROTOTYPE_KEYS: [&str; 12] = [
    "constructor",
    "__defineGetter__",
    "__defineSetter__",
    "hasOwnProperty",
    "isPrototypeOf",
    "propertyIsEnumerable",
    "toLocaleString",
    "toString",
    "valueOf",
    "__lookupGetter__",
    "__lookupSetter__",
    "__proto__",
];

/// `obj[key]` on a plain object built by this port, honouring inheritance:
/// an absent `Object.prototype` key reads as a truthy sentinel (the exact
/// inherited function/object is unobservable in this slice — callers only
/// test truthiness and `!== "free"`), any other absent key is undefined.
fn js_obj_get(map: &Map<String, Value>, key: &str) -> Value {
    if let Some(v) = map.get(key) {
        return v.clone();
    }
    if OBJECT_PROTOTYPE_KEYS.contains(&key) {
        return Value::Object(Map::new());
    }
    undefined()
}

/// `obj[key] = value` on a plain `{}`. `"__proto__"` is the one key whose
/// assignment never creates an own property: a primitive value is ignored
/// outright and an object value silently becomes the prototype (still not
/// an own property, so `JSON.stringify` omits it). Every other key —
/// including `"constructor"` — becomes an own property, keeping its
/// original insertion position on overwrite.
fn js_obj_set(map: &mut Map<String, Value>, key: String, value: Value) {
    if key == "__proto__" {
        return;
    }
    map.insert(key, value);
}

/// JS `String.prototype.toLowerCase` is Unicode default case conversion;
/// Rust's `to_lowercase` is the same mapping (including final-sigma
/// handling) for the inputs this slice sees.
fn js_lower(s: &str) -> String {
    s.to_lowercase()
}

// --- Version helpers (identity.js 341-390) -----------------------------------

/// `/^\d+\.\d+\.\d+$/` with JS `\d` = `[0-9]` and `$` = end of input.
pub(crate) fn is_version_string(s: &str) -> bool {
    let mut parts = s.split('.');
    let ok_part = |p: Option<&str>| matches!(p, Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    ok_part(parts.next())
        && ok_part(parts.next())
        && ok_part(parts.next())
        && parts.next().is_none()
}

/// The three numeric components of a validated `x.y.z` string.
fn version_parts(s: &str) -> [f64; 3] {
    let mut it = s.split('.').map(js_number_str);
    [
        it.next().unwrap_or(f64::NAN),
        it.next().unwrap_or(f64::NAN),
        it.next().unwrap_or(f64::NAN),
    ]
}

pub fn sort_versions(list: Value) -> Result<Value, String> {
    if let Some(err) = null_prop_error(&list, "filter") {
        return Err(err);
    }
    let items = match &list {
        Value::Array(a) => a,
        // Any non-array plain value: `list.filter` is not callable.
        _ => return Err("TypeError: list.filter is not a function".to_string()),
    };
    let mut seen: Vec<String> = Vec::new();
    let mut kept: Vec<String> = Vec::new();
    for v in items {
        let Some(s) = v.as_str() else { continue };
        if !is_version_string(s) || seen.iter().any(|x| x == s) {
            continue;
        }
        seen.push(s.to_string());
        kept.push(s.to_string());
    }
    // JS `Array.prototype.sort` is stable; the comparator is
    // `b1-a1 || b2-a2 || b3-a3`, where a NaN difference (only possible via
    // Infinity - Infinity from huge components) is falsy and falls
    // through to the next component, and a final NaN is treated as +0.
    kept.sort_by(|a, b| {
        let [a1, a2, a3] = version_parts(a);
        let [b1, b2, b3] = version_parts(b);
        let mut diff = b1 - a1;
        if diff == 0.0 || diff.is_nan() {
            diff = b2 - a2;
        }
        if diff == 0.0 || diff.is_nan() {
            diff = b3 - a3;
        }
        diff.partial_cmp(&0.0).unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(Value::Array(kept.into_iter().map(Value::String).collect()))
}

/// Match `(\d+\.\d+\.\d+)` at `chars[start..]` (greedy digit runs; no
/// backtracking alternative can rescue a failure here, since a shorter
/// digit run would leave a digit where `.` / `\s` is required).
/// Returns the end index (exclusive) on success.
fn match_version_triple(chars: &[char], start: usize) -> Option<usize> {
    let mut i = start;
    for part in 0..3 {
        let digits_start = i;
        while matches!(chars.get(i), Some(c) if c.is_ascii_digit()) {
            i += 1;
        }
        if i == digits_start {
            return None;
        }
        if part < 2 {
            if chars.get(i) != Some(&'.') {
                return None;
            }
            i += 1;
        }
    }
    Some(i)
}

/// Case-insensitive (ASCII only, JS `/i` without `/u`) literal match.
fn match_ascii_ci(chars: &[char], start: usize, literal: &str) -> Option<usize> {
    for (offset, want) in literal.chars().enumerate() {
        match chars.get(start + offset) {
            Some(c) if c.eq_ignore_ascii_case(&want) => {}
            _ => return None,
        }
    }
    Some(start + literal.chars().count())
}

pub fn parse_versions(text: Value) -> Result<Value, String> {
    // `String(text || "")`, then `/<title>v?(\d+\.\d+\.\d+)<\/title>/gi`
    // with `exec` in a loop: leftmost, non-overlapping matches.
    let s = if truthy(&text) {
        js_string(&text)
    } else {
        String::new()
    };
    let chars: Vec<char> = s.chars().collect();
    let mut found: Vec<Value> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let matched = match_ascii_ci(&chars, i, "<title>").and_then(|after_open| {
            let mut start = after_open;
            if matches!(chars.get(start), Some('v' | 'V')) {
                start += 1;
            }
            let end = match_version_triple(&chars, start)?;
            let after_close = match_ascii_ci(&chars, end, "</title>")?;
            Some((start, end, after_close))
        });
        match matched {
            Some((start, end, after_close)) => {
                found.push(Value::String(chars[start..end].iter().collect()));
                i = after_close;
            }
            None => i += 1,
        }
    }
    sort_versions(Value::Array(found))
}

pub fn compare_versions(a: Value, b: Value) -> Result<Value, String> {
    // `const [a1, a2, a3] = String(a).split(".").map(Number)` — a missing
    // component destructures to `undefined` (Number is never applied to
    // it), which is `===` only to another missing component and makes any
    // subtraction NaN. Modelled as `None` so `"1"` vs `"1"` walks all
    // three comparisons before returning NaN, exactly like JS.
    fn components(v: &Value) -> [Option<f64>; 3] {
        let s = js_string(v);
        let mut it = s.split('.').map(js_number_str);
        [it.next(), it.next(), it.next()]
    }
    let a = components(&a);
    let b = components(&b);
    for i in 0..3 {
        let strictly_equal = match (a[i], b[i]) {
            (None, None) => true,
            (Some(x), Some(y)) => x == y,
            _ => false,
        };
        if !strictly_equal || i == 2 {
            let diff = a[i].unwrap_or(f64::NAN) - b[i].unwrap_or(f64::NAN);
            return Ok(num_value(diff));
        }
    }
    Ok(num_value(f64::NAN))
}

pub fn parse_version_floor(message: Value) -> Result<Value, String> {
    // `String(message || "").match(/(\d+\.\d+\.\d+)\s+or newer/i)` —
    // `\s` is the JS whitespace set, `/i` folds ASCII only, and the space
    // inside "or newer" is a literal space.
    let s = if truthy(&message) {
        js_string(&message)
    } else {
        String::new()
    };
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if matches!(chars.get(i), Some(c) if c.is_ascii_digit())
            && let Some(end) = match_version_triple(&chars, i)
        {
            let mut j = end;
            while matches!(chars.get(j), Some(c) if is_js_whitespace(*c)) {
                j += 1;
            }
            if j > end && match_ascii_ci(&chars, j, "or newer").is_some() {
                return Ok(Value::String(chars[i..end].iter().collect()));
            }
        }
        i += 1;
    }
    Ok(Value::Null)
}

// --- Cache paths (identity.js 114-133) ---------------------------------------

pub(crate) fn get_catalog_cache_dir() -> Option<PathBuf> {
    // `process.env.OPENCODE_CACHE_DIR`, read fresh on every call (the JS
    // `getSourceCacheFile` re-reads it; only the catalog constants are
    // captured at module load, and those stay JS-side).
    let raw = std::env::var_os("OPENCODE_CACHE_DIR").map(|v| v.to_string_lossy().into_owned());
    cache_dir_from(raw, std::env::home_dir())
}

/// `getCatalogCacheDir` over an injected environment (port::cutover):
/// `raw` is `OPENCODE_CACHE_DIR` (`None` = unset), `home` is `os.homedir()`.
pub(crate) fn cache_dir_from(raw: Option<String>, home: Option<PathBuf>) -> Option<PathBuf> {
    match raw {
        Some(raw) => {
            let trimmed = js_trim(&raw);
            if trimmed.is_empty()
                || ["off", "0", "false", "none"]
                    .iter()
                    .any(|word| trimmed.eq_ignore_ascii_case(word))
            {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        // `path.join(os.homedir(), ".opencode-free-bridge", "cache")`.
        // `home_dir` mirrors Node: `$HOME`, then the passwd entry. If it
        // somehow yields nothing, Node's `path.join(null, ...)` throws
        // inside the callers' `try`, which they catch as `null` — the
        // same outcome as returning `None` here.
        None => home.map(|home| home.join(".opencode-free-bridge").join("cache")),
    }
}

#[allow(dead_code)] // Real-env wrapper; cutover uses the injected-env path.
pub(crate) fn get_catalog_cache_file() -> Option<PathBuf> {
    get_catalog_cache_dir().map(|dir| dir.join("catalog.json"))
}

pub(crate) fn get_source_cache_file() -> Option<PathBuf> {
    get_catalog_cache_dir().map(|dir| dir.join("source-recipe.json"))
}

/// `JSON.parse(fs.readFileSync(file, "utf8"))`, with every failure
/// (missing file, unreadable, invalid JSON) collapsing to `None` the way
/// the JS callers' bare `catch {}` does. Invalid UTF-8 is lossily
/// replaced, matching Node's `"utf8"` decoding.
fn read_json_file(file: &std::path::Path) -> Option<Value> {
    let bytes = std::fs::read(file).ok()?;
    let raw = String::from_utf8_lossy(&bytes);
    // `unbounded_depth` + explicit opt-out, as in `crate::js`, so a deeply
    // nested (but valid) cache file parses like it would in V8 instead of
    // hitting serde_json's default 128-level recursion limit.
    let mut de = serde_json::Deserializer::from_str(&raw);
    de.disable_recursion_limit();
    let value = <Value as serde::Deserialize>::deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(value)
}

#[allow(dead_code)] // Real-env wrapper; cutover uses read_cached_catalog_at.
pub(crate) fn read_cached_catalog() -> Value {
    read_cached_catalog_at(get_catalog_cache_file())
}

/// `readCachedCatalog` over an explicit cache file (port::cutover).
pub(crate) fn read_cached_catalog_at(file: Option<PathBuf>) -> Value {
    let Some(file) = file else {
        return Value::Null;
    };
    let Some(parsed) = read_json_file(&file) else {
        return Value::Null;
    };
    // `parsed && typeof parsed === "object" && parsed.opencode`
    if truthy(&parsed) && type_of(&parsed) == "object" && truthy(&get(&parsed, "opencode")) {
        parsed
    } else {
        Value::Null
    }
}

const SOURCE_CACHE_VERSION: f64 = 1.0;

pub(crate) fn read_cached_source_at(file: Option<PathBuf>, expected_ref: &Value) -> Value {
    let Some(file) = file else {
        return Value::Null;
    };
    let Some(parsed) = read_json_file(&file) else {
        return Value::Null;
    };
    let extracted = get(&parsed, "extracted");
    let valid = truthy(&parsed)
        && type_of(&parsed) == "object"
        && as_f64(&get(&parsed, "cacheVersion")) == Some(SOURCE_CACHE_VERSION)
        && get(&parsed, "ref").is_string()
        && truthy(&extracted)
        && type_of(&extracted) == "object";
    if !valid {
        return Value::Null;
    }
    // `if (expectedRef && parsed.ref !== expectedRef) return null;` —
    // strict inequality, so a truthy non-string `expectedRef` never
    // matches the (string) cached ref.
    if truthy(expected_ref) && get(&parsed, "ref") != *expected_ref {
        return Value::Null;
    }
    parsed
}

pub fn read_cached_source(expected_ref: Value) -> Result<Value, String> {
    // JS default parameter: `expectedRef = null` when omitted/undefined.
    let expected_ref = if is_undefined(&expected_ref) {
        Value::Null
    } else {
        expected_ref
    };
    Ok(read_cached_source_at(
        get_source_cache_file(),
        &expected_ref,
    ))
}

/// The release a cached source says it belongs to, or null.
pub(crate) fn cached_source_version(cached: &Value) -> Value {
    // `cached && typeof cached.version === "string" && /^\d+\.\d+\.\d+$/.test(...)`
    if truthy(cached)
        && let Value::String(version) = get(cached, "version")
        && is_version_string(&version)
    {
        return Value::String(version);
    }
    Value::Null
}

// --- Catalog parsing (identity.js 1241-1368) ---------------------------------

/// `/^https:\/\/([a-z0-9-]+\.)*opencode\.ai(\/|$)/i`, ASCII-folding only.
/// The `(\/|$)` tail forces the host to end at the first `/` or at end of
/// input, so ports, userinfo, query strings and look-alike suffix hosts
/// (`opencode.ai.evil.com`, `evilopencode.ai`) are all rejected.
fn is_trusted_catalog_base_url(url: &str) -> bool {
    let chars: Vec<char> = url.chars().collect();
    let Some(host_start) = match_ascii_ci(&chars, 0, "https://") else {
        return false;
    };
    let host_end = chars[host_start..]
        .iter()
        .position(|c| *c == '/')
        .map_or(chars.len(), |offset| host_start + offset);
    let host: String = chars[host_start..host_end]
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let labels: Vec<&str> = match host.strip_suffix("opencode.ai") {
        Some("") => return true,
        Some(prefix) => match prefix.strip_suffix('.') {
            Some(subdomains) => subdomains.split('.').collect(),
            None => return false,
        },
        None => return false,
    };
    labels.iter().all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// `/^[A-Za-z0-9._:-]+$/` for catalog model ids.
fn is_valid_model_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `value.replace(/\/+$/, "")` — trailing slashes only, `$` is end of input.
fn strip_trailing_slashes(s: &str) -> &str {
    s.trim_end_matches('/')
}

/// `isChatCatalogModel` (bridge 2.6.3): a missing/falsy `type` is a
/// legacy chat model; any other explicit type (speech, embedding, ...)
/// is skipped entirely — no verdict, facts, alias, or route override.
pub(crate) fn is_chat_catalog_model(m: &Value) -> bool {
    let ty = opt_get(m, "type");
    !truthy(&ty) || ty == Value::String("chat".to_string())
}

/// `isValidPrice`: a finite, non-negative number or numeric string.
/// `null`/`""`/`[]` no longer count as zero (pre-2.6.3 `Number(null)`
/// did), so a model with missing pricing is paid, never free.
pub(crate) fn is_valid_price(v: &Value) -> bool {
    match v {
        Value::Number(_) => {
            let n = js_number_of(v);
            n.is_finite() && n >= 0.0
        }
        Value::String(text) => {
            if js_trim(text).is_empty() {
                return false;
            }
            let n = js_number_str(text);
            n.is_finite() && n >= 0.0
        }
        // `$num` markers are JS numbers on the wire.
        Value::Object(_) if as_f64(v).is_some() => {
            let n = js_number_of(v);
            n.is_finite() && n >= 0.0
        }
        _ => false,
    }
}

/// `readCatalogPrices`: v2.0 nests prices under
/// `cost.text.{input,output}.price`; the legacy shape is flat
/// `cost.{input,output}`.
pub(crate) fn read_catalog_prices(m: &Value) -> (Value, Value) {
    let cost = opt_get(m, "cost");
    let text = opt_get(&cost, "text");
    if truthy(&text) && type_of(&text) == "object" {
        (
            opt_get(&opt_get(&text, "input"), "price"),
            opt_get(&opt_get(&text, "output"), "price"),
        )
    } else {
        (opt_get(&cost, "input"), opt_get(&cost, "output"))
    }
}

/// `resolveModelOpenAiBase`: the model's OpenAI-compatible base, from
/// the v2.0 per-lane `api` map (recommended lane first, `@ai-sdk/openai*`
/// SDKs only, trusted host only) or the legacy `provider.api`/`npm`.
fn resolve_model_open_ai_base(m: &Value, provider_npm: &Value) -> Option<String> {
    let api = opt_get(m, "api");
    if truthy(&api) && type_of(&api) == "object" {
        let order: [&str; 2] =
            if opt_get(m, "recommended_api") == Value::String("responses".to_string()) {
                ["responses", "chat-completions"]
            } else {
                ["chat-completions", "responses"]
            };
        for lane in order {
            let entry = opt_get(&api, lane);
            let base = match opt_get(&entry, "base_url") {
                Value::String(s) => strip_trailing_slashes(&s).to_string(),
                _ => String::new(),
            };
            if base.is_empty() || !is_trusted_catalog_base_url(&base) {
                continue;
            }
            let aisdk_value = opt_get(&opt_get(&entry, "sdk"), "aisdk");
            let aisdk = if truthy(&aisdk_value) {
                js_string(&aisdk_value)
            } else {
                String::new()
            };
            if !aisdk.is_empty() && !aisdk.starts_with("@ai-sdk/openai") {
                continue;
            }
            return Some(base);
        }
    }
    let mp = opt_get(&opt_get(m, "provider"), "api");
    if let Value::String(mp) = mp
        && is_trusted_catalog_base_url(&mp)
    {
        let model_npm = opt_get(&opt_get(m, "provider"), "npm");
        let npm_value = if truthy(&model_npm) {
            model_npm
        } else if truthy(provider_npm) {
            provider_npm.clone()
        } else {
            Value::String(String::new())
        };
        if js_string(&npm_value).starts_with("@ai-sdk/openai") {
            return Some(strip_trailing_slashes(&mp).to_string());
        }
    }
    None
}

/// `/^image(\/|$)/i` on a catalog modality entry (`image`, `image/png`).
fn is_image_modality(v: &Value) -> bool {
    let text = js_string(v);
    let bytes = text.as_bytes();
    bytes.len() >= 5
        && bytes[..5].eq_ignore_ascii_case(b"image")
        && (bytes.len() == 5 || bytes[5] == b'/')
}

pub fn parse_catalog_data(json: Value) -> Result<Value, String> {
    let mut out = Map::new();
    // `const oc = json?.opencode;`
    let oc = opt_get(&json, "opencode");
    // `if (!oc || typeof oc !== "object" || Array.isArray(oc)) return out;`
    if !truthy(&oc) || !is_plain_object(&oc) {
        return Ok(Value::Object(out));
    }

    let models_value = get(&oc, "models");
    // `oc.models && typeof oc.models === "object" && !Array.isArray(...) &&
    //  Object.entries(...).every(([id, m]) => validId(id) && m &&
    //  typeof m === "object" && !Array.isArray(m))`
    // An empty models map passes vacuously and is authoritative.
    let has_models = is_plain_object(&models_value)
        && match &models_value {
            Value::Object(models) => js_entries(models)
                .iter()
                .all(|(id, m)| is_valid_model_id(id) && truthy(m) && is_plain_object(m)),
            _ => false,
        };
    let models: Vec<(String, Value)> = if has_models {
        match &models_value {
            Value::Object(models) => js_entries(models),
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    if has_models {
        out.insert("catalogAuthoritative".to_string(), Value::Bool(true));
    }

    // Catalog base: the provider-level `api` when trusted, else (v2.0
    // catalogs carry no provider `api`) the first chat model's
    // OpenAI-compatible base. An untrusted provider `api` is dropped,
    // not kept, when no model base replaces it.
    let mut api: Option<String> = match get(&oc, "api") {
        Value::String(s) => Some(strip_trailing_slashes(&s).to_string()),
        _ => None,
    };
    if api
        .as_deref()
        .is_none_or(|a| a.is_empty() || !is_trusted_catalog_base_url(a))
    {
        api = None;
        for (_, m) in &models {
            if !is_chat_catalog_model(m) {
                continue;
            }
            if let Some(base) = resolve_model_open_ai_base(m, &get(&oc, "npm")) {
                api = Some(base);
                break;
            }
        }
    }
    if let Some(api) = &api
        && is_trusted_catalog_base_url(api)
    {
        out.insert("catalogBase".to_string(), Value::String(api.clone()));
        out.insert(
            "chatUrl".to_string(),
            Value::String(format!("{api}/chat/completions")),
        );
        // The Responses and Models lanes share the same base.
        if api.ends_with("/v1") {
            out.insert(
                "responsesUrl".to_string(),
                Value::String(format!("{api}/responses")),
            );
            out.insert(
                "modelsUrl".to_string(),
                Value::String(format!("{api}/models")),
            );
        }
    }

    // Per-model route overrides. Only OpenAI-compatible bases are
    // adopted; anthropic-only or non-chat routes are skipped rather
    // than misrouted.
    let mut overrides = Map::new();
    for (id, m) in &models {
        if !is_chat_catalog_model(m) {
            continue;
        }
        if let Some(base) = resolve_model_open_ai_base(m, &get(&oc, "npm"))
            && api.as_deref() != Some(base.as_str())
        {
            js_obj_set(&mut overrides, js_lower(id), Value::String(base));
        }
    }
    if has_models {
        out.insert("modelEndpoints".to_string(), Value::Object(overrides));
    }

    // Free-tier verdicts and per-model facts. Non-chat models get
    // neither: the catalog describing a speech model says nothing
    // about a chat id of the same name.
    let mut free_models: Vec<Value> = Vec::new();
    let mut verdicts = Map::new();
    let mut model_facts = Map::new();
    for (id, m) in &models {
        if !is_chat_catalog_model(m) {
            continue;
        }
        let (input_price, output_price) = read_catalog_prices(m);
        let zero_cost = is_valid_price(&input_price)
            && is_valid_price(&output_price)
            && js_number_of(&input_price) == 0.0
            && js_number_of(&output_price) == 0.0;
        let deprecated = opt_get(m, "status") == Value::String("deprecated".to_string());
        // v2.0 `capabilities.tools.supported`, legacy `tool_call`.
        let tools_cap = opt_get(&opt_get(m, "capabilities"), "tools");
        let usable = if truthy(&tools_cap) && type_of(&tools_cap) == "object" {
            opt_get(&tools_cap, "supported") != Value::Bool(false)
        } else {
            opt_get(m, "tool_call") != Value::Bool(false)
        };
        let key = js_lower(id);
        let verdict = if deprecated {
            "deprecated"
        } else if zero_cost && usable {
            "free"
        } else {
            "paid"
        };
        js_obj_set(
            &mut verdicts,
            key.clone(),
            Value::String(verdict.to_string()),
        );
        // `if (verdicts[key] === "free")` — read back through the object,
        // so an id of `"__proto__"` (whose assignment was swallowed) is
        // never free-listed even when its verdict computed as free.
        if js_obj_get(&verdicts, &key) == Value::String("free".to_string()) {
            free_models.push(Value::String(id.clone()));
        }
        // Model facts the wire/display depend on: display `name`,
        // `reasoning` (thinking headroom), `limit.output`/`limit.context`
        // caps, image input, and the recommended protocol lane.
        let reasoning = match opt_get(
            &opt_get(&opt_get(m, "capabilities"), "reasoning"),
            "supported",
        ) {
            Value::Bool(b) => Some(b),
            _ => match opt_get(m, "reasoning") {
                Value::Bool(b) => Some(b),
                _ => None,
            },
        };
        let max_output_raw = js_number_of(&opt_get(&opt_get(m, "limit"), "output"));
        let max_output = if max_output_raw > 0.0 {
            Some(max_output_raw)
        } else {
            None
        };
        let context_raw = js_number_of(&opt_get(&opt_get(m, "limit"), "context"));
        let context = if context_raw > 0.0 {
            Some(context_raw)
        } else {
            None
        };
        let images = match opt_get(&opt_get(m, "modalities"), "input") {
            Value::Array(inputs) => Some(inputs.iter().any(is_image_modality)),
            _ => None,
        };
        let name = match opt_get(m, "name") {
            Value::String(s) if !js_trim(&s).is_empty() => Some(js_trim(&s).to_string()),
            _ => None,
        };
        let recommended_api = match opt_get(m, "recommended_api") {
            Value::String(s) if s == "responses" || s == "chat-completions" => Some(s),
            _ => None,
        };
        if name.is_some()
            || reasoning.is_some()
            || max_output.is_some()
            || context.is_some()
            || images.is_some()
            || recommended_api.is_some()
        {
            let mut facts = Map::new();
            if let Some(name) = name {
                facts.insert("name".to_string(), Value::String(name));
            }
            if let Some(reasoning) = reasoning {
                facts.insert("reasoning".to_string(), Value::Bool(reasoning));
            }
            facts.insert(
                "maxOutput".to_string(),
                max_output.map_or(Value::Null, num_value),
            );
            if let Some(context) = context {
                facts.insert("context".to_string(), num_value(context));
            }
            if let Some(images) = images {
                facts.insert("images".to_string(), Value::Bool(images));
            }
            if let Some(recommended_api) = recommended_api {
                facts.insert("recommendedApi".to_string(), Value::String(recommended_api));
            }
            js_obj_set(&mut model_facts, key, Value::Object(facts));
        }
    }
    if has_models {
        out.insert("freeModels".to_string(), Value::Array(free_models));
        out.insert(
            "catalogVerdicts".to_string(),
            Value::Object(verdicts.clone()),
        );
        out.insert("modelFacts".to_string(), Value::Object(model_facts));
    }

    // Family shorthand aliases: first free member of each family wins.
    let mut families = Map::new();
    for (id, m) in &models {
        if !is_chat_catalog_model(m) {
            continue;
        }
        if js_obj_get(&verdicts, &js_lower(id)) != Value::String("free".to_string()) {
            continue;
        }
        let family = match opt_get(m, "family") {
            Value::String(f) => js_lower(js_trim(&f)),
            _ => String::new(),
        };
        if family.is_empty() {
            continue;
        }
        // `if (!families[family]) families[family] = id;` — a family named
        // e.g. "constructor" reads back the inherited (truthy)
        // `Object` constructor and is therefore never recorded.
        if !truthy(&js_obj_get(&families, &family)) {
            js_obj_set(&mut families, family, Value::String(id.clone()));
        }
    }
    if has_models {
        out.insert("modelFamilies".to_string(), Value::Object(families));
    }

    Ok(Value::Object(out))
}

// --- IP-abuse rejection (identity.js 2172-2186) ------------------------------

pub fn is_ip_abuse_rejection(status: Value, err_msg: Value) -> Result<Value, String> {
    // `if (status !== 403) return false;` — strict, so `"403"` is false.
    if as_f64(&status) != Some(403.0) {
        return Ok(Value::Bool(false));
    }
    let m = js_lower(&if truthy(&err_msg) {
        js_string(&err_msg)
    } else {
        String::new()
    });
    Ok(Value::Bool(
        m.contains("abusive traffic")
            || m.contains("abuse traffic")
            || m.contains("abuse of traffic"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sort_versions_filters_dedupes_and_sorts_descending() {
        let out = sort_versions(json!([
            "2.5.1", "2.10.0", "2.5.1", "bad", "1.0.0", 42, null, "2.5.0"
        ]));
        assert_eq!(out, Ok(json!(["2.10.0", "2.5.1", "2.5.0", "1.0.0"])));
        assert_eq!(sort_versions(json!([])), Ok(json!([])));
        // Trailing newline: JS `$` does not match before it.
        assert_eq!(sort_versions(json!(["1.2.3\n"])), Ok(json!([])));
    }

    #[test]
    fn sort_versions_rejects_non_arrays_with_v8_messages() {
        assert_eq!(
            sort_versions(Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'filter')".to_string())
        );
        assert_eq!(
            sort_versions(undefined()),
            Err("TypeError: Cannot read properties of undefined (reading 'filter')".to_string())
        );
        for bad in [
            json!(true),
            json!("x"),
            json!(0),
            json!({}),
            json!({"a": "b"}),
        ] {
            assert_eq!(
                sort_versions(bad),
                Err("TypeError: list.filter is not a function".to_string())
            );
        }
    }

    #[test]
    fn parse_versions_extracts_titles_case_insensitively() {
        let out = parse_versions(json!(
            "<title>v2.5.1</title><title>2.4.0</title><TITLE>V2.5.1</TITLE> junk <title>10.0.0</title>"
        ));
        assert_eq!(out, Ok(json!(["10.0.0", "2.5.1", "2.4.0"])));
        assert_eq!(parse_versions(json!("no versions here")), Ok(json!([])));
        assert_eq!(parse_versions(Value::Null), Ok(json!([])));
        assert_eq!(parse_versions(json!(0)), Ok(json!([])));
        assert_eq!(parse_versions(json!({"a": "b"})), Ok(json!([])));
    }

    #[test]
    fn compare_versions_numeric_and_nan_paths() {
        assert_eq!(
            compare_versions(json!("2.5.1"), json!("2.5.0")),
            Ok(json!(1))
        );
        assert_eq!(
            compare_versions(json!("2.5.0"), json!("2.5.1")),
            Ok(json!(-1))
        );
        assert_eq!(
            compare_versions(json!("2.5.1"), json!("2.5.1")),
            Ok(json!(0))
        );
        // Missing component: undefined !== 1, subtraction is NaN.
        let nan = num_value(f64::NAN);
        assert_eq!(
            compare_versions(json!("2.5"), json!("2.5.1")),
            Ok(nan.clone())
        );
        assert_eq!(
            compare_versions(Value::Null, json!("1.0.0")),
            Ok(nan.clone())
        );
        assert_eq!(compare_versions(json!("a.b.c"), json!("1.2.3")), Ok(nan));
    }

    #[test]
    fn parse_version_floor_matches_or_newer() {
        assert_eq!(
            parse_version_floor(json!("Please upgrade to 2.6.0 or newer to continue")),
            Ok(json!("2.6.0"))
        );
        assert_eq!(
            parse_version_floor(json!("needs 2.6.0\tOR NEWER")),
            Ok(json!("2.6.0"))
        );
        assert_eq!(
            parse_version_floor(json!("version 2.6.0 required")),
            Ok(Value::Null)
        );
        assert_eq!(parse_version_floor(Value::Null), Ok(Value::Null));
        // Leftmost match can start inside a longer dotted run.
        assert_eq!(
            parse_version_floor(json!("1.2.3.4 or newer")),
            Ok(json!("2.3.4"))
        );
    }

    #[test]
    fn parse_catalog_data_full_catalog() {
        let out = parse_catalog_data(json!({"opencode": {
            "api": "https://opencode.ai/inference/openai/v1/",
            "npm": "@ai-sdk/openai-compatible",
            "models": {
                "Model-Free": {"cost": {"input": 0, "output": 0}, "family": "Model-Free", "reasoning": true, "limit": {"output": 4096}, "tool_call": true},
                "paid-1": {"cost": {"input": 1, "output": 2}, "family": "paid", "reasoning": false},
                "old-free": {"cost": {"input": 0, "output": 0}, "status": "deprecated", "family": "old"},
                "no-tools": {"cost": {"input": 0, "output": 0}, "tool_call": false, "family": "nt"},
                "routed": {"cost": {"input": 0, "output": "0"}, "provider": {"api": "https://opencode.ai/inference/anthropic/v1", "npm": "@ai-sdk/openai"}, "family": "routed"},
                "bad id!": {"cost": {"input": 0, "output": 0}}
            }
        }}));
        // "bad id!" invalidates the whole models map.
        let out = out.expect("catalog parses");
        assert_eq!(
            out["catalogBase"],
            json!("https://opencode.ai/inference/openai/v1")
        );
        assert_eq!(
            out["chatUrl"],
            json!("https://opencode.ai/inference/openai/v1/chat/completions")
        );
        assert_eq!(
            out["responsesUrl"],
            json!("https://opencode.ai/inference/openai/v1/responses")
        );
        assert_eq!(
            out["modelsUrl"],
            json!("https://opencode.ai/inference/openai/v1/models")
        );
        assert_eq!(out.get("catalogAuthoritative"), None);
        assert_eq!(out.get("freeModels"), None);
    }

    #[test]
    fn parse_catalog_data_verdicts_families_and_overrides() {
        let out = parse_catalog_data(json!({"opencode": {
            "api": "https://opencode.ai/inference/v1",
            "models": {
                "Current-Free": {"cost": {"input": 0, "output": 0}, "tool_call": true, "family": " Current ", "reasoning": true, "limit": {"output": 8192}},
                "retired-free": {"cost": {"input": 0, "output": 0}, "tool_call": true, "status": "deprecated"},
                "paid-free": {"cost": {"input": 1, "output": 1}},
                "broken-free": {"cost": {"input": null, "output": 0}},
                "routed": {"cost": {"input": 0, "output": 0}, "provider": {"api": "https://opencode.ai/inference/anthropic/v1/", "npm": "@ai-sdk/openai"}}
            }
        }}))
        .expect("catalog parses");
        assert_eq!(out["catalogAuthoritative"], json!(true));
        // 2.6.3: `cost.input: null` is invalid pricing, not zero, so
        // "broken-free" is paid rather than free.
        assert_eq!(out["freeModels"], json!(["Current-Free", "routed"]));
        assert_eq!(out["catalogVerdicts"]["broken-free"], json!("paid"));
        assert_eq!(out["catalogVerdicts"]["current-free"], json!("free"));
        assert_eq!(out["catalogVerdicts"]["retired-free"], json!("deprecated"));
        assert_eq!(out["catalogVerdicts"]["paid-free"], json!("paid"));
        assert_eq!(
            out["modelFacts"]["current-free"],
            json!({"reasoning": true, "maxOutput": 8192})
        );
        assert_eq!(out["modelFamilies"], json!({"current": "Current-Free"}));
        assert_eq!(
            out["modelEndpoints"],
            json!({"routed": "https://opencode.ai/inference/anthropic/v1"})
        );
    }

    #[test]
    fn parse_catalog_data_rejects_untrusted_and_malformed() {
        // Untrusted api host: no endpoints, but an (empty) models map is
        // still authoritative.
        let out = parse_catalog_data(json!({"opencode": {
            "api": "https://evil.example.com/v1", "models": {}
        }}))
        .expect("catalog parses");
        assert_eq!(out.get("catalogBase"), None);
        assert_eq!(out["catalogAuthoritative"], json!(true));
        assert_eq!(out["freeModels"], json!([]));

        for bad in [
            json!(null),
            json!("x"),
            json!(0),
            json!(true),
            json!([]),
            json!({}),
            json!({"opencode": {"models": []}}),
            json!({"opencode": {"api": "https://opencode.ai/inference/v1", "models": {"broken-free": null}}}),
        ] {
            let out = parse_catalog_data(bad).expect("catalog parses");
            assert_eq!(out.get("catalogAuthoritative"), None);
            assert_eq!(out.get("freeModels"), None);
        }

        // Look-alike hosts are not trusted.
        for api in [
            "https://opencode.ai.evil.com/v1",
            "https://evilopencode.ai/v1",
            "https://opencode.ai:443/v1",
            "http://opencode.ai/v1",
        ] {
            let out = parse_catalog_data(json!({"opencode": {"api": api, "models": {}}}))
                .expect("catalog parses");
            assert_eq!(out.get("catalogBase"), None, "api {api}");
        }
        // A subdomain is trusted; no /v1 suffix means no responsesUrl.
        let out = parse_catalog_data(json!({"opencode": {
            "api": "https://models.opencode.ai/api", "models": {}
        }}))
        .expect("catalog parses");
        assert_eq!(out["catalogBase"], json!("https://models.opencode.ai/api"));
        assert_eq!(out.get("responsesUrl"), None);
    }

    #[test]
    fn parse_catalog_data_proto_and_constructor_traps() {
        let out = parse_catalog_data(json!({"opencode": {"models": {
            "__proto__": {"cost": {"input": 0, "output": 0}, "family": "constructor"},
            "plain": {"cost": {"input": 0, "output": 0}, "family": "constructor"}
        }}}))
        .expect("catalog parses");
        // "__proto__" verdict assignment is swallowed, so it is not
        // free-listed and has no verdict entry; family "constructor"
        // reads the inherited constructor and is never recorded.
        assert_eq!(out["freeModels"], json!(["plain"]));
        assert_eq!(out["catalogVerdicts"], json!({"plain": "free"}));
        assert_eq!(out["modelFamilies"], json!({}));
    }

    #[test]
    fn parse_catalog_data_v2_format_modalities_and_non_chat_skip() {
        // Upstream 2.6.3 fixture (opencode-catalog-refresh.test.ts):
        // v2.0 nested prices, capabilities, modalities with MIME
        // subtypes, per-lane api bases, recommended_api, and a
        // non-chat model that must leave no trace.
        let out = parse_catalog_data(json!({"opencode": {
            "id": "opencode",
            "name": "OpenCode",
            "models": {
                "deepseek-v4.1-flash-free": {
                    "id": "deepseek-v4.1-flash-free",
                    "name": "DeepSeek V4.1 Flash 1214 Free",
                    "type": "chat",
                    "family": "deepseek-flash-free",
                    "modalities": {"input": ["text", "image/png", "image/jpeg"], "output": ["text"]},
                    "capabilities": {"tools": {"supported": true}, "reasoning": {"supported": true}},
                    "limit": {"context": 200000, "output": 32000},
                    "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}},
                    "api": {"chat-completions": {"base_url": "https://opencode.ai/inference/openai/v1", "sdk": {"aisdk": "@ai-sdk/openai-compatible"}}},
                    "recommended_api": "chat-completions"
                },
                "muse-ember-1.1-free": {
                    "id": "muse-ember-1.1-free",
                    "type": "chat",
                    "modalities": {"input": ["text"], "output": ["text"]},
                    "capabilities": {"tools": {"supported": true}, "reasoning": {"supported": false}},
                    "limit": {"context": 1048576, "output": 270000},
                    "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}},
                    "api": {"responses": {"base_url": "https://opencode.ai/inference/openai/v1", "sdk": {"aisdk": "@ai-sdk/openai"}}},
                    "recommended_api": "responses"
                },
                "paid-chat": {
                    "id": "paid-chat",
                    "type": "chat",
                    "capabilities": {"tools": {"supported": true}, "reasoning": {"supported": true}},
                    "limit": {"context": 200000, "output": 16000},
                    "cost": {"text": {"input": {"price": 1}, "output": {"price": 2}}},
                    "api": {"chat-completions": {"base_url": "https://opencode.ai/inference/openai/v1", "sdk": {"aisdk": "@ai-sdk/openai-compatible"}}}
                },
                "speech-model": {
                    "id": "speech-model",
                    "type": "speech",
                    "cost": {"text": {"input": {"price": 0}}, "audio": {"output": {"price": 0}}}
                },
                "no-tools-v2": {
                    "id": "no-tools-v2",
                    "type": "chat",
                    "capabilities": {"tools": {"supported": false}},
                    "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}}
                }
            }
        }}))
        .expect("catalog parses");
        assert_eq!(out["catalogAuthoritative"], json!(true));
        assert_eq!(
            out["freeModels"],
            json!(["deepseek-v4.1-flash-free", "muse-ember-1.1-free"])
        );
        // No provider `api`: base derived from the first chat model.
        assert_eq!(
            out["chatUrl"],
            json!("https://opencode.ai/inference/openai/v1/chat/completions")
        );
        assert_eq!(
            out["responsesUrl"],
            json!("https://opencode.ai/inference/openai/v1/responses")
        );
        assert_eq!(
            out["modelsUrl"],
            json!("https://opencode.ai/inference/openai/v1/models")
        );
        assert_eq!(
            out["modelFacts"]["deepseek-v4.1-flash-free"],
            json!({
                "name": "DeepSeek V4.1 Flash 1214 Free", "reasoning": true,
                "maxOutput": 32000, "context": 200000, "images": true,
                "recommendedApi": "chat-completions"
            })
        );
        assert_eq!(
            out["modelFacts"]["muse-ember-1.1-free"],
            json!({
                "reasoning": false, "maxOutput": 270000, "context": 1048576,
                "images": false, "recommendedApi": "responses"
            })
        );
        assert_eq!(out["catalogVerdicts"]["paid-chat"], json!("paid"));
        assert_eq!(out["catalogVerdicts"]["no-tools-v2"], json!("paid"));
        // Non-chat: no verdict, no facts.
        assert_eq!(out["catalogVerdicts"].get("speech-model"), None);
        assert_eq!(out["modelFacts"].get("speech-model"), None);
        // Same base as catalog: no per-model overrides.
        assert_eq!(out["modelEndpoints"], json!({}));
    }

    #[test]
    fn is_ip_abuse_rejection_requires_403_and_phrase() {
        assert_eq!(
            is_ip_abuse_rejection(
                json!(403),
                json!("Free models aren't available: abusive traffic detected")
            ),
            Ok(json!(true))
        );
        assert_eq!(
            is_ip_abuse_rejection(json!(403), json!("Forbidden, Abuse Traffic")),
            Ok(json!(true))
        );
        assert_eq!(
            is_ip_abuse_rejection(json!(403), json!("Abuse of traffic")),
            Ok(json!(true))
        );
        assert_eq!(
            is_ip_abuse_rejection(json!(200), json!("abusive traffic")),
            Ok(json!(false))
        );
        assert_eq!(
            is_ip_abuse_rejection(json!("403"), json!("abusive traffic")),
            Ok(json!(false))
        );
        assert_eq!(
            is_ip_abuse_rejection(json!(403), Value::Null),
            Ok(json!(false))
        );
    }

    #[test]
    fn read_cached_source_at_validates_shape_and_ref() {
        let dir =
            std::env::temp_dir().join(format!("identity-rs-versions-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let file = dir.join("source-recipe.json");

        // Missing file / no file configured.
        assert_eq!(read_cached_source_at(None, &Value::Null), Value::Null);
        assert_eq!(
            read_cached_source_at(Some(file.clone()), &Value::Null),
            Value::Null
        );

        std::fs::write(
            &file,
            r#"{"cacheVersion":1,"ref":"abc123","version":"2.5.1","extracted":{"tools":[]}}"#,
        )
        .expect("write cache");
        let cached = read_cached_source_at(Some(file.clone()), &json!("abc123"));
        assert_eq!(cached["ref"], json!("abc123"));
        assert_eq!(cached_source_version(&cached), json!("2.5.1"));
        // Mismatched / truthy non-string expected refs reject.
        assert_eq!(
            read_cached_source_at(Some(file.clone()), &json!("other")),
            Value::Null
        );
        assert_eq!(
            read_cached_source_at(Some(file.clone()), &json!(42)),
            Value::Null
        );
        // Falsy expected ref skips the check.
        assert_eq!(
            read_cached_source_at(Some(file.clone()), &json!(""))["ref"],
            json!("abc123")
        );

        // Wrong cache version, and unparseable JSON, both read as null.
        std::fs::write(&file, r#"{"cacheVersion":2,"ref":"abc123","extracted":{}}"#)
            .expect("write cache");
        assert_eq!(
            read_cached_source_at(Some(file.clone()), &Value::Null),
            Value::Null
        );
        std::fs::write(&file, "not json").expect("write cache");
        assert_eq!(read_cached_source_at(Some(file), &Value::Null), Value::Null);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
