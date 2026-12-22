//! Port of the recipe slice of `original/vendor/bridge/identity.js`:
//! `extractToolNames`/`registrationBlocks`/`extractDynamicDescriptions`/
//! `extractToolOverrides`/`extractRecipe`/`buildUserAgent`/`getUserAgent`/
//! `applyRecipe` (1368-1889) and the accessors `getToolNames`..`getState`
//! (2302-2616; `getToolList`/`createSessionId` stay in JS), over the
//! `DEFAULT_RECIPE`/`DEFAULT_TOOLS`/`GATE_ANCHOR_*` constants (135-270) and
//! the module state (274-329) held in [`super::State`].
//!
//! Argument convention (as the generated bindings deliver it): an
//! `Option<Value>` is `None` for an explicit JS `null`, `Some` of the
//! `$undefined` marker for an omitted/`undefined` argument, and `Some(v)`
//! otherwise. JS parameter defaults therefore fire only on the undefined
//! marker — an explicit null does *not* trigger them and throws exactly
//! where JS throws (`Object.keys(null)`, reading `userAgentTemplate` of
//! null, ...). `Some(Value::Null)` is treated as null too. The one place
//! this distinction is resolved is [`resolve_arg`].
//!
//! Known approximations: `resolveModelAlias`'s `localeCompare` tie-break is
//! Rust `str::cmp` (ICU collation only differs on ties); `toLowerCase` is
//! Rust's Unicode lowercase; regex `{0,N}` bounds and `.length` checks that
//! JS counts in UTF-16 code units count chars where noted (lengths that
//! decide behaviour use UTF-16 counts); plain-object prototype lookups
//! (`catalogVerdicts["constructor"]` returning the inherited function) have
//! no `Value` representation and read as `undefined`; object/array identity
//! in `includes` is deep equality; `$utf16`/`$bigint`-style marker values
//! are not recognised as strings/bigints.

use super::*;
use serde_json::{Map, Value, json};

const GATE_ANCHOR_HEADER_NAMES: [&str; 3] =
    ["user-agent", "x-opencode-session", "x-session-affinity"];
const GATE_HEADER_VALUES: [&str; 7] = [
    "user-agent",
    "x-opencode-client",
    "x-opencode-project",
    "x-opencode-session",
    "x-opencode-session-id",
    "x-session-affinity",
    "x-session-id",
];
const DEFAULT_SESSION_PREFIX: &str = "ses_";

// --- JS primitives ----------------------------------------------------------

/// JS `\s` / `String.prototype.trim` whitespace set (WhiteSpace +
/// LineTerminator), as regex class contents. Rust's `\s` differs
/// (it adds U+0085 and drops U+FEFF).
const WS_CHARS: &str = r"\t\n\x0B\f\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}";
const WS_CLASS: &str = r"[\t\n\x0B\f\r \u{00A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";

fn is_js_ws(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

pub(crate) fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_ws)
}

/// Compile a JS regex (written with `\s` and `[0-9]` for JS `\d`); `\s` is
/// rewritten to the JS whitespace class. `[\s\S]` is written `(?s:.)`.
fn re(pattern: &str) -> Result<regex::Regex, String> {
    regex::Regex::new(&pattern.replace(r"\s", WS_CLASS)).map_err(|e| e.to_string())
}

fn fancy_re(pattern: &str) -> Result<fancy_regex::Regex, String> {
    fancy_regex::Regex::new(&pattern.replace(r"\s", WS_CLASS)).map_err(|e| e.to_string())
}

/// First capture group of the first match, if any.
fn cap1(pattern: &str, text: &str) -> Result<Option<String>, String> {
    let regex = re(pattern)?;
    Ok(regex
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string()))
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// JS `toLowerCase` (Unicode default case conversion, locale-insensitive).
pub(crate) fn js_lower(s: &str) -> String {
    s.to_lowercase()
}

/// Resolve an `Option<Value>` argument against a JS parameter default:
/// the default fires only for `undefined` (the marker), never for null.
pub(crate) fn resolve_arg(arg: Value, default: Value) -> Value {
    // Plain Value (not Option): the napi wire path conflates null and
    // undefined inside Option<Value>, and JS defaults fire only on undefined.
    if is_undefined(&arg) { default } else { arg }
}

/// `obj[key]` with JS string-index semantics; undefined when absent.
/// Callers that must throw on null/undefined use [`read_prop`].
pub(crate) fn get_prop(v: &Value, key: &str) -> Value {
    if let Value::String(s) = v
        && let Ok(i) = key.parse::<usize>()
        && key == i.to_string()
    {
        return match s.encode_utf16().nth(i) {
            Some(unit) => crate::js::utf16_string(&[unit]),
            None => undefined(),
        };
    }
    get(v, key)
}

/// `obj[key]` where JS throws on null/undefined, V8 wording.
pub(crate) fn read_prop(v: &Value, key: &str) -> Result<Value, String> {
    if let Some(err) = null_prop_error(v, key) {
        return Err(err);
    }
    Ok(get_prop(v, key))
}

/// `Object.entries(v)` order/content for plain data. Throws where JS does.
pub(crate) fn entries_of(v: &Value) -> Result<Vec<(String, Value)>, String> {
    if v.is_null() || is_undefined(v) {
        return Err("TypeError: Cannot convert undefined or null to object".to_string());
    }
    Ok(match v {
        Value::Object(o) => js_entries(o),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, e)| (i.to_string(), e.clone()))
            .collect(),
        Value::String(s) => s
            .encode_utf16()
            .enumerate()
            .map(|(i, unit)| (i.to_string(), crate::js::utf16_string(&[unit])))
            .collect(),
        _ => Vec::new(),
    })
}

/// `Object.keys(v)`. Throws where JS does.
pub(crate) fn keys_of(v: &Value) -> Result<Vec<String>, String> {
    Ok(entries_of(v)?.into_iter().map(|(k, _)| k).collect())
}

/// `{ ...v }` spread into a fresh plain object.
pub(crate) fn spread_value(v: &Value) -> Value {
    // Spread of null/undefined is `{}` in JS, not a throw.
    let entries = entries_of(v).unwrap_or_default();
    let mut map = Map::new();
    for (k, val) in entries {
        map.insert(k, val);
    }
    Value::Object(map)
}

fn set_prop(obj: &mut Value, key: &str, val: Value) {
    if let Value::Object(map) = obj {
        map.insert(key.to_string(), val);
    }
}

/// `obj[key] = val` on a `{}` literal: `__proto__` assignment never creates
/// an own property (it sets/ignores the prototype).
fn assign_prop(map: &mut Map<String, Value>, key: String, val: Value) {
    if key != "__proto__" {
        map.insert(key, val);
    }
}

/// identity.js `unescapeLiteral` (635-656), bug-for-bug: the regex is
/// `/\\(r\\n|n|t|"|'|`|\\)/g`, so the captured `r\n` is the three textual
/// characters `r`, `\`, `n`, which never equals the switch's `"r\n"`
/// (r + newline) — a textual `\r\n` loses only its leading backslash and
/// stays `r\n`. A lone `\r` is not matched at all.
fn unescape_literal(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            // `\r\n` textual (4 chars) -> `r\n` textual (3 chars).
            if chars.get(i + 1) == Some(&'r')
                && chars.get(i + 2) == Some(&'\\')
                && chars.get(i + 3) == Some(&'n')
            {
                out.push_str(r"r\n");
                i += 4;
                continue;
            }
            let replacement = match chars.get(i + 1) {
                Some('n') => Some('\n'),
                Some('t') => Some('\t'),
                Some('"') => Some('"'),
                Some('\'') => Some('\''),
                Some('`') => Some('`'),
                Some('\\') => Some('\\'),
                _ => None,
            };
            if let Some(c) = replacement {
                out.push(c);
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// `String.prototype.replace(needle, replacement)` with a string needle:
/// first occurrence only, and `$`-patterns in the replacement are
/// substituted (`$$`, `$&`, `` $` ``, `$'`). `$1`/`$<name>` stay literal —
/// a string search has no captures.
fn js_replace_first(haystack: &str, needle: &str, replacement: &str) -> String {
    let Some(at) = haystack.find(needle) else {
        return haystack.to_string();
    };
    let prefix = &haystack[..at];
    let suffix = &haystack[at + needle.len()..];
    let mut out = String::with_capacity(haystack.len() + replacement.len());
    out.push_str(prefix);
    let mut chars = replacement.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' {
            match chars.peek() {
                Some('$') => {
                    chars.next();
                    out.push('$');
                }
                Some('&') => {
                    chars.next();
                    out.push_str(needle);
                }
                Some('`') => {
                    chars.next();
                    out.push_str(prefix);
                }
                Some('\'') => {
                    chars.next();
                    out.push_str(suffix);
                }
                _ => out.push('$'),
            }
        } else {
            out.push(c);
        }
    }
    out.push_str(suffix);
    out
}

/// JS `parseInt(s, radix)` for radix 10/16.
fn parse_int_js(s: &str, radix: u32) -> f64 {
    let t = s.trim_start_matches(is_js_ws);
    let (sign, rest) = match t.strip_prefix('-') {
        Some(r) => (-1.0, r),
        None => (1.0, t.strip_prefix('+').unwrap_or(t)),
    };
    let digits: String = rest.chars().take_while(|c| c.is_digit(radix)).collect();
    if digits.is_empty() {
        return f64::NAN;
    }
    if radix == 10 {
        // Correctly rounded, as JS.
        digits.parse::<f64>().map_or(f64::NAN, |n| sign * n)
    } else {
        let mut n = 0.0f64;
        for c in digits.chars() {
            n = n * radix as f64 + c.to_digit(radix).unwrap_or(0) as f64;
        }
        sign * n
    }
}

fn is_safe_integer(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0
}

/// `Array.prototype.includes` SameValueZero (deep equality standing in for
/// object identity; NaN matches NaN, -0 matches 0).
fn same_value_zero(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (as_f64(a), as_f64(b)) {
        return x == y || (x.is_nan() && y.is_nan());
    }
    a == b
}

/// `container.includes(elem)` for array/string containers; other truthy
/// containers throw as JS does.
fn includes_js(container: &Value, elem: &Value, what: &str) -> Result<bool, String> {
    match container {
        Value::Array(a) => Ok(a.iter().any(|e| same_value_zero(e, elem))),
        Value::String(s) => Ok(s.contains(&js_string(elem))),
        _ => Err(format!("TypeError: {what}.includes is not a function")),
    }
}

/// `names.slice()` where `names` is not an array: strings slice to
/// themselves, everything else throws with V8 wording.
fn slice_non_array(names: &Value) -> Result<Value, String> {
    match names {
        Value::String(_) => Ok(names.clone()),
        Value::Null => {
            Err("TypeError: Cannot read properties of null (reading 'slice')".to_string())
        }
        v if is_undefined(v) => {
            Err("TypeError: Cannot read properties of undefined (reading 'slice')".to_string())
        }
        _ => Err("TypeError: names.slice is not a function".to_string()),
    }
}

/// `String(v || "")`.
pub(crate) fn string_or_empty(v: &Value) -> String {
    if truthy(v) {
        js_string(v)
    } else {
        String::new()
    }
}

// --- Extraction (1368-1889) -------------------------------------------------

/// `registrationBlocks(source)` (1398-1412): every `editor.add(` /
/// `draft.add(` with its argument text, braces counted from an initial
/// depth of 1 — so a block only closes at one more `}` than `{`, typically
/// the enclosing function's. Scanning resumes after the `add(` match, so
/// nested registrations are found too.
fn registration_blocks(source: &str) -> Result<Vec<String>, String> {
    let regex = re(r"(?:editor|draft)\.add\(")?;
    let mut blocks = Vec::new();
    for m in regex.find_iter(source) {
        let start = m.end();
        let mut depth: i64 = 1;
        for (offset, ch) in source[start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                blocks.push(source[start..start + offset + ch.len_utf8()].to_string());
                break;
            }
        }
    }
    Ok(blocks)
}

/// `/^\s*name\s*,/m` — `name,` shorthand at a line start (the `\s*` may
/// itself cross line terminators).
fn has_name_shorthand(body: &str) -> bool {
    for (at, _) in body.match_indices("name") {
        let after = &body[at + 4..];
        if !after.trim_start_matches(is_js_ws).starts_with(',') {
            continue;
        }
        let before = &body[..at];
        let ws_run: String = before.chars().rev().take_while(|c| is_js_ws(*c)).collect();
        if ws_run.len() == before.len() || ws_run.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
            return true;
        }
    }
    false
}

fn extract_tool_names_from(files: &Value) -> Result<Value, String> {
    let exported_re = re(r#"(?i)export\s+const\s+name\s*=\s*"([a-z][a-z0-9_-]*)""#)?;
    let codemode_false = re(r"codemode:\s*false")?;
    let literal_re = re(r#"(?i)name:\s*"([a-z][a-z0-9_-]*)""#)?;
    let shorthand_re = re(r"name:\s*name(?-u:\b)")?;
    let mut names: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for key in keys_of(files)? {
        if !key.starts_with("tool:") {
            continue;
        }
        let source = get_prop(files, &key);
        let Some(source) = source.as_str() else {
            continue;
        };
        if js_trim(source).is_empty() {
            continue;
        }
        let exported = exported_re
            .captures(source)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string());
        // key.replace(/^tool:/, "").replace(/[^a-z0-9_-]/gi, "")
        let fallback: String = key[5..]
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        for body in registration_blocks(source)? {
            if !codemode_false.is_match(&body) {
                continue;
            }
            let literal = literal_re
                .captures(&body)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_string());
            let shorthand = has_name_shorthand(&body) || shorthand_re.is_match(&body);
            let name = match literal {
                Some(n) => Some(n),
                None if shorthand => exported.clone().or_else(|| {
                    if fallback.is_empty() {
                        None
                    } else {
                        Some(fallback.clone())
                    }
                }),
                None => None,
            };
            // `exported || fallback`: an empty fallback is falsy too.
            let name = name.filter(|n| !n.is_empty());
            if let Some(name) = name
                && !seen.contains(&name)
            {
                seen.push(name.clone());
                names.push(Value::String(name));
            }
        }
    }
    Ok(Value::Array(names))
}

/// `extractToolNames(files = {})`.
pub fn extract_tool_names(files: Value) -> Result<Value, String> {
    let files = resolve_arg(files, json!({}));
    extract_tool_names_from(&files)
}

/// `extractDynamicDescriptions(files = {})` (1434-1456), internal.
fn extract_dynamic_descriptions(files: &Value) -> Result<Value, String> {
    let test_re = re(r"tool\.description\s*=\s*\[")?;
    let exported_re = re(r#"(?i)export\s+const\s+name\s*=\s*"([a-z][a-z0-9_-]*)""#)?;
    let block_re = re(r#"tool\.description\s*=\s*\[((?s:.)*?)\]\.join\(\s*"([^"]*)"\s*\)"#)?;
    let literal_re = re(r#""((?:[^"\\]|\\[^\n\r\u{2028}\u{2029}])*)""#)?;
    let item_re = re(r"`([^`]*\$\{[^}]*\}[^`]*)`")?;
    let mut out = Map::new();
    for key in keys_of(files)? {
        if !key.starts_with("tool:") {
            continue;
        }
        let source = get_prop(files, &key);
        let Some(source) = source.as_str() else {
            continue;
        };
        if !test_re.is_match(source) {
            continue;
        }
        let Some(exported) = exported_re
            .captures(source)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
        else {
            continue;
        };
        let Some(block) = block_re.captures(source) else {
            continue;
        };
        let inner = block.get(1).map_or("", |m| m.as_str());
        let joiner = block.get(2).map_or("", |m| m.as_str());
        let literals: Vec<Value> = literal_re
            .captures_iter(inner)
            .filter_map(|c| c.get(1))
            .map(|m| Value::String(unescape_literal(m.as_str())))
            .collect();
        let item_template = item_re
            .captures(inner)
            .and_then(|c| c.get(1))
            .map_or(Value::Null, |m| Value::String(m.as_str().to_string()));
        // joiner: block[2] === "\n" ? "\n" : block[2] — a no-op in JS, and
        // notably *not* unescaped (unlike the codemode description).
        out.insert(
            exported,
            json!({
                "appendPrefix": literals,
                "joiner": joiner,
                "itemTemplate": item_template,
            }),
        );
    }
    if out.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(Value::Object(out))
    }
}

fn extract_tool_overrides_from(files: &Value) -> Result<Value, String> {
    // Lookahead: fancy-regex. `{0,400}` counts chars here, UTF-16 units in JS.
    let uses_patch =
        fancy_re(r"const\s+usePatch\s*=\s*([^\n]+)\n((?s:.){0,400}?)(?=\n\s*\}\s*\n)")?;
    let delete_re = re(r"delete\s+event\.tools\.([a-z_]+)")?;
    let deleted = |text: &str| -> Vec<String> {
        delete_re
            .captures_iter(text)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .collect()
    };
    for key in keys_of(files)? {
        if !key.starts_with("tool:") {
            continue;
        }
        let source = get_prop(files, &key);
        let Some(source) = source.as_str() else {
            continue;
        };
        let captures = uses_patch.captures(source).map_err(|e| e.to_string())?;
        let Some(captures) = captures else {
            continue;
        };
        let condition = js_trim(captures.get(1).map_or("", |m| m.as_str())).to_string();
        let body = captures.get(2).map_or("", |m| m.as_str());
        let removed_for_patch = deleted(body);
        let all_removed = deleted(source);
        let added_for_patch: Vec<String> = all_removed
            .into_iter()
            .filter(|n| !removed_for_patch.contains(n))
            .collect();
        if removed_for_patch.is_empty() {
            continue;
        }
        let strings =
            |v: &[String]| -> Vec<Value> { v.iter().cloned().map(Value::String).collect() };
        return Ok(json!({
            "condition": condition,
            "whenTrueRemove": strings(&removed_for_patch),
            "whenTrueAdd": strings(&added_for_patch),
            "whenFalseRemove": strings(&added_for_patch),
            "whenFalseAdd": strings(&removed_for_patch),
        }));
    }
    Ok(Value::Null)
}

/// `extractToolOverrides(files = {})`.
pub fn extract_tool_overrides(files: Value) -> Result<Value, String> {
    let files = resolve_arg(files, json!({}));
    extract_tool_overrides_from(&files)
}

/// `extractRecipe(files = {})`. Sets the `schemaCorpus`/`schemaVars`/
/// `schemaModules` globals (state fields) before extracting tools, exactly
/// where JS does — including when a later step throws.
pub fn extract_recipe(files: Value) -> Result<Value, String> {
    let files = resolve_arg(files, json!({}));
    let mut out = Map::new();

    let identifier = read_prop(&files, "identifier")?;
    if let Some(identifier) = identifier.as_str() {
        if let Some(charset) = cap1(r#"const\s+chars\s*=\s*"([^"]+)""#, identifier)?
            && utf16_len(&charset) >= 2
        {
            out.insert("sessionCharset".to_string(), Value::String(charset));
        }
        if let Some(length) = cap1(r"const\s+length\s*=\s*([0-9]+)", identifier)? {
            let n = parse_int_js(&length, 10);
            if n == 26.0 {
                out.insert("sessionLength".to_string(), num_value(n));
            }
        }
        if let Some(multiplier) = cap1(r"BigInt\(timestamp\)\s*\*\s*0x([0-9a-fA-F]+)n", identifier)?
        {
            let n = parse_int_js(&multiplier, 16);
            if is_safe_integer(n) && n > 0.0 {
                out.insert("sessionMultiplier".to_string(), num_value(n));
            }
        }
    }

    let session_id = read_prop(&files, "sessionId")?;
    if let Some(session_id) = session_id.as_str()
        && let Some(prefix) = cap1(r#"make\(\s*"([a-z]+_)"\s*\+\s*descending"#, session_id)?
    {
        out.insert("sessionPrefix".to_string(), Value::String(prefix));
    }

    let app = read_prop(&files, "app")?;
    if let Some(app) = app.as_str()
        && let Some(tpl) = cap1(r"return\s+`(opencode/[^`]+)`", app)?
    {
        out.insert("userAgentTemplate".to_string(), Value::String(tpl));
    }

    let model_request = read_prop(&files, "modelRequest")?;
    if let Some(model_request) = model_request.as_str() {
        // `{0,2000}` counts chars here, UTF-16 units in JS.
        let block_re = re(r"headers:\s*\{((?s:.){0,2000}?)\n\s{8}\}")?;
        if let Some(block) = block_re.captures(model_request) {
            let inner = block.get(1).map_or("", |m| m.as_str());
            let name_re = re(r#""([A-Za-z][A-Za-z0-9-]*)":"#)?;
            let mut required: Vec<Value> = Vec::new();
            let mut optional: Vec<Value> = Vec::new();
            let mut seen: Vec<String> = Vec::new();
            for line in inner.split('\n') {
                let Some(name) = name_re
                    .captures(line)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_string())
                else {
                    continue;
                };
                let key = js_lower(&name);
                if key.is_empty() || utf16_len(&key) >= 64 || seen.contains(&key) {
                    continue;
                }
                seen.push(key);
                if js_trim(line).starts_with("...") && line.contains('?') {
                    optional.push(Value::String(name));
                } else {
                    required.push(Value::String(name));
                }
            }
            if !required.is_empty() {
                out.insert("headers".to_string(), Value::Array(required));
            }
            if !optional.is_empty() {
                out.insert("optionalHeaders".to_string(), Value::Array(optional));
            }
        }
    }

    let entries = entries_of(&files)?;
    let is_tool_or_ref = |k: &str| k.starts_with("tool:") || k.starts_with("ref:");

    // schemaCorpus / schemaVars / schemaModules globals.
    let corpus_parts: Vec<String> = entries
        .iter()
        .filter(|(k, _)| is_tool_or_ref(k))
        .map(|(_, v)| v.as_str().unwrap_or("").to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let schema_corpus = if corpus_parts.is_empty() {
        None
    } else {
        Some(corpus_parts.join("\n\n"))
    };
    let mut schema_modules: Vec<(String, String)> = Vec::new();
    let module_set = |modules: &mut Vec<(String, String)>, key: String, val: &str| {
        // Map.set: an existing key keeps its position.
        if let Some(slot) = modules.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = val.to_string();
        } else {
            modules.push((key, val.to_string()));
        }
    };
    for (k, v) in &entries {
        if is_tool_or_ref(k)
            && let Some(v) = v.as_str()
        {
            let stripped = k
                .strip_prefix("ref:")
                .or_else(|| k.strip_prefix("tool:"))
                .unwrap_or(k);
            let base = stripped.split('-').next_back().unwrap_or("");
            module_set(&mut schema_modules, base.to_string(), v);
            // base.charAt(0).toUpperCase() + base.slice(1); char-based here,
            // so an astral first character differs from JS's lone surrogate.
            let capitalised = match base.chars().next() {
                Some(first) => first.to_uppercase().collect::<String>() + &base[first.len_utf8()..],
                None => String::new(),
            };
            module_set(&mut schema_modules, capitalised, v);
            module_set(&mut schema_modules, stripped.to_string(), v);
        }
    }
    // Harvest constants from the whole corpus.
    let all = entries
        .iter()
        .filter(|(k, _)| is_tool_or_ref(k))
        .map(|(_, v)| v.as_str().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let mut vars = Map::new();
    vars.insert("OS".to_string(), Value::String("Linux".to_string()));
    vars.insert("shell".to_string(), Value::String("bash".to_string()));
    let vars_re = re(&format!(
        r"const\s+([A-Z][A-Z0-9_]*)\s*=\s*([0-9][0-9_*{WS_CHARS}+]*)"
    ))?;
    for captures in vars_re.captures_iter(&all) {
        let (Some(name), Some(raw)) = (captures.get(1), captures.get(2)) else {
            continue;
        };
        let clean = js_trim(&raw.as_str().replace('_', "")).to_string();
        if !clean.is_empty()
            && clean
                .chars()
                .all(|c| c.is_ascii_digit() || c == '*' || c == '+' || is_js_ws(c))
        {
            let val: f64 = clean
                .split('+')
                .map(|part| {
                    part.split('*')
                        .map(|n| js_number(&Value::String(js_trim(n).to_string())))
                        .product::<f64>()
                })
                .sum();
            if val.is_finite() {
                vars.insert(name.as_str().to_string(), num_value(val));
            }
        }
    }
    with_state(|s| {
        s.schema_corpus = schema_corpus;
        s.schema_vars = Some(Value::Object(vars));
        s.schema_modules = Some(schema_modules);
    });

    let mut extracted_tools = Map::new();
    let codemode = read_prop(&files, "codemode")?;
    if let Some(codemode) = codemode.as_str() {
        // `{0,200}` counts chars here, UTF-16 units in JS.
        let cm_re = re(r#"name:\s*"(execute)"(?s:.){0,200}?input:\s*([A-Za-z0-9_.]+)"#)?;
        if cm_re.is_match(codemode) {
            let mut description =
                "Call tools through `tools` using exact paths and signatures from the catalog."
                    .to_string();
            let desc_re =
                re(r#"const\s+description\s*=\s*\[((?s:.)*?)\]\.join\(\s*"([^"]*)"\s*\)"#)?;
            if let Some(cm_desc) = desc_re.captures(codemode) {
                let inner = cm_desc.get(1).map_or("", |m| m.as_str());
                let lit_re = re(
                    r#"'((?:[^'\\]|\\[^\n\r\u{2028}\u{2029}])*)'|"((?:[^"\\]|\\[^\n\r\u{2028}\u{2029}])*)""#,
                )?;
                let parts: Vec<String> = lit_re
                    .captures_iter(inner)
                    .map(|c| {
                        let text = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
                        unescape_literal(text)
                    })
                    .collect();
                let joiner = unescape_literal(cm_desc.get(2).map_or("", |m| m.as_str()));
                if !parts.is_empty() {
                    description = parts.join(&joiner);
                }
            }
            extracted_tools.insert(
                "execute".to_string(),
                json!({
                    "description": description,
                    "parameters": {
                        "type": "object",
                        "properties": { "code": { "type": "string" } },
                        "required": ["code"],
                        "additionalProperties": false,
                    },
                }),
            );
        }
    }
    for key in keys_of(&files)? {
        if !key.starts_with("tool:") {
            continue;
        }
        let def = super::schema::extract_tool_from_source(get_prop(&files, &key), Value::Null)?;
        if truthy(&def) {
            let name = js_string(&get_prop(&def, "name"));
            assign_prop(
                &mut extracted_tools,
                name,
                json!({
                    "description": get_prop(&def, "description"),
                    "parameters": get_prop(&def, "parameters"),
                }),
            );
        }
    }
    if !extracted_tools.is_empty() {
        out.insert("tools".to_string(), Value::Object(extracted_tools.clone()));
    }
    let mut tool_names = match extract_tool_names_from(&files)? {
        Value::Array(names) => names,
        _ => Vec::new(),
    };
    if extracted_tools.contains_key("execute")
        && !tool_names.iter().any(|n| n.as_str() == Some("execute"))
    {
        tool_names.push(Value::String("execute".to_string()));
    }
    if !tool_names.is_empty() {
        out.insert("toolNames".to_string(), Value::Array(tool_names));
    }
    let overrides = extract_tool_overrides_from(&files)?;
    if truthy(&overrides) {
        out.insert("toolOverrides".to_string(), overrides);
    }
    let dynamic = extract_dynamic_descriptions(&files)?;
    if truthy(&dynamic) {
        out.insert("dynamicDescriptions".to_string(), dynamic);
    }
    Ok(Value::Object(out))
}

/// `buildUserAgent(next)` body, on an already-resolved `next`.
fn build_user_agent_value(next: &Value) -> Result<String, String> {
    let tpl = read_prop(next, "userAgentTemplate")?;
    if let Some(tpl) = tpl.as_str() {
        // String.replace with a string needle: first occurrence, and the
        // replacement (ToString of the value) undergoes $-substitution.
        let out = js_replace_first(
            tpl,
            "${app.channel}",
            &js_string(&get_prop(next, "channel")),
        );
        let out = js_replace_first(
            &out,
            "${app.version}",
            &js_string(&get_prop(next, "version")),
        );
        let out = js_replace_first(&out, "${app.name}", &js_string(&get_prop(next, "client")));
        return Ok(out);
    }
    Ok(format!(
        "opencode/{}/{}/{}",
        js_string(&get_prop(next, "channel")),
        js_string(&get_prop(next, "version")),
        js_string(&get_prop(next, "client"))
    ))
}

/// `buildUserAgent(next = recipe)`.
pub fn build_user_agent(next: Value) -> Result<Value, String> {
    let next = if is_undefined(&next) {
        with_state(|s| s.recipe.clone())
    } else {
        next
    };
    Ok(Value::String(build_user_agent_value(&next)?))
}

/// `getUserAgent()`.
pub fn get_user_agent() -> Result<Value, String> {
    let recipe = with_state(|s| s.recipe.clone());
    Ok(Value::String(build_user_agent_value(&recipe)?))
}

// --- applyRecipe ------------------------------------------------------------

pub(crate) fn get_tools_from(s: &State) -> Value {
    if truthy(&s.tool_profile) && keys_of(&s.tool_profile).is_ok_and(|k| !k.is_empty()) {
        s.tool_profile.clone()
    } else {
        default_tools()
    }
}

/// `applyRecipe(update = {}, tag = null, { catalogOnly = false, toolsVersion, toolsRef } = {})`.
pub fn apply_recipe(update: Value, tag: Value, arg2: Value) -> Result<Value, String> {
    // Destructuring arg2 is evaluated before the body reads `update`.
    let arg2 = resolve_arg(arg2, json!({}));
    let catalog_only = read_prop(&arg2, "catalogOnly")?;
    let tools_version = get_prop(&arg2, "toolsVersion");
    let tools_ref = get_prop(&arg2, "toolsRef");
    let mut update = resolve_arg(update, json!({}));
    let tag = resolve_arg(tag, Value::Null);

    if truthy(&catalog_only) {
        const ALLOW: [&str; 10] = [
            "catalogAuthoritative",
            "chatUrl",
            "responsesUrl",
            "modelsUrl",
            "catalogBase",
            "freeModels",
            "catalogVerdicts",
            "modelFacts",
            "modelFamilies",
            "modelEndpoints",
        ];
        let mut filtered = Map::new();
        for (key, val) in entries_of(&update)? {
            if ALLOW.contains(&key.as_str()) {
                filtered.insert(key, val);
            }
        }
        update = Value::Object(filtered);
    }

    with_state(|s| -> Result<Value, String> {
        let mut next = spread_value(&s.recipe);
        let mut changed: Vec<Value> = Vec::new();
        let catalog_authoritative = get_prop(&update, "catalogAuthoritative");

        let version = clamp_string(&read_prop(&update, "version")?, 32);
        if let Some(version) = version
            && re(r"^[0-9]+\.[0-9]+\.[0-9]+$")?.is_match(&version)
            && Value::String(version.clone()) != get_prop(&next, "version")
        {
            set_prop(&mut next, "version", Value::String(version));
            changed.push(json!("version"));
        }

        let charset = clamp_string(&get_prop(&update, "sessionCharset"), 128);
        if let Some(charset) = charset
            && utf16_len(&charset) >= 2
            && Value::String(charset.clone()) != get_prop(&next, "sessionCharset")
        {
            set_prop(&mut next, "sessionCharset", Value::String(charset));
            changed.push(json!("sessionCharset"));
        }

        let session_length = get_prop(&update, "sessionLength");
        if let Some(n) = as_f64(&session_length)
            && n.fract() == 0.0
            && n.is_finite()
            && n == 26.0
            && session_length != get_prop(&next, "sessionLength")
        {
            set_prop(&mut next, "sessionLength", session_length);
            changed.push(json!("sessionLength"));
        }

        let session_multiplier = get_prop(&update, "sessionMultiplier");
        if let Some(n) = as_f64(&session_multiplier)
            && n.fract() == 0.0
            && n.is_finite()
            && n > 0.0
            && session_multiplier != get_prop(&next, "sessionMultiplier")
        {
            set_prop(&mut next, "sessionMultiplier", session_multiplier);
            changed.push(json!("sessionMultiplier"));
        }

        let prefix = clamp_string(&get_prop(&update, "sessionPrefix"), 16);
        if let Some(prefix) = prefix
            && Value::String(prefix.clone()) != get_prop(&next, "sessionPrefix")
        {
            set_prop(&mut next, "sessionPrefix", Value::String(prefix));
            changed.push(json!("sessionPrefix"));
        }

        for key in ["chatUrl", "responsesUrl", "modelsUrl", "catalogBase"] {
            let v = clamp_string(&get_prop(&update, key), 256);
            if let Some(v) = v
                && re(r"(?i)^https?://[a-z0-9.:-]+")?.is_match(&v)
                && Value::String(v.clone()) != get_prop(&next, key)
            {
                set_prop(&mut next, key, Value::String(v));
                changed.push(Value::String(key.to_string()));
            }
        }

        let template = get_prop(&update, "userAgentTemplate");
        if let Some(template) = template.as_str() {
            let mut probe_next = next.clone();
            set_prop(
                &mut probe_next,
                "userAgentTemplate",
                Value::String(template.to_string()),
            );
            let probe = build_user_agent_value(&probe_next)?;
            if re(r"^opencode/[A-Za-z0-9-]+/[0-9]+\.[0-9]+\.[0-9]+/[A-Za-z0-9-]+$")?
                .is_match(&probe)
            {
                // Compared against the *current* recipe, not `next`.
                if probe != build_user_agent_value(&s.recipe)? {
                    changed.push(json!("userAgentTemplate"));
                }
                // Set on `next` even when unchanged — it only takes effect
                // if some other change makes `recipe = next` happen.
                set_prop(
                    &mut next,
                    "userAgentTemplate",
                    Value::String(template.to_string()),
                );
            }
        }

        let headers = get_prop(&update, "headers");
        if let Value::Array(headers) = &headers
            && !headers.is_empty()
        {
            let incoming: Vec<Value> = headers
                .iter()
                .map(|h| Value::String(js_string(h)))
                .collect();
            let current = get_prop(&next, "headers");
            // next.headers.length / next.headers[i].toLowerCase()
            let current_len = read_prop(&current, "length")?;
            let same = as_f64(&current_len) == Some(incoming.len() as f64)
                && incoming.iter().enumerate().all(|(i, h)| {
                    let cur = get_prop(&current, &i.to_string());
                    match cur.as_str() {
                        Some(cur) => js_lower(h.as_str().unwrap_or("")) == js_lower(cur),
                        None => false,
                    }
                });
            if !same {
                set_prop(&mut next, "headers", Value::Array(incoming));
                changed.push(json!("headers"));
            }
        }

        let optional_headers = get_prop(&update, "optionalHeaders");
        if let Value::Array(optional_headers) = &optional_headers {
            // Assigned unconditionally, and never reported in `changed`.
            s.optional_headers = optional_headers
                .iter()
                .map(|h| Value::String(js_string(h)))
                .collect();
        }

        let free_models = get_prop(&update, "freeModels");
        if let Value::Array(free_models) = &free_models
            && (!free_models.is_empty() || truthy(&catalog_authoritative))
        {
            let id_re = re(r"^[A-Za-z0-9._:\-]+$")?;
            let incoming: Vec<Value> = free_models
                .iter()
                .map(js_string)
                .filter(|n| id_re.is_match(n))
                .map(Value::String)
                .collect();
            if (!incoming.is_empty() || truthy(&catalog_authoritative))
                && stable_stringify(&Value::Array(incoming.clone()))
                    != stable_stringify(&Value::Array(s.free_models.clone()))
            {
                s.free_models = incoming;
                changed.push(json!("freeModels"));
            }
        }

        let dynamic = get_prop(&update, "dynamicDescriptions");
        if truthy(&dynamic)
            && type_of(&dynamic) == "object"
            && stable_stringify(&dynamic) != stable_stringify(&s.dynamic_descriptions)
        {
            s.dynamic_descriptions = dynamic;
            changed.push(json!("dynamicDescriptions"));
        }

        let overrides = get_prop(&update, "toolOverrides");
        if truthy(&overrides)
            && type_of(&overrides) == "object"
            && stable_stringify(&overrides) != stable_stringify(&s.tool_overrides)
        {
            s.tool_overrides = overrides;
            changed.push(json!("toolOverrides"));
        }

        // The JS blocks below each declare a shadowed `const next`; the
        // outer recipe `next` is untouched by them (bug-for-bug: the tools
        // block still reads the recipe's version).
        let model_facts = get_prop(&update, "modelFacts");
        if truthy(&model_facts) && type_of(&model_facts) == "object" {
            let mut next_facts = Map::new();
            for (id, f) in entries_of(&model_facts)? {
                // Bridge 2.6.3: facts survive on any known field, not
                // only `reasoning`; `reasoning` defaults to false when
                // another fact (name/context/images/lane) is present.
                if !truthy(&f) || type_of(&f) != "object" {
                    continue;
                }
                let reasoning = get_prop(&f, "reasoning");
                let has_reasoning = type_of(&reasoning) == "boolean";
                let max_output = js_number(&get_prop(&f, "maxOutput"));
                let max_output = if max_output > 0.0 {
                    Some(max_output)
                } else {
                    None
                };
                let context = js_number(&get_prop(&f, "context"));
                let context = if context > 0.0 { Some(context) } else { None };
                let name = match get_prop(&f, "name") {
                    Value::String(text) if !js_trim(&text).is_empty() => {
                        Some(js_trim(&text).to_string())
                    }
                    _ => None,
                };
                let images = get_prop(&f, "images");
                let has_images = type_of(&images) == "boolean";
                let recommended_api = match get_prop(&f, "recommendedApi") {
                    Value::String(text) if text == "responses" || text == "chat-completions" => {
                        Some(text)
                    }
                    _ => None,
                };
                if name.is_none()
                    && !has_reasoning
                    && max_output.is_none()
                    && context.is_none()
                    && !has_images
                    && recommended_api.is_none()
                {
                    continue;
                }
                let mut facts = Map::new();
                if let Some(name) = name {
                    facts.insert("name".to_string(), Value::String(name));
                }
                facts.insert(
                    "reasoning".to_string(),
                    if has_reasoning {
                        reasoning
                    } else {
                        Value::Bool(false)
                    },
                );
                facts.insert(
                    "maxOutput".to_string(),
                    max_output.map_or(Value::Null, num_value),
                );
                if let Some(context) = context {
                    facts.insert("context".to_string(), num_value(context));
                }
                if has_images {
                    facts.insert("images".to_string(), images);
                }
                if let Some(recommended_api) = recommended_api {
                    facts.insert("recommendedApi".to_string(), Value::String(recommended_api));
                }
                assign_prop(&mut next_facts, js_lower(&id), Value::Object(facts));
            }
            if (!next_facts.is_empty() || truthy(&catalog_authoritative))
                && stable_stringify(&Value::Object(next_facts.clone()))
                    != stable_stringify(&Value::Object(s.model_facts.clone()))
            {
                s.model_facts = next_facts;
                changed.push(json!("modelFacts"));
            }
        }

        let model_families = get_prop(&update, "modelFamilies");
        if truthy(&model_families) && type_of(&model_families) == "object" {
            let id_re = re(r"^[A-Za-z0-9._:\-]+$")?;
            let mut next_families = Map::new();
            for (family, id) in entries_of(&model_families)? {
                if let Some(id) = id.as_str()
                    && id_re.is_match(id)
                {
                    assign_prop(
                        &mut next_families,
                        js_lower(&family),
                        Value::String(id.to_string()),
                    );
                }
            }
            if (!next_families.is_empty() || truthy(&catalog_authoritative))
                && stable_stringify(&Value::Object(next_families.clone()))
                    != stable_stringify(&Value::Object(s.model_families.clone()))
            {
                s.model_families = next_families;
                changed.push(json!("modelFamilies"));
            }
        }

        let verdicts = get_prop(&update, "catalogVerdicts");
        if truthy(&verdicts) && type_of(&verdicts) == "object" {
            let mut next_verdicts = Map::new();
            for (id, v) in entries_of(&verdicts)? {
                if matches!(v.as_str(), Some("free" | "paid" | "deprecated")) {
                    assign_prop(&mut next_verdicts, js_lower(&id), v);
                }
            }
            if (!next_verdicts.is_empty() || truthy(&catalog_authoritative))
                && stable_stringify(&Value::Object(next_verdicts.clone()))
                    != stable_stringify(&Value::Object(s.catalog_verdicts.clone()))
            {
                s.catalog_verdicts = next_verdicts;
                changed.push(json!("catalogVerdicts"));
            }
        }

        let endpoints = get_prop(&update, "modelEndpoints");
        if truthy(&endpoints) && type_of(&endpoints) == "object" {
            let base_re = re(r"(?i)^https://[a-z0-9.-]+")?;
            let mut next_map = Map::new();
            for (id, base) in entries_of(&endpoints)? {
                if let Some(base) = base.as_str()
                    && base_re.is_match(base)
                {
                    assign_prop(
                        &mut next_map,
                        js_lower(&id),
                        Value::String(base.to_string()),
                    );
                }
            }
            if (!next_map.is_empty() || truthy(&catalog_authoritative))
                && stable_stringify(&Value::Object(next_map.clone()))
                    != stable_stringify(&Value::Object(s.model_endpoints.clone()))
            {
                s.model_endpoints = next_map;
                changed.push(json!("modelEndpoints"));
            }
        }

        let tool_names = get_prop(&update, "toolNames");
        if let Value::Array(tool_names) = &tool_names
            && !tool_names.is_empty()
        {
            let name_re = re(r"(?i)^[a-z][a-z0-9_-]*$")?;
            let incoming: Vec<Value> = tool_names
                .iter()
                .map(js_string)
                .filter(|n| name_re.is_match(n))
                .map(Value::String)
                .collect();
            if !incoming.is_empty() {
                let same = incoming.len() == s.tool_names.len()
                    && incoming
                        .iter()
                        .zip(s.tool_names.iter())
                        .all(|(a, b)| a == b);
                if !same {
                    s.tool_names = incoming;
                    changed.push(json!("toolNames"));
                }
            }
        }

        let tools = get_prop(&update, "tools");
        if truthy(&tools) && type_of(&tools) == "object" {
            let next_tools = spread_value(&tools);
            if keys_of(&next_tools).is_ok_and(|k| !k.is_empty()) {
                if stable_stringify(&next_tools) != stable_stringify(&get_tools_from(s)) {
                    changed.push(json!("tools"));
                }
                // Assigned even when `changed` ends up empty.
                s.tool_profile = next_tools;
                s.tool_profile_source = "source".to_string();
                s.tool_profile_version = if is_undefined(&tools_version) {
                    get_prop(&next, "version")
                } else {
                    tools_version.clone()
                };
                s.tool_profile_ref = if is_undefined(&tools_ref) {
                    if truthy(&tag) {
                        tag.clone()
                    } else {
                        s.tool_profile_ref.clone()
                    }
                } else {
                    tools_ref.clone()
                };
            }
        }

        if !changed.is_empty() {
            s.recipe = next;
            if !truthy(&catalog_only) {
                s.state_epoch += 1;
                s.last_forced_refresh_time = Value::from(0);
            }
        }
        if truthy(&tag) {
            s.last_source_tag = tag;
        }
        Ok(Value::Array(changed))
    })
}

// --- Accessors (2302-2616) --------------------------------------------------

pub(crate) fn get_tool_names_from(s: &State) -> Value {
    if !s.tool_names.is_empty() {
        Value::Array(s.tool_names.clone())
    } else {
        let keys = keys_of(&get_tools_from(s)).unwrap_or_default();
        Value::Array(keys.into_iter().map(Value::String).collect())
    }
}

/// `getToolNames()`.
pub fn get_tool_names() -> Result<Value, String> {
    Ok(with_state(|s| get_tool_names_from(s)))
}

/// `getFreeModels()`.
pub fn get_free_models() -> Result<Value, String> {
    Ok(with_state(|s| Value::Array(s.free_models.clone())))
}

/// `resolveModelAlias(name)`. The final tie-break is Rust `cmp` standing in
/// for ICU `localeCompare` (only ties in length are affected).
pub fn resolve_model_alias(name: Value) -> Result<Value, String> {
    let key = js_trim(&js_lower(&string_or_empty(&name))).to_string();
    if key.is_empty() {
        return Ok(undefined());
    }
    with_state(|s| -> Result<Value, String> {
        if let Some(id) = s.model_families.get(&key)
            && truthy(id)
        {
            return Ok(id.clone());
        }
        let mut best: Option<(String, Value)> = None;
        for (family, id) in js_entries(&s.model_families) {
            // Short-circuit order matters: id.toLowerCase() is only
            // evaluated when the family checks fail.
            let family_matches = key == family
                || key == family.strip_suffix("-free").unwrap_or(&family)
                || family.starts_with(&format!("{key}-"));
            let matches = if family_matches {
                true
            } else {
                let Some(id_str) = id.as_str() else {
                    return Err("TypeError: id.toLowerCase is not a function".to_string());
                };
                let lower = js_lower(id_str);
                lower.starts_with(&format!("{key}-")) || lower.starts_with(&key)
            };
            if !matches {
                continue;
            }
            let better = match &best {
                None => true,
                Some((best_family, _)) => utf16_len(&family) > utf16_len(best_family),
            };
            if better {
                best = Some((family, id));
            }
        }
        if let Some((_, id)) = best {
            return Ok(id);
        }
        let mut candidates: Vec<String> = s
            .free_models
            .iter()
            .filter_map(|id| id.as_str().map(str::to_string))
            .filter(|id| {
                let lower = js_lower(id);
                lower.starts_with(&format!("{key}-")) || lower.starts_with(&key)
            })
            .collect();
        candidates.sort_by(|a, b| utf16_len(a).cmp(&utf16_len(b)).then_with(|| a.cmp(b)));
        Ok(candidates
            .into_iter()
            .next()
            .map_or_else(undefined, Value::String))
    })
}

/// `applyToolOverrides(names, modelId)`. `names.slice()` throws for
/// non-arrays even when no rule is installed (strings slice to themselves).
pub fn apply_tool_overrides(names: Value, model_id: Value) -> Result<Value, String> {
    let rule = with_state(|s| s.tool_overrides.clone());
    if !truthy(&rule) || !matches!(names, Value::Array(_)) {
        return match &names {
            Value::Array(_) => Ok(names),
            _ => slice_non_array(&names),
        };
    }
    let Value::Array(names) = names else {
        return slice_non_array(&names);
    };
    let id = string_or_empty(&model_id);
    let cond = string_or_empty(&get_prop(&rule, "condition"));
    let tests_re = re(r#"(!?)\s*event\.model\.id\.includes\(\s*"([^"]+)"\s*\)"#)?;
    let tests: Vec<(bool, String)> = tests_re
        .captures_iter(&cond)
        .map(|c| {
            (
                c.get(1).is_some_and(|m| m.as_str() == "!"),
                c.get(2).map_or("", |m| m.as_str()).to_string(),
            )
        })
        .collect();
    if tests.is_empty() {
        return Ok(Value::Array(names));
    }
    let mut matches = true;
    for (negated, needle) in &tests {
        let hit = id.contains(needle.as_str());
        if (*negated && hit) || (!*negated && !hit) {
            matches = false;
        }
    }
    let pick = |key: &str| -> Value {
        let v = get_prop(&rule, key);
        if truthy(&v) { v } else { json!([]) }
    };
    let remove = pick(if matches {
        "whenTrueRemove"
    } else {
        "whenFalseRemove"
    });
    let add = pick(if matches {
        "whenTrueAdd"
    } else {
        "whenFalseAdd"
    });
    let mut out: Vec<Value> = Vec::new();
    for n in &names {
        if !includes_js(&remove, n, "remove")? {
            out.push(n.clone());
        }
    }
    // for (const n of add)
    let add_items: Vec<Value> = match &add {
        Value::Array(a) => a.clone(),
        Value::String(text) => text.chars().map(|c| Value::String(c.to_string())).collect(),
        _ => return Err("TypeError: add is not iterable".to_string()),
    };
    for n in add_items {
        if !out.iter().any(|e| same_value_zero(e, &n)) {
            out.push(n);
        }
    }
    Ok(Value::Array(out))
}

/// `getModelFacts(modelId)`.
pub fn get_model_facts(model_id: Value) -> Result<Value, String> {
    let key = js_lower(&string_or_empty(&model_id));
    Ok(with_state(|s| {
        s.model_facts.get(&key).cloned().unwrap_or_else(undefined)
    }))
}

/// `getCatalogVerdict(modelId)`.
pub fn get_catalog_verdict(model_id: Value) -> Result<Value, String> {
    let key = js_lower(&string_or_empty(&model_id));
    Ok(with_state(|s| {
        s.catalog_verdicts
            .get(&key)
            .cloned()
            .unwrap_or_else(undefined)
    }))
}

fn get_endpoints_from(s: &State, model_id: &Value) -> Value {
    let mut base = Map::new();
    for key in ["chatUrl", "responsesUrl", "modelsUrl", "catalogBase"] {
        base.insert(key.to_string(), get_prop(&s.recipe, key));
    }
    if truthy(model_id) {
        let key = js_lower(&js_string(model_id));
        if let Some(override_base) = s.model_endpoints.get(&key)
            && truthy(override_base)
        {
            let text = js_string(override_base);
            base.insert("catalogBase".to_string(), override_base.clone());
            base.insert(
                "chatUrl".to_string(),
                Value::String(format!("{text}/chat/completions")),
            );
            base.insert(
                "responsesUrl".to_string(),
                Value::String(format!("{text}/responses")),
            );
            if text.ends_with("/v1") {
                base.insert(
                    "modelsUrl".to_string(),
                    Value::String(format!("{text}/models")),
                );
            }
        }
    }
    Value::Object(base)
}

/// `getEndpoints(modelId = null)` — null and undefined both mean no model.
pub fn get_endpoints(model_id: Value) -> Result<Value, String> {
    let model_id = resolve_arg(model_id, Value::Null);
    Ok(with_state(|s| get_endpoints_from(s, &model_id)))
}

/// `getRecipe()`.
pub fn get_recipe() -> Result<Value, String> {
    Ok(with_state(|s| spread_value(&s.recipe)))
}

/// `getTools()`.
pub fn get_tools() -> Result<Value, String> {
    Ok(with_state(|s| get_tools_from(s)))
}

fn get_header_names_from(s: &State) -> Vec<Value> {
    match get_prop(&s.recipe, "headers") {
        Value::Array(headers) => headers,
        _ => match get_prop(&default_recipe(), "headers") {
            Value::Array(headers) => headers,
            _ => Vec::new(),
        },
    }
}

/// `getHeaderNames()`.
pub fn get_header_names() -> Result<Value, String> {
    Ok(with_state(|s| Value::Array(get_header_names_from(s))))
}

/// `withDynamicDescription(name, description)` (2434-2446), internal;
/// its only JS caller is `getToolList` (port::cutover).
pub(crate) fn with_dynamic_description(
    dynamic_descriptions: &Value,
    name: &str,
    description: Value,
) -> Value {
    let spec = if truthy(dynamic_descriptions) {
        get_prop(dynamic_descriptions, name)
    } else {
        dynamic_descriptions.clone()
    };
    if !truthy(&spec) {
        return description;
    }
    let append_prefix = get_prop(&spec, "appendPrefix");
    let Value::Array(append_prefix) = append_prefix else {
        return description;
    };
    if append_prefix.is_empty() {
        return description;
    }
    let joiner_value = get_prop(&spec, "joiner");
    let joiner = if truthy(&joiner_value) {
        js_string(&joiner_value)
    } else {
        "\n".to_string()
    };
    let heading: Vec<Value> = append_prefix
        .into_iter()
        .filter(|p| p.as_str() != Some(""))
        .take(1)
        .collect();
    if heading.is_empty() {
        return description;
    }
    let mut parts = vec![description, Value::String(String::new())];
    parts.extend(heading);
    // Array.prototype.join: null/undefined become "".
    let text = parts
        .iter()
        .map(|p| {
            if p.is_null() || is_undefined(p) {
                String::new()
            } else {
                js_string(p)
            }
        })
        .collect::<Vec<_>>()
        .join(&joiner);
    Value::String(text)
}

/// `buildGateHeaders(ctx = {})`.
pub fn build_gate_headers(ctx: Value) -> Result<Value, String> {
    let ctx = resolve_arg(ctx, json!({}));
    // values = { "user-agent": ctx.userAgent, ... } — read in this order,
    // so null ctx throws reading 'userAgent'.
    let user_agent = read_prop(&ctx, "userAgent")?;
    let client = get_prop(&ctx, "client");
    let project = get_prop(&ctx, "project");
    let session_id = get_prop(&ctx, "sessionId");
    let value_for = |lower: &str| -> Value {
        match lower {
            "user-agent" => user_agent.clone(),
            "x-opencode-client" => client.clone(),
            "x-opencode-project" => project.clone(),
            "x-opencode-session"
            | "x-opencode-session-id"
            | "x-session-affinity"
            | "x-session-id" => session_id.clone(),
            _ => undefined(),
        }
    };
    with_state(|s| {
        let mut names = get_header_names_from(s);
        for anchor in GATE_ANCHOR_HEADER_NAMES {
            if !names.iter().any(|n| js_lower(&js_string(n)) == anchor) {
                names.push(Value::String(anchor.to_string()));
            }
        }
        let mut headers = Map::new();
        let mut unsent: Vec<Value> = Vec::new();
        for name in names {
            let lower = js_lower(&js_string(&name));
            let value = value_for(&lower);
            if is_undefined(&value) {
                unsent.push(name);
            } else {
                let canonical = if lower == "user-agent" {
                    "User-Agent".to_string()
                } else {
                    lower
                };
                assign_prop(&mut headers, canonical, value);
            }
        }
        Ok(json!({ "headers": headers, "unsent": unsent }))
    })
}

fn get_unsent_headers_from(s: &State) -> Vec<Value> {
    let conditional: Vec<String> = s
        .optional_headers
        .iter()
        .map(|n| js_lower(&js_string(n)))
        .collect();
    get_header_names_from(s)
        .into_iter()
        .filter(|n| {
            let key = js_lower(&js_string(n));
            !GATE_HEADER_VALUES.contains(&key.as_str()) && !conditional.contains(&key)
        })
        .collect()
}

/// `getUnsentHeaders()`.
pub fn get_unsent_headers() -> Result<Value, String> {
    Ok(with_state(|s| Value::Array(get_unsent_headers_from(s))))
}

/// `getSessionPrefix()`.
pub fn get_session_prefix() -> Result<Value, String> {
    Ok(with_state(|s| {
        let prefix = get_prop(&s.recipe, "sessionPrefix");
        if truthy(&prefix) {
            prefix
        } else {
            Value::String(DEFAULT_SESSION_PREFIX.to_string())
        }
    }))
}

/// `getUpdateMode()` (76-82): env read per call, as in JS.
pub(crate) fn update_mode() -> String {
    let mode = std::env::var("UPDATE_MODE").unwrap_or_default();
    let mode = if mode.is_empty() {
        "reactive".to_string()
    } else {
        mode
    };
    if js_trim(&js_lower(&mode)) == "always" {
        "always".to_string()
    } else {
        "reactive".to_string()
    }
}

/// `IDENTITY_TTL_MS` (59-62): `parseInt(env || "900000", 10)`. JS evaluates
/// it once at module load; here it is read per `getState` call.
pub(crate) fn ttl_ms() -> Value {
    let raw = std::env::var("IDENTITY_TTL_MS").unwrap_or_default();
    let raw = if raw.is_empty() {
        "900000".to_string()
    } else {
        raw
    };
    num_value(parse_int_js(&raw, 10))
}

/// `getState()`. `inFlight` is `Boolean(refreshInFlight)` in JS; the
/// native refresh (port::cutover) drives the same flag.
pub fn get_state() -> Result<Value, String> {
    with_state(|s| -> Result<Value, String> {
        let recipe = spread_value(&s.recipe);
        let user_agent = build_user_agent_value(&s.recipe)?;
        let tools = get_tools_from(s);
        let spread_or_null = |v: &Value| -> Value {
            if truthy(v) {
                spread_value(v)
            } else {
                Value::Null
            }
        };
        let mut state = Map::new();
        state.insert("recipe".to_string(), recipe);
        state.insert("userAgent".to_string(), Value::String(user_agent));
        state.insert("updateMode".to_string(), Value::String(update_mode()));
        state.insert("lastCheckTime".to_string(), s.last_check_time.clone());
        state.insert(
            "lastForcedRefreshTime".to_string(),
            s.last_forced_refresh_time.clone(),
        );
        state.insert("epoch".to_string(), Value::from(s.state_epoch));
        state.insert("ttlMs".to_string(), ttl_ms());
        state.insert("versionFloor".to_string(), s.version_floor.clone());
        state.insert("lastRefreshError".to_string(), s.last_refresh_error.clone());
        state.insert("lastSourceTag".to_string(), s.last_source_tag.clone());
        state.insert("release".to_string(), s.last_release.clone());
        state.insert("available".to_string(), s.last_available.clone());
        state.insert(
            "headers".to_string(),
            Value::Array(get_header_names_from(s)),
        );
        state.insert(
            "optionalHeaders".to_string(),
            Value::Array(s.optional_headers.clone()),
        );
        state.insert(
            "unsentHeaders".to_string(),
            Value::Array(get_unsent_headers_from(s)),
        );
        state.insert("toolNames".to_string(), get_tool_names_from(s));
        state.insert(
            "freeModels".to_string(),
            Value::Array(s.free_models.clone()),
        );
        state.insert(
            "catalogVerdicts".to_string(),
            spread_value(&Value::Object(s.catalog_verdicts.clone())),
        );
        state.insert(
            "modelFamilies".to_string(),
            spread_value(&Value::Object(s.model_families.clone())),
        );
        state.insert(
            "modelFacts".to_string(),
            spread_value(&Value::Object(s.model_facts.clone())),
        );
        state.insert(
            "toolOverrides".to_string(),
            spread_or_null(&s.tool_overrides),
        );
        state.insert(
            "dynamicDescriptions".to_string(),
            spread_or_null(&s.dynamic_descriptions),
        );
        state.insert("endpoints".to_string(), get_endpoints_from(s, &Value::Null));
        state.insert("inFlight".to_string(), Value::Bool(s.refresh_in_flight));
        state.insert(
            "tools".to_string(),
            json!({
                "source": s.tool_profile_source,
                "version": s.tool_profile_version,
                "ref": s.tool_profile_ref,
                "toolNames": keys_of(&tools).unwrap_or_default(),
            }),
        );
        Ok(Value::Object(state))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Global module state (schema corpus/vars) is shared with the
    // schema/cutover slice tests; serialize to avoid cross-test races.
    fn lock() -> std::sync::MutexGuard<'static, ()> {
        super::STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn strings(v: &Value) -> Vec<String> {
        match v {
            Value::Array(a) => a
                .iter()
                .filter_map(|e| e.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn extract_tool_names_defaults_and_null() {
        let _g = lock();
        assert_eq!(extract_tool_names(undefined()), Ok(json!([])));
        assert_eq!(
            extract_tool_names(Value::Null),
            Err("TypeError: Cannot convert undefined or null to object".to_string())
        );
        assert_eq!(
            extract_tool_names(Value::Null),
            Err("TypeError: Cannot convert undefined or null to object".to_string())
        );
        assert_eq!(extract_tool_names(json!(0)), Ok(json!([])));
        assert_eq!(extract_tool_names(json!("x")), Ok(json!([])));
    }

    #[test]
    fn extract_tool_names_registration_blocks() {
        let _g = lock();
        // Depth starts at 1: the block only closes at the function's `}`.
        let files = json!({
            "tool:read": "export const name = \"read\";\nfunction f(editor) {\n  editor.add({\n    name,\n    codemode: false,\n  });\n}\n",
            "tool:patch": "function g(draft) { draft.add({ name: \"patch\", codemode: true }); }",
            "tool:edit": "function h(editor) { editor.add({ name: \"edit\", codemode: false }); }",
            "other": "editor.add({ name: \"nope\", codemode: false })",
        });
        assert_eq!(
            extract_tool_names(files).map(|v| strings(&v)),
            Ok(vec!["read".to_string(), "edit".to_string()])
        );
        // No enclosing brace: depth never reaches 0, no block at all.
        let bare = json!({ "tool:read": "editor.add({ name: \"read\", codemode: false });" });
        assert_eq!(extract_tool_names(bare), Ok(json!([])));
    }

    #[test]
    fn extract_tool_overrides_rule_and_null() {
        let _g = lock();
        assert_eq!(
            extract_tool_overrides(Value::Null),
            Err("TypeError: Cannot convert undefined or null to object".to_string())
        );
        let files = json!({
            "tool:patch": "const usePatch = event.model.id.includes(\"gpt\") && !event.model.id.includes(\"oss\")\n  if (usePatch) {\n    delete event.tools.edit;\n    delete event.tools.write;\n  } else {\n    delete event.tools.patch;\n  }\n}\n",
        });
        let out = extract_tool_overrides(files);
        assert_eq!(
            out,
            Ok(json!({
                "condition": "event.model.id.includes(\"gpt\") && !event.model.id.includes(\"oss\")",
                // Body capture runs to the final closing brace, so all
                // three deletes land in whenTrueRemove (verified vs JS).
                "whenTrueRemove": ["edit", "write", "patch"],
                "whenTrueAdd": [],
                "whenFalseRemove": [],
                "whenFalseAdd": ["edit", "write", "patch"],
            }))
        );
    }

    #[test]
    fn extract_recipe_null_and_scalars() {
        let _g = lock();
        assert_eq!(
            extract_recipe(Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'identifier')".to_string())
        );
        assert_eq!(extract_recipe(undefined()), Ok(json!({})));
        let files = json!({
            "identifier": "const chars = \"abcXYZ\";\nconst length = 26;\nconst x = BigInt(timestamp) * 0x1000n;",
            "sessionId": "return make(\"ses_\" + descending())",
            "app": "return `opencode/${app.channel}/${app.version}/${app.name}`;",
        });
        assert_eq!(
            extract_recipe(files),
            Ok(json!({
                "sessionCharset": "abcXYZ",
                "sessionLength": 26,
                "sessionMultiplier": 4096,
                "sessionPrefix": "ses_",
                "userAgentTemplate": "opencode/${app.channel}/${app.version}/${app.name}",
            }))
        );
    }

    #[test]
    fn unescape_literal_bug_for_bug() {
        let _g = lock();
        assert_eq!(unescape_literal(r"\r\n"), r"r\n");
        assert_eq!(unescape_literal(r"\n"), "\n");
        assert_eq!(unescape_literal(r"\r"), r"\r");
        assert_eq!(unescape_literal(r"a\tb"), "a\tb");
        assert_eq!(unescape_literal(r"\\n"), r"\n");
        assert_eq!(unescape_literal(r#"\""#), "\"");
    }

    #[test]
    fn build_user_agent_null_default_and_dollar_substitution() {
        let _g = lock();
        assert_eq!(
            build_user_agent(Value::Null),
            Err(
                "TypeError: Cannot read properties of null (reading 'userAgentTemplate')"
                    .to_string()
            )
        );
        let default_ua = build_user_agent(undefined());
        assert!(
            matches!(&default_ua, Ok(Value::String(s)) if s.starts_with("opencode/")),
            "{default_ua:?}"
        );
        // $& in the replacement expands to the matched needle; $$ to $.
        let next = json!({
            "userAgentTemplate": "opencode/${app.channel}/${app.version}/${app.name}",
            "channel": "a$&b$$",
            "version": "1.2.3",
            "client": "cli$'",
        });
        assert_eq!(
            build_user_agent(next),
            Ok(json!("opencode/a${app.channel}b$/1.2.3/cli"))
        );
        // No template: template-literal ToString of each field.
        assert_eq!(
            build_user_agent(json!({})),
            Ok(json!("opencode/undefined/undefined/undefined"))
        );
    }

    #[test]
    fn apply_recipe_null_reads() {
        let _g = lock();
        // arg2 destructuring throws before update is read.
        assert_eq!(
            apply_recipe(Value::Null, Value::Null, Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'catalogOnly')".to_string())
        );
        assert_eq!(
            apply_recipe(Value::Null, undefined(), undefined()),
            Err("TypeError: Cannot read properties of null (reading 'version')".to_string())
        );
        assert_eq!(
            apply_recipe(Value::Null, undefined(), json!({ "catalogOnly": true })),
            Err("TypeError: Cannot convert undefined or null to object".to_string())
        );
    }

    #[test]
    fn apply_tool_overrides_slice_throw() {
        let _g = lock();
        assert_eq!(
            apply_tool_overrides(json!(0), json!("m")),
            Err("TypeError: names.slice is not a function".to_string())
        );
        assert_eq!(
            apply_tool_overrides(Value::Null, json!("m")),
            Err("TypeError: Cannot read properties of null (reading 'slice')".to_string())
        );
        // Strings slice to themselves.
        assert_eq!(
            apply_tool_overrides(json!("read"), json!("m")),
            Ok(json!("read"))
        );
    }

    #[test]
    fn build_gate_headers_null_and_anchors() {
        let _g = lock();
        assert_eq!(
            build_gate_headers(Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'userAgent')".to_string())
        );
        let out = build_gate_headers(json!({
            "userAgent": "opencode/latest/2.3.0/cli",
            "client": "cli",
            "project": "p",
            "sessionId": "ses_x",
        }));
        let headers = out
            .as_ref()
            .ok()
            .and_then(|v| v.get("headers"))
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(
            headers.get("User-Agent"),
            Some(&json!("opencode/latest/2.3.0/cli"))
        );
        assert_eq!(headers.get("x-opencode-session"), Some(&json!("ses_x")));
        assert_eq!(headers.get("x-session-affinity"), Some(&json!("ses_x")));
    }

    #[test]
    fn accessors_tolerate_state() {
        let _g = lock();
        assert_eq!(resolve_model_alias(json!("")), Ok(undefined()));
        assert_eq!(resolve_model_alias(Value::Null), Ok(undefined()));
        let endpoints = get_endpoints(Value::Null);
        assert!(
            matches!(&endpoints, Ok(Value::Object(o)) if o.contains_key("chatUrl")),
            "{endpoints:?}"
        );
        // getEndpoints(undefined) === getEndpoints(null).
        assert_eq!(get_endpoints(undefined()), endpoints);
        let state = get_state();
        assert!(
            matches!(&state, Ok(Value::Object(o))
                if o.contains_key("recipe") && o.contains_key("ttlMs")
                    && o.contains_key("updateMode") && o.get("inFlight").is_some_and(Value::is_boolean)),
            "{state:?}"
        );
    }

    #[test]
    fn defaults_are_bridge_2_6_3_and_model_facts_round_trip() {
        let _guard = super::STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _ = super::cutover::__reset();
        // Default recipe: 2.6.3 + /inference/openai/v1 endpoints.
        let recipe = get_recipe().expect("recipe");
        assert_eq!(recipe["version"], json!("2.6.3"));
        assert_eq!(
            recipe["chatUrl"],
            json!("https://opencode.ai/inference/openai/v1/chat/completions")
        );
        assert_eq!(
            recipe["responsesUrl"],
            json!("https://opencode.ai/inference/openai/v1/responses")
        );
        assert_eq!(
            recipe["modelsUrl"],
            json!("https://opencode.ai/inference/openai/v1/models")
        );
        assert_eq!(get_user_agent(), Ok(json!("opencode/latest/2.6.3/cli")));
        // Default tools: 2.6.3 read/shell wording.
        let tools = get_tools().expect("tools");
        let read_desc = tools["read"]["description"].as_str().unwrap_or_default();
        assert!(read_desc.contains("Supports text files, images, and PDFs. Each text line"));
        assert!(!read_desc.contains("presented directly"));
        assert_eq!(
            tools["read"]["parameters"]["properties"]["offset"].get("minimum"),
            None
        );
        let shell_desc = tools["shell"]["description"].as_str().unwrap_or_default();
        assert!(shell_desc.contains("OPENCODE_SESSION_ID"));
        assert!(shell_desc.contains("move to the background"));
        let timeout_desc = tools["shell"]["parameters"]["properties"]["timeout"]["description"]
            .as_str()
            .unwrap_or_default();
        assert!(timeout_desc.contains("capped at 600000"));

        // applyRecipe catalogOnly: v2 facts (name/context/images/lane)
        // survive, reasoning defaults false, empty facts drop, and a
        // per-model endpoint override also moves modelsUrl.
        apply_recipe(
            json!({
                "catalogAuthoritative": true,
                "chatUrl": "https://opencode.ai/inference/openai/v1/chat/completions",
                "responsesUrl": "https://opencode.ai/inference/openai/v1/responses",
                "modelsUrl": "https://opencode.ai/inference/openai/v1/models",
                "catalogBase": "https://opencode.ai/inference/openai/v1",
                "modelFacts": {
                    "Named-Free": {
                        "name": " Named Free ", "maxOutput": 32000,
                        "context": 200000, "images": true,
                        "recommendedApi": "responses"
                    },
                    "empty-free": {},
                    "bad-lane": {"reasoning": true, "recommendedApi": "grpc"}
                },
                "modelEndpoints": {"named-free": "https://opencode.ai/inference/openai/v2/v1"}
            }),
            Value::Null,
            json!({"catalogOnly": true}),
        )
        .expect("apply catalog");
        assert_eq!(
            get_model_facts(json!("named-free")),
            Ok(json!({
                "name": "Named Free", "reasoning": false, "maxOutput": 32000,
                "context": 200000, "images": true, "recommendedApi": "responses"
            }))
        );
        assert_eq!(get_model_facts(json!("empty-free")), Ok(undefined()));
        assert_eq!(
            get_model_facts(json!("bad-lane")),
            Ok(json!({"reasoning": true, "maxOutput": null}))
        );
        let endpoints = get_endpoints(json!("named-free")).expect("endpoints");
        assert_eq!(
            endpoints["modelsUrl"],
            json!("https://opencode.ai/inference/openai/v2/v1/models")
        );
        assert_eq!(
            endpoints["chatUrl"],
            json!("https://opencode.ai/inference/openai/v2/v1/chat/completions")
        );
        let _ = super::cutover::__reset();
    }

    #[test]
    fn with_dynamic_description_shape() {
        let _g = lock();
        let dd = json!({
            "subagent": {
                "appendPrefix": ["", "Available agents:", "fallback"],
                "joiner": "\n",
                "itemTemplate": null,
            }
        });
        assert_eq!(
            with_dynamic_description(&dd, "subagent", json!("Base.")),
            json!("Base.\n\nAvailable agents:")
        );
        assert_eq!(
            with_dynamic_description(&Value::Null, "subagent", json!("Base.")),
            json!("Base.")
        );
    }
}
