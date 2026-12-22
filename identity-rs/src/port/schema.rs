//! Port of `identity.js` lines 498-1158: schema-expression parsing and tool
//! extraction from plugin source (`interpolateTemplate` .. `extractToolFromSource`).
//!
//! JS strings are handled as UTF-16 code units (`Vec<u16>`) throughout, so
//! indexing/slicing/length match JS exactly, including slices that cut a
//! surrogate pair (those leave through `crate::js::utf16_string` markers).
//! Regexes run on a lossy-decoded copy (lone surrogates become U+FFFD, which
//! matches the same JS pattern classes as a lone surrogate for every pattern
//! used here) with byte<->unit index maps, so match ranges map back to exact
//! unit ranges. Known approximations: a regex `.`/`[\s\S]` matches one Rust
//! `char`, so a surrogate pair counts once where JS counts two units (this
//! can only matter for `{n,}` counts over astral text, e.g. the `{20,}` in
//! the `fromAdd` description pattern); `new Date().getFullYear()` uses the
//! UTC year, not the local one; `String(Date)` is rendered in UTC.

use super::*;
use serde_json::{Map, Value};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

type JStr = Vec<u16>;
type Caps = Vec<Option<(usize, usize)>>;

/// JS `\s` (no `u` flag): WhiteSpace + LineTerminator, incl. U+FEFF, excl. U+0085.
const S_CHARS: &str = "\\t\\n\\x0B\\x0C\\r \\u{a0}\\u{1680}\\u{2000}-\\u{200a}\\u{2028}\\u{2029}\\u{202f}\\u{205f}\\u{3000}\\u{feff}";
const S: &str = "[\\t\\n\\x0B\\x0C\\r \\u{a0}\\u{1680}\\u{2000}-\\u{200a}\\u{2028}\\u{2029}\\u{202f}\\u{205f}\\u{3000}\\u{feff}]";
/// JS `.` without the `s` flag.
const DOT: &str = "[^\\n\\r\\u{2028}\\u{2029}]";
/// JS `\b` is an ASCII word boundary without the `u` flag.
const B: &str = r"(?-u:\b)";

// --- module state snapshot ---------------------------------------------------

struct Ctx {
    corpus: Option<JStr>,                   // schemaCorpus (None = JS null)
    state_vars: Option<Value>,              // schemaVars (None = JS null)
    modules: Option<Vec<(String, String)>>, // schemaModules (None = JS null)
    depth: Cell<usize>,
}

impl Ctx {
    fn snapshot() -> Self {
        let (corpus, state_vars, modules) = with_state(|s| {
            (
                s.schema_corpus.clone(),
                s.schema_vars.clone(),
                s.schema_modules.clone(),
            )
        });
        Ctx {
            corpus: corpus.map(|c| units(&c)),
            state_vars,
            modules,
            depth: Cell::new(0),
        }
    }
    /// JS would throw RangeError on cyclic struct references; approximate the
    /// stack limit rather than overflowing the Rust stack.
    fn enter(&self) -> Result<DepthGuard<'_>, String> {
        let d = self.depth.get() + 1;
        if d > 1000 {
            return Err("RangeError: Maximum call stack size exceeded".to_string());
        }
        self.depth.set(d);
        Ok(DepthGuard(&self.depth))
    }
}

struct DepthGuard<'a>(&'a Cell<usize>);
impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

// --- JS string helpers (UTF-16 units) ----------------------------------------

fn units(s: &str) -> JStr {
    s.encode_utf16().collect()
}

fn lossy(u: &[u16]) -> String {
    String::from_utf16_lossy(u)
}

fn str_value(u: &[u16]) -> Value {
    crate::js::utf16_string(u)
}

fn is_js_ws(u: u16) -> bool {
    matches!(
        u,
        0x0009 | 0x000A | 0x000B | 0x000C | 0x000D | 0x0020 | 0x00A0 | 0x1680 | 0x2000
            ..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000 | 0xFEFF
    )
}

fn trim_units(u: &[u16]) -> JStr {
    let start = u.iter().position(|&c| !is_js_ws(c)).unwrap_or(u.len());
    let end = u
        .iter()
        .rposition(|&c| !is_js_ws(c))
        .map(|i| i + 1)
        .unwrap_or(start);
    u[start..end].to_vec()
}

/// JS `String.prototype.slice` with possibly-negative indices.
fn js_slice(u: &[u16], start: i64, end: Option<i64>) -> JStr {
    let len = u.len() as i64;
    let from = if start < 0 {
        (len + start).max(0)
    } else {
        start.min(len)
    };
    let to = match end {
        None => len,
        Some(e) if e < 0 => (len + e).max(0),
        Some(e) => e.min(len),
    };
    if from >= to {
        Vec::new()
    } else {
        u[from as usize..to as usize].to_vec()
    }
}

/// JS `String.prototype.indexOf`.
fn index_of(hay: &[u16], needle: &[u16], from: i64) -> i64 {
    let len = hay.len() as i64;
    let from = from.clamp(0, len) as usize;
    if needle.is_empty() {
        return from as i64;
    }
    if needle.len() > hay.len() - from {
        return -1;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| (i + from) as i64)
        .unwrap_or(-1)
}

fn split_units(u: &[u16], sep: &[u16]) -> Vec<JStr> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    loop {
        let at = index_of(u, sep, start as i64);
        if at < 0 {
            parts.push(u[start..].to_vec());
            return parts;
        }
        let at = at as usize;
        parts.push(u[start..at].to_vec());
        start = at + sep.len();
    }
}

fn join_units(parts: &[JStr], sep: &[u16]) -> JStr {
    let mut out = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(sep);
        }
        out.extend_from_slice(p);
    }
    out
}

/// Literal global replace (JS regexes that are plain literal text).
fn replace_literal(u: &[u16], needle: &[u16], repl: &[u16]) -> JStr {
    join_units(&split_units(u, needle), repl)
}

// --- regex plumbing ----------------------------------------------------------

struct Decoded {
    text: String,
    unit_of_byte: Vec<usize>,
    byte_of_unit: Vec<usize>,
}

fn decode(u: &[u16]) -> Decoded {
    let mut text = String::new();
    let mut byte_of_unit = vec![0usize; u.len() + 1];
    let mut unit_of_byte: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < u.len() {
        let c = u[i];
        let (ch, consumed) = if (0xD800..0xDC00).contains(&c)
            && i + 1 < u.len()
            && (0xDC00..0xE000).contains(&u[i + 1])
        {
            let cp = 0x10000 + (((c as u32 - 0xD800) << 10) | (u[i + 1] as u32 - 0xDC00));
            (char::from_u32(cp).unwrap_or('\u{FFFD}'), 2)
        } else if (0xD800..0xE000).contains(&c) {
            ('\u{FFFD}', 1)
        } else {
            (char::from_u32(c as u32).unwrap_or('\u{FFFD}'), 1)
        };
        let byte_start = text.len();
        for k in 0..consumed {
            byte_of_unit[i + k] = byte_start;
        }
        let mut buf = [0u8; 4];
        for _ in 0..ch.encode_utf8(&mut buf).len() {
            unit_of_byte.push(i);
        }
        text.push(ch);
        i += consumed;
    }
    byte_of_unit[u.len()] = text.len();
    unit_of_byte.push(u.len());
    Decoded {
        text,
        unit_of_byte,
        byte_of_unit,
    }
}

fn compile(pattern: &str) -> Result<regex::Regex, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, regex::Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(re) = guard.get(pattern)
    {
        return Ok(re.clone());
    }
    // Dynamic patterns are built only from regex-constrained identifiers, so
    // a JS SyntaxError is essentially unreachable; the message shows the
    // translated pattern, not the JS original.
    let re = regex::Regex::new(pattern)
        .map_err(|e| format!("SyntaxError: Invalid regular expression: /{pattern}/: {e}"))?;
    if let Ok(mut guard) = cache.lock()
        && guard.len() < 512
    {
        guard.insert(pattern.to_string(), re.clone());
    }
    Ok(re)
}

fn re_captures_at(pattern: &str, u: &[u16], start: usize) -> Result<Option<Caps>, String> {
    let re = compile(pattern)?;
    let dec = decode(u);
    let byte_start = dec.byte_of_unit[start.min(u.len())];
    Ok(re.captures_at(&dec.text, byte_start).map(|caps| {
        (0..re.captures_len())
            .map(|i| {
                caps.get(i)
                    .map(|m| (dec.unit_of_byte[m.start()], dec.unit_of_byte[m.end()]))
            })
            .collect()
    }))
}

fn re_captures(pattern: &str, u: &[u16]) -> Result<Option<Caps>, String> {
    re_captures_at(pattern, u, 0)
}

fn re_search(pattern: &str, u: &[u16]) -> Result<i64, String> {
    let re = compile(pattern)?;
    let dec = decode(u);
    Ok(re
        .find(&dec.text)
        .map(|m| dec.unit_of_byte[m.start()] as i64)
        .unwrap_or(-1))
}

fn re_test(pattern: &str, u: &[u16]) -> Result<bool, String> {
    Ok(re_search(pattern, u)? >= 0)
}

/// JS global matching (`matchAll` / `exec` loop / `replace` with `g`):
/// an empty match advances the search position by one code unit.
fn re_match_all(pattern: &str, u: &[u16]) -> Result<Vec<Caps>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos <= u.len() {
        let Some(caps) = re_captures_at(pattern, u, pos)? else {
            break;
        };
        let Some((ms, me)) = caps.first().copied().flatten() else {
            break;
        };
        if ms < pos {
            // Search started mid-surrogate-pair and mapped back to its start.
            pos += 1;
            continue;
        }
        out.push(caps);
        pos = if me == ms { me + 1 } else { me };
    }
    Ok(out)
}

fn re_replace_all<F>(pattern: &str, u: &[u16], mut f: F) -> Result<JStr, String>
where
    F: FnMut(&Caps, &[u16]) -> Result<JStr, String>,
{
    let mut out: JStr = Vec::new();
    let mut last = 0usize;
    let mut pos = 0usize;
    while pos <= u.len() {
        let Some(caps) = re_captures_at(pattern, u, pos)? else {
            break;
        };
        let Some((ms, me)) = caps.first().copied().flatten() else {
            break;
        };
        if ms < pos {
            pos += 1;
            continue;
        }
        out.extend_from_slice(&u[last..ms]);
        out.extend(f(&caps, u)?);
        last = me;
        pos = if me == ms { me + 1 } else { me };
    }
    out.extend_from_slice(&u[last..]);
    Ok(out)
}

/// fancy-regex for the two patterns needing lookahead / backreference
/// (identity.js:1071-1072).
fn fancy_captures(pattern: &str, u: &[u16], groups: usize) -> Result<Option<Caps>, String> {
    let re = fancy_regex::Regex::new(pattern)
        .map_err(|e| format!("SyntaxError: Invalid regular expression: /{pattern}/: {e}"))?;
    let dec = decode(u);
    let caps = re
        .captures(&dec.text)
        .map_err(|e| format!("SyntaxError: {e}"))?;
    Ok(caps.map(|caps| {
        (0..groups)
            .map(|i| {
                caps.get(i)
                    .map(|m| (dec.unit_of_byte[m.start()], dec.unit_of_byte[m.end()]))
            })
            .collect()
    }))
}

fn cap(u: &[u16], caps: &Caps, i: usize) -> Option<JStr> {
    caps.get(i)
        .copied()
        .flatten()
        .map(|(a, b)| u[a..b].to_vec())
}

/// An identifier interpolated into a dynamic `RegExp`. Callers constrain it
/// to `[A-Za-z0-9_$]` (or a segment thereof); a `$` stays a JS end anchor
/// (so `const foo$ = ...` never matches, exactly as in JS), it is not escaped.
fn dyn_ident(name: &str) -> String {
    name.replace('$', r"\z")
}

// --- JS value helpers (markers from crate::js) -------------------------------

const MARKER_KEYS: [&str; 11] = [
    "$undefined",
    "$utf16",
    "$num",
    "$bigint",
    "$date",
    "$regexp",
    "$bytes",
    "$buffer",
    "$map",
    "$set",
    "$object",
];

fn marker(v: &Value) -> Option<(&str, &Value)> {
    let o = v.as_object()?;
    if o.len() != 1 {
        return None;
    }
    let (k, inner) = o.iter().next()?;
    if MARKER_KEYS.contains(&k.as_str()) || k == "$function" || k == "$proto" {
        Some((k.as_str(), inner))
    } else {
        None
    }
}

fn plain_map(v: &Value) -> Option<&Map<String, Value>> {
    match marker(v) {
        Some(("$object", inner)) => inner.as_object(),
        Some(_) => None,
        None => v.as_object(),
    }
}

/// JS truthiness, marker-aware (`$utf16` empty string and `0n` are falsy).
fn truthy_js(v: &Value) -> bool {
    match marker(v) {
        Some(("$undefined", _)) => false,
        Some(("$utf16", _)) => crate::js::string_units(v).is_some_and(|u| !u.is_empty()),
        Some(("$num", _)) => as_f64(v).is_some_and(|f| f != 0.0 && !f.is_nan()),
        Some(("$bigint", inner)) => inner.as_str().is_some_and(|s| s != "0"),
        Some(_) => true,
        None => truthy(v),
    }
}

fn function_value(name: &str) -> Value {
    serde_json::json!({ "$function": name })
}

fn proto_value(kind: &str) -> Value {
    serde_json::json!({ "$proto": kind })
}

/// Inherited property lookup. `vars["toString"]` on a plain object is the
/// `Object.prototype` function, not `undefined` — interpolation sees it.
fn proto_get(kind: &str, key: &str) -> Value {
    if key == "__proto__" {
        return proto_value(kind);
    }
    let ctor = match kind {
        "array" => "Array",
        "string" => "String",
        "number" => "Number",
        "boolean" => "Boolean",
        "map" => "Map",
        "set" => "Set",
        "date" => "Date",
        "regexp" => "RegExp",
        "bigint" => "BigInt",
        "bytes" => "Uint8Array",
        "buffer" => "Buffer",
        "function" => "Function",
        _ => "Object",
    };
    if key == "constructor" {
        return function_value(ctor);
    }
    const OBJECT: &[&str] = &[
        "toString",
        "toLocaleString",
        "valueOf",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "__defineGetter__",
        "__defineSetter__",
        "__lookupGetter__",
        "__lookupSetter__",
    ];
    let own: &[&str] = match kind {
        "array" => &[
            "at",
            "concat",
            "copyWithin",
            "entries",
            "every",
            "fill",
            "filter",
            "find",
            "findIndex",
            "findLast",
            "findLastIndex",
            "flat",
            "flatMap",
            "forEach",
            "includes",
            "indexOf",
            "join",
            "keys",
            "lastIndexOf",
            "map",
            "pop",
            "push",
            "reduce",
            "reduceRight",
            "reverse",
            "shift",
            "slice",
            "some",
            "sort",
            "splice",
            "toReversed",
            "toSorted",
            "toSpliced",
            "unshift",
            "values",
            "with",
        ],
        "string" => &[
            "anchor",
            "at",
            "big",
            "blink",
            "bold",
            "charAt",
            "charCodeAt",
            "codePointAt",
            "concat",
            "endsWith",
            "fixed",
            "fontcolor",
            "fontsize",
            "includes",
            "indexOf",
            "isWellFormed",
            "italics",
            "lastIndexOf",
            "link",
            "localeCompare",
            "match",
            "matchAll",
            "normalize",
            "padEnd",
            "padStart",
            "repeat",
            "replace",
            "replaceAll",
            "search",
            "slice",
            "small",
            "split",
            "startsWith",
            "strike",
            "sub",
            "substr",
            "substring",
            "sup",
            "toLocaleLowerCase",
            "toLocaleUpperCase",
            "toLowerCase",
            "toUpperCase",
            "toWellFormed",
            "trim",
            "trimEnd",
            "trimStart",
        ],
        "number" => &["toExponential", "toFixed", "toPrecision"],
        "map" => &[
            "clear", "delete", "entries", "forEach", "get", "has", "keys", "set", "values",
        ],
        "set" => &[
            "add",
            "clear",
            "delete",
            "difference",
            "entries",
            "forEach",
            "has",
            "intersection",
            "isDisjointFrom",
            "isSubsetOf",
            "isSupersetOf",
            "keys",
            "symmetricDifference",
            "union",
            "values",
        ],
        "date" => &[
            "getDate",
            "getDay",
            "getFullYear",
            "getHours",
            "getMilliseconds",
            "getMinutes",
            "getMonth",
            "getSeconds",
            "getTime",
            "getTimezoneOffset",
            "getUTCDate",
            "getUTCDay",
            "getUTCFullYear",
            "getUTCHours",
            "getUTCMilliseconds",
            "getUTCMinutes",
            "getUTCMonth",
            "getUTCSeconds",
            "setDate",
            "setFullYear",
            "setHours",
            "setMilliseconds",
            "setMinutes",
            "setMonth",
            "setSeconds",
            "setTime",
            "setUTCDate",
            "setUTCFullYear",
            "setUTCHours",
            "setUTCMilliseconds",
            "setUTCMinutes",
            "setUTCMonth",
            "setUTCSeconds",
            "toDateString",
            "toISOString",
            "toJSON",
            "toLocaleDateString",
            "toLocaleString",
            "toLocaleTimeString",
            "toString",
            "toTimeString",
            "toUTCString",
        ],
        "regexp" => &["compile", "exec", "test"],
        "bytes" | "buffer" => &[
            "at",
            "copyWithin",
            "entries",
            "every",
            "fill",
            "filter",
            "find",
            "findIndex",
            "findLast",
            "findLastIndex",
            "forEach",
            "includes",
            "indexOf",
            "join",
            "keys",
            "lastIndexOf",
            "map",
            "reduce",
            "reduceRight",
            "reverse",
            "set",
            "slice",
            "some",
            "sort",
            "subarray",
            "toReversed",
            "toSorted",
            "values",
            "with",
        ],
        "function" => &["apply", "bind", "call", "toString"],
        _ => &[],
    };
    if own.contains(&key) || OBJECT.contains(&key) {
        function_value(key)
    } else {
        undefined()
    }
}

fn index_key(key: &str) -> Option<usize> {
    let n: usize = key.parse().ok()?;
    if n.to_string() == key { Some(n) } else { None }
}

/// JS `v[key]` for plain data. Callers throw first where JS would (null /
/// undefined receiver); here those return `undefined`.
fn js_get_prop(v: &Value, key: &str) -> Value {
    if let Some(u) = crate::js::string_units(v) {
        if key == "length" {
            return Value::from(u.len());
        }
        if let Some(i) = index_key(key)
            && let Some(&unit) = u.get(i)
        {
            return str_value(&[unit]);
        }
        return proto_get("string", key);
    }
    match v {
        Value::Null => undefined(),
        Value::Bool(_) => proto_get("boolean", key),
        Value::Number(_) => proto_get("number", key),
        Value::String(_) => undefined(), // handled above
        Value::Array(a) => {
            if key == "length" {
                return Value::from(a.len());
            }
            if let Some(i) = index_key(key)
                && let Some(e) = a.get(i)
            {
                return e.clone();
            }
            proto_get("array", key)
        }
        Value::Object(_) => match marker(v) {
            Some(("$undefined", _)) => undefined(),
            Some(("$num", _)) => proto_get("number", key),
            Some(("$bigint", _)) => proto_get("bigint", key),
            Some(("$date", _)) => proto_get("date", key),
            Some(("$map", inner)) | Some(("$set", inner)) => {
                let kind = if v.as_object().is_some_and(|o| o.contains_key("$map")) {
                    "map"
                } else {
                    "set"
                };
                if key == "size" {
                    return Value::from(inner.as_array().map(|a| a.len()).unwrap_or(0));
                }
                proto_get(kind, key)
            }
            Some(("$regexp", inner)) => match key {
                "source" => get(inner, "source"),
                "flags" => get(inner, "flags"),
                "lastIndex" => Value::from(0),
                "global" | "ignoreCase" | "multiline" | "dotAll" | "unicode" | "unicodeSets"
                | "sticky" | "hasIndices" => {
                    let flag = match key {
                        "global" => 'g',
                        "ignoreCase" => 'i',
                        "multiline" => 'm',
                        "dotAll" => 's',
                        "unicode" => 'u',
                        "unicodeSets" => 'v',
                        "sticky" => 'y',
                        _ => 'd',
                    };
                    Value::Bool(
                        get(inner, "flags")
                            .as_str()
                            .is_some_and(|f| f.contains(flag)),
                    )
                }
                _ => proto_get("regexp", key),
            },
            Some((kind @ ("$bytes" | "$buffer"), inner)) => {
                let bytes = inner.as_array();
                if key == "length" || key == "byteLength" {
                    return Value::from(bytes.map(|a| a.len()).unwrap_or(0));
                }
                if key == "byteOffset" {
                    return Value::from(0);
                }
                if key == "BYTES_PER_ELEMENT" {
                    return Value::from(1);
                }
                if let Some(i) = index_key(key)
                    && let Some(e) = bytes.and_then(|a| a.get(i))
                {
                    return e.clone();
                }
                proto_get(if kind == "$bytes" { "bytes" } else { "buffer" }, key)
            }
            Some(("$function", inner)) => {
                if key == "name" {
                    return inner.clone();
                }
                proto_get("function", key)
            }
            Some(("$proto", _)) => proto_get("object", key),
            Some(("$object", _)) | None => match plain_map(v) {
                Some(o) => {
                    if let Some(e) = o.get(key) {
                        return e.clone();
                    }
                    if key == "__proto__"
                        && let Some(p) = o.get("\0__proto__")
                    {
                        return p.clone();
                    }
                    proto_get("object", key)
                }
                None => undefined(),
            },
            Some(_) => undefined(), // $utf16 handled above
        },
    }
}

/// JS `String(v)` as units. Throws only where JS does (e.g. BigInt.prototype).
fn value_to_string_units(v: &Value) -> Result<JStr, String> {
    if let Some(u) = crate::js::string_units(v) {
        return Ok(u);
    }
    match v {
        Value::Null => Ok(units("null")),
        Value::Bool(b) => Ok(units(if *b { "true" } else { "false" })),
        Value::Number(_) => Ok(units(&js_string(v))),
        Value::String(_) => Ok(Vec::new()), // handled above
        Value::Array(a) => {
            let mut parts: Vec<JStr> = Vec::new();
            for e in a {
                if e.is_null() || is_undefined(e) {
                    parts.push(Vec::new());
                } else {
                    parts.push(value_to_string_units(e)?);
                }
            }
            Ok(join_units(&parts, &units(",")))
        }
        Value::Object(_) => match marker(v) {
            Some(("$undefined", _)) => Ok(units("undefined")),
            Some(("$num", _)) => Ok(units(&js_string(v))),
            Some(("$bigint", inner)) => Ok(units(inner.as_str().unwrap_or(""))),
            Some(("$date", inner)) => Ok(units(&date_to_string(inner.as_str().unwrap_or("")))),
            Some(("$regexp", inner)) => Ok(units(&format!(
                "/{}/{}",
                get(inner, "source").as_str().unwrap_or(""),
                get(inner, "flags").as_str().unwrap_or("")
            ))),
            Some(("$map", _)) => Ok(units("[object Map]")),
            Some(("$set", _)) => Ok(units("[object Set]")),
            Some(("$bytes", inner)) | Some(("$buffer", inner)) => {
                let parts: Vec<JStr> = inner
                    .as_array()
                    .map(|a| a.iter().map(|e| units(&js_string(e))).collect())
                    .unwrap_or_default();
                Ok(join_units(&parts, &units(",")))
            }
            Some(("$function", inner)) => Ok(units(&format!(
                "function {}() {{ [native code] }}",
                inner.as_str().unwrap_or("")
            ))),
            Some(("$proto", inner)) => match inner.as_str().unwrap_or("") {
                "array" | "string" => Ok(Vec::new()),
                "number" => Ok(units("0")),
                "boolean" => Ok(units("false")),
                "map" => Ok(units("[object Map]")),
                "set" => Ok(units("[object Set]")),
                "date" => Ok(units("Invalid Date")),
                "regexp" => Ok(units("/(?:)/")),
                "function" => Ok(units("function () { [native code] }")),
                "bigint" => Err(
                    "TypeError: Cannot convert BigInt.prototype to a primitive value".to_string(),
                ),
                _ => Ok(units("[object Object]")),
            },
            _ => Ok(units("[object Object]")),
        },
    }
}

/// `String(date)` approximated in UTC (JS uses the local timezone and its
/// name); only reachable via a Date in interpolation vars.
fn date_to_string(iso: &str) -> String {
    if iso == "Invalid" || iso.len() < 19 {
        return "Invalid Date".to_string();
    }
    // 2025-12-31T23:59:59.000Z -> Wed Dec 31 2025 23:59:59 GMT+0000 (Coordinated Universal Time)
    let (y, mo, d) = (
        iso.get(0..4).unwrap_or(""),
        iso.get(5..7).unwrap_or(""),
        iso.get(8..10).unwrap_or(""),
    );
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = mo
        .parse::<usize>()
        .ok()
        .and_then(|m| months.get(m.wrapping_sub(1)))
        .copied()
        .unwrap_or("Jan");
    let days = days_from_civil(
        y.parse().unwrap_or(1970),
        mo.parse().unwrap_or(1),
        d.parse().unwrap_or(1),
    );
    let dow = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    format!(
        "{dow} {month} {d} {y} {} GMT+0000 (Coordinated Universal Time)",
        iso.get(11..19).unwrap_or("00:00:00")
    )
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9).rem_euclid(12);
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn current_year() -> i64 {
    // JS `new Date().getFullYear()` is local time; this is UTC, so it can
    // differ for a few hours around New Year.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400) + 719468;
    let era = days.div_euclid(146097);
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 { y + 1 } else { y }
}

/// `{...v}` entries. Hidden `\0` keys (an assigned `__proto__`) are not own
/// properties and do not spread.
fn spread_entries(v: &Value) -> Vec<(String, Value)> {
    if let Some(u) = crate::js::string_units(v) {
        return u
            .iter()
            .enumerate()
            .map(|(i, &unit)| (i.to_string(), str_value(&[unit])))
            .collect();
    }
    match v {
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, e)| (i.to_string(), e.clone()))
            .collect(),
        Value::Object(_) => match marker(v) {
            Some(("$bytes", inner)) | Some(("$buffer", inner)) => inner
                .as_array()
                .map(|a| {
                    a.iter()
                        .enumerate()
                        .map(|(i, e)| (i.to_string(), e.clone()))
                        .collect()
                })
                .unwrap_or_default(),
            Some(("$object", _)) | None => plain_map(v)
                .map(|o| {
                    js_entries(o)
                        .into_iter()
                        .filter(|(k, _)| !k.starts_with('\0'))
                        .collect()
                })
                .unwrap_or_default(),
            Some(_) => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// JS `obj[key] = value`: assigning `__proto__` (with no own data property)
/// sets the prototype instead of creating an own property, and is a no-op
/// for non-object values. The prototype is kept under a hidden key.
fn assign_prop(map: &mut Map<String, Value>, key: &str, value: Value) {
    if key == "__proto__" && !map.contains_key("__proto__") {
        if value.is_null() || value.is_object() || value.is_array() {
            map.insert("\0__proto__".to_string(), value);
        }
    } else {
        map.insert(key.to_string(), value);
    }
}

fn own_len(map: &Map<String, Value>) -> usize {
    map.keys().filter(|k| !k.starts_with('\0')).count()
}

fn strip_hidden(map: &Map<String, Value>) -> Map<String, Value> {
    map.iter()
        .filter(|(k, _)| !k.starts_with('\0'))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// A value that must be a JS string for a method call (`source.search(...)`).
fn expect_string_method(v: &Value, var: &str, method: &str) -> Result<JStr, String> {
    if let Some(u) = crate::js::string_units(v) {
        return Ok(u);
    }
    if let Some(e) = null_prop_error(v, method) {
        return Err(e);
    }
    Err(format!("TypeError: {var}.{method} is not a function"))
}

// --- identity.js 500-691 -----------------------------------------------------

fn interpolate_template(text: &[u16], vars: &Value) -> Result<JStr, String> {
    re_replace_all(r"\$\{([^}]+)\}", text, |caps, u| {
        let expr = cap(u, caps, 1).unwrap_or_default();
        let key = trim_units(&expr);
        let value = js_get_prop(vars, &lossy(&key));
        if !is_undefined(&value) {
            return value_to_string_units(&value);
        }
        let tail = split_units(&key, &units("."))
            .last()
            .cloned()
            .unwrap_or_default();
        let value = js_get_prop(vars, &lossy(&tail));
        if !is_undefined(&value) {
            return value_to_string_units(&value);
        }
        if re_test(r"new Date\(\)\.getFullYear\(\)", &key)? {
            return Ok(units(&current_year().to_string()));
        }
        let mut out = units("${");
        out.extend_from_slice(&key);
        out.extend_from_slice(&units("}"));
        Ok(out)
    })
}

/// `readBalanced`: balanced region starting at `open_index`. A negative /
/// out-of-range index reads `undefined` as the open character, which then
/// matches itself once (depth 1) and closes on `]` — replicated.
fn read_balanced(source: &[u16], open_index: i64) -> Option<JStr> {
    let at = |i: i64| -> Option<u16> {
        if i < 0 {
            None
        } else {
            source.get(i as usize).copied()
        }
    };
    let open = at(open_index);
    let close: u16 = match open {
        Some(0x7B) => 0x7D, // { }
        Some(0x28) => 0x29, // ( )
        _ => 0x5D,          // ]
    };
    let mut depth: i64 = 0;
    let mut quote: Option<u16> = None;
    let mut i = open_index;
    while i < source.len() as i64 {
        let ch = at(i);
        if let Some(q) = quote {
            if ch == Some(0x5C) {
                i += 1;
            } else if ch == Some(q) {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, Some(0x22) | Some(0x27) | Some(0x60)) {
            quote = ch;
            i += 1;
            continue;
        }
        if ch == open {
            depth += 1;
        } else if ch == Some(close) {
            depth -= 1;
            if depth == 0 {
                return Some(js_slice(source, open_index, Some(i + 1)));
            }
        }
        i += 1;
    }
    None
}

fn read_struct_at(source: &[u16], index_of_struct: i64) -> Option<JStr> {
    let paren = index_of(source, &units("("), index_of_struct);
    if paren < 0 {
        return None;
    }
    let args = read_balanced(source, paren)?;
    let mut out = units("Schema.Struct");
    out.extend_from_slice(&args);
    Some(out)
}

fn find_input_schema(source: &[u16]) -> Result<Option<JStr>, String> {
    let inline_at = re_search(&format!(r"input:{S}*Schema\.Struct{S}*\("), source)?;
    if inline_at >= 0 {
        let struct_at = index_of(source, &units("Schema.Struct"), inline_at);
        if let Some(full) = read_struct_at(source, struct_at) {
            return Ok(Some(full));
        }
    }
    let named = re_captures(&format!(r"input:{S}*([A-Z][A-Za-z0-9_]*){B}"), source)?;
    if let Some(named) = named {
        let mut var_name = lossy(&cap(source, &named, 1).unwrap_or_default());
        for _ in 0..3 {
            let decl = re_captures(
                &format!(
                    r"(?:const|export{S}+const){S}+{}{S}*={S}*(Schema\.Struct{S}*\()",
                    dyn_ident(&var_name)
                ),
                source,
            )?;
            if let Some(decl) = decl {
                let decl_index = decl
                    .first()
                    .copied()
                    .flatten()
                    .map(|(a, _)| a as i64)
                    .unwrap_or(-1);
                let struct_at = index_of(source, &units("Schema.Struct"), decl_index);
                if let Some(full) = read_struct_at(source, struct_at) {
                    return Ok(Some(full));
                }
            }
            let alias = re_captures(
                &format!(
                    r"(?:const|export{S}+const){S}+{}{S}*={S}*([A-Z][A-Za-z0-9_]*){B}",
                    dyn_ident(&var_name)
                ),
                source,
            )?;
            let Some(alias) = alias else { break };
            var_name = lossy(&cap(source, &alias, 1).unwrap_or_default());
        }
    }
    let exported_at = re_search(
        &format!(r"export{S}+const{S}+Input{S}*={S}*Schema\.Struct{S}*\("),
        source,
    )?;
    if exported_at >= 0 {
        let struct_at = index_of(source, &units("Schema.Struct"), exported_at);
        return Ok(read_struct_at(source, struct_at));
    }
    Ok(None)
}

fn split_top_level(body: &[u16]) -> Vec<JStr> {
    let mut parts: Vec<JStr> = Vec::new();
    let mut depth: i64 = 0;
    let mut start = 0usize;
    let mut quote: Option<u16> = None;
    let mut i = 0usize;
    while i < body.len() {
        let ch = body[i];
        if let Some(q) = quote {
            if ch == 0x5C {
                i += 1;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, 0x22 | 0x27 | 0x60) {
            quote = Some(ch);
        } else if matches!(ch, 0x7B | 0x5B | 0x28) {
            depth += 1;
        } else if matches!(ch, 0x7D | 0x5D | 0x29) {
            depth -= 1;
        } else if ch == 0x2C && depth == 0 {
            parts.push(body[start..i].to_vec());
            start = i + 1;
        }
        i += 1;
    }
    if start < body.len() {
        parts.push(body[start..].to_vec());
    }
    parts
        .iter()
        .map(|p| trim_units(p))
        .filter(|p| !p.is_empty())
        .collect()
}

fn unescape_literal(text: &[u16]) -> Result<JStr, String> {
    // Bug-for-bug: the JS group is `r\\n` (r, backslash, n) but the switch
    // case is "r\n" (r, LF), so a literal `\r\n` in the source becomes the
    // three characters `r\n` (first backslash dropped), not a newline.
    re_replace_all(r#"\\(r\\n|n|t|"|'|`|\\)"#, text, |caps, u| {
        let seq = cap(u, caps, 1).unwrap_or_default();
        Ok(match seq.as_slice() {
            [0x72, 0x0A] | [0x6E] => units("\n"), // "r\n" (unreachable) | "n"
            [0x74] => units("\t"),
            [0x22] => units("\""),
            [0x27] => units("'"),
            [0x60] => units("`"),
            [0x5C] => units("\\"),
            _ => seq,
        })
    })
}

fn read_string_literal(raw: &[u16]) -> Result<Option<JStr>, String> {
    let pattern = format!(
        r#"\A{S}*(?:"((?:[^"\\]|\\(?s:.))*)"|'((?:[^'\\]|\\(?s:.))*)'|`((?:[^`\\]|\\(?s:.))*)`)"#
    );
    let Some(caps) = re_captures(&pattern, raw)? else {
        return Ok(None);
    };
    let text = cap(raw, &caps, 1)
        .or_else(|| cap(raw, &caps, 2))
        .or_else(|| cap(raw, &caps, 3))
        .unwrap_or_default();
    Ok(Some(unescape_literal(&text)?))
}

fn read_arrow_expression(source: &[u16], start: usize) -> Result<JStr, String> {
    let mut i = start;
    while source.get(i).is_some_and(|&c| is_js_ws(c)) {
        i += 1;
    }
    let begin = i;
    let mut depth: i64 = 0;
    let mut quote: Option<u16> = None;
    let next_decl =
        format!(r"\A{S}*(?:export{S}+)?(?:const|let|var|function|class|type|interface){B}");
    while i < source.len() {
        let ch = source[i];
        if let Some(q) = quote {
            if ch == 0x5C {
                i += 1;
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(ch, 0x22 | 0x27 | 0x60) {
            quote = Some(ch);
        } else if matches!(ch, 0x28 | 0x5B | 0x7B) {
            depth += 1;
        } else if matches!(ch, 0x29 | 0x5D | 0x7D) {
            depth -= 1;
        } else if ch == 0x0A && depth == 0 && re_test(&next_decl, &source[i + 1..])? {
            return Ok(trim_units(&source[begin..i]));
        }
        i += 1;
    }
    Ok(trim_units(&source[begin.min(source.len())..]))
}

fn expand_schema_helper(
    ctx: &Ctx,
    name: &[u16],
    args_text: &[u16],
    source: &Value,
    vars: &Value,
) -> Result<Option<(JStr, Value)>, String> {
    let corpus = match &ctx.corpus {
        Some(c) => c.clone(),
        None => expect_string_method(source, "corpus", "match")?,
    };
    // `name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')`
    let mut escaped = String::new();
    for &unit in name {
        let ch = char::from_u32(unit as u32).unwrap_or('\u{FFFD}');
        if ".*+?^${}()|[]\\".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    let pattern = format!(r"const{S}+{escaped}{S}*={S}*\(([^)]*)\){S}*=>");
    let Some(m) = re_captures(&pattern, &corpus)? else {
        return Ok(None);
    };
    let match_end = m.first().copied().flatten().map(|(_, b)| b).unwrap_or(0);
    let body = read_arrow_expression(&corpus, match_end)?;
    if body.is_empty() || body.first() == Some(&0x7B) {
        return Ok(None);
    }
    let params = cap(&corpus, &m, 1).unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    for part in split_top_level(&params) {
        if let Some(caps) = re_captures(r"\A([A-Za-z_$][A-Za-z0-9_$]*)", &part)?
            && let Some(n) = cap(&part, &caps, 1)
        {
            names.push(lossy(&n));
        }
    }
    let args = split_top_level(args_text);
    let mut bound_map = Map::new();
    if truthy_js(vars) {
        for (k, v) in spread_entries(vars) {
            bound_map.insert(k, v);
        }
    }
    for (i, param) in names.iter().enumerate() {
        let arg = trim_units(args.get(i).map(|a| a.as_slice()).unwrap_or(&[]));
        let value = if re_test(r"\A[0-9][0-9_]*\z", &arg)? {
            let digits = lossy(&replace_literal(&arg, &units("_"), &[]));
            num_value(digits.parse::<f64>().unwrap_or(f64::NAN))
        } else {
            js_get_prop(&Value::Object(bound_map.clone()), &lossy(&arg))
        };
        if !is_undefined(&value) {
            assign_prop(&mut bound_map, param, value);
        }
    }
    Ok(Some((body, Value::Object(bound_map))))
}

// --- identity.js 693-984 -----------------------------------------------------

enum VarsArg {
    /// Argument omitted / `undefined`: JS default parameter `vars = schemaVars`.
    Default,
    /// Explicit value, including explicit `null` (no default applied).
    Value(Value),
}

struct FieldParsed {
    required: bool,
    schema: Map<String, Value>,
}

struct StructParsed {
    properties: Map<String, Value>,
    required: Vec<String>,
}

fn struct_map(parsed: &StructParsed, with_type: bool) -> Map<String, Value> {
    let mut map = Map::new();
    if with_type {
        map.insert("type".to_string(), Value::from("object"));
    }
    map.insert(
        "properties".to_string(),
        Value::Object(strip_hidden(&parsed.properties)),
    );
    map.insert(
        "required".to_string(),
        Value::Array(
            parsed
                .required
                .iter()
                .map(|r| Value::from(r.as_str()))
                .collect(),
        ),
    );
    map.insert("additionalProperties".to_string(), Value::Bool(false));
    map
}

fn parse_field_schema_inner(
    ctx: &Ctx,
    expr: &Value,
    source: &Value,
    vars_arg: VarsArg,
    depth: f64,
) -> Result<FieldParsed, String> {
    let _guard = ctx.enter()?;
    let vars = match vars_arg {
        VarsArg::Default => ctx.state_vars.clone().unwrap_or(Value::Null),
        VarsArg::Value(v) => v,
    };
    // `expr.trim()` is evaluated on every path (inside `depth < 3`, then for
    // `working`), so a non-string expr always throws here.
    let expr_units = match crate::js::string_units(expr) {
        Some(u) => u,
        None => {
            return Err(null_prop_error(expr, "trim")
                .unwrap_or_else(|| "TypeError: expr.trim is not a function".to_string()));
        }
    };
    let mut required = true;

    if depth < 3.0 {
        let helper_pattern = format!(r"\A([A-Za-z_$][A-Za-z0-9_$]*){S}*\(((?s:.)*)\)\z");
        if let Some(helper) = re_captures(&helper_pattern, &trim_units(&expr_units))? {
            let trimmed = trim_units(&expr_units);
            let name = cap(&trimmed, &helper, 1).unwrap_or_default();
            let args_text = cap(&trimmed, &helper, 2).unwrap_or_default();
            if let Some((body, bound)) =
                expand_schema_helper(ctx, &name, &args_text, source, &vars)?
            {
                return parse_field_schema_inner(
                    ctx,
                    &str_value(&body),
                    source,
                    VarsArg::Value(bound),
                    depth + 1.0,
                );
            }
        }
    }

    let working = trim_units(&expr_units);
    let optional = re_test(r"Schema\.optionalKey\(", &working)?
        || re_test(r"Schema\.optional\(", &working)?
        || re_test(r"withDecodingDefault(Key)?\(", &working)?
        || re_test(&format!(r"\.pipe\({S}*(?:Schema\.)?optional{B}"), &working)?;
    if optional {
        required = false;
    }

    let mut description: Option<JStr> = None;
    let annotate_pattern = format!(
        r#"\.annotate\(\{{{S}*description:{S}*("(?:[^"\\]|\\(?s:.))*"|'(?:[^'\\]|\\(?s:.))*'|`(?:[^`\\]|\\(?s:.))*`)"#
    );
    if let Some(annotate) = re_captures(&annotate_pattern, &working)? {
        let literal = cap(&working, &annotate, 1).unwrap_or_default();
        description = read_string_literal(&literal)?;
        if description.as_ref().is_some_and(|d| !d.is_empty())
            && truthy_js(&vars)
            && let Some(d) = &description
        {
            description = Some(interpolate_template(d, &vars)?);
        }
        let pipe_at = index_of(&working, &units(".pipe("), 0);
        let annotate_at = index_of(&working, &units(".annotate("), 0);
        if pipe_at >= 0 && annotate_at > pipe_at {
            description = None;
        }
    }

    let mut core = replace_literal(
        &replace_literal(&working, &units("Schema.optionalKey("), &units("(")),
        &units("Schema.optional("),
        &units("("),
    );
    let mut expanded = core.clone();
    let alias_match = re_captures(&format!(r"\A{S}*\(?{S}*([A-Z][A-Za-z0-9_]*){B}"), &core)?;
    let is_local_alias = match &alias_match {
        Some(m) => {
            let alias = lossy(&cap(&core, m, 1).unwrap_or_default());
            let match_end = m.first().copied().flatten().map(|(_, b)| b).unwrap_or(0);
            let after = trim_units(&core[match_end.min(core.len())..]);
            alias != "Schema"
                && after.first() != Some(&0x2E) // '.'
                && ctx.corpus.as_ref().is_some_and(|c| !c.is_empty())
                && re_test(
                    &format!(r"const{S}+{}{S}*={S}*Schema\.", dyn_ident(&alias)),
                    ctx.corpus.as_deref().unwrap_or(&[]),
                )?
        }
        None => false,
    };
    if is_local_alias && let (Some(m), Some(corpus)) = (&alias_match, &ctx.corpus) {
        let alias = lossy(&cap(&core, m, 1).unwrap_or_default());
        let decl_pattern = format!(r"const{S}+{}{S}*={S}*([^\n]+)", dyn_ident(&alias));
        if let Some(decl) = re_captures(&decl_pattern, corpus)? {
            let decl_text = cap(corpus, &decl, 1).unwrap_or_default();
            let mut next = decl_text;
            next.extend_from_slice(&units(" "));
            next.extend_from_slice(&core);
            expanded = next.clone();
            core = next;
        }
    }

    let mut constraints = Map::new();
    if let Some(m) = re_captures(
        &format!(r"\.check\({S}*Schema\.isMinLength\({S}*([0-9]+)"),
        &working,
    )? {
        let n = lossy(&cap(&working, &m, 1).unwrap_or_default());
        constraints.insert(
            "minLength".to_string(),
            num_value(n.parse::<f64>().unwrap_or(f64::NAN)),
        );
    }
    if let Some(m) = re_captures(
        &format!(r"\.check\({S}*Schema\.isMaxLength\({S}*([0-9]+)"),
        &working,
    )? {
        let n = lossy(&cap(&working, &m, 1).unwrap_or_default());
        constraints.insert(
            "maxLength".to_string(),
            num_value(n.parse::<f64>().unwrap_or(f64::NAN)),
        );
    }
    if re_test(&format!(r"\.check\({S}*Schema\.isNonEmpty\(\)"), &expanded)? {
        constraints.insert("minItems".to_string(), Value::from(1));
    }
    if re_test(
        &format!(r"\.check\([^)]*Schema\.isGreaterThan\({S}*0{S}*\)"),
        &expanded,
    )? {
        constraints.insert("exclusiveMinimum".to_string(), Value::from(0));
    }
    if let Some(m) = re_captures(
        &format!(r"\.check\({S}*Schema\.isLessThanOrEqualTo\({S}*([0-9]+)"),
        &expanded,
    )? {
        let n = lossy(&cap(&expanded, &m, 1).unwrap_or_default());
        constraints.insert(
            "maximum".to_string(),
            num_value(n.parse::<f64>().unwrap_or(f64::NAN)),
        );
    }
    let timeout_pattern = format!(r"\A{S}*(?:Schema\.optionalKey\()?{S}*Timeout{B}");
    if re_test(&timeout_pattern, &working)?
        && let Some(state_vars) = &ctx.state_vars
        && truthy_js(state_vars)
    {
        let max = js_get_prop(state_vars, "MAX_TIMEOUT_SECONDS");
        if as_f64(&max).is_some_and(|f| f.is_finite()) {
            constraints.insert("maximum".to_string(), max);
        }
    }

    let mut schema = Map::new();
    let literals_pattern = format!(r"Schema\.Literals\({S}*\[([^\]]*)\]");
    if re_test(&literals_pattern, &core)? {
        let list = re_captures(&literals_pattern, &core)?
            .and_then(|m| cap(&core, &m, 1))
            .unwrap_or_default();
        let lit_pattern = format!(r#""(?:[^"\\]|\\{DOT})*"|'(?:[^'\\]|\\{DOT})*'"#);
        let lit_pattern = format!(r#"({lit_pattern})"#);
        let mut values: Vec<Value> = Vec::new();
        for m in re_match_all(&lit_pattern, &list)? {
            let raw = cap(&list, &m, 1).unwrap_or_default();
            values.push(match read_string_literal(&raw)? {
                Some(v) => str_value(&v),
                None => Value::Null,
            });
        }
        schema.insert("type".to_string(), Value::from("string"));
        schema.insert("enum".to_string(), Value::Array(values));
    } else if re_test(r"Schema\.Array\(", &core)? {
        let inner = re_captures(r"Schema\.Array\(((?s:.)*)\)", &core)?;
        let item_expr = inner
            .as_ref()
            .and_then(|m| cap(&core, m, 1))
            .unwrap_or_default();
        let struct_pattern = format!(r"Schema\.Struct\(\{{((?s:.)*)\n{S}*\}}\)");
        let items = if let Some(m) = re_captures(&struct_pattern, &item_expr)? {
            let body = cap(&item_expr, &m, 1).unwrap_or_default();
            let nested = parse_struct_body(ctx, &body, source)?;
            Value::Object(struct_map(&nested, true))
        } else {
            // Both the `.fields.x` branch and the named-struct branch resolve
            // the leading dotted reference the same way in the JS.
            let ref_pattern = format!(r"\A{S}*([A-Za-z][A-Za-z0-9_.]*)");
            let resolved = match re_captures(&ref_pattern, &item_expr)? {
                Some(m) => {
                    let name = cap(&item_expr, &m, 1).unwrap_or_default();
                    resolve_struct_ref(ctx, &name, source)?
                }
                None => None,
            };
            match resolved {
                Some(map) => Value::Object(map),
                None => {
                    let mut fallback = Map::new();
                    fallback.insert("type".to_string(), Value::from("string"));
                    Value::Object(fallback)
                }
            }
        };
        schema.insert("type".to_string(), Value::from("array"));
        schema.insert("items".to_string(), items);
    } else if re_test(&format!(r"{B}Boolean{B}"), &core)? {
        schema.insert("type".to_string(), Value::from("boolean"));
    } else if re_test(&format!(r"{B}PositiveInt{B}"), &core)? {
        schema.insert("type".to_string(), Value::from("integer"));
        schema.insert("exclusiveMinimum".to_string(), Value::from(0));
    } else if re_test(&format!(r"{B}NonNegativeInt{B}"), &core)? {
        schema.insert("type".to_string(), Value::from("integer"));
        schema.insert("minimum".to_string(), Value::from(0));
    } else if re_test(&format!(r"Schema\.Int{B}"), &core)? {
        schema.insert("type".to_string(), Value::from("integer"));
    } else if re_test(&format!(r"Schema\.(?:Number|Finite){B}"), &core)? {
        schema.insert("type".to_string(), Value::from("number"));
    } else if re_test(&format!(r"{B}Session[A-Za-z]*\.ID{B}"), &core)?
        || re_test(&format!(r"{B}SessionID{B}"), &core)?
    {
        schema.insert("type".to_string(), Value::from("string"));
        schema.insert("pattern".to_string(), Value::from("^ses"));
    } else if re_test(r"\.fields\.[A-Za-z0-9_]+", &core)? {
        let ref_caps = re_captures(r"([A-Z][A-Za-z0-9_]*)\.fields\.([A-Za-z0-9_]+)", &core)?;
        let (struct_name, field) = match &ref_caps {
            Some(m) => (
                lossy(&cap(&core, m, 1).unwrap_or_default()),
                lossy(&cap(&core, m, 2).unwrap_or_default()),
            ),
            None => (String::new(), String::new()),
        };
        let resolved = if ref_caps.is_some() {
            resolve_struct_field(ctx, &struct_name, &field, source)?
        } else {
            None
        };
        if let Some((resolved_schema, resolved_optional)) = resolved {
            schema = resolved_schema;
            if resolved_optional {
                required = false;
            }
        } else if field == "offset" || field == "limit" {
            schema.insert("type".to_string(), Value::from("integer"));
            schema.insert("minimum".to_string(), Value::from(0));
            required = false;
        } else if matches!(
            field.as_str(),
            "hidden" | "literal" | "caseSensitive" | "background"
        ) {
            schema.insert("type".to_string(), Value::from("boolean"));
        } else {
            schema.insert("type".to_string(), Value::from("string"));
        }
    } else {
        schema.insert("type".to_string(), Value::from("string"));
    }

    if re_test(&timeout_pattern, &core)? {
        schema.insert("type".to_string(), Value::from("number"));
        schema.insert("exclusiveMinimum".to_string(), Value::from(0));
    }

    // Wire order: type -> constraints -> description.
    let mut merged = schema;
    for (k, v) in constraints {
        merged.insert(k, v);
    }
    let mut ordered = Map::new();
    for k in [
        "type",
        "minLength",
        "maxLength",
        "minimum",
        "exclusiveMinimum",
        "maximum",
        "pattern",
        "enum",
        "items",
        "minItems",
    ] {
        if let Some(v) = merged.get(k) {
            ordered.insert(k.to_string(), v.clone());
        }
    }
    if let Some(d) = &description
        && !d.is_empty()
    {
        ordered.insert("description".to_string(), str_value(d));
    }
    Ok(FieldParsed {
        required,
        schema: ordered,
    })
}

fn parse_struct_body(ctx: &Ctx, body: &[u16], source: &Value) -> Result<StructParsed, String> {
    let mut properties = Map::new();
    let mut required: Vec<String> = Vec::new();
    let part_pattern = format!(r"\A([A-Za-z_][A-Za-z0-9_]*){S}*:{S}*((?s:.)+)\z");
    for part in split_top_level(body) {
        let Some(m) = re_captures(&part_pattern, &part)? else {
            continue;
        };
        let key = lossy(&cap(&part, &m, 1).unwrap_or_default());
        let expr = cap(&part, &m, 2).unwrap_or_default();
        // vars/depth omitted: defaults apply (schemaVars, 0), not the caller's.
        let parsed =
            parse_field_schema_inner(ctx, &str_value(&expr), source, VarsArg::Default, 0.0)?;
        assign_prop(&mut properties, &key, Value::Object(parsed.schema));
        if parsed.required {
            required.push(key);
        }
    }
    Ok(StructParsed {
        properties,
        required,
    })
}

fn parse_schema_expr_inner(
    ctx: &Ctx,
    expr: &Value,
    source: &Value,
) -> Result<Option<StructParsed>, String> {
    let _guard = ctx.enter()?;
    let text = value_to_string_units(expr)?;
    let struct_at = index_of(&text, &units("Schema.Struct"), 0);
    if struct_at < 0 {
        return Ok(None);
    }
    let paren = index_of(&text, &units("("), struct_at);
    let Some(args) = read_balanced(&text, paren) else {
        return Ok(None);
    };
    if args.is_empty() {
        return Ok(None); // `if (!args) return null`
    }
    let brace = index_of(&args, &units("{"), 0);
    if brace >= 0
        && let Some(body) = read_balanced(&args, brace)
    {
        let inner = js_slice(&body, 1, Some(-1));
        return Ok(Some(parse_struct_body(ctx, &inner, source)?));
    }
    let ref_text = trim_units(&js_slice(&args, 1, Some(-1)));
    if let Some(m) = re_captures(r"\A([A-Za-z_$][A-Za-z0-9_$]*)\z", &ref_text)? {
        let name = lossy(&cap(&ref_text, &m, 1).unwrap_or_default());
        let source_units = expect_string_method(source, "source", "search")?;
        let at = re_search(
            &format!(r"const{S}+{}{S}*={S}*\{{", dyn_ident(&name)),
            &source_units,
        )?;
        if at >= 0 {
            let obj_brace = index_of(&source_units, &units("{"), at);
            if let Some(body) = read_balanced(&source_units, obj_brace) {
                let inner = js_slice(&body, 1, Some(-1));
                return Ok(Some(parse_struct_body(ctx, &inner, source)?));
            }
        }
    }
    Ok(None)
}

fn resolve_struct_ref(
    ctx: &Ctx,
    name: &[u16],
    source: &Value,
) -> Result<Option<Map<String, Value>>, String> {
    let _guard = ctx.enter()?;
    let mut parts = split_units(name, &units("."));
    let short = parts.pop().unwrap_or_default();
    let short_str = lossy(&short);
    let decl_pattern = format!(
        r"(?:const|export{S}+const){S}+{}{S}*={S}*Schema\.Struct{S}*\(",
        dyn_ident(&short_str)
    );
    if !parts.is_empty()
        && let Some(modules) = &ctx.modules
    {
        let namespace = lossy(parts.last().map(|p| p.as_slice()).unwrap_or(&[]));
        // JS Map semantics are baked into the Vec by the writer: a later
        // set overwrites the value at its first insertion position.
        let module = modules
            .iter()
            .find(|(k, _)| *k == namespace)
            .map(|(_, v)| v.clone());
        if let Some(module) = module
            && !module.is_empty()
        {
            let mod_units = units(&module);
            let at = re_search(&decl_pattern, &mod_units)?;
            if at >= 0 {
                let struct_at = index_of(&mod_units, &units("Schema.Struct"), at);
                let slice = js_slice(&mod_units, struct_at, Some(struct_at + 6000));
                let parsed =
                    parse_schema_expr_inner(ctx, &str_value(&slice), &str_value(&mod_units))?;
                if let Some(parsed) = parsed {
                    return Ok(Some(struct_map(&parsed, true)));
                }
            }
        }
    }
    let source_units = expect_string_method(source, "source", "search")?;
    let at = re_search(&decl_pattern, &source_units)?;
    if at < 0 {
        if let Some(corpus) = &ctx.corpus
            && *corpus != source_units
        {
            return resolve_struct_ref(ctx, &short, &str_value(corpus));
        }
        return Ok(None);
    }
    let struct_at = index_of(&source_units, &units("Schema.Struct"), at);
    let slice = js_slice(&source_units, struct_at, Some(struct_at + 4000));
    let parsed = parse_schema_expr_inner(ctx, &str_value(&slice), source)?;
    Ok(parsed.map(|p| struct_map(&p, true)))
}

type StructField = Option<(Map<String, Value>, bool)>;

fn resolve_struct_field(
    ctx: &Ctx,
    struct_name: &str,
    field: &str,
    source: &Value,
) -> Result<StructField, String> {
    let corpora = [
        source.clone(),
        ctx.corpus
            .as_ref()
            .map(|c| str_value(c))
            .unwrap_or(Value::Null),
    ];
    for corpus in &corpora {
        if !truthy_js(corpus) {
            continue;
        }
        for part in struct_fields(ctx, struct_name, corpus)? {
            let pattern = format!(r"\A{}{S}*:{S}*((?s:.)+)\z", dyn_ident(field));
            if let Some(m) = re_captures(&pattern, &part)? {
                let expr = cap(&part, &m, 1).unwrap_or_default();
                let parsed = parse_field_schema_inner(
                    ctx,
                    &str_value(&expr),
                    corpus,
                    VarsArg::Default,
                    0.0,
                )?;
                return Ok(Some((parsed.schema, !parsed.required)));
            }
        }
    }
    Ok(None)
}

fn struct_fields(ctx: &Ctx, struct_name: &str, corpus: &Value) -> Result<Vec<JStr>, String> {
    let _ = ctx;
    let corpus_units = expect_string_method(corpus, "corpus", "search")?;
    let mut out: Vec<JStr> = Vec::new();
    let const_at = re_search(
        &format!(
            r"(?:const|export{S}+const){S}+{}{S}*={S}*Schema\.Struct{S}*\(",
            dyn_ident(struct_name)
        ),
        &corpus_units,
    )?;
    if const_at >= 0 {
        let struct_at = index_of(&corpus_units, &units("Schema.Struct"), const_at);
        let args = read_balanced(
            &corpus_units,
            index_of(&corpus_units, &units("("), struct_at),
        );
        let brace = args
            .as_ref()
            .map(|a| index_of(a, &units("{"), 0))
            .unwrap_or(-1);
        let body = if brace >= 0 {
            args.as_ref().and_then(|a| read_balanced(a, brace))
        } else {
            None
        };
        if let Some(body) = body {
            out.extend(split_top_level(&js_slice(&body, 1, Some(-1))));
        }
    }
    let class_at = re_search(
        &format!(r"class{S}+{}{B}", dyn_ident(struct_name)),
        &corpus_units,
    )?;
    if class_at >= 0 {
        let paren = index_of(&corpus_units, &units("("), class_at);
        let first = if paren >= 0 {
            read_balanced(&corpus_units, paren)
        } else {
            None
        };
        if let Some(first) = first {
            let after = index_of(&corpus_units, &units("("), paren + first.len() as i64);
            let second = if after >= 0 {
                read_balanced(&corpus_units, after)
            } else {
                None
            };
            let brace = second
                .as_ref()
                .map(|s| index_of(s, &units("{"), 0))
                .unwrap_or(-1);
            let body = if brace >= 0 {
                second.as_ref().and_then(|s| read_balanced(s, brace))
            } else {
                None
            };
            if let Some(body) = body {
                out.extend(split_top_level(&js_slice(&body, 1, Some(-1))));
            }
        }
    }
    Ok(out)
}

// --- identity.js 986-1158 ----------------------------------------------------

fn js_number_str(u: &[u16]) -> f64 {
    let trimmed = trim_units(u);
    if trimmed.is_empty() {
        return 0.0;
    }
    lossy(&trimmed).parse::<f64>().unwrap_or(f64::NAN)
}

fn extract_tool_from_source_inner(
    ctx: &Ctx,
    source: &Value,
    fallback_name: &Value,
) -> Result<Value, String> {
    let Some(source_units) = crate::js::string_units(source) else {
        return Ok(Value::Null);
    };
    if trim_units(&source_units).is_empty() {
        return Ok(Value::Null);
    }
    // `/export\s+const\s+name\s*=\s*"([a-z][a-z0-9_-]*)"/i`: JS `/i` without
    // `u` folds ASCII only, so the letters are spelled as ASCII classes.
    let name_pattern = format!(
        r#"[eE][xX][pP][oO][rR][tT]{S}+[cC][oO][nN][sS][tT]{S}+[nN][aA][mM][eE]{S}*={S}*"([a-zA-Z][a-zA-Z0-9_-]*)""#
    );
    let name = match re_captures(&name_pattern, &source_units)? {
        Some(m) => str_value(&cap(&source_units, &m, 1).unwrap_or_default()),
        None => fallback_name.clone(),
    };
    if !truthy_js(&name) {
        return Ok(Value::Null);
    }

    let mut vars_map = Map::new();
    vars_map.insert("OS".to_string(), Value::from("Linux"));
    vars_map.insert("shell".to_string(), Value::from("bash"));
    let corpus_for_vars = match &ctx.corpus {
        Some(corpus) => {
            let mut joined = source_units.clone();
            joined.extend_from_slice(&units("\n"));
            joined.extend_from_slice(corpus);
            joined
        }
        None => source_units.clone(),
    };
    let const_pattern = format!(r"const{S}+([A-Z][A-Z0-9_]*){S}*={S}*([0-9][0-9_*{S_CHARS}+]*)");
    for m in re_match_all(&const_pattern, &corpus_for_vars)? {
        let key = lossy(&cap(&corpus_for_vars, &m, 1).unwrap_or_default());
        let raw = cap(&corpus_for_vars, &m, 2).unwrap_or_default();
        let clean = trim_units(&replace_literal(&raw, &units("_"), &[]));
        if re_test(&format!(r"\A[0-9*{S_CHARS}+]+\z"), &clean)? {
            let mut val = 0.0f64;
            for part in split_units(&clean, &units("+")) {
                let mut product = 1.0f64;
                for factor in split_units(&part, &units("*")) {
                    product *= js_number_str(&factor);
                }
                val += product;
            }
            if val.is_finite() {
                vars_map.insert(key, num_value(val));
            }
        }
    }
    let vars = Value::Object(vars_map);

    let txt_pattern =
        format!(r#"import{S}+([A-Za-z_$][A-Za-z0-9_$]*){S}+from{S}+"(\.\.?/[^"]+\.txt)""#);
    let txt_import = re_captures(&txt_pattern, &source_units)?;

    let mut description: Option<JStr> = None;
    let builder_pattern = format!(
        r#"const{S}+description{S}*={S}*(?:\([^)]*\){S}*=>{S}*)?\[((?s:.)*?)\]\.join\({S}*(?:"([^"]*)"|'([^']*)'){S}*\)"#
    );
    let builder = re_captures(&builder_pattern, &source_units)?;
    if let Some(builder) = &builder {
        let raw_joiner = cap(&source_units, builder, 2)
            .or_else(|| cap(&source_units, builder, 3))
            .unwrap_or_else(|| units(" "));
        let joiner = replace_literal(&raw_joiner, &units("\\n"), &units("\n"));
        let array_text = cap(&source_units, builder, 1).unwrap_or_default();
        let lit_pattern =
            format!(r#""((?:[^"\\]|\\{DOT})*)"|'((?:[^'\\]|\\{DOT})*)'|`((?:[^`\\]|\\{DOT})*)`"#);
        let mut parts: Vec<JStr> = Vec::new();
        for lm in re_match_all(&lit_pattern, &array_text)? {
            let raw = if let Some(dq) = cap(&array_text, &lm, 1) {
                unescape_literal(&dq)?
            } else {
                let other = cap(&array_text, &lm, 2)
                    .or_else(|| cap(&array_text, &lm, 3))
                    .unwrap_or_default();
                interpolate_template(&unescape_literal(&other)?, &vars)?
            };
            parts.push(raw);
        }
        if !parts.is_empty() {
            description = Some(join_units(&parts, &joiner));
        }
    } else {
        let tpl_pattern =
            format!(r"export{S}+const{S}+description{S}*={S}*`((?:[^`\\]|\\(?s:.))*)`");
        let dq_pattern =
            format!(r#"export{S}+const{S}+description{S}*={S}*"((?:[^"\\]|\\{DOT})*)""#);
        let sq_pattern = format!(r"export{S}+const{S}+description{S}*={S}*'((?:[^'\\]|\\{DOT})*)'");
        if let Some(tpl) = re_captures(&tpl_pattern, &source_units)? {
            let raw = cap(&source_units, &tpl, 1).unwrap_or_default();
            description = Some(interpolate_template(&unescape_literal(&raw)?, &vars)?);
        } else if let Some(dq) = re_captures(&dq_pattern, &source_units)? {
            let raw = cap(&source_units, &dq, 1).unwrap_or_default();
            description = Some(unescape_literal(&raw)?);
        } else if let Some(sq) = re_captures(&sq_pattern, &source_units)? {
            let raw = cap(&source_units, &sq, 1).unwrap_or_default();
            description = Some(interpolate_template(&unescape_literal(&raw)?, &vars)?);
        }
    }

    let short = |d: &Option<JStr>| d.as_ref().is_none_or(|d| d.len() < 20);
    if short(&description) {
        let add_pattern = format!(r"editor\.add\(\{{((?s:.)*?){B}input{S}*:");

        if let Some(add_block) = re_captures(&add_pattern, &source_units)? {
            let block = cap(&source_units, &add_block, 1).unwrap_or_default();
            // `/\bdescription\s*:\s*(?=\[)/` — lookahead via fancy-regex,
            // with JS's ASCII `\b` spelled as lookarounds.
            let start_pattern = format!(
                r"(?:(?<![A-Za-z0-9_])(?=[A-Za-z0-9_])|(?<=[A-Za-z0-9_])(?![A-Za-z0-9_]))description{S}*:{S}*(?=\[)"
            );
            let start = fancy_captures(&start_pattern, &block, 1)?;
            let at = start
                .as_ref()
                .and_then(|c| c.first().copied().flatten())
                .map(|(_, b)| b as i64)
                .unwrap_or(-1);
            let array = if at >= 0 {
                read_balanced(&block, at)
            } else {
                None
            };
            // `/^\s*\.join\(\s*(["'])(.*?)\1\s*\)/` — backreference.
            let join_pattern = format!(r#"\A{S}*\.join\({S}*(["'])({DOT}*?)\1{S}*\)"#);
            let join = match &array {
                Some(array) => {
                    let rest = &block[(at as usize + array.len()).min(block.len())..];
                    fancy_captures(&join_pattern, rest, 3)?.map(|caps| (caps, rest.to_vec()))
                }
                None => None,
            };
            if let (Some(array), Some((join_caps, rest))) = (&array, &join) {
                let mut parts: Vec<JStr> = Vec::new();
                let mut failed = false;
                for part in split_top_level(&js_slice(array, 1, Some(-1))) {
                    if let Some(literal) = read_string_literal(&part)? {
                        parts.push(interpolate_template(&literal, &vars)?);
                        continue;
                    }
                    let spread_pattern = format!(r"\A\.\.\.\({S}*codeMode{S}*\?{S}*");
                    let spread = re_captures(&spread_pattern, &part)?;
                    let first = spread.as_ref().and_then(|caps| {
                        let spread_len =
                            caps.first().copied().flatten().map(|(_, b)| b).unwrap_or(0);
                        read_balanced(&part, spread_len as i64).map(|first| (spread_len, first))
                    });
                    let second = match &first {
                        Some((spread_len, first)) => {
                            let tail = &part[(spread_len + first.len()).min(part.len())..];
                            let second_pattern = format!(r"\A{S}*:{S}*\[((?s:.)*)\]{S}*\)\z");
                            re_captures(&second_pattern, tail)?.map(|caps| (caps, tail.to_vec()))
                        }
                        None => None,
                    };
                    let Some((second_caps, tail)) = second else {
                        failed = true;
                        break;
                    };
                    let second_text = cap(&tail, &second_caps, 1).unwrap_or_default();
                    for item in split_top_level(&second_text) {
                        if let Some(text) = read_string_literal(&item)? {
                            parts.push(interpolate_template(&text, &vars)?);
                        }
                    }
                }
                if failed {
                    parts.clear();
                }
                if !parts.is_empty() {
                    let joiner_raw = cap(rest, join_caps, 2).unwrap_or_default();
                    description = Some(join_units(&parts, &unescape_literal(&joiner_raw)?));
                }
            }
            let desc_pattern = format!(
                r#"description{S}*:{S}*(?:"((?:[^"\\]|\\{DOT})*)"|'((?:[^'\\]|\\{DOT})*)'|`((?:[^`\\]|\\{DOT})*)`)"#
            );
            if description.as_ref().is_none_or(|d| d.is_empty())
                && let Some(desc_match) = re_captures(&desc_pattern, &block)?
            {
                description = Some(if let Some(dq) = cap(&block, &desc_match, 1) {
                    unescape_literal(&dq)?
                } else {
                    let other = cap(&block, &desc_match, 2)
                        .or_else(|| cap(&block, &desc_match, 3))
                        .unwrap_or_default();
                    interpolate_template(&unescape_literal(&other)?, &vars)?
                });
            }
        }
    }
    if short(&description)
        && let Some(txt) = &txt_import
    {
        let mut out = Map::new();
        out.insert("name".to_string(), name);
        out.insert("description".to_string(), Value::Null);
        out.insert(
            "descriptionFile".to_string(),
            str_value(&cap(&source_units, txt, 2).unwrap_or_default()),
        );
        out.insert(
            "descriptionVar".to_string(),
            str_value(&cap(&source_units, txt, 1).unwrap_or_default()),
        );
        out.insert("parameters".to_string(), Value::Null);
        return Ok(Value::Object(out));
    }
    if short(&description) {
        let from_add_pattern = format!(r#"description{S}*:{S}*"((?:[^"\\]|\\{DOT}){{20,}})""#);
        if let Some(from_add) = re_captures(&from_add_pattern, &source_units)? {
            let raw = cap(&source_units, &from_add, 1).unwrap_or_default();
            description = Some(replace_literal(&raw, &units("\\n"), &units("\n")));
        }
    }
    let Some(description) = description.filter(|d| d.len() >= 20) else {
        return Ok(Value::Null);
    };

    let Some(input_expr) = find_input_schema(&source_units)? else {
        return Ok(Value::Null);
    };
    let parsed = parse_schema_expr_inner(ctx, &str_value(&input_expr), &str_value(&source_units))?;
    let Some(parsed) = parsed else {
        return Ok(Value::Null);
    };
    if own_len(&parsed.properties) == 0 {
        return Ok(Value::Null);
    }
    let mut parameters = Map::new();
    parameters.insert("type".to_string(), Value::from("object"));
    parameters.insert(
        "properties".to_string(),
        Value::Object(strip_hidden(&parsed.properties)),
    );
    parameters.insert(
        "required".to_string(),
        Value::Array(
            parsed
                .required
                .iter()
                .map(|r| Value::from(r.as_str()))
                .collect(),
        ),
    );
    parameters.insert("additionalProperties".to_string(), Value::Bool(false));
    let mut out = Map::new();
    out.insert("name".to_string(), name);
    out.insert("description".to_string(), str_value(&description));
    out.insert("parameters".to_string(), Value::Object(parameters));
    Ok(Value::Object(out))
}

// --- exports -----------------------------------------------------------------

pub fn extract_tool_from_source(source: Value, fallback_name: Value) -> Result<Value, String> {
    let ctx = Ctx::snapshot();
    extract_tool_from_source_inner(&ctx, &source, &fallback_name)
}

pub fn parse_schema_expr(expr: Value, source: Value) -> Result<Value, String> {
    let ctx = Ctx::snapshot();
    let parsed = parse_schema_expr_inner(&ctx, &expr, &source)?;
    Ok(match parsed {
        Some(parsed) => Value::Object(struct_map(&parsed, false)),
        None => Value::Null,
    })
}

/// `vars`: `None` is an explicit JS `null`; `Some(undefined-marker)` is an
/// omitted/`undefined` argument, which takes the `schemaVars` default.
/// `depth`: `None` is omitted/`undefined`, defaulting to 0.
pub fn parse_field_schema(
    expr: Value,
    source: Value,
    vars: Value,
    depth: Option<f64>,
) -> Result<Value, String> {
    let ctx = Ctx::snapshot();
    let vars_arg = if is_undefined(&vars) {
        VarsArg::Default
    } else {
        VarsArg::Value(vars)
    };
    let parsed = parse_field_schema_inner(&ctx, &expr, &source, vars_arg, depth.unwrap_or(0.0))?;
    let mut out = Map::new();
    out.insert("required".to_string(), Value::Bool(parsed.required));
    out.insert("schema".to_string(), Value::Object(parsed.schema));
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Module state is global; serialize tests (with the cutover slice
    // tests, whose refresh extraction sets the schema corpus) and
    // reset it each time.
    fn lock() -> std::sync::MutexGuard<'static, ()> {
        let guard = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_state(None, None, None);
        guard
    }

    fn set_state(
        corpus: Option<String>,
        vars: Option<Value>,
        modules: Option<Vec<(String, String)>>,
    ) {
        with_state(|s| {
            s.schema_corpus = corpus;
            s.schema_vars = vars;
            s.schema_modules = modules;
        });
    }

    fn field(expr: &str) -> Value {
        parse_field_schema(Value::from(expr), Value::from(""), undefined(), None).unwrap()
    }

    #[test]
    fn trim_errors_are_bug_for_bug() {
        let _g = lock();
        assert_eq!(
            parse_field_schema(Value::Null, Value::from(""), Value::Null, None),
            Err("TypeError: Cannot read properties of null (reading 'trim')".to_string())
        );
        assert_eq!(
            parse_field_schema(undefined(), Value::from(""), Value::Null, None),
            Err("TypeError: Cannot read properties of undefined (reading 'trim')".to_string())
        );
        assert_eq!(
            parse_field_schema(Value::from(42), Value::from(""), Value::Null, Some(10.0)),
            Err("TypeError: expr.trim is not a function".to_string())
        );
        assert_eq!(
            field("x"),
            json!({"required": true, "schema": {"type": "string"}})
        );
    }

    #[test]
    fn field_types_and_optionality() {
        let _g = lock();
        assert_eq!(
            field("Schema.optional(Schema.Number)"),
            json!({"required": false, "schema": {"type": "number"}})
        );
        assert_eq!(
            field("Schema.Array(Schema.String)"),
            json!({"required": true, "schema": {"type": "array", "items": {"type": "string"}}})
        );
        assert_eq!(
            field("Schema.Literals([\"a\", 'b'])"),
            json!({"required": true, "schema": {"type": "string", "enum": ["a", "b"]}})
        );
        assert_eq!(
            field("PageInput.fields.offset"),
            json!({"required": false, "schema": {"type": "integer", "minimum": 0}})
        );
        assert_eq!(
            field("Schema.String.pipe(Schema.optional)"),
            json!({"required": false, "schema": {"type": "string"}})
        );
    }

    #[test]
    fn annotate_interpolation_and_vars_defaulting() {
        let _g = lock();
        let expr = "Schema.optionalKey(Schema.String.check(Schema.isMinLength(2))).annotate({ description: `hi ${WHO}` })";
        // Explicit vars.
        assert_eq!(
            parse_field_schema(
                Value::from(expr),
                Value::from(""),
                json!({"WHO": "bob"}),
                None,
            )
            .unwrap(),
            json!({"required": false, "schema": {"type": "string", "minLength": 2, "description": "hi bob"}})
        );
        // Explicit null: no default, no interpolation.
        set_state(None, Some(json!({"WHO": "state"})), None);
        let out =
            parse_field_schema(Value::from(expr), Value::from(""), Value::Null, None).unwrap();
        assert_eq!(out["schema"]["description"], json!("hi ${WHO}"));
        // Omitted (undefined): schemaVars default applies.
        let out =
            parse_field_schema(Value::from(expr), Value::from(""), undefined(), None).unwrap();
        assert_eq!(out["schema"]["description"], json!("hi state"));
        // Inherited properties are visible to interpolation.
        let out = parse_field_schema(
            Value::from("Schema.String.annotate({ description: '${toString}' })"),
            Value::from(""),
            json!({}),
            None,
        )
        .unwrap();
        assert_eq!(
            out["schema"]["description"],
            json!("function toString() { [native code] }")
        );
    }

    #[test]
    fn annotate_after_pipe_is_dropped() {
        let _g = lock();
        assert_eq!(
            field("Schema.Boolean.pipe(Schema.optional).annotate({ description: \"gone\" })"),
            json!({"required": false, "schema": {"type": "boolean"}})
        );
        assert_eq!(
            field("Schema.Boolean.annotate({ description: \"kept\" }).pipe(Schema.optional)"),
            json!({"required": false, "schema": {"type": "boolean", "description": "kept"}})
        );
    }

    #[test]
    fn timeout_alias_and_state_vars() {
        let _g = lock();
        assert_eq!(
            field("Timeout"),
            json!({"required": true, "schema": {"type": "number", "exclusiveMinimum": 0}})
        );
        set_state(
            Some("const Timeout = Schema.Finite.check(Schema.isLessThanOrEqualTo(30))".to_string()),
            Some(json!({"MAX_TIMEOUT_SECONDS": 99})),
            None,
        );
        // Alias expansion means the trailing Timeout override no longer
        // matches at the start of `core`; the state maximum wins over 30.
        assert_eq!(
            field("Timeout"),
            json!({"required": true, "schema": {"type": "number", "maximum": 99}})
        );
        assert_eq!(
            field("Schema.optionalKey(Timeout)"),
            json!({"required": false, "schema": {"type": "number", "maximum": 99}})
        );
    }

    #[test]
    fn schema_helper_expansion() {
        let _g = lock();
        let out = parse_field_schema(
            Value::from("helper(5)"),
            Value::from(
                "const helper = (n) => Schema.String.annotate({ description: `n=${n}` })\nconst x = 1",
            ),
            undefined(),
            None,
        )
        .unwrap();
        assert_eq!(
            out,
            json!({"required": true, "schema": {"type": "string", "description": "n=5"}})
        );
    }

    #[test]
    fn parse_schema_expr_forms() {
        let _g = lock();
        assert_eq!(
            parse_schema_expr(
                Value::from("Schema.Struct({ path: Schema.String })"),
                Value::from(""),
            )
            .unwrap(),
            json!({"properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": false})
        );
        assert_eq!(
            parse_schema_expr(
                Value::from("Schema.Struct(base)"),
                Value::from("const base = { a: Schema.Int, b: PageInput.fields.offset }"),
            )
            .unwrap(),
            json!({"properties": {"a": {"type": "integer"}, "b": {"type": "integer", "minimum": 0}}, "required": ["a"], "additionalProperties": false})
        );
        assert_eq!(
            parse_schema_expr(Value::from("Schema.String"), Value::from("")).unwrap(),
            Value::Null
        );
        // `__proto__` assignment sets the prototype: not an own property,
        // but the field is still listed as required.
        assert_eq!(
            parse_schema_expr(
                Value::from("Schema.Struct({ __proto__: Schema.String, a: Schema.Int })"),
                Value::from(""),
            )
            .unwrap(),
            json!({"properties": {"a": {"type": "integer"}}, "required": ["__proto__", "a"], "additionalProperties": false})
        );
        // A `$` in the referenced name is a regex end anchor, so it never
        // matches the declaration.
        assert_eq!(
            parse_schema_expr(
                Value::from("Schema.Struct(base$)"),
                Value::from("const base$ = { a: Schema.Int }"),
            )
            .unwrap(),
            Value::Null
        );
    }

    #[test]
    fn extract_tool_from_source_basic() {
        let _g = lock();
        let src = "\nexport const name = \"read\"\nexport const description = `Read a file or directory. Limit is ${FileSystem.DEFAULT_SEARCH_LIMIT} lines.`\nconst Input = Schema.Struct({\n  path: Schema.String.annotate({ description: \"File path\" }),\n  offset: Schema.optional(Schema.Number).annotate({ description: \"Start line\" }),\n  mode: Schema.Literals([\"a\", 'b']),\n  tags: Schema.Array(Schema.String),\n  nested: Schema.Array(Schema.Struct({\n    x: Schema.Boolean\n  })),\n})\neditor.add({ input: Input })\n";
        assert_eq!(
            extract_tool_from_source(Value::from(src), Value::from("read")).unwrap(),
            json!({
                "name": "read",
                "description": "Read a file or directory. Limit is ${FileSystem.DEFAULT_SEARCH_LIMIT} lines.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "File path"},
                        "offset": {"type": "number", "description": "Start line"},
                        "mode": {"type": "string", "enum": ["a", "b"]},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "nested": {"type": "array", "items": {"type": "object", "properties": {"x": {"type": "boolean"}}, "required": ["x"], "additionalProperties": false}}
                    },
                    "required": ["path", "mode", "tags", "nested"],
                    "additionalProperties": false
                }
            })
        );
        assert_eq!(
            extract_tool_from_source(Value::from("const x = 1"), Value::from("fallback")).unwrap(),
            Value::Null
        );
        assert_eq!(
            extract_tool_from_source(Value::from(0), Value::from("fallback")).unwrap(),
            Value::Null
        );
    }

    #[test]
    fn extract_builder_and_txt_import() {
        let _g = lock();
        let src = "export const name = \"x\"\nconst description = [\"First line here.\", \"\", 'Second ${OS} line.'].join(\"\\n\")\nexport const Input = Schema.Struct({ a: Schema.String })";
        let out = extract_tool_from_source(Value::from(src), Value::from("x")).unwrap();
        assert_eq!(
            out["description"],
            json!("First line here.\n\nSecond Linux line.")
        );
        let txt = "import DESCRIPTION from \"../patch.txt\"\nexport const name = \"patch\"\neditor.add({ description: DESCRIPTION, input: Schema.Struct({ a: Schema.String }) })";
        assert_eq!(
            extract_tool_from_source(Value::from(txt), Value::from("patch")).unwrap(),
            json!({"name": "patch", "description": null, "descriptionFile": "../patch.txt", "descriptionVar": "DESCRIPTION", "parameters": null})
        );
    }

    #[test]
    fn extract_add_block_description() {
        let _g = lock();
        // Lookahead + backreference path (fancy-regex).
        let src = "export const name = \"q\"\neditor.add({\n  description: [\"Ask the user a question\", \"with several options\"].join(' '),\n  input: Schema.Struct({ a: Schema.String }),\n})";
        let out = extract_tool_from_source(Value::from(src), Value::from("q")).unwrap();
        assert_eq!(
            out["description"],
            json!("Ask the user a question with several options")
        );
    }

    #[test]
    fn unescape_crlf_bug() {
        let _g = lock();
        // Literal `\r\n` (backslash r backslash n) in a description becomes
        // `r\n` as three characters, not a newline.
        assert_eq!(
            unescape_literal(&units("a\\r\\nb")).unwrap(),
            units("ar\\nb")
        );
        assert_eq!(unescape_literal(&units("a\\nb")).unwrap(), units("a\nb"));
        assert_eq!(unescape_literal(&units("a\\\\nb")).unwrap(), units("a\\nb"));
    }

    #[test]
    fn lone_surrogate_description() {
        let _g = lock();
        // Description length counts UTF-16 units; a lone surrogate in the
        // output travels as a $utf16 marker.
        let mut src_units =
            units("export const name = \"s\"\nexport const description = \"1234567890123456789");
        src_units.push(0xD800);
        src_units.extend_from_slice(&units(
            "\"\nexport const Input = Schema.Struct({ a: Schema.String })",
        ));
        let out = extract_tool_from_source(str_value(&src_units), Value::from("s")).unwrap();
        let expected: Vec<u16> = units("1234567890123456789")
            .into_iter()
            .chain([0xD800])
            .collect();
        assert_eq!(out["description"], crate::js::utf16_string(&expected));
    }

    #[test]
    fn module_namespace_resolution() {
        let _g = lock();
        set_state(
            None,
            None,
            Some(vec![(
                "Question".to_string(),
                "export const Prompt = Schema.Struct({ text: Schema.String })".to_string(),
            )]),
        );
        assert_eq!(
            field("Schema.Array(Question.Prompt)"),
            json!({"required": true, "schema": {"type": "array", "items": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": false}}})
        );
    }
}
