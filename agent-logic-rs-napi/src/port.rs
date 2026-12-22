//! Rust port of `adapter/agent-logic.ts` — the logic of
//! `original/src/agent-logic.ts` (ADR-015) with plainError/fromEngineFiles
//! inlined and browser clock/timers injected. The thin TS shim in the
//! desktop frontend supplies Date.now/setTimeout/clearTimeout and
//! re-exports the original API; every decision lives here.
//!
//! Values cross as serde_json::Value with rust-anything's one-key markers
//! ($undefined, $num, $map, ...). Object identity cannot cross, so
//! `clearSubmitted` takes the shim-computed `same` flag and other ===
//! checks on objects compare by value (the UI data is JSON-shaped).

#![forbid(unsafe_code)]

use serde_json::{Map, Value, json};
use std::cmp::Ordering;

fn undef() -> Value {
    crate::js::undefined()
}
fn is_undef(v: &Value) -> bool {
    crate::js::is_undefined(v)
}
fn is_nullish(v: &Value) -> bool {
    v.is_null() || is_undef(v)
}
/// The marker name/value when `v` is a one-key marker object.
fn marker(v: &Value) -> Option<(&str, &Value)> {
    let o = v.as_object()?;
    if o.len() != 1 {
        return None;
    }
    let (k, val) = o.iter().next()?;
    match k.as_str() {
        "$undefined" | "$utf16" | "$num" | "$bigint" | "$date" | "$regexp" | "$bytes"
        | "$buffer" | "$map" | "$set" => Some((k.as_str(), val)),
        _ => None,
    }
}
fn num_of(v: &Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return Some(n);
    }
    if let Some(("$num", s)) = marker(v) {
        return s.as_str().map(|s| s.parse::<f64>().unwrap_or(f64::NAN));
    }
    None
}
fn num_value(n: f64) -> Value {
    crate::js::number(n)
}
/// JS string value of `v` when it is a string (incl. $utf16, lossily).
fn as_str(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    if let Some(("$utf16", units)) = marker(v) {
        let units: Vec<u16> = units
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|u| u.as_u64().map(|u| u as u16))
                    .collect()
            })
            .unwrap_or_default();
        return Some(String::from_utf16_lossy(&units));
    }
    None
}
fn is_string(v: &Value) -> bool {
    v.is_string() || matches!(marker(v), Some(("$utf16", _)))
}
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            f != 0.0 && !f.is_nan()
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(_) => match marker(v) {
            Some(("$undefined", _)) => false,
            Some(("$num", _)) => {
                let f = num_of(v).unwrap_or(f64::NAN);
                f != 0.0 && !f.is_nan()
            }
            Some(("$bigint", s)) => s
                .as_str()
                .map(|s| s.trim_start_matches('-') != "0")
                .unwrap_or(true),
            Some(("$utf16", u)) => u.as_array().map(|a| !a.is_empty()).unwrap_or(false),
            _ => true,
        },
    }
}
fn type_err(msg: String) -> String {
    format!("TypeError: {msg}")
}
fn read_err(v: &Value, key: &str) -> String {
    let what = if v.is_null() { "null" } else { "undefined" };
    type_err(format!(
        "Cannot read properties of {what} (reading '{key}')"
    ))
}
/// `v[key]` with JS semantics for the shapes that reach here.
fn get(v: &Value, key: &str) -> Result<Value, String> {
    if is_nullish(v) {
        return Err(read_err(v, key));
    }
    Ok(opt_get(v, key))
}
/// `v?.key`: nullish yields undefined, never throws.
fn opt_get(v: &Value, key: &str) -> Value {
    if is_nullish(v) {
        return undef();
    }
    match v {
        Value::Object(o) => {
            if marker(v).is_some() {
                return undef();
            }
            o.get(key).cloned().unwrap_or_else(undef)
        }
        Value::Array(a) => {
            if key == "length" {
                return num_value(a.len() as f64);
            }
            match key.parse::<usize>() {
                Ok(i) if key == i.to_string() => a.get(i).cloned().unwrap_or_else(undef),
                _ => undef(),
            }
        }
        Value::String(s) => {
            if key == "length" {
                return num_value(s.encode_utf16().count() as f64);
            }
            match key.parse::<usize>() {
                Ok(i) if key == i.to_string() => {
                    let units: Vec<u16> = s.encode_utf16().collect();
                    units
                        .get(i)
                        .map(|u| crate::js::utf16_string(&[*u]))
                        .unwrap_or_else(undef)
                }
                _ => undef(),
            }
        }
        _ => undef(),
    }
}
fn opt_str(v: &Value, key: &str) -> Option<String> {
    as_str(&opt_get(v, key))
}
/// `recv.method(...)` where the method only exists on arrays.
fn array_method(v: &Value, recv: &str, method: &str) -> Result<Vec<Value>, String> {
    if is_nullish(v) {
        return Err(read_err(v, method));
    }
    match v.as_array() {
        Some(a) => Ok(a.clone()),
        None => Err(type_err(format!("{recv}.{method} is not a function"))),
    }
}
/// `for (const x of v)` / spread iteration.
fn iterable(v: &Value, name: &str) -> Result<Vec<Value>, String> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        Value::Object(_) => match marker(v) {
            Some(("$map", entries)) => Ok(entries.as_array().cloned().unwrap_or_default()),
            Some(("$set", items)) => Ok(items.as_array().cloned().unwrap_or_default()),
            Some(("$bytes", b)) | Some(("$buffer", b)) => {
                Ok(b.as_array().cloned().unwrap_or_default())
            }
            _ => Err(type_err(format!("{name} is not iterable"))),
        },
        _ => Err(type_err(format!("{name} is not iterable"))),
    }
}
/// `{...v}` as a fresh ordered map.
fn spread(v: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    match v {
        Value::Object(o) => {
            if marker(v).is_none() {
                for (k, val) in o {
                    out.insert(k.clone(), val.clone());
                }
            }
        }
        Value::Array(a) => {
            for (i, val) in a.iter().enumerate() {
                out.insert(i.to_string(), val.clone());
            }
        }
        Value::String(s) => {
            for (i, u) in s.encode_utf16().enumerate() {
                out.insert(i.to_string(), crate::js::utf16_string(&[u]));
            }
        }
        _ => {}
    }
    out
}
fn obj(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, val) in pairs {
        m.insert(k.to_string(), val);
    }
    Value::Object(m)
}
fn with_prop(base: &Value, key: &str, val: Value) -> Value {
    let mut m = spread(base);
    m.insert(key.to_string(), val);
    Value::Object(m)
}
/// JS `===` (objects by value; identity cannot cross the boundary).
fn strict_eq(a: &Value, b: &Value) -> bool {
    if is_undef(a) || is_undef(b) {
        return is_undef(a) && is_undef(b);
    }
    if let (Some(x), Some(y)) = (num_of(a), num_of(b)) {
        return x == y;
    }
    if is_string(a) && is_string(b) {
        return as_str(a) == as_str(b);
    }
    if let (Some(("$bigint", x)), Some(("$bigint", y))) = (marker(a), marker(b)) {
        return x == y;
    }
    a == b
}
fn same_value_zero(a: &Value, b: &Value) -> bool {
    strict_eq(a, b)
        || matches!((num_of(a), num_of(b)), (Some(x), Some(y)) if x.is_nan() && y.is_nan())
}
fn array_includes(a: &[Value], needle: &Value) -> bool {
    a.iter().any(|x| same_value_zero(x, needle))
}
/// JS `String(v)`.
fn to_string_js(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => crate::js::number_to_string(n.as_f64().unwrap_or(f64::NAN)),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                if is_nullish(x) {
                    String::new()
                } else {
                    to_string_js(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => match marker(v) {
            Some(("$undefined", _)) => "undefined".to_string(),
            Some(("$num", _)) => crate::js::number_to_string(num_of(v).unwrap_or(f64::NAN)),
            Some(("$bigint", s)) => s.as_str().unwrap_or("0").to_string(),
            Some(("$utf16", _)) => as_str(v).unwrap_or_default(),
            Some(("$date", s)) => s.as_str().unwrap_or("Invalid Date").to_string(),
            Some(("$regexp", r)) => {
                let src = r.get("source").and_then(|x| x.as_str()).unwrap_or("");
                let flags = r.get("flags").and_then(|x| x.as_str()).unwrap_or("");
                format!("/{src}/{flags}")
            }
            _ => "[object Object]".to_string(),
        },
    }
}
/// JS `Number(v)` for the shapes that reach here.
fn to_number_js(v: &Value) -> f64 {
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
        Value::String(s) => parse_js_number(s),
        Value::Array(_) => parse_js_number(&to_string_js(v)),
        Value::Object(_) => match marker(v) {
            Some(("$undefined", _)) => f64::NAN,
            Some(("$num", _)) => num_of(v).unwrap_or(f64::NAN),
            Some(("$bigint", s)) => s
                .as_str()
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(f64::NAN),
            Some(("$utf16", _)) => parse_js_number(&as_str(v).unwrap_or_default()),
            _ => f64::NAN,
        },
    }
}
fn parse_js_number(s: &str) -> f64 {
    let t = js_trim(s);
    if t.is_empty() {
        return 0.0;
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let lower = t.to_ascii_lowercase();
    for (prefix, radix) in [("0x", 16u32), ("0b", 2), ("0o", 8)] {
        if let Some(digits) = lower.strip_prefix(prefix) {
            if digits.is_empty() {
                return f64::NAN;
            }
            let mut acc = 0f64;
            for c in digits.chars() {
                match c.to_digit(radix) {
                    Some(d) => acc = acc * radix as f64 + d as f64,
                    None => return f64::NAN,
                }
            }
            return acc;
        }
    }
    // Decimal grammar only (Rust's parser also accepts "inf"/"NaN").
    let valid = {
        let b = t.as_bytes();
        let mut i = 0;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let mut digits = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
                digits += 1;
            }
        }
        if digits == 0 {
            false
        } else {
            if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                i += 1;
                if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                    i += 1;
                }
                let mut exp_digits = 0;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                    exp_digits += 1;
                }
                if exp_digits == 0 {
                    return f64::NAN;
                }
            }
            i == b.len()
        }
    };
    if valid {
        t.parse::<f64>().unwrap_or(f64::NAN)
    } else {
        f64::NAN
    }
}
/// JS relational comparison `a <= b` / `a < b` etc. via partial order:
/// strings compare by UTF-16 units, everything else numerically.
fn js_cmp(a: &Value, b: &Value) -> Option<Ordering> {
    if is_string(a) && is_string(b) {
        let (x, y) = (as_str(a)?, as_str(b)?);
        let xu: Vec<u16> = x.encode_utf16().collect();
        let yu: Vec<u16> = y.encode_utf16().collect();
        return Some(xu.cmp(&yu));
    }
    to_number_js(a).partial_cmp(&to_number_js(b))
}
fn js_le(a: &Value, b: &Value) -> bool {
    matches!(js_cmp(a, b), Some(Ordering::Less | Ordering::Equal))
}
/// JS `\s` / trim whitespace set.
fn is_js_space(c: char) -> bool {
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
}
fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_space)
}
fn js_lower(s: &str) -> String {
    s.to_lowercase()
}
/// `s.slice(start)` / `s.slice(start, end)` in UTF-16 units, as a Value
/// (a cut surrogate pair stays a $utf16 marker, as JS would hold it).
fn slice_units_value(s: &str, start: usize, end: Option<usize>) -> Value {
    let units: Vec<u16> = s.encode_utf16().collect();
    let end = end.unwrap_or(units.len()).min(units.len());
    let start = start.min(end);
    crate::js::utf16_string(&units[start..end])
}
/// `JSON.stringify(v)`; None where JS returns undefined.
fn json_stringify(v: &Value) -> Result<Option<String>, String> {
    fn write(v: &Value, out: &mut String) -> Result<bool, String> {
        // Ok(false) = undefined/function: dropped in objects, null in arrays.
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(&b.to_string()),
            Value::Number(n) => {
                let f = n.as_f64().unwrap_or(f64::NAN);
                if f.is_finite() {
                    out.push_str(&crate::js::number_to_string(f));
                } else {
                    out.push_str("null");
                }
            }
            Value::String(s) => write_json_string(s, out),
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let mut buf = String::new();
                    if write(x, &mut buf)? {
                        out.push_str(&buf);
                    } else {
                        out.push_str("null");
                    }
                }
                out.push(']');
            }
            Value::Object(o) => match marker(v) {
                Some(("$undefined", _)) => return Ok(false),
                Some(("$num", _)) => {
                    let f = num_of(v).unwrap_or(f64::NAN);
                    if f.is_finite() {
                        out.push_str(&crate::js::number_to_string(f));
                    } else {
                        out.push_str("null");
                    }
                }
                Some(("$bigint", _)) => {
                    return Err(type_err(
                        "Do not know how to serialize a BigInt".to_string(),
                    ));
                }
                Some(("$utf16", _)) => write_json_string(&as_str(v).unwrap_or_default(), out),
                Some(("$date", s)) => write_json_string(s.as_str().unwrap_or(""), out),
                Some(("$regexp", _)) | Some(("$map", _)) | Some(("$set", _)) => out.push_str("{}"),
                Some(("$bytes", b)) | Some(("$buffer", b)) => {
                    out.push('{');
                    if let Some(a) = b.as_array() {
                        for (i, x) in a.iter().enumerate() {
                            if i > 0 {
                                out.push(',');
                            }
                            out.push_str(&format!("\"{i}\":{}", to_string_js(x)));
                        }
                    }
                    out.push('}');
                }
                _ => {
                    out.push('{');
                    let mut first = true;
                    for (k, val) in o {
                        let mut buf = String::new();
                        if write(val, &mut buf)? {
                            if !first {
                                out.push(',');
                            }
                            first = false;
                            write_json_string(k, out);
                            out.push(':');
                            out.push_str(&buf);
                        }
                    }
                    out.push('}');
                }
            },
        }
        Ok(true)
    }
    fn write_json_string(s: &str, out: &mut String) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }
    let mut out = String::new();
    if write(v, &mut out)? {
        Ok(Some(out))
    } else {
        Ok(None)
    }
}

/// Port of `plainError` (`adapter/agent-logic.ts:24`).
pub fn plain_error(raw: Value) -> Result<String, String> {
    let text = if is_nullish(&raw) {
        String::new()
    } else {
        to_string_js(&raw)
    };
    let text = js_trim(&text).to_string();
    let Some(at) = text.find('{') else {
        return Ok(text);
    };
    let end = text.rfind('}').map(|i| i + 1).unwrap_or(0);
    if end <= at {
        return Ok(text);
    }
    let Ok(body) = serde_json::from_str::<Value>(&text[at..end]) else {
        return Ok(text);
    };
    let body_error = opt_get(&body, "error");
    let e = if truthy(&body)
        && matches!(&body_error, Value::Object(_) | Value::Array(_))
        && truthy(&body_error)
        && marker(&body_error).is_none()
    {
        body_error.clone()
    } else {
        body.clone()
    };
    let e_message = opt_get(&e, "message");
    let message = if let Some(m) = as_str(&e_message) {
        js_trim(&m).to_string()
    } else if let Some(m) = as_str(&body_error) {
        js_trim(&m).to_string()
    } else {
        String::new()
    };
    if message.is_empty() {
        return Ok(text);
    }
    let code_part = |a: &str, b: &str| {
        let x = opt_get(&e, a);
        if is_nullish(&x) { opt_get(&e, b) } else { x }
    };
    let code = [code_part("code", "status"), code_part("reason", "type")]
        .into_iter()
        .filter(|x| !is_nullish(x) && as_str(x).as_deref() != Some(""))
        .map(|x| to_string_js(&x))
        .collect::<Vec<_>>()
        .join(" ");
    let before_full = js_trim(&text[..at]);
    let before = before_full.trim_end_matches(|c: char| c == ':' || c == '(' || is_js_space(c));
    Ok(format!(
        "{}{message}{}",
        if before.is_empty() {
            String::new()
        } else {
            format!("{before}: ")
        },
        if code.is_empty() {
            String::new()
        } else {
            format!(" ({code})")
        }
    ))
}

fn from_engine_files_value(value: &Value) -> Vec<Value> {
    let Some(list) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in list {
        let mime = opt_get(f, "mime");
        let data = opt_get(f, "data");
        if let (Some(mime), Some(data)) = (as_str(&mime), as_str(&data)) {
            let name = opt_get(f, "name");
            let name = match as_str(&name) {
                Some(n) if !js_trim(&n).is_empty() => n,
                _ => "Attached file".to_string(),
            };
            out.push(json!({
                "name": name,
                "mime": js_lower(&mime),
                "data": data,
                "source": { "type": "inline" },
            }));
        }
    }
    out
}

/// Port of `fromEngineFiles` (`adapter/agent-logic.ts:39`).
pub fn from_engine_files(value: Value) -> Result<Value, String> {
    Ok(Value::Array(from_engine_files_value(&value)))
}

const MODES: [(&str, &str); 5] = [
    ("ask", "Ask for approval"),
    ("accept-edits", "Accept edits"),
    ("plan", "Plan"),
    ("rules", "Rules-based approvals"),
    ("full", "Full access"),
];

/// Port of `modes` (`adapter/agent-logic.ts:49`).
pub fn modes() -> Result<Value, String> {
    Ok(Value::Array(
        MODES
            .iter()
            .map(|(id, label)| json!({ "id": id, "label": label }))
            .collect(),
    ))
}

fn mode_label_str(id: &str) -> String {
    MODES
        .iter()
        .find(|(m, _)| *m == id)
        .map(|(_, label)| label.to_string())
        .unwrap_or_else(|| id.to_string())
}

/// Port of `modeLabel` (`adapter/agent-logic.ts:50`).
pub fn mode_label(id: String) -> Result<String, String> {
    Ok(mode_label_str(&id))
}

fn kind_of(item: &Value) -> Result<Value, String> {
    get(item, "kind")
}
fn kind_is(item: &Value, kind: &str) -> Result<bool, String> {
    Ok(as_str(&kind_of(item)?).as_deref() == Some(kind))
}

/// Port of `withChanges` (`adapter/agent-logic.ts:69`).
pub fn with_changes(items: Value, turns: Value) -> Result<Value, String> {
    let mut out: Vec<Value> = Vec::new();
    for item in array_method(&items, "items", "filter")? {
        if !kind_is(&item, "changes")? {
            out.push(item);
        }
    }
    for t in iterable(&turns, "turns")? {
        let message = get(&t, "message")?;
        let why = get(&t, "why")?;
        let mut card = Map::new();
        card.insert("kind".into(), json!("changes"));
        card.insert(
            "key".into(),
            Value::String(format!("changes:{}", to_string_js(&message))),
        );
        card.insert("message".into(), message.clone());
        card.insert("files".into(), get(&t, "files")?);
        card.insert(
            "undoable".into(),
            Value::Bool(!strict_eq(&get(&t, "undoable")?, &Value::Bool(false))),
        );
        if truthy(&why) {
            card.insert("why".into(), why);
        }
        let card = Value::Object(card);
        let mut at: Option<usize> = None;
        for (i, item) in out.iter().enumerate() {
            if strict_eq(&get(item, "key")?, &message) {
                at = Some(i);
                break;
            }
        }
        let mut next: Option<usize> = None;
        if let Some(at) = at {
            for (n, item) in out.iter().enumerate() {
                if n > at && kind_is(item, "user")? {
                    next = Some(n);
                    break;
                }
            }
        }
        match next {
            None => out.push(card),
            Some(n) => out.insert(n, card),
        }
    }
    Ok(Value::Array(out))
}

fn skills_of(list: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(items) = list.as_array() {
        let skills: Vec<Value> = items
            .iter()
            .filter_map(|k| {
                let id = opt_get(k, "id");
                as_str(&id).map(|id_str| {
                    let name = opt_get(k, "name");
                    let name = if truthy(&name) {
                        to_string_js(&name)
                    } else {
                        id_str.clone()
                    };
                    json!({ "id": id, "name": name })
                })
            })
            .collect();
        if !skills.is_empty() {
            out.insert("skills".into(), Value::Array(skills));
        }
    }
    out
}
fn text_of(content: &Value) -> String {
    if let Some(items) = content.as_array() {
        items
            .iter()
            .map(|c| opt_str(c, "text").unwrap_or_default())
            .collect()
    } else {
        as_str(content).unwrap_or_default()
    }
}
fn files_of(value: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    let files = from_engine_files_value(value);
    if !files.is_empty() {
        out.insert("files".into(), Value::Array(files));
    }
    out
}
fn failed_text(error: &Value) -> String {
    let why = if is_string(error) {
        error.clone()
    } else {
        let message = opt_get(error, "message");
        if truthy(&message) {
            message
        } else {
            opt_get(&opt_get(error, "data"), "message")
        }
    };
    if truthy(&why) {
        format!(
            "This turn failed: {}",
            plain_error(Value::String(to_string_js(&why))).unwrap_or_default()
        )
    } else {
        "This turn failed.".to_string()
    }
}

/// Port of `fromHistory` (`adapter/agent-logic.ts:87`).
pub fn from_history(messages: Value) -> Result<Value, String> {
    let list = if truthy(&messages) {
        iterable(&messages, "(messages || [])")?
    } else {
        Vec::new()
    };
    let mut out: Vec<Value> = Vec::new();
    for m in &list {
        let m_type = opt_str(m, "type");
        match m_type.as_deref() {
            Some("user") => {
                let text_raw = get(m, "text")?;
                let text = if is_nullish(&text_raw) {
                    text_of(&get(m, "content")?)
                } else {
                    to_string_js(&text_raw)
                };
                let mut item = Map::new();
                item.insert("kind".into(), json!("user"));
                item.insert("key".into(), get(m, "id")?);
                item.insert("text".into(), Value::String(text));
                for (k, v) in files_of(&get(m, "files")?) {
                    item.insert(k, v);
                }
                for (k, v) in skills_of(&get(m, "skills")?) {
                    item.insert(k, v);
                }
                out.push(Value::Object(item));
            }
            Some("assistant") => {
                let content = get(m, "content")?;
                let content = if truthy(&content) {
                    array_method(&content, "(m.content || [])", "forEach")?
                } else {
                    Vec::new()
                };
                let id = get(m, "id")?;
                let (mut text_n, mut reasoning_n) = (0u64, 0u64);
                for (i, c) in content.iter().enumerate() {
                    let c_type = opt_str(c, "type");
                    let key = match c_type.as_deref() {
                        Some("text") => {
                            let k = format!("{}:t{text_n}", to_string_js(&id));
                            text_n += 1;
                            k
                        }
                        Some("reasoning") => {
                            let k = format!("{}:r{reasoning_n}", to_string_js(&id));
                            reasoning_n += 1;
                            k
                        }
                        _ => format!("{}:{i}", to_string_js(&id)),
                    };
                    match c_type.as_deref() {
                        Some("text") => {
                            if let Some(text) = opt_str(c, "text") {
                                out.push(json!({ "kind": "text", "key": key, "text": text }));
                            }
                        }
                        Some("reasoning") => {
                            if let Some(text) = opt_str(c, "text") {
                                out.push(json!({
                                    "kind": "reasoning", "key": key, "text": text, "done": true
                                }));
                            }
                        }
                        Some("tool") => {
                            let state = opt_get(c, "state");
                            let st = if truthy(&state) { state } else { json!({}) };
                            let status = match opt_str(&st, "status").as_deref() {
                                Some("completed") => "done",
                                Some("error") | Some("failed") => "failed",
                                _ => "running",
                            };
                            let c_id = opt_get(c, "id");
                            let name = opt_get(c, "name");
                            let error = opt_get(&st, "error");
                            let error_message = opt_get(&error, "message");
                            let error = if truthy(&error_message) {
                                error_message
                            } else if is_string(&error) {
                                error
                            } else {
                                undef()
                            };
                            let mut item = Map::new();
                            item.insert("kind".into(), json!("tool"));
                            item.insert(
                                "key".into(),
                                if truthy(&c_id) {
                                    c_id
                                } else {
                                    Value::String(key)
                                },
                            );
                            item.insert(
                                "name".into(),
                                if truthy(&name) { name } else { json!("tool") },
                            );
                            item.insert("input".into(), opt_get(&st, "input"));
                            item.insert("metadata".into(), opt_get(&st, "metadata"));
                            item.insert("status".into(), json!(status));
                            item.insert(
                                "output".into(),
                                Value::String(text_of(&opt_get(&st, "content"))),
                            );
                            item.insert("error".into(), error);
                            out.push(Value::Object(item));
                        }
                        _ => {}
                    }
                }
            }
            Some("idle") => {
                let outcome = opt_str(m, "outcome");
                if outcome.as_deref() == Some("failed") || outcome.as_deref() == Some("interrupted")
                {
                    let failed = outcome.as_deref() == Some("failed");
                    out.push(json!({
                        "kind": "note",
                        "key": get(m, "id")?,
                        "tone": if failed { "bad" } else { "info" },
                        "text": if failed { failed_text(&get(m, "error")?) } else { "Stopped.".to_string() },
                    }));
                }
            }
            Some("agent-switched") => {
                let agent = opt_get(m, "agent");
                let mode = as_str(&agent).and_then(|a| {
                    [
                        ("polygate-ask", "ask"),
                        ("polygate-accept-edits", "accept-edits"),
                        ("polygate-plan", "plan"),
                        ("polygate-rules", "rules"),
                        ("polygate-full", "full"),
                    ]
                    .iter()
                    .find(|(k, _)| *k == a)
                    .map(|(_, v)| *v)
                });
                if let Some(mode) = mode.filter(|mode| *mode != "full") {
                    {
                        out.push(json!({
                            "kind": "note",
                            "key": get(m, "id")?,
                            "tone": "info",
                            "text": format!("Mode: {}", mode_label_str(mode)),
                        }));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(Value::Array(out))
}

fn inbox_item(id: &Value, item: &Value) -> Option<Value> {
    if opt_str(item, "type").as_deref() != Some("user") {
        return None;
    }
    let payload = opt_get(item, "payload");
    let text = opt_get(&payload, "text");
    let mut out = Map::new();
    out.insert(
        "kind".into(),
        json!(if opt_str(item, "delivery").as_deref() == Some("queue") {
            "queued"
        } else {
            "user"
        }),
    );
    out.insert("key".into(), id.clone());
    out.insert(
        "text".into(),
        Value::String(if is_nullish(&text) {
            String::new()
        } else {
            to_string_js(&text)
        }),
    );
    for (k, v) in files_of(&opt_get(&payload, "files")) {
        out.insert(k, v);
    }
    for (k, v) in skills_of(&opt_get(&payload, "skills")) {
        out.insert(k, v);
    }
    Some(Value::Object(out))
}

/// Port of `fromInbox` (`adapter/agent-logic.ts:113`).
pub fn from_inbox(list: Value) -> Result<Value, String> {
    let items = if truthy(&list) {
        array_method(&list, "(list || [])", "flatMap")?
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for x in &items {
        let id = opt_get(x, "id");
        let id = if truthy(&id) {
            to_string_js(&id)
        } else {
            String::new()
        };
        if let Some(item) = inbox_item(&Value::String(id), x)
            && truthy(&opt_get(&item, "key"))
        {
            out.push(item);
        }
    }
    Ok(Value::Array(out))
}

/// Port of `isQueued` (`adapter/agent-logic.ts:119`).
pub fn is_queued(i: Value) -> Result<bool, String> {
    kind_is(&i, "queued")
}

/// Port of `clearSubmitted` (`adapter/agent-logic.ts:121`).
pub fn clear_submitted(
    current: Value,
    submitted: Value,
    empty: Value,
    revision: f64,
    submitted_revision: f64,
    same: Option<bool>,
) -> Result<Value, String> {
    let same = same.unwrap_or_else(|| strict_eq(&current, &submitted));
    Ok(if revision == submitted_revision && same {
        empty
    } else {
        current
    })
}

/// Port of `currentTrustReport` (`adapter/agent-logic.ts:123`).
pub fn current_trust_report(report: Value, request: f64, current: f64) -> Result<Value, String> {
    Ok(if request == current {
        report
    } else {
        Value::Null
    })
}

/// `session.(text|reasoning).<suffix>` exact-shape check (the regexes).
fn session_part_type(type_str: &str, suffix: &str) -> bool {
    type_str == format!("session.text.{suffix}")
        || type_str == format!("session.reasoning.{suffix}")
}
/// `${data.assistantMessageID}:${'r'|'t'}${data.ordinal ?? 0}` for an event.
fn event_part_key(e: &Value) -> Result<String, String> {
    let data = get(e, "data")?;
    let type_v = get(e, "type")?;
    let reasoning = match as_str(&type_v) {
        Some(t) => t.contains("reasoning"),
        None => match type_v.as_array() {
            Some(a) => array_includes(a, &json!("reasoning")),
            None => return Err(type_err("e.type.includes is not a function".to_string())),
        },
    };
    let ordinal = opt_get(&data, "ordinal");
    Ok(format!(
        "{}:{}{}",
        to_string_js(&opt_get(&data, "assistantMessageID")),
        if reasoning { "r" } else { "t" },
        if is_nullish(&ordinal) {
            "0".to_string()
        } else {
            to_string_js(&ordinal)
        }
    ))
}

/// Port of `snapshotEvents` (`adapter/agent-logic.ts:125`).
pub fn snapshot_events(snapshot: Value, events: Value) -> Result<Value, String> {
    let mut keys: Vec<Value> = Vec::new();
    for item in array_method(&snapshot, "snapshot", "map")? {
        keys.push(get(&item, "key")?);
    }
    let event_list = array_method(&events, "events", "filter")?;
    let mut ended: Vec<String> = Vec::new();
    for e in &event_list {
        let type_str = to_string_js(&get(e, "type")?);
        if session_part_type(&type_str, "ended") && is_string(&opt_get(&get(e, "data")?, "text")) {
            ended.push(event_part_key(e)?);
        }
    }
    let mut refresh = false;
    let mut safe = Vec::new();
    for e in &event_list {
        let type_str = to_string_js(&get(e, "type")?);
        if !session_part_type(&type_str, "delta") {
            safe.push(e.clone());
            continue;
        }
        let key = event_part_key(e)?;
        if ended.contains(&key) {
            continue;
        }
        if !keys
            .iter()
            .any(|k| same_value_zero(k, &Value::String(key.clone())))
        {
            safe.push(e.clone());
            continue;
        }
        refresh = true;
    }
    Ok(json!({ "events": safe, "refresh": refresh }))
}

struct Reconnect {
    generation: f64,
    epoch: Value,
    seq: Value,
    syncing: bool,
    buffered: Vec<Value>,
    parts: Vec<Value>,
    fresh: Vec<Value>,
    overflow: bool,
    authoritative: Vec<(Value, Value)>,
}
fn set_add(set: &mut Vec<Value>, key: Value) {
    if !set.iter().any(|k| same_value_zero(k, &key)) {
        set.push(key);
    }
}
fn set_has(set: &[Value], key: &Value) -> bool {
    set.iter().any(|k| same_value_zero(k, key))
}
fn set_delete(set: &mut Vec<Value>, key: &Value) {
    set.retain(|k| !same_value_zero(k, key));
}
fn map_set(map: &mut Vec<(Value, Value)>, key: Value, value: Value) {
    if let Some(slot) = map.iter_mut().find(|(k, _)| same_value_zero(k, &key)) {
        slot.1 = value;
    } else {
        map.push((key, value));
    }
}
impl Reconnect {
    fn from_state(state: &Value) -> Reconnect {
        let s = if matches!(state, Value::Object(_) | Value::Array(_)) {
            state.clone()
        } else {
            json!({})
        };
        let mut parts = Vec::new();
        if let Some(a) = opt_get(&s, "parts").as_array() {
            for x in a {
                set_add(&mut parts, x.clone());
            }
        }
        let mut fresh = Vec::new();
        if let Some(a) = opt_get(&s, "fresh").as_array() {
            for x in a {
                set_add(&mut fresh, x.clone());
            }
        }
        let mut authoritative = Vec::new();
        if let Some(a) = opt_get(&s, "authoritative").as_array() {
            for p in a {
                if let Some(pair) = p.as_array()
                    && pair.len() >= 2
                {
                    map_set(&mut authoritative, pair[0].clone(), pair[1].clone());
                }
            }
        }
        Reconnect {
            generation: num_of(&opt_get(&s, "generation")).unwrap_or(0.0),
            epoch: {
                let e = opt_get(&s, "epoch");
                if is_string(&e) { e } else { json!("") }
            },
            seq: num_of(&opt_get(&s, "seq"))
                .map(num_value)
                .unwrap_or_else(|| json!(0)),
            syncing: truthy(&opt_get(&s, "syncing")),
            buffered: opt_get(&s, "buffered")
                .as_array()
                .cloned()
                .unwrap_or_default(),
            parts,
            fresh,
            overflow: truthy(&opt_get(&s, "overflow")),
            authoritative,
        }
    }
    fn serialize(&self) -> Value {
        json!({
            "generation": num_value(self.generation),
            "epoch": self.epoch,
            "seq": self.seq,
            "syncing": self.syncing,
            "buffered": self.buffered,
            "parts": self.parts,
            "fresh": self.fresh,
            "overflow": self.overflow,
            "authoritative": self.authoritative.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
        })
    }
    fn part(&self, e: &Value) -> Result<String, String> {
        let type_str = to_string_js(&get(e, "type")?);
        if type_str.starts_with("session.text.") || type_str.starts_with("session.reasoning.") {
            event_part_key(e)
        } else {
            Ok(String::new())
        }
    }
    fn filter(&mut self, event: &Value) -> Result<Value, String> {
        let key = Value::String(self.part(event)?);
        let type_str = to_string_js(&get(event, "type")?);
        if session_part_type(&type_str, "started") && !set_has(&self.parts, &key) {
            set_add(&mut self.fresh, key.clone());
        }
        if session_part_type(&type_str, "ended")
            && is_string(&opt_get(&get(event, "data")?, "text"))
        {
            set_add(&mut self.parts, key.clone());
            set_delete(&mut self.fresh, &key);
            map_set(&mut self.authoritative, key, event.clone());
            return Ok(obj(vec![
                ("event", event.clone()),
                ("refresh", Value::Bool(false)),
            ]));
        }
        if session_part_type(&type_str, "delta")
            && (set_has(&self.parts, &key) || !set_has(&self.fresh, &key))
        {
            set_add(&mut self.parts, key);
            return Ok(json!({ "refresh": true }));
        }
        Ok(obj(vec![
            ("event", event.clone()),
            ("refresh", Value::Bool(false)),
        ]))
    }
}

/// Port of `reconnectNew` (`adapter/agent-logic.ts:145`).
pub fn reconnect_new() -> Result<Value, String> {
    Ok(json!({
        "generation": 0, "epoch": "", "seq": 0, "syncing": true,
        "buffered": [], "parts": [], "fresh": [], "overflow": false, "authoritative": [],
    }))
}

/// Port of `reconnectBegin` (`adapter/agent-logic.ts:205`).
pub fn reconnect_begin(state: Value) -> Result<Value, String> {
    let mut m = Reconnect::from_state(&state);
    m.syncing = true;
    m.generation += 1.0;
    Ok(obj(vec![
        ("state", m.serialize()),
        ("generation", num_value(m.generation)),
    ]))
}

/// Port of `reconnectInvalidate` (`adapter/agent-logic.ts:206`).
pub fn reconnect_invalidate(state: Value, clear: Option<bool>) -> Result<Value, String> {
    let mut m = Reconnect::from_state(&state);
    m.syncing = true;
    if clear.unwrap_or(false) {
        m.authoritative.clear();
        m.buffered.clear();
    }
    m.generation += 1.0;
    Ok(obj(vec![
        ("state", m.serialize()),
        ("generation", num_value(m.generation)),
    ]))
}

/// Port of `reconnectReceive` (`adapter/agent-logic.ts:207`).
pub fn reconnect_receive(state: Value, event: Value) -> Result<Value, String> {
    let mut m = Reconnect::from_state(&state);
    let cursor = get(&event, "controller")?;
    if truthy(&cursor) {
        let cursor_epoch = opt_get(&cursor, "epoch");
        let cursor_seq = opt_get(&cursor, "seq");
        if strict_eq(&cursor_epoch, &m.epoch) && js_le(&cursor_seq, &m.seq) {
            return Ok(obj(vec![
                ("state", m.serialize()),
                ("result", json!({ "refresh": false })),
            ]));
        }
        if !strict_eq(&cursor_epoch, &m.epoch) {
            m.epoch = cursor_epoch;
            m.seq = json!(0);
            m.authoritative.clear();
        }
        m.seq = cursor_seq;
    }
    if m.syncing {
        m.buffered.push(event);
        if m.buffered.len() > 4096 {
            m.buffered.remove(0);
            m.overflow = true;
        }
        return Ok(obj(vec![
            ("state", m.serialize()),
            ("result", json!({ "refresh": false })),
        ]));
    }
    let result = m.filter(&event)?;
    Ok(obj(vec![("state", m.serialize()), ("result", result)]))
}

/// Port of `reconnectInstall` (`adapter/agent-logic.ts:208`).
pub fn reconnect_install(
    state: Value,
    request: f64,
    snapshot: Value,
    boundary: Value,
) -> Result<Value, String> {
    let mut m = Reconnect::from_state(&state);
    if request != m.generation {
        return Ok(obj(vec![("state", m.serialize()), ("result", Value::Null)]));
    }
    let mut parts = Vec::new();
    for item in array_method(&snapshot, "snapshot", "filter")? {
        if kind_is(&item, "text")? || kind_is(&item, "reasoning")? {
            set_add(&mut parts, get(&item, "key")?);
        }
    }
    m.parts = parts;
    m.fresh = Vec::new();
    let mut events: Vec<Value> = Vec::new();
    for (_, event) in &m.authoritative {
        if strict_eq(
            &opt_get(&opt_get(event, "controller"), "epoch"),
            &get(&boundary, "epoch")?,
        ) {
            events.push(event.clone());
        }
    }
    for event in events.clone() {
        let key = m.part(&event)?;
        set_add(&mut m.parts, Value::String(key));
    }
    let mut refresh = if m.overflow {
        Value::Bool(true)
    } else {
        let interrupted = get(&boundary, "interrupted")?;
        if truthy(&interrupted) {
            interrupted
        } else {
            Value::Bool(!truthy(&get(&boundary, "connected")?))
        }
    };
    let buffered = m.buffered.clone();
    for event in &buffered {
        if as_str(&get(event, "type")?).as_deref() == Some("agent.state") {
            continue;
        }
        let controller = opt_get(event, "controller");
        let c_epoch = opt_get(&controller, "epoch");
        if !is_undef(&c_epoch) && !strict_eq(&c_epoch, &get(&boundary, "epoch")?) {
            continue;
        }
        let c_seq = opt_get(&controller, "seq");
        let type_str = to_string_js(&get(event, "type")?);
        if js_le(&c_seq, &get(&boundary, "before")?) {
            if session_part_type(&type_str, "ended") {
                let next = m.filter(event)?;
                let next_event = opt_get(&next, "event");
                if truthy(&next_event) {
                    events.push(next_event);
                }
            } else {
                refresh = Value::Bool(true);
            }
            continue;
        }
        if js_le(&c_seq, &get(&boundary, "after")?) && !session_part_type(&type_str, "ended") {
            let key = m.part(event)?;
            if !key.is_empty() {
                set_add(&mut m.parts, Value::String(key));
            }
            refresh = Value::Bool(true);
            continue;
        }
        let next = m.filter(event)?;
        let next_event = opt_get(&next, "event");
        if truthy(&next_event) {
            events.push(next_event);
        }
        if !truthy(&refresh) && truthy(&opt_get(&next, "refresh")) {
            refresh = Value::Bool(true);
        }
    }
    m.epoch = get(&boundary, "epoch")?;
    let mut seq = to_number_js(&get(&boundary, "after")?);
    for event in &buffered {
        if strict_eq(&opt_get(&opt_get(event, "controller"), "epoch"), &m.epoch) {
            let s = to_number_js(&opt_get(&opt_get(event, "controller"), "seq"));
            seq = js_math_max(seq, s);
        }
    }
    m.seq = num_value(seq);
    m.buffered = Vec::new();
    m.overflow = false;
    m.syncing = false;
    Ok(obj(vec![
        ("state", m.serialize()),
        (
            "result",
            obj(vec![("events", Value::Array(events)), ("refresh", refresh)]),
        ),
    ]))
}

fn js_math_max(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == 0.0 && b == 0.0 {
        if a.is_sign_positive() || b.is_sign_positive() {
            0.0
        } else {
            -0.0
        }
    } else {
        a.max(b)
    }
}

struct Repair {
    pending: bool,
    running: bool,
    closed: bool,
    ended: bool,
    last_delta: Option<f64>,
    retry_at: f64,
    failures: f64,
}
impl Repair {
    fn from_state(state: &Value) -> Repair {
        let s = if matches!(state, Value::Object(_) | Value::Array(_)) {
            state.clone()
        } else {
            json!({})
        };
        Repair {
            pending: truthy(&opt_get(&s, "pending")),
            running: truthy(&opt_get(&s, "running")),
            closed: truthy(&opt_get(&s, "closed")),
            ended: truthy(&opt_get(&s, "ended")),
            last_delta: num_of(&opt_get(&s, "lastDelta")),
            retry_at: num_of(&opt_get(&s, "retryAt")).unwrap_or(0.0),
            failures: num_of(&opt_get(&s, "failures")).unwrap_or(0.0),
        }
    }
    fn serialize(&self) -> Value {
        json!({
            "pending": self.pending,
            "running": self.running,
            "closed": self.closed,
            "ended": self.ended,
            "lastDelta": self.last_delta.map(num_value).unwrap_or(Value::Null),
            "retryAt": num_value(self.retry_at),
            "failures": num_value(self.failures),
        })
    }
    fn arm(&self, now: f64) -> Value {
        if self.closed || self.running || !self.pending || self.failures > 3.0 {
            return Value::Null;
        }
        let quiet = if self.ended {
            0.0
        } else {
            self.last_delta.unwrap_or(f64::NEG_INFINITY) + 500.0 - now
        };
        num_value(js_math_max(js_math_max(0.0, self.retry_at - now), quiet))
    }
    fn out(&self, wait: Value) -> Value {
        obj(vec![("state", self.serialize()), ("wait", wait)])
    }
}

/// Port of `repairNew` (`adapter/agent-logic.ts:227`).
pub fn repair_new() -> Result<Value, String> {
    Ok(json!({
        "pending": false, "running": false, "closed": false, "ended": false,
        "lastDelta": null, "retryAt": 0, "failures": 0,
    }))
}

/// Port of `repairDelta` (`adapter/agent-logic.ts:231`).
pub fn repair_delta(state: Value, now: f64) -> Result<Value, String> {
    let mut r = Repair::from_state(&state);
    r.last_delta = Some(now);
    r.ended = false;
    let wait = if r.pending { r.arm(now) } else { Value::Null };
    Ok(r.out(wait))
}

/// Port of `repairRequest` (`adapter/agent-logic.ts:232`).
pub fn repair_request(state: Value, immediate: bool, now: f64) -> Result<Value, String> {
    let mut r = Repair::from_state(&state);
    r.pending = true;
    if immediate {
        r.ended = true;
    }
    let wait = r.arm(now);
    Ok(r.out(wait))
}

/// Port of `repairBegin` (`adapter/agent-logic.ts:233`).
pub fn repair_begin(state: Value) -> Result<Value, String> {
    let mut r = Repair::from_state(&state);
    r.running = true;
    r.pending = false;
    Ok(r.out(Value::Null))
}

/// Port of `repairComplete` (`adapter/agent-logic.ts:234`).
pub fn repair_complete(state: Value, ambiguous: bool, now: f64) -> Result<Value, String> {
    let mut r = Repair::from_state(&state);
    r.running = false;
    r.failures = 0.0;
    r.retry_at = 0.0;
    r.pending = r.pending || ambiguous;
    let wait = r.arm(now);
    Ok(r.out(wait))
}

/// Port of `repairFailed` (`adapter/agent-logic.ts:235`).
pub fn repair_failed(state: Value, now: f64) -> Result<Value, String> {
    let mut r = Repair::from_state(&state);
    r.running = false;
    r.pending = true;
    r.failures += 1.0;
    r.retry_at = now + 1000.0 * 2f64.powf(r.failures - 1.0);
    let wait = r.arm(now);
    Ok(r.out(wait))
}

/// Port of `repairDispose` (`adapter/agent-logic.ts:236`).
pub fn repair_dispose(state: Value) -> Result<Value, String> {
    let mut r = Repair::from_state(&state);
    r.closed = true;
    Ok(r.out(Value::Null))
}

/// Port of `repairFire` (`adapter/agent-logic.ts:237`).
pub fn repair_fire(state: Value) -> Result<Value, String> {
    let r = Repair::from_state(&state);
    Ok(obj(vec![
        ("state", r.serialize()),
        ("refresh", Value::Bool(true)),
    ]))
}

fn join_js(list: &Value, recv: &str, sep: &str) -> Result<String, String> {
    let items = array_method(list, recv, "join")?;
    Ok(items
        .iter()
        .map(|x| {
            if is_nullish(x) {
                String::new()
            } else {
                to_string_js(x)
            }
        })
        .collect::<Vec<_>>()
        .join(sep))
}
fn into_conversation(items: &Value, key: &Value) -> Result<Value, String> {
    let list = array_method(items, "items", "findIndex")?;
    let mut found: Option<usize> = None;
    for (i, x) in list.iter().enumerate() {
        if strict_eq(&get(x, "key")?, key) && kind_is(x, "queued")? {
            found = Some(i);
            break;
        }
    }
    let Some(i) = found else {
        return Ok(items.clone());
    };
    let mut out: Vec<Value> = list
        .iter()
        .enumerate()
        .filter(|(n, _)| *n != i)
        .map(|(_, x)| x.clone())
        .collect();
    out.push(with_prop(&list[i], "kind", json!("user")));
    Ok(Value::Array(out))
}

/// Port of `applyEvent` (`adapter/agent-logic.ts:239`).
pub fn apply_event(items: Value, e: Value) -> Result<Value, String> {
    let d_raw = opt_get(&e, "data");
    let d = if truthy(&d_raw) { d_raw } else { json!({}) };
    let upsert = |items: &Value,
                  key: &Value,
                  make: Value,
                  change: &dyn Fn(&Value) -> Result<Value, String>|
     -> Result<Value, String> {
        let list = array_method(items, "items", "findIndex")?;
        let mut found: Option<usize> = None;
        for (i, x) in list.iter().enumerate() {
            if strict_eq(&get(x, "key")?, key) {
                found = Some(i);
                break;
            }
        }
        match found {
            None => {
                let mut out = list;
                out.push(change(&make)?);
                Ok(Value::Array(out))
            }
            Some(i) => {
                let mut out = list.clone();
                out[i] = change(&list[i])?;
                Ok(Value::Array(out))
            }
        }
    };
    let part = |kind: &str| -> String {
        let ordinal = opt_get(&d, "ordinal");
        format!(
            "{}:{kind}{}",
            to_string_js(&opt_get(&d, "assistantMessageID")),
            if is_nullish(&ordinal) {
                "0".to_string()
            } else {
                to_string_js(&ordinal)
            }
        )
    };
    let items_len = items.as_array().map(|a| a.len()).unwrap_or(0);
    match opt_str(&e, "type").as_deref() {
        Some("session.inbox.enqueued") => {
            let inbox_id = opt_get(&d, "inboxID");
            let next = inbox_item(&inbox_id, &opt_get(&d, "item"));
            let Some(next) = next else {
                return Ok(items);
            };
            let list = array_method(&items, "items", "some")?;
            for x in &list {
                if strict_eq(&get(x, "key")?, &inbox_id) {
                    return Ok(items);
                }
            }
            let mut out = list;
            out.push(next);
            Ok(Value::Array(out))
        }
        Some("session.inbox.delivered") => into_conversation(&items, &opt_get(&d, "inboxID")),
        Some("session.inbox.cancelled") => {
            let inbox_id = opt_get(&d, "inboxID");
            let list = array_method(&items, "items", "findIndex")?;
            let mut found = None;
            for (i, x) in list.iter().enumerate() {
                if strict_eq(&get(x, "key")?, &inbox_id)
                    && (kind_is(x, "queued")? || kind_is(x, "user")?)
                {
                    found = Some(i);
                    break;
                }
            }
            match found {
                None => Ok(items),
                Some(i) => Ok(Value::Array(
                    list.into_iter()
                        .enumerate()
                        .filter(|(n, _)| *n != i)
                        .map(|(_, x)| x)
                        .collect(),
                )),
            }
        }
        Some("session.inbox.delivery.changed") => {
            let inbox_id = opt_get(&d, "inboxID");
            if opt_str(&d, "delivery").as_deref() == Some("steer") {
                return into_conversation(&items, &inbox_id);
            }
            let list = array_method(&items, "items", "findIndex")?;
            let mut found = None;
            for (i, x) in list.iter().enumerate() {
                if strict_eq(&get(x, "key")?, &inbox_id) && kind_is(x, "user")? {
                    found = Some(i);
                    break;
                }
            }
            match found {
                None => Ok(items),
                Some(i) => {
                    let mut out: Vec<Value> = list
                        .iter()
                        .enumerate()
                        .filter(|(n, _)| *n != i)
                        .map(|(_, x)| x.clone())
                        .collect();
                    out.push(with_prop(&list[i], "kind", json!("queued")));
                    Ok(Value::Array(out))
                }
            }
        }
        Some("session.text.started") => {
            let key = part("t");
            upsert(
                &items,
                &Value::String(key.clone()),
                json!({ "kind": "text", "key": key, "text": "" }),
                &|x| Ok(x.clone()),
            )
        }
        Some("session.text.delta") => {
            let key = part("t");
            let delta = opt_get(&d, "delta");
            let delta = if is_nullish(&delta) {
                String::new()
            } else {
                to_string_js(&delta)
            };
            upsert(
                &items,
                &Value::String(key.clone()),
                json!({ "kind": "text", "key": key, "text": "" }),
                &|x| {
                    Ok(with_prop(
                        x,
                        "text",
                        Value::String(format!("{}{delta}", to_string_js(&opt_get(x, "text")))),
                    ))
                },
            )
        }
        Some("session.text.ended") => {
            let text = opt_get(&d, "text");
            if !is_string(&text) {
                return Ok(items);
            }
            let key = part("t");
            upsert(
                &items,
                &Value::String(key.clone()),
                json!({ "kind": "text", "key": key, "text": "" }),
                &|x| Ok(with_prop(x, "text", text.clone())),
            )
        }
        Some("session.reasoning.started") => {
            let key = part("r");
            upsert(
                &items,
                &Value::String(key.clone()),
                json!({ "kind": "reasoning", "key": key, "text": "", "done": false }),
                &|x| Ok(x.clone()),
            )
        }
        Some("session.reasoning.delta") => {
            let key = part("r");
            let delta = opt_get(&d, "delta");
            let delta = if is_nullish(&delta) {
                String::new()
            } else {
                to_string_js(&delta)
            };
            upsert(
                &items,
                &Value::String(key.clone()),
                json!({ "kind": "reasoning", "key": key, "text": "", "done": false }),
                &|x| {
                    Ok(with_prop(
                        x,
                        "text",
                        Value::String(format!("{}{delta}", to_string_js(&opt_get(x, "text")))),
                    ))
                },
            )
        }
        Some("session.reasoning.ended") => {
            let key = part("r");
            let text = opt_get(&d, "text");
            upsert(
                &items,
                &Value::String(key.clone()),
                json!({ "kind": "reasoning", "key": key, "text": "", "done": true }),
                &|x| {
                    let mut m = spread(x);
                    if is_string(&text) {
                        m.insert("text".into(), text.clone());
                    } else if !m.contains_key("text") {
                        m.insert("text".into(), opt_get(x, "text"));
                    }
                    m.insert("done".into(), Value::Bool(true));
                    Ok(Value::Object(m))
                },
            )
        }
        Some(
            kind @ ("session.tool.input.started"
            | "session.tool.called"
            | "session.tool.progress"
            | "session.tool.success"
            | "session.tool.failed"),
        ) => {
            let id = opt_get(&d, "id");
            let (make_name, make_status) = match kind {
                "session.tool.input.started" => {
                    let name = opt_get(&d, "name");
                    (
                        if truthy(&name) { name } else { json!("tool") },
                        "preparing",
                    )
                }
                "session.tool.success" => (json!("tool"), "done"),
                "session.tool.failed" => (json!("tool"), "failed"),
                _ => (json!("tool"), "running"),
            };
            let mut make = Map::new();
            make.insert("kind".into(), json!("tool"));
            make.insert("key".into(), id.clone());
            make.insert("name".into(), make_name);
            make.insert("status".into(), json!(make_status));
            upsert(&items, &id, Value::Object(make), &|x| {
                let status = opt_str(x, "status");
                let settled =
                    status.as_deref() == Some("done") || status.as_deref() == Some("failed");
                match kind {
                    "session.tool.input.started" => Ok(x.clone()),
                    "session.tool.called" => {
                        if settled {
                            Ok(x.clone())
                        } else {
                            let mut m = spread(x);
                            m.insert("input".into(), opt_get(&d, "input"));
                            m.insert("status".into(), json!("running"));
                            Ok(Value::Object(m))
                        }
                    }
                    "session.tool.progress" => {
                        if settled {
                            Ok(x.clone())
                        } else {
                            Ok(with_prop(x, "metadata", opt_get(&d, "metadata")))
                        }
                    }
                    "session.tool.success" => {
                        let mut m = spread(x);
                        m.insert("status".into(), json!("done"));
                        m.insert("metadata".into(), opt_get(&d, "metadata"));
                        m.insert(
                            "output".into(),
                            Value::String(text_of(&opt_get(&d, "content"))),
                        );
                        Ok(Value::Object(m))
                    }
                    _ => {
                        let message = opt_get(&opt_get(&d, "error"), "message");
                        let mut m = spread(x);
                        m.insert("status".into(), json!("failed"));
                        m.insert("metadata".into(), opt_get(&d, "metadata"));
                        m.insert(
                            "error".into(),
                            if truthy(&message) {
                                message
                            } else {
                                json!("Failed")
                            },
                        );
                        Ok(Value::Object(m))
                    }
                }
            })
        }
        Some("agent.approval.auto") => {
            if opt_str(&d, "reason").as_deref() == Some("Full access") {
                return Ok(items);
            }
            let reason = opt_get(&d, "reason");
            let resources = opt_get(&d, "resources");
            let resources = if truthy(&resources) {
                join_js(&resources, "(d.resources || [])", ", ")?
            } else {
                String::new()
            };
            let mut out = iterable(&items, "items")?;
            out.push(json!({
                "kind": "note",
                "key": format!("auto:{}", to_string_js(&opt_get(&d, "requestID"))),
                "tone": "info",
                "text": format!(
                    "{}: {resources}",
                    if truthy(&reason) {
                        to_string_js(&reason)
                    } else {
                        "Allowed for this session".to_string()
                    }
                ),
            }));
            Ok(Value::Array(out))
        }
        Some("agent.approval.blocked") => {
            let resources = opt_get(&d, "resources");
            let resources = if truthy(&resources) {
                join_js(&resources, "(d.resources || [])", ", ")?
            } else {
                String::new()
            };
            let mut out = iterable(&items, "items")?;
            out.push(json!({
                "kind": "note",
                "key": format!("blocked:{}", to_string_js(&opt_get(&d, "requestID"))),
                "tone": "bad",
                "text": format!("Blocked by permission rules: {resources}"),
            }));
            Ok(Value::Array(out))
        }
        Some("agent.mode") => {
            if opt_str(&d, "mode").as_deref() == Some("full") {
                return Ok(items);
            }
            let e_id = opt_get(&e, "id");
            let reason = opt_get(&d, "reason");
            let mode = opt_get(&d, "mode");
            let text = if truthy(&reason) {
                reason
            } else {
                Value::String(format!(
                    "Mode: {}",
                    match as_str(&mode) {
                        Some(m) => mode_label_str(&m),
                        None => to_string_js(&mode),
                    }
                ))
            };
            let mut out = iterable(&items, "items")?;
            out.push(obj(vec![
                ("kind", json!("note")),
                (
                    "key",
                    Value::String(format!(
                        "mode:{}",
                        if truthy(&e_id) {
                            to_string_js(&e_id)
                        } else {
                            items_len.to_string()
                        }
                    )),
                ),
                ("tone", json!("info")),
                ("text", text),
            ]));
            Ok(Value::Array(out))
        }
        Some("session.retry.scheduled") => {
            let message = opt_get(&opt_get(&d, "error"), "message");
            let attempt = opt_get(&d, "attempt");
            let text = format!(
                "The model request failed: {}. Trying again (attempt {}).",
                if truthy(&message) {
                    plain_error(message)?
                } else {
                    "no reason given".to_string()
                },
                if is_nullish(&attempt) {
                    "?".to_string()
                } else {
                    to_string_js(&attempt)
                }
            );
            upsert(
                &items,
                &json!("retry"),
                json!({ "kind": "note", "key": "retry", "tone": "warn", "text": "" }),
                &|x| Ok(with_prop(x, "text", Value::String(text.clone()))),
            )
        }
        Some("session.execution.started") => {
            let list = array_method(&items, "items", "filter")?;
            let mut out = Vec::new();
            for x in list {
                if !strict_eq(&get(&x, "key")?, &json!("retry")) {
                    out.push(x);
                }
            }
            Ok(Value::Array(out))
        }
        Some(kind @ ("session.execution.failed" | "session.execution.interrupted")) => {
            let list = array_method(&items, "items", "filter")?;
            let mut out = Vec::new();
            for x in list {
                if !strict_eq(&get(&x, "key")?, &json!("retry")) {
                    out.push(x);
                }
            }
            let e_id = opt_get(&e, "id");
            let suffix = if truthy(&e_id) {
                to_string_js(&e_id)
            } else {
                items_len.to_string()
            };
            let (prefix, tone, text) = if kind == "session.execution.failed" {
                let message = opt_get(&opt_get(&d, "error"), "message");
                (
                    "failed",
                    "bad",
                    if truthy(&message) {
                        format!("This turn failed: {}", plain_error(message)?)
                    } else {
                        "This turn failed.".to_string()
                    },
                )
            } else {
                ("stopped", "info", "Stopped.".to_string())
            };
            out.push(json!({
                "kind": "note", "key": format!("{prefix}:{suffix}"), "tone": tone, "text": text,
            }));
            Ok(Value::Array(out))
        }
        Some("session.agent.selected") => Ok(items),
        Some("agent.changes") => {
            let t = opt_get(&d, "turn");
            let message = opt_get(&t, "message");
            if !truthy(&message) {
                return Ok(items);
            }
            let key = format!("changes:{}", to_string_js(&message));
            let files = opt_get(&t, "files");
            let why = opt_get(&t, "why");
            let mut card = Map::new();
            card.insert("kind".into(), json!("changes"));
            card.insert("key".into(), Value::String(key.clone()));
            card.insert("message".into(), message);
            card.insert(
                "files".into(),
                if truthy(&files) { files } else { json!([]) },
            );
            card.insert(
                "undoable".into(),
                Value::Bool(!strict_eq(&opt_get(&t, "undoable"), &Value::Bool(false))),
            );
            if truthy(&why) {
                card.insert("why".into(), why);
            }
            let card = Value::Object(card);
            let list = array_method(&items, "items", "some")?;
            let mut exists = false;
            for x in &list {
                if strict_eq(&get(x, "key")?, &Value::String(key.clone())) {
                    exists = true;
                    break;
                }
            }
            if exists {
                let mut out = Vec::new();
                for x in list {
                    if strict_eq(&get(&x, "key")?, &Value::String(key.clone())) {
                        out.push(card.clone());
                    } else {
                        out.push(x);
                    }
                }
                Ok(Value::Array(out))
            } else {
                let mut out = list;
                out.push(card);
                Ok(Value::Array(out))
            }
        }
        _ => Ok(items),
    }
}

/// Port of `approvalTitle` (`adapter/agent-logic.ts:268`).
pub fn approval_title(action: String) -> Result<String, String> {
    Ok(match action.as_str() {
        "shell" => "Run a command".to_string(),
        "edit" => "Change files".to_string(),
        "external_directory" => "Use a folder outside the working folder".to_string(),
        "webfetch" => "Fetch a web page".to_string(),
        "websearch" => "Search the web".to_string(),
        "subagent" => "Start a helper agent".to_string(),
        "read" => "Read a file".to_string(),
        _ => format!("Use {action}"),
    })
}

/// Port of `toolSubject` (`adapter/agent-logic.ts:272`).
pub fn tool_subject(_name: String, input: Value, folder: Option<String>) -> Result<Value, String> {
    if !truthy(&input)
        || !matches!(input, Value::Object(_) | Value::Array(_))
        || marker(&input).is_some()
    {
        return Ok(json!(""));
    }
    let mut v = undef();
    for key in [
        "command",
        "path",
        "filePath",
        "pattern",
        "url",
        "query",
        "description",
    ] {
        v = opt_get(&input, key);
        if !is_nullish(&v) {
            break;
        }
    }
    let Some(v_str) = as_str(&v) else {
        let text = json_stringify(&input)?.unwrap_or_default();
        return Ok(slice_units_value(&text, 0, Some(200)));
    };
    let norm = |p: &str| -> String {
        let replaced = p.replace('\\', "/");
        js_lower(replaced.trim_end_matches('/'))
    };
    let folder = folder.unwrap_or_default();
    if !folder.is_empty() {
        let path = opt_get(&input, "path");
        let path = if is_nullish(&path) {
            opt_get(&input, "filePath")
        } else {
            path
        };
        if strict_eq(&path, &v) {
            let base = norm(&folder);
            let here = norm(&v_str);
            if here == base {
                return Ok(json!("."));
            }
            if here.starts_with(&format!("{base}/")) {
                let replaced = v_str.replace('\\', "/");
                return Ok(slice_units_value(
                    &replaced,
                    base.encode_utf16().count() + 1,
                    None,
                ));
            }
        }
    }
    Ok(v)
}

/// Port of `undoBlocked` (`adapter/agent-logic.ts:287`).
pub fn undo_blocked(items: Value) -> Result<Value, String> {
    let mut cards = Vec::new();
    for item in array_method(&items, "items", "filter")? {
        if kind_is(&item, "changes")? {
            cards.push(item);
        }
    }
    let mut out: Vec<(Value, Value)> = Vec::new();
    let mut later = String::new();
    for c in cards.iter().rev() {
        if !truthy(&get(c, "undoable")?) {
            let why = get(c, "why")?;
            map_set(
                &mut out,
                get(c, "message")?,
                if truthy(&why) {
                    why
                } else {
                    json!("This turn cannot be undone from Polygate.")
                },
            );
            if later.is_empty() {
                later =
                    "Undo also goes back through the later turns, and a later turn cannot be undone."
                        .to_string();
            }
        } else if !later.is_empty() {
            map_set(&mut out, get(c, "message")?, Value::String(later.clone()));
        }
    }
    Ok(json!({
        "$map": out.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()
    }))
}

/// Approximate ICU root collation for `localeCompare` (default locale):
/// symbols/punctuation, then digits, then letters by base letter and
/// script; accents and case only break primary ties.
fn collation_key(s: &str) -> (Vec<(u8, u32)>, Vec<u8>, Vec<u8>) {
    fn base_letter(c: char) -> Option<&'static str> {
        Some(match c {
            'à'..='å'
            | 'ā'
            | 'ă'
            | 'ą'
            | 'ǎ'
            | 'ȁ'
            | 'ȃ'
            | 'ạ'
            | 'ả'
            | 'ấ'
            | 'ầ'
            | 'ẩ'
            | 'ẫ'
            | 'ậ'
            | 'ắ'
            | 'ằ'
            | 'ẳ'
            | 'ẵ'
            | 'ặ' => "a",
            'æ' => "ae",
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
            'ď' | 'đ' | 'ð' => "d",
            'è'..='ë'
            | 'ē'
            | 'ĕ'
            | 'ė'
            | 'ę'
            | 'ě'
            | 'ȅ'
            | 'ȇ'
            | 'ẹ'
            | 'ẻ'
            | 'ẽ'
            | 'ế'
            | 'ề'
            | 'ể'
            | 'ễ'
            | 'ệ' => "e",
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
            'ĥ' | 'ħ' => "h",
            'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ị' | 'ỉ' => "i",
            'ĵ' => "j",
            'ķ' => "k",
            'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
            'ñ' | 'ń' | 'ņ' | 'ň' => "n",
            'ò'..='ö'
            | 'ø'
            | 'ō'
            | 'ŏ'
            | 'ő'
            | 'ǒ'
            | 'ȍ'
            | 'ȏ'
            | 'ọ'
            | 'ỏ'
            | 'ố'
            | 'ồ'
            | 'ổ'
            | 'ỗ'
            | 'ộ'
            | 'ớ'
            | 'ờ'
            | 'ở'
            | 'ỡ'
            | 'ợ' => "o",
            'œ' => "oe",
            'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => "r",
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => "s",
            'ß' => "ss",
            'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
            'ù'..='ü'
            | 'ũ'
            | 'ū'
            | 'ŭ'
            | 'ů'
            | 'ű'
            | 'ų'
            | 'ǔ'
            | 'ȕ'
            | 'ȗ'
            | 'ụ'
            | 'ủ'
            | 'ứ'
            | 'ừ'
            | 'ử'
            | 'ữ'
            | 'ự' => "u",
            'ý' | 'ÿ' | 'ŷ' => "y",
            'þ' => "th",
            'ź' | 'ż' | 'ž' => "z",
            _ => return None,
        })
    }
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let mut tertiary = Vec::new();
    for c in s.chars() {
        if c == '\u{feff}' || c == '\u{ad}' || ('\u{300}'..='\u{36f}').contains(&c) {
            continue;
        }
        tertiary.push(if c.is_uppercase() { 1 } else { 0 });
        secondary.push(0);
        if c.is_ascii_digit() {
            primary.push((2, c as u32));
        } else if c.is_ascii_alphabetic() {
            primary.push((3, c.to_ascii_lowercase() as u32));
        } else if let Some(base) = base_letter(c.to_lowercase().next().unwrap_or(c)) {
            if let Some(last) = secondary.last_mut() {
                *last = 1;
            }
            for b in base.chars() {
                primary.push((3, b as u32));
            }
        } else if c.is_alphabetic() {
            let cp = c as u32;
            let script = match cp {
                0x370..=0x3ff | 0x1f00..=0x1fff => 4,               // Greek
                0x400..=0x52f => 5,                                 // Cyrillic
                0x590..=0x5ff => 6,                                 // Hebrew
                0x600..=0x6ff | 0x750..=0x77f | 0x8a0..=0x8ff => 7, // Arabic
                0x900..=0x97f => 8,                                 // Devanagari
                0x3040..=0x30ff | 0x3400..=0x9fff | 0xac00..=0xd7af | 0xf900..=0xfaff => 9,
                _ => 3,
            };
            // Within a script, lowercase base order approximates UCA.
            let lower = c.to_lowercase().next().unwrap_or(c) as u32;
            primary.push((script, lower));
        } else {
            // UCA punctuation order (probed from Node's localeCompare);
            // other symbols/emoji sort after punctuation, before digits.
            const PUNCT: &str = " _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$";
            match PUNCT.chars().position(|p| p == c) {
                Some(rank) => primary.push((1, rank as u32)),
                None => primary.push((1, 1000 + c as u32)),
            }
        }
    }
    (primary, secondary, tertiary)
}
fn locale_compare(a: &str, b: &str) -> Ordering {
    let (pa, sa, ta) = collation_key(a);
    let (pb, sb, tb) = collation_key(b);
    pa.cmp(&pb)
        .then_with(|| sa.cmp(&sb))
        .then_with(|| ta.cmp(&tb))
}

/// Port of `modelProviders` (`adapter/agent-logic.ts:323`).
pub fn model_providers(models: Value) -> Result<Value, String> {
    let mut out: Vec<(Value, Value)> = Vec::new();
    for m in iterable(&models, "models")? {
        let provider = get(&m, "provider")?;
        let entry = out
            .iter()
            .find(|(k, _)| same_value_zero(k, &provider))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| {
                obj(vec![
                    ("name", provider.clone()),
                    ("count", json!(0)),
                    ("usable", json!(0)),
                ])
            });
        let mut entry_map = spread(&entry);
        let count = to_number_js(&opt_get(&entry, "count")) + 1.0;
        entry_map.insert("count".into(), num_value(count));
        if truthy(&get(&m, "usable")?) {
            let usable = to_number_js(&opt_get(&entry, "usable")) + 1.0;
            entry_map.insert("usable".into(), num_value(usable));
        }
        map_set(&mut out, provider, Value::Object(entry_map));
    }
    let mut values: Vec<Value> = out.into_iter().map(|(_, v)| v).collect();
    for v in if values.len() > 1 { &values[..] } else { &[] } {
        let name = opt_get(v, "name");
        if !is_string(&name) {
            if is_nullish(&name) {
                return Err(read_err(&name, "localeCompare"));
            }
            return Err(type_err(
                "a.name.localeCompare is not a function".to_string(),
            ));
        }
    }
    values.sort_by(|a, b| {
        locale_compare(
            &as_str(&opt_get(a, "name")).unwrap_or_default(),
            &as_str(&opt_get(b, "name")).unwrap_or_default(),
        )
    });
    Ok(Value::Array(values))
}

fn squash(s: &str) -> String {
    js_lower(s)
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .collect()
}
fn in_order(needle: &str, hay: &str) -> bool {
    let n = needle.as_bytes();
    let h = hay.as_bytes();
    if n.is_empty() {
        return true;
    }
    for start in 0..h.len() {
        if h[start] != n[0] {
            continue;
        }
        let (mut i, mut at) = (1usize, start);
        while i < n.len() {
            match h[at + 1..].iter().position(|&c| c == n[i]) {
                Some(p) => {
                    at = at + 1 + p;
                    if at - start >= n.len() * 2 + 2 {
                        break;
                    }
                    i += 1;
                }
                None => break,
            }
        }
        if i == n.len() {
            return true;
        }
    }
    false
}
fn lower_field(m: &Value, key: &str) -> Result<String, String> {
    let v = get(m, key)?;
    match as_str(&v) {
        Some(s) => Ok(js_lower(&s)),
        None => {
            if is_nullish(&v) {
                Err(read_err(&v, "toLowerCase"))
            } else {
                Err(type_err(format!("m.{key}.toLowerCase is not a function")))
            }
        }
    }
}
fn match_score(m: &Value, words: &[String]) -> Result<Option<f64>, String> {
    let name = lower_field(m, "name")?;
    let id = lower_field(m, "id")?;
    let provider = lower_field(m, "provider")?;
    let all = format!("{name} {id} {provider}");
    let flat = squash(&all);
    let raw_name = as_str(&get(m, "name")?).unwrap_or_default();
    let raw_id = as_str(&get(m, "id")?).unwrap_or_default();
    let id_tail = raw_id.split('/').skip(1).collect::<Vec<_>>().join("/");
    let names = [
        squash(&raw_name),
        squash(if id_tail.is_empty() {
            &raw_id
        } else {
            &id_tail
        }),
    ];
    let mut score = 0.0;
    for w in words {
        let sw = squash(w);
        if sw.is_empty() {
            continue;
        }
        let id_last = id.rsplit('/').next().unwrap_or("");
        if name.starts_with(w.as_str()) || id_last.starts_with(w.as_str()) {
            score += 6.0;
        } else if word_start_match(&all, &sw) {
            score += 5.0;
        } else if w.encode_utf16().count() > 2 && all.contains(w.as_str()) {
            score += 4.0;
        } else if w.encode_utf16().count() > 2 && flat.contains(&sw) {
            score += 3.0;
        } else if sw.len() > 2 && names.iter().any(|n| in_order(&sw, n)) {
            score += 1.0;
        } else {
            return Ok(None);
        }
    }
    Ok(Some(score))
}
/// `(^|[^a-z0-9])sw` against the lowercased haystack.
fn word_start_match(all: &str, sw: &str) -> bool {
    let bytes = all.as_bytes();
    let needle = sw.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - needle.len() {
        if &bytes[i..i + needle.len()] == needle
            && (i == 0 || !(bytes[i - 1].is_ascii_lowercase() || bytes[i - 1].is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

/// Port of `matchModels` (`adapter/agent-logic.ts:359`).
pub fn match_models(models: Value, provider: String, query: String) -> Result<Value, String> {
    let words: Vec<String> = js_lower(&query)
        .split(is_js_space)
        .filter(|w| !w.is_empty())
        .map(|w| w.to_string())
        .collect();
    let list = array_method(&models, "models", "filter")?;
    let mut found: Vec<(Value, usize, f64)> = Vec::new();
    let mut index = 0usize;
    for m in &list {
        if provider.is_empty() || as_str(&get(m, "provider")?).as_deref() == Some(&provider) {
            if let Some(s) = match_score(m, &words)? {
                found.push((m.clone(), index, s));
            }
            index += 1;
        }
    }
    found.sort_by(|a, b| {
        let usable = to_number_js(&opt_get(&b.0, "usable"))
            .partial_cmp(&to_number_js(&opt_get(&a.0, "usable")))
            .unwrap_or(Ordering::Equal);
        usable
            .then_with(|| b.2.partial_cmp(&a.2).unwrap_or(Ordering::Equal))
            .then_with(|| a.1.cmp(&b.1))
    });
    Ok(Value::Array(found.into_iter().map(|(m, _, _)| m).collect()))
}

/// Port of `folderName` (`adapter/agent-logic.ts:366`).
pub fn folder_name(folder: String) -> Result<String, String> {
    let trimmed = folder.trim_end_matches(['\\', '/']);
    let last = trimmed.rsplit(['\\', '/']).next().unwrap_or("");
    Ok(if last.is_empty() {
        folder
    } else {
        last.to_string()
    })
}

/// Port of `blocks` (`adapter/agent-logic.ts:373`).
pub fn blocks(items: Value) -> Result<Value, String> {
    let mut out: Vec<Value> = Vec::new();
    for item in iterable(&items, "items")? {
        let kind = kind_of(&item)?;
        let kind_str = as_str(&kind);
        if kind_str.as_deref() != Some("tool") && kind_str.as_deref() != Some("reasoning") {
            out.push(item);
            continue;
        }
        if kind_str.as_deref() == Some("reasoning") && truthy(&get(&item, "done")?) {
            let text = get(&item, "text")?;
            let Some(text) = as_str(&text) else {
                if is_nullish(&text) {
                    return Err(read_err(&text, "trim"));
                }
                return Err(type_err("i.text.trim is not a function".to_string()));
            };
            if js_trim(&text).is_empty() {
                continue;
            }
        }
        let last_is_steps = out
            .last()
            .map(|last| as_str(&opt_get(last, "kind")).as_deref() == Some("steps"))
            .unwrap_or(false);
        if !last_is_steps {
            out.push(json!({
                "kind": "steps",
                "key": format!("steps:{}", to_string_js(&get(&item, "key")?)),
                "tools": [], "thoughts": [], "items": [],
            }));
        }
        let Some(group) = out.last_mut() else {
            continue;
        };
        let mut group_map = spread(group);
        for field in [
            "items",
            if kind_str.as_deref() == Some("tool") {
                "tools"
            } else {
                "thoughts"
            },
        ] {
            let current = group_map.get(field).cloned().unwrap_or_else(undef);
            let Some(mut list) = current.as_array().cloned() else {
                if is_nullish(&current) {
                    return Err(read_err(&current, "push"));
                }
                return Err(type_err(format!("group.{field}.push is not a function")));
            };
            list.push(item.clone());
            group_map.insert(field.to_string(), Value::Array(list));
        }
        *group = Value::Object(group_map);
    }
    Ok(Value::Array(out))
}

struct StepRule {
    names: &'static [&'static str],
    one: &'static str,
    many: &'static str,
    kind: &'static str,
    per_file: bool,
}
const STEP_RULES: &[StepRule] = &[
    StepRule {
        names: &["bash", "shell", "exec", "run"],
        one: "ran a command",
        many: "ran {n} commands",
        kind: "run",
        per_file: false,
    },
    StepRule {
        names: &["read"],
        one: "read {file}",
        many: "read {n} files",
        kind: "read",
        per_file: true,
    },
    StepRule {
        names: &["edit", "multiedit", "patch", "apply_patch"],
        one: "edited {file}",
        many: "edited {n} files",
        kind: "edit",
        per_file: true,
    },
    StepRule {
        names: &["write"],
        one: "wrote {file}",
        many: "wrote {n} files",
        kind: "edit",
        per_file: true,
    },
    StepRule {
        names: &["grep", "glob", "list", "ls", "codesearch"],
        one: "searched the code",
        many: "searched the code {n} times",
        kind: "search",
        per_file: false,
    },
    StepRule {
        names: &["webfetch"],
        one: "fetched a web page",
        many: "fetched {n} web pages",
        kind: "web",
        per_file: false,
    },
    StepRule {
        names: &["websearch"],
        one: "searched the web",
        many: "searched the web {n} times",
        kind: "web",
        per_file: false,
    },
    StepRule {
        names: &["task", "subagent"],
        one: "ran a helper agent",
        many: "ran {n} helper agents",
        kind: "agent",
        per_file: false,
    },
    StepRule {
        names: &["todowrite", "todoread"],
        one: "updated the task list",
        many: "updated the task list",
        kind: "todo",
        per_file: false,
    },
];
fn step_rule(name: &str) -> Option<&'static StepRule> {
    let lower = js_lower(name);
    STEP_RULES
        .iter()
        .find(|r| r.names.contains(&lower.as_str()))
}

/// Port of `stepKind` (`adapter/agent-logic.ts:399`).
pub fn step_kind(name: String) -> Result<String, String> {
    Ok(step_rule(&name)
        .map(|r| r.kind.to_string())
        .unwrap_or_else(|| "other".to_string()))
}

fn base_name(p: &Value) -> String {
    let s = if is_nullish(p) {
        String::new()
    } else {
        to_string_js(p)
    };
    let trimmed = s.trim_end_matches(['\\', '/']);
    trimmed.rsplit(['\\', '/']).next().unwrap_or("").to_string()
}
fn steps_parts_value(tools: &Value) -> Result<Vec<Value>, String> {
    struct Group {
        one: String,
        many: String,
        kind: String,
        per_file: bool,
        seen: Vec<String>,
        n: usize,
    }
    let mut groups: Vec<Group> = Vec::new();
    for t in iterable(tools, "tools")? {
        let name_v = get(&t, "name")?;
        let Some(name) = as_str(&name_v) else {
            if is_nullish(&name_v) {
                return Err(read_err(&name_v, "toLowerCase"));
            }
            return Err(type_err("name.toLowerCase is not a function".to_string()));
        };
        let (one, many, kind, per_file) = match step_rule(&name) {
            Some(r) => (
                r.one.to_string(),
                r.many.to_string(),
                r.kind.to_string(),
                r.per_file,
            ),
            None => (
                format!("used {name}"),
                format!("used {name} {{n}} times"),
                "other".to_string(),
                false,
            ),
        };
        let input = opt_get(&t, "input");
        let file_path = opt_get(&input, "filePath");
        let file = base_name(&if is_nullish(&file_path) {
            opt_get(&input, "path")
        } else {
            file_path
        });
        let index = match groups.iter().position(|g| g.one == one) {
            Some(i) => i,
            None => {
                groups.push(Group {
                    one,
                    many,
                    kind,
                    per_file,
                    seen: Vec::new(),
                    n: 0,
                });
                groups.len() - 1
            }
        };
        groups[index].n += 1;
        if !file.is_empty() && !groups[index].seen.contains(&file) {
            groups[index].seen.push(file);
        }
    }
    Ok(groups
        .into_iter()
        .map(|g| {
            let count = if g.per_file && !g.seen.is_empty() {
                g.seen.len()
            } else {
                g.n
            };
            let text = if count == 1 {
                g.one.replacen(
                    "{file}",
                    g.seen.first().map(|s| s.as_str()).unwrap_or("a file"),
                    1,
                )
            } else {
                g.many.replacen("{n}", &count.to_string(), 1)
            };
            json!({ "kind": g.kind, "text": text })
        })
        .collect())
}

/// Port of `stepsParts` (`adapter/agent-logic.ts:402`).
pub fn steps_parts(tools: Value) -> Result<Value, String> {
    Ok(Value::Array(steps_parts_value(&tools)?))
}

fn failed_note_value(tools: &Value) -> Result<String, String> {
    let mut failed = 0usize;
    for t in array_method(tools, "tools", "filter")? {
        if as_str(&get(&t, "status")?).as_deref() == Some("failed") {
            failed += 1;
        }
    }
    Ok(if failed > 0 {
        format!(" ({failed} failed)")
    } else {
        String::new()
    })
}

/// Port of `failedNote` (`adapter/agent-logic.ts:414`).
pub fn failed_note(tools: Value) -> Result<String, String> {
    failed_note_value(&tools)
}

/// Port of `stepsSummary` (`adapter/agent-logic.ts:416`).
pub fn steps_summary(tools: Value) -> Result<String, String> {
    let parts = steps_parts_value(&tools)?;
    let joined = parts
        .iter()
        .map(|p| to_string_js(&opt_get(p, "text")))
        .collect::<Vec<_>>()
        .join(", ");
    let line = format!("{joined}{}", failed_note_value(&tools)?);
    let mut chars = line.chars();
    Ok(match chars.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
    })
}

fn is_todo_name(name: &Value) -> bool {
    let Some(name) = as_str(name) else {
        return false;
    };
    let lower = js_lower(&name);
    ["todowrite", "todo_write", "todo"]
        .iter()
        .any(|suffix| lower == *suffix || lower.ends_with(&format!(".{suffix}")))
}

/// Port of `latestTodos` (`adapter/agent-logic.ts:421`).
pub fn latest_todos(items: Value) -> Result<Value, String> {
    let list: Vec<Value> = match &items {
        Value::Array(a) => a.clone(),
        Value::String(s) => s.chars().map(|c| Value::String(c.to_string())).collect(),
        Value::Null => return Err(read_err(&items, "length")),
        _ if is_undef(&items) => return Err(read_err(&items, "length")),
        _ => {
            let length = to_number_js(&opt_get(&items, "length"));
            if length.partial_cmp(&0.0) != Some(Ordering::Greater) {
                return Ok(json!([]));
            }
            (0..length as usize)
                .map(|i| opt_get(&items, &i.to_string()))
                .collect()
        }
    };
    for t in list.iter().rev() {
        let kind = opt_str(t, "kind");
        if kind.as_deref() == Some("text") {
            let text = opt_get(t, "text");
            let text = as_str(&text).unwrap_or_default();
            let mut todos: Vec<Value> = Vec::new();
            let mut fence: Option<char> = None;
            for line in text.split('\n') {
                let stripped = line.trim_start_matches(is_js_space);
                let fence_char = if stripped.starts_with("```") {
                    Some('`')
                } else if stripped.starts_with("~~~") {
                    Some('~')
                } else {
                    None
                };
                if let Some(f) = fence_char {
                    match fence {
                        None => fence = Some(f),
                        Some(open) if open == f => fence = None,
                        _ => {}
                    }
                    continue;
                }
                if fence.is_some() {
                    continue;
                }
                // ^\s*[-*+] \[([ xX/-])\] (.+)$
                let rest = stripped;
                let mut chars = rest.chars();
                if let (Some(marker), Some(' '), Some('['), Some(mark), Some(']'), Some(' ')) = (
                    chars.next(),
                    chars.next(),
                    chars.next(),
                    chars.next(),
                    chars.next(),
                    chars.next(),
                ) {
                    let content = chars.as_str();
                    if matches!(marker, '-' | '*' | '+')
                        && matches!(mark, ' ' | 'x' | 'X' | '/' | '-')
                        && !content.is_empty()
                        && !content.contains(['\r', '\u{2028}', '\u{2029}'])
                    {
                        let status = match mark {
                            'x' | 'X' => "completed",
                            '/' => "in_progress",
                            '-' => "cancelled",
                            _ => "pending",
                        };
                        todos.push(json!({ "content": content, "status": status }));
                    }
                }
            }
            if !todos.is_empty() {
                return Ok(Value::Array(todos));
            }
        }
        if kind.as_deref() != Some("tool") {
            continue;
        }
        let calls = opt_get(&opt_get(t, "metadata"), "toolCalls");
        let calls = calls.as_array().cloned().unwrap_or_default();
        let mut nested: Option<Value> = None;
        for c in calls.iter().rev() {
            if as_str(&get(c, "status")?).as_deref() == Some("completed")
                && is_todo_name(&get(c, "tool")?)
                && opt_get(&opt_get(c, "input"), "todos").is_array()
            {
                nested = Some(c.clone());
                break;
            }
        }
        let todos = if is_todo_name(&opt_get(t, "name"))
            && opt_str(t, "status").as_deref() == Some("done")
        {
            opt_get(&opt_get(t, "input"), "todos")
        } else {
            opt_get(&opt_get(&nested.unwrap_or_else(undef), "input"), "todos")
        };
        if let Some(todos) = todos.as_array() {
            let out: Vec<Value> = todos
                .iter()
                .filter(|x| {
                    opt_str(x, "content")
                        .map(|c| !js_trim(&c).is_empty())
                        .unwrap_or(false)
                })
                .map(|x| {
                    let status = opt_get(x, "status");
                    json!({
                        "content": opt_get(x, "content"),
                        "status": if matches!(as_str(&status).as_deref(), Some("in_progress" | "completed" | "cancelled")) {
                            status
                        } else {
                            json!("pending")
                        },
                    })
                })
                .collect();
            return Ok(Value::Array(out));
        }
    }
    Ok(json!([]))
}

/// Port of `parseSkillFile` (`adapter/agent-logic.ts:449`).
pub fn parse_skill_file(text: String, file: String) -> Result<Value, String> {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(&text);
    // /^---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)([\s\S]*)$/
    let mut front: Option<(String, String)> = None;
    if let Some(rest) = stripped
        .strip_prefix("---\n")
        .or_else(|| stripped.strip_prefix("---\r\n"))
    {
        let bytes = rest.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            // Candidate closing delimiter: \r?\n---[ \t]*(\r?\n|$)
            let (head_end, after_nl) = if rest[i..].starts_with("\r\n---") {
                (i, i + 2)
            } else if rest[i..].starts_with("\n---") {
                (i, i + 1)
            } else {
                i += rest[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                continue;
            };
            let after_dashes = after_nl + 3;
            let mut j = after_dashes;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            let body_start = if j == bytes.len() {
                Some(j)
            } else if rest[j..].starts_with("\r\n") {
                Some(j + 2)
            } else if rest[j..].starts_with('\n') {
                Some(j + 1)
            } else {
                None
            };
            if let Some(body_start) = body_start {
                front = Some((rest[..head_end].to_string(), rest[body_start..].to_string()));
                break;
            }
            i += 1;
        }
    }
    let mut head: Vec<(String, String)> = Vec::new();
    let head_text = front.as_ref().map(|(h, _)| h.as_str()).unwrap_or("");
    for line in head_text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        // /^([A-Za-z][\w-]*)\s*:\s*(.*)$/
        let mut chars = line.char_indices();
        let Some((_, first)) = chars.next() else {
            continue;
        };
        if !first.is_ascii_alphabetic() {
            continue;
        }
        let mut pos = first.len_utf8();
        for (i, c) in line[pos..].char_indices() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                pos += c.len_utf8();
                let _ = i;
            } else {
                break;
            }
        }
        let key = &line[..pos];
        let rest = line[pos..].trim_start_matches(is_js_space);
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let value = rest.trim_start_matches(is_js_space);
        if value.contains(['\r', '\u{2028}', '\u{2029}']) {
            continue;
        }
        let mut v = js_trim(value).to_string();
        let units: Vec<u16> = v.encode_utf16().collect();
        if units.len() >= 2 && v.starts_with('"') && v.ends_with('"') && !v.contains(['\n', '\r']) {
            v = match serde_json::from_str::<Value>(&v) {
                Ok(Value::String(s)) => s,
                _ => String::from_utf16_lossy(&units[1..units.len() - 1]),
            };
        } else if units.len() >= 2
            && v.starts_with('\'')
            && v.ends_with('\'')
            && !v.contains(['\n', '\r'])
        {
            v = String::from_utf16_lossy(&units[1..units.len() - 1]).replace("''", "'");
        }
        let key = js_lower(key);
        if let Some(slot) = head.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = v;
        } else {
            head.push((key, v));
        }
    }
    let head_get = |key: &str| {
        head.iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let fallback_base = if js_lower(&file).ends_with(".md") {
        &file[..file.len() - 3]
    } else {
        &file
    };
    let fallback = if js_lower(fallback_base) == "skill" {
        String::new()
    } else {
        fallback_base.to_string()
    };
    let fallback = if fallback.is_empty() {
        "Imported skill".to_string()
    } else {
        fallback
    };
    let name = {
        let n = head_get("name");
        if n.is_empty() { fallback } else { n }
    };
    let body = front
        .as_ref()
        .map(|(_, b)| b.clone())
        .unwrap_or_else(|| text.clone());
    let body = {
        // replace(/^\s*\n/, ''): longest leading space run ending in \n.
        let mut cut = 0;
        for (i, c) in body.char_indices() {
            if !is_js_space(c) {
                break;
            }
            if c == '\n' {
                cut = i + 1;
            }
        }
        body[cut..].to_string()
    };
    let disable = js_lower(&head_get("disable-model-invocation"));
    Ok(obj(vec![
        ("name", slice_units_value(&name, 0, Some(80))),
        ("description", Value::String(head_get("description"))),
        ("text", Value::String(body)),
        (
            "auto",
            Value::Bool(!matches!(disable.as_str(), "true" | "yes" | "on" | "1")),
        ),
    ]))
}

/// Port of `slashQuery` (`adapter/agent-logic.ts:463`).
pub fn slash_query(value: String) -> Result<Value, String> {
    match value.strip_prefix('/') {
        Some(rest) if !rest.chars().any(is_js_space) => Ok(Value::String(rest.to_string())),
        _ => Ok(Value::Null),
    }
}

/// Port of `menuEntries` (`adapter/agent-logic.ts:464`).
pub fn menu_entries(offer: Value, query: String, picked: Value) -> Result<Value, String> {
    let q = js_lower(&query);
    let matches = |values: &[Value]| -> Result<bool, String> {
        if q.is_empty() {
            return Ok(true);
        }
        for v in values {
            let Some(s) = as_str(v) else {
                if is_nullish(v) {
                    return Err(read_err(v, "toLowerCase"));
                }
                return Err(type_err("x.toLowerCase is not a function".to_string()));
            };
            if js_lower(&s).contains(&q) {
                return Ok(true);
            }
        }
        Ok(false)
    };
    let skills = array_method(&get(&offer, "skills")?, "offer.skills", "filter")?;
    let mut kept: Vec<Value> = Vec::new();
    for s in &skills {
        let picked_list = array_method(&picked, "picked", "some")?;
        let mut is_picked = false;
        for p in &picked_list {
            if strict_eq(&get(p, "id")?, &get(s, "id")?) {
                is_picked = true;
                break;
            }
        }
        if !is_picked && matches(&[get(s, "id")?, get(s, "name")?, get(s, "description")?])? {
            kept.push(s.clone());
        }
    }
    kept.sort_by_key(|s| {
        if opt_str(s, "source").as_deref() == Some("builtin") {
            1
        } else {
            0
        }
    });
    let mut out: Vec<Value> = kept
        .iter()
        .map(|s| {
            json!({
                "key": format!("s:{}", to_string_js(&opt_get(s, "id"))),
                "title": opt_get(s, "name"),
                "detail": opt_get(s, "description"),
                "tag": if opt_str(s, "source").as_deref() == Some("builtin") { "Built-in skill" } else { "Skill" },
                "choice": {
                    "kind": "skill",
                    "skill": { "id": opt_get(s, "id"), "name": opt_get(s, "name") },
                },
            })
        })
        .collect();
    let templates = array_method(&get(&offer, "templates")?, "offer.templates", "filter")?;
    for t in &templates {
        if matches(&[get(t, "name")?, get(t, "text")?])? {
            let text = get(t, "text")?;
            let Some(text_str) = as_str(&text) else {
                if is_nullish(&text) {
                    return Err(read_err(&text, "split"));
                }
                return Err(type_err("t.text.split is not a function".to_string()));
            };
            out.push(json!({
                "key": format!("t:{}", to_string_js(&opt_get(t, "id"))),
                "title": opt_get(t, "name"),
                "detail": text_str.split('\n').next().unwrap_or(""),
                "tag": format!("Folder {}", to_string_js(&opt_get(t, "kind"))),
                "choice": { "kind": "template", "text": text },
            }));
        }
    }
    Ok(Value::Array(out))
}

/// Port of `formChoice` (`adapter/agent-logic.ts:476`).
pub fn form_choice(field: Value, value: Value, option: String) -> Result<Value, String> {
    let field_type = get(&field, "type")?;
    if as_str(&field_type).as_deref() == Some("multiselect") {
        let list = value.as_array().cloned().unwrap_or_default();
        let out: Vec<Value> = if array_includes(&list, &Value::String(option.clone())) {
            list.into_iter()
                .filter(|v| !strict_eq(v, &Value::String(option.clone())))
                .collect()
        } else {
            let mut list = list;
            list.push(Value::String(option));
            list
        };
        return Ok(json!({ "value": out }));
    }
    Ok(obj(vec![
        (
            "value",
            if as_str(&field_type).as_deref() == Some("boolean") {
                Value::Bool(option == "true")
            } else {
                Value::String(option)
            },
        ),
        ("other", json!("")),
        ("otherOn", Value::Bool(false)),
    ]))
}

fn form_active_value(f: &Value, values: &Value) -> Result<bool, String> {
    let when = get(f, "when")?;
    let list = if truthy(&when) {
        array_method(&when, "(f.when || [])", "every")?
    } else {
        Vec::new()
    };
    for w in &list {
        let key = to_string_js(&opt_get(w, "key"));
        let v = get(values, &key)?;
        if is_undef(&v) {
            return Ok(false);
        }
        let w_value = opt_get(w, "value");
        let equal = match v.as_array() {
            Some(a) => array_includes(a, &w_value),
            None => strict_eq(&v, &w_value),
        };
        let result = if opt_str(w, "op").as_deref() == Some("eq") {
            equal
        } else {
            !equal
        };
        if !result {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Port of `formActive` (`adapter/agent-logic.ts:484`).
pub fn form_active(f: Value, values: Value) -> Result<bool, String> {
    form_active_value(&f, &values)
}

fn given(v: &Value) -> bool {
    match v.as_array() {
        Some(a) => !a.is_empty(),
        None => !is_undef(v) && as_str(v).as_deref() != Some(""),
    }
}

/// Port of `formAnswer` (`adapter/agent-logic.ts:487`).
pub fn form_answer(fields: Value, values: Value) -> Result<Value, String> {
    let mut out = Map::new();
    for f in array_method(&fields, "fields", "filter")? {
        if form_active_value(&f, &values)?
            && as_str(&get(&f, "type")?).as_deref() != Some("external")
        {
            let key = to_string_js(&opt_get(&f, "key"));
            let value = get(&values, &key)?;
            if given(&value) {
                out.insert(key, value);
            }
        }
    }
    Ok(Value::Object(out))
}

/// Port of `formReady` (`adapter/agent-logic.ts:488`).
pub fn form_ready(fields: Value, values: Value) -> Result<bool, String> {
    for f in array_method(&fields, "fields", "every")? {
        if !truthy(&get(&f, "required")?) {
            continue;
        }
        if !form_active_value(&f, &values)? {
            continue;
        }
        if as_str(&get(&f, "type")?).as_deref() == Some("external") {
            continue;
        }
        let key = to_string_js(&opt_get(&f, "key"));
        if !given(&get(&values, &key)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Port of `splitRecommended` (`adapter/agent-logic.ts:490`).
pub fn split_recommended(label: String) -> Result<Value, String> {
    let stripped = label.trim_end_matches(is_js_space);
    if let Some(before_close) = stripped.strip_suffix(')')
        && let Some(open) = before_close.rfind('(')
    {
        let inside = js_lower(&before_close[open + 1..]);
        if inside == "recommended" || inside == "suggested" {
            let prefix = before_close[..open].trim_end_matches(is_js_space);
            if !prefix.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
                return Ok(json!({ "label": prefix, "recommended": true }));
            }
        }
    }
    Ok(json!({ "label": label, "recommended": false }))
}

const AGENT_FONTS: [(&str, &str, Option<&str>, &str); 6] = [
    (
        "default",
        "Same as the app",
        None,
        "The font chosen in Settings, with Segoe UI for messages",
    ),
    (
        "instrument",
        "Instrument Sans",
        Some("Agent Instrument Sans"),
        "Calm and slightly narrow, soft curves",
    ),
    (
        "geist",
        "Geist",
        Some("Agent Geist"),
        "Modern and neutral, clear at small sizes",
    ),
    (
        "dm-sans",
        "DM Sans",
        Some("Agent DM Sans"),
        "Rounder and friendly",
    ),
    (
        "inter",
        "Inter",
        Some("Agent Inter"),
        "The common interface font",
    ),
    (
        "figtree",
        "Figtree",
        Some("Agent Figtree"),
        "Light and friendly",
    ),
];

/// Port of `agentFonts` (`adapter/agent-logic.ts:504`).
pub fn agent_fonts() -> Result<Value, String> {
    Ok(Value::Array(
        AGENT_FONTS
            .iter()
            .map(|(id, label, family, note)| {
                let mut m = Map::new();
                m.insert("id".into(), json!(id));
                m.insert("label".into(), json!(label));
                if let Some(family) = family {
                    m.insert("family".into(), json!(family));
                }
                m.insert("note".into(), json!(note));
                Value::Object(m)
            })
            .collect(),
    ))
}

/// Port of `agentFontVars` (`adapter/agent-logic.ts:505`).
pub fn agent_font_vars(id: String) -> Result<Value, String> {
    let family = AGENT_FONTS
        .iter()
        .find(|(font_id, _, _, _)| *font_id == id)
        .and_then(|(_, _, family, _)| *family);
    let Some(family) = family else {
        return Ok(json!({}));
    };
    let stack = format!(
        "'Agent Persian','{family}','Segoe UI Variable Text','Segoe UI',system-ui,sans-serif"
    );
    Ok(obj(vec![
        ("--font", Value::String(stack.clone())),
        ("--agent-text-font", Value::String(stack)),
    ]))
}
