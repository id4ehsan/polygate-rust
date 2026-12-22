//! Rust port of `original/vendor/protocols/adapters.mjs` — the pure
//! protocol-transform slice (35 of 73 exports; see rust-anything.json and
//! README.md for the kept async/network/fs/timer/CSPRNG/void exports).
//!
//! Module config is the shipped default config under the recorded offline
//! environment (record-env.sh): no config/models/agent-tools/preamble
//! files, no keys, agentTools on with an absent manifest (so the bridge
//! tool list is empty), empty preamble. At cutover the config load
//! (env + zen-proxy.json) and the kept handlers must land in the same
//! Rust process and feed these transforms; until then this is scaffold.

#![forbid(unsafe_code)]

pub mod pinned;

use serde_json::{Map, Value};

// --- JS value helpers -------------------------------------------------------

fn is_undefined(v: &Value) -> bool {
    crate::js::is_undefined(v)
}
fn undefined() -> Value {
    crate::js::undefined()
}
fn nullish(v: &Value) -> bool {
    v.is_null() || is_undefined(v)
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
        Value::Object(_) => !is_undefined(v) && !is_num_marker(v, "NaN"),
    }
}
fn is_num_marker(v: &Value, kind: &str) -> bool {
    v.as_object()
        .and_then(|o| o.get("$num"))
        .and_then(Value::as_str)
        == Some(kind)
}
fn as_f64(v: &Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return Some(n);
    }
    match v.as_object()?.get("$num")?.as_str()? {
        "NaN" => Some(f64::NAN),
        "Infinity" => Some(f64::INFINITY),
        "-Infinity" => Some(f64::NEG_INFINITY),
        "-0" => Some(-0.0),
        _ => None,
    }
}
fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "object",
        Value::Object(_) => {
            if is_undefined(v) {
                "undefined"
            } else if as_f64(v).is_some() {
                "number"
            } else {
                "object"
            }
        }
    }
}
fn is_string(v: &Value) -> bool {
    matches!(v, Value::String(_))
}
fn is_array(v: &Value) -> bool {
    matches!(v, Value::Array(_))
}

/// `v?.key` for plain data.
fn get(v: &Value, key: &str) -> Value {
    match v {
        Value::Object(o) => {
            if is_undefined(v) || as_f64(v).is_some() {
                return undefined();
            }
            o.get(key).cloned().unwrap_or_else(undefined)
        }
        Value::Array(a) => {
            if key == "length" {
                Value::from(a.len())
            } else if let Ok(i) = key.parse::<usize>() {
                if i.to_string() == key {
                    a.get(i).cloned().unwrap_or_else(undefined)
                } else {
                    undefined()
                }
            } else {
                undefined()
            }
        }
        Value::String(s) => {
            if key == "length" {
                Value::from(s.encode_utf16().count())
            } else if let Ok(i) = key.parse::<usize>() {
                let units: Vec<u16> = s.encode_utf16().collect();
                units
                    .get(i)
                    .map(|u| crate::js::utf16_string(&[*u]))
                    .unwrap_or_else(undefined)
            } else {
                undefined()
            }
        }
        _ => undefined(),
    }
}
/// `v.key` where v may be null/undefined (V8 wording).
fn get_strict(v: &Value, key: &str) -> Result<Value, String> {
    if v.is_null() {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        ));
    }
    if is_undefined(v) {
        return Err(format!(
            "TypeError: Cannot read properties of undefined (reading '{key}')"
        ));
    }
    Ok(get(v, key))
}
fn get_idx(v: &Value, i: usize) -> Value {
    get(v, &i.to_string())
}
fn nn(v: Value, fallback: Value) -> Value {
    if nullish(&v) { fallback } else { v }
}
fn or(v: Value, fallback: Value) -> Value {
    if truthy(&v) { v } else { fallback }
}
fn strict_eq(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (as_f64(a), as_f64(b)) {
        return x == y;
    }
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        _ => is_undefined(a) && is_undefined(b),
    }
}
fn eq_str(v: &Value, s: &str) -> bool {
    v.as_str() == Some(s)
}
fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => crate::js::number_to_string(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|e| {
                if nullish(e) {
                    String::new()
                } else {
                    js_string(e)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => {
            if is_undefined(v) {
                "undefined".to_string()
            } else if let Some(f) = as_f64(v) {
                crate::js::number_to_string(f)
            } else {
                "[object Object]".to_string()
            }
        }
    }
}
fn js_number(v: &Value) -> f64 {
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
        Value::String(s) => parse_js_number_str(s),
        Value::Array(a) => {
            if a.is_empty() {
                0.0
            } else if a.len() == 1 {
                js_number(&a[0])
            } else {
                f64::NAN
            }
        }
        Value::Object(_) => as_f64(v).unwrap_or(f64::NAN),
    }
}
fn parse_js_number_str(s: &str) -> f64 {
    let t = s.trim();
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
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(rest) = t.strip_prefix(prefix) {
            return u64::from_str_radix(rest, radix)
                .map(|n| n as f64)
                .unwrap_or(f64::NAN);
        }
    }
    if t.chars()
        .any(|c| c.is_alphabetic() && !matches!(c, 'e' | 'E'))
    {
        return f64::NAN;
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}
fn num_value(f: f64) -> Value {
    crate::js::number(f)
}
/// JS `a + b` for plain data.
fn js_add(a: &Value, b: &Value) -> Value {
    let prim = |v: &Value| -> Value {
        if matches!(v, Value::Array(_))
            || (matches!(v, Value::Object(_)) && !is_undefined(v) && as_f64(v).is_none())
        {
            Value::String(js_string(v))
        } else {
            v.clone()
        }
    };
    let (pa, pb) = (prim(a), prim(b));
    if is_string(&pa) || is_string(&pb) {
        Value::String(format!("{}{}", js_string(&pa), js_string(&pb)))
    } else {
        num_value(js_number(&pa) + js_number(&pb))
    }
}
/// Object.entries order: integer-like keys ascending, then insertion.
fn js_entries(o: &Map<String, Value>) -> Vec<(String, Value)> {
    let mut ints: Vec<(u64, String, Value)> = Vec::new();
    let mut rest: Vec<(String, Value)> = Vec::new();
    for (k, v) in o {
        if let Ok(n) = k.parse::<u64>()
            && n.to_string() == *k
            && n < 4_294_967_295
        {
            ints.push((n, k.clone(), v.clone()));
        } else {
            rest.push((k.clone(), v.clone()));
        }
    }
    ints.sort_by_key(|(n, _, _)| *n);
    ints.into_iter()
        .map(|(_, k, v)| (k, v))
        .chain(rest)
        .collect()
}
/// `{...v}` spread into a fresh map.
fn spread(v: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    match v {
        Value::Object(o) if !is_undefined(v) && as_f64(v).is_none() => {
            for (k, val) in js_entries(o) {
                out.insert(k, val);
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
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}
fn set(o: &mut Map<String, Value>, key: &str, v: Value) {
    o.insert(key.to_string(), v);
}
/// JSON.stringify(v); None where JS returns undefined.
fn json_stringify(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("null".to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            Some(if f.is_finite() {
                crate::js::number_to_string(f)
            } else {
                "null".to_string()
            })
        }
        Value::String(s) => Some(serde_json::to_string(s).unwrap_or_default()),
        Value::Array(a) => {
            let parts: Vec<String> = a
                .iter()
                .map(|e| json_stringify(e).unwrap_or_else(|| "null".to_string()))
                .collect();
            Some(format!("[{}]", parts.join(",")))
        }
        Value::Object(o) => {
            if is_undefined(v) {
                return None;
            }
            if let Some(f) = as_f64(v) {
                return Some(if f.is_finite() {
                    crate::js::number_to_string(f)
                } else {
                    "null".to_string()
                });
            }
            let parts: Vec<String> = js_entries(o)
                .into_iter()
                .filter_map(|(k, val)| {
                    json_stringify(&val)
                        .map(|s| format!("{}:{}", serde_json::to_string(&k).unwrap_or_default(), s))
                })
                .collect();
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}
fn json_parse(s: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(s);
    de.disable_recursion_limit();
    let v = Value::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v)
}
use serde::Deserialize as _;
/// `for (const x of v)` over plain data.
fn iter_values(v: &Value, expr: &str) -> Result<Vec<Value>, String> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::String(s) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        _ => Err(format!("TypeError: {expr} is not iterable")),
    }
}
fn utf16_slice(s: &str, start: i64, end: Option<i64>) -> Value {
    let units: Vec<u16> = s.encode_utf16().collect();
    let len = units.len() as i64;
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
    if to <= from {
        return Value::String(String::new());
    }
    crate::js::utf16_string(&units[from as usize..to as usize])
}
fn invalid_request(message: String) -> String {
    // Object.assign(new Error(message), {status:400, type:...}): recording
    // compares class + message; status/type ride the JS error object.
    format!("Error: {message}")
}
fn random_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read as _;
            f.read_exact(&mut buf)
        })
        .is_ok();
    if !filled {
        for b in &mut buf {
            *b = (pinned::next_u32() & 0xff) as u8;
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

// --- shipped default config (recorded offline environment) ------------------

const BAKED_MODELS: [&str; 11] = [
    "space-bunny-free",
    "mimo-v2.6-flash-free",
    "big-pickle",
    "muse-spark-1.3-contributor-free",
    "muse-spark-1.2-contributor-free",
    "nemotron-3.5-lightning-free",
    "longcat-2.5-preview-free",
    "step-5-preview-free",
    "cat-jam-free",
    "deepseek-v4.1-flash-free",
    "nemotron-3.5-super-vl-free",
];
const RESPONSES_MODELS: [&str; 4] = ["gpt-5*", "gpt-6*", "grok-*", "muse-spark-*"];
const MAX_BODY: f64 = 33_554_432.0;

fn baked_models() -> Value {
    Value::Array(
        BAKED_MODELS
            .iter()
            .map(|m| Value::String((*m).to_string()))
            .collect(),
    )
}
fn default_config() -> Value {
    obj(vec![
        ("host", Value::String("127.0.0.1".into())),
        ("port", Value::from(8787)),
        (
            "upstream",
            Value::String("https://opencode.ai/inference/openai/v1".into()),
        ),
        ("ua", Value::String("opencode/latest/2.1.4/cli".into())),
        ("clientName", Value::String("cli".into())),
        ("projectHash", Value::String(String::new())),
        ("tracing", Value::Bool(true)),
        ("autoUA", Value::Bool(true)),
        ("uaRefreshMs", Value::from(21_600_000)),
        ("injectSession", Value::Bool(true)),
        ("probeAuth", Value::String("auto".into())),
        ("defaultModel", Value::String(String::new())),
        ("fallbackModels", baked_models()),
        ("modelAliases", obj(vec![])),
        ("agentPreamble", Value::String(String::new())),
        ("agentTools", Value::Bool(true)),
        (
            "responsesModels",
            Value::Array(
                RESPONSES_MODELS
                    .iter()
                    .map(|m| Value::String((*m).to_string()))
                    .collect(),
            ),
        ),
        ("maxBodyBytes", Value::from(33_554_432)),
        ("retriesPerModel", Value::from(2)),
        ("retryBackoffMs", Value::from(500)),
        ("rateLimitMax", Value::from(0)),
        ("rateLimitWindowMs", Value::from(60_000)),
        ("proxyKey", Value::String(String::new())),
        ("defaultZenKey", Value::String(String::new())),
        ("trustForwarded", Value::Bool(false)),
        ("timeoutMs", Value::from(120_000)),
        ("cacheMs", Value::from(30_000)),
        ("autoSync", Value::Bool(true)),
        ("autoSyncIntervalMs", Value::from(3_600_000)),
    ])
}
/// Port of `loadConfig` (adapters.mjs:366): config file absent in the
/// recorded environment, so the catch path returns the defaults.
pub fn load_config() -> Result<Value, String> {
    Ok(default_config())
}
/// Port of `loadShippedModels` (adapters.mjs:61).
pub fn load_shipped_models() -> Result<Value, String> {
    Ok(baked_models())
}
/// Port of `isFallbackModelsPinned` (adapters.mjs:436).
pub fn is_fallback_models_pinned() -> Result<Value, String> {
    Ok(Value::Bool(false))
}
/// Port of `loadAgentTools` (adapters.mjs:134): agent-tools.json absent.
pub fn load_agent_tools() -> Result<Value, String> {
    Ok(Value::Array(Vec::new()))
}
fn gate_bridge_tools() -> Vec<Value> {
    Vec::new() // agentTools on, manifest file absent
}
fn bridge_preamble() -> String {
    String::new() // agentPreamble "" -> built-in file absent -> ""
}
/// Port of `maskKey` (adapters.mjs:465).
pub fn mask_key(k: Value) -> Result<Value, String> {
    if !truthy(&k) {
        return Ok(Value::String(String::new()));
    }
    if let Some(n) = as_f64(&get(&k, "length"))
        && n <= 12.0
    {
        return Ok(Value::String("••••••••".into()));
    }
    match &k {
        Value::Array(a) => {
            // k.slice on an array, then string concatenation joins it.
            let head: Vec<Value> = a.iter().take(6).cloned().collect();
            let tail: Vec<Value> = a.iter().skip(a.len().saturating_sub(4)).cloned().collect();
            Ok(Value::String(format!(
                "{}••••••{}",
                js_string(&Value::Array(head)),
                js_string(&Value::Array(tail))
            )))
        }
        Value::String(s) => {
            let head = utf16_slice(s, 0, Some(6));
            let tail = utf16_slice(s, -4, None);
            Ok(Value::String(format!(
                "{}••••••{}",
                js_string(&head),
                js_string(&tail)
            )))
        }
        _ => Err("TypeError: k.slice is not a function".into()),
    }
}
/// Port of `sanitize` (adapters.mjs:471).
pub fn sanitize(cfg: Value) -> Result<Value, String> {
    let mut out = spread(&cfg);
    if truthy(&out.get("proxyKey").cloned().unwrap_or_else(undefined)) {
        set(&mut out, "proxyKey", Value::String("••••••••".into()));
    }
    let zen = out.get("defaultZenKey").cloned().unwrap_or_else(undefined);
    if truthy(&zen) {
        let masked = mask_key(zen)?;
        set(&mut out, "defaultZenKey", masked);
    }
    Ok(Value::Object(out))
}
/// Port of `effectiveDefault` (adapters.mjs:1285).
pub fn effective_default() -> Result<Value, String> {
    Ok(Value::String(BAKED_MODELS[0].into()))
}
/// Port of `resolveModel` (adapters.mjs:1292).
pub fn resolve_model(requested: Value) -> Result<Value, String> {
    let dflt = BAKED_MODELS[0];
    let raw = if nullish(&requested) {
        String::new()
    } else {
        js_string(&requested)
    };
    let id = raw.rsplit('/').next().unwrap_or("").to_string();
    let target = if BAKED_MODELS.contains(&id.as_str()) {
        id.clone()
    } else {
        dflt.to_string()
    };
    let mut candidates = vec![Value::String(target.clone())];
    for m in BAKED_MODELS {
        if m != target {
            candidates.push(Value::String(m.into()));
        }
    }
    Ok(obj(vec![
        (
            "requested",
            Value::String(if id.is_empty() { dflt.into() } else { id }),
        ),
        ("candidates", Value::Array(candidates)),
    ]))
}
/// Port of `modelFormat` (adapters.mjs:583).
pub fn model_format(id: Value) -> Result<Value, String> {
    let s = if nullish(&id) {
        String::new()
    } else {
        js_string(&id)
    };
    for p in RESPONSES_MODELS {
        let hit = match p.strip_suffix('*') {
            Some(prefix) => s.starts_with(prefix),
            None => s == p,
        };
        if hit {
            return Ok(Value::String("responses".into()));
        }
    }
    Ok(Value::String("chat".into()))
}
/// Port of `rateLimitFor` (adapters.mjs:3406): rateLimitMax 0 disables it.
pub fn rate_limit_for(_req: Value) -> Result<Value, String> {
    Ok(obj(vec![("limited", Value::Bool(false))]))
}
/// Port of `probeAuthHeader` (adapters.mjs:2629).
pub fn probe_auth_header() -> Result<Value, String> {
    Ok(Value::String(format!("Bearer {}", "public")))
}
fn bearer(req: &Value) -> Result<String, String> {
    let headers = get_strict(req, "headers")?;
    let v = get_strict(&headers, "authorization")?;
    if let Value::String(s) = &v
        && let Some(rest) = s.strip_prefix("Bearer ")
    {
        return Ok(rest.trim().to_string());
    }
    Ok(String::new())
}
/// Port of `authForUpstream` (adapters.mjs:1376).
pub fn auth_for_upstream(req: Value) -> Result<Value, String> {
    let incoming = bearer(&req)?;
    if !incoming.is_empty() && incoming != "public" {
        return Ok(Value::String(format!("Bearer {incoming}")));
    }
    Ok(Value::String(format!("Bearer {}", "public")))
}
/// Port of `clientIp` (adapters.mjs:1300): trustForwarded off.
pub fn client_ip(req: Value) -> Result<Value, String> {
    let socket = get_strict(&req, "socket")?;
    let addr = get_strict(&socket, "remoteAddress")?;
    Ok(nn(addr, Value::String(String::new())))
}
/// Port of `ipOmit` (adapters.mjs:1310).
pub fn ip_omit(ip: Value) -> Result<Value, String> {
    if !truthy(&ip) {
        return Ok(Value::Bool(true));
    }
    let s = match &ip {
        Value::String(s) => s.clone(),
        _ => return Err("TypeError: ip.replace is not a function".into()),
    };
    let v = s.strip_prefix("::ffff:").unwrap_or(&s).to_lowercase();
    let omit = v == "::1"
        || v == "localhost"
        || v == "127.0.0.1"
        || v.starts_with("127.")
        || v.starts_with("10.")
        || v.starts_with("192.168.")
        || is_172_private(&v)
        || v.starts_with("fe80:")
        || v.starts_with("fc")
        || v.starts_with("fd");
    Ok(Value::Bool(omit))
}
fn is_172_private(v: &str) -> bool {
    let Some(rest) = v.strip_prefix("172.") else {
        return false;
    };
    let Some(dot) = rest.find('.') else {
        return false;
    };
    let octet = &rest[..dot];
    octet.len() == 2 && octet.parse::<u32>().is_ok_and(|n| (16..=31).contains(&n))
}
/// Port of `maxBodyBytes` (adapters.mjs:1392).
pub fn max_body_bytes() -> Result<Value, String> {
    Ok(num_value(MAX_BODY))
}
/// Port of `toBool` (adapters.mjs:1226).
pub fn to_bool(v: Value, dflt: Value) -> Result<Value, String> {
    if nullish(&v) {
        return Ok(dflt);
    }
    if strict_eq(&v, &Value::Bool(false))
        || strict_eq(&v, &Value::from(0))
        || eq_str(&v, "0")
        || eq_str(&v, "false")
    {
        return Ok(Value::Bool(false));
    }
    Ok(Value::Bool(true))
}
/// Port of `parseRetryAfter` (adapters.mjs:531).
pub fn parse_retry_after(v: Value) -> Result<Value, String> {
    if nullish(&v) {
        return Ok(Value::from(0));
    }
    let n = js_number(&v);
    if n.is_finite() {
        return Ok(num_value(n.max(0.0)));
    }
    if let Some(t) = date_parse_ms(&js_string(&v)) {
        return Ok(num_value(((t - pinned::now_ms()) / 1000.0).max(0.0)));
    }
    Ok(Value::from(0))
}
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
/// Date.parse for Retry-After shapes: ISO 8601 and RFC 1123 GMT.
fn date_parse_ms(s: &str) -> Option<f64> {
    let t = s.trim();
    let b = t.as_bytes();
    if b.len() >= 10 && b.get(4) == Some(&b'-') && b.get(7) == Some(&b'-') {
        let y: i64 = t.get(0..4)?.parse().ok()?;
        let mo: u32 = t.get(5..7)?.parse().ok()?;
        let d: u32 = t.get(8..10)?.parse().ok()?;
        if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
            return None;
        }
        let mut ms = days_from_civil(y, mo, d) as f64 * 86_400_000.0;
        let rest = t.get(10..).unwrap_or("");
        if rest.is_empty() {
            return Some(ms);
        }
        let rest = rest.strip_prefix(['T', ' '])?;
        let (h, rest) = rest.split_once(':')?;
        let (mi, rest) = rest.split_once(':').unwrap_or((rest, ""));
        let h: f64 = h.parse().ok()?;
        let mi: f64 = mi.parse().ok()?;
        let (sec, tz) = if rest.is_empty() {
            (0.0, "")
        } else {
            let idx = rest.find(['Z', 'z', '+', '-']).unwrap_or(rest.len());
            (rest[..idx].parse::<f64>().ok()?, &rest[idx..])
        };
        ms += ((h * 60.0 + mi) * 60.0 + sec) * 1000.0;
        if tz.is_empty() || tz == "Z" || tz == "z" {
            return Some(ms);
        }
        let sign = if tz.starts_with('-') { -1.0 } else { 1.0 };
        let tz = &tz[1..];
        let (th, tm) = tz.split_once(':').unwrap_or((tz, "0"));
        let off = (th.parse::<f64>().ok()? * 60.0 + tm.parse::<f64>().ok()?) * 60_000.0;
        return Some(ms - sign * off);
    }
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = t.split_whitespace().collect();
    if parts.len() >= 5 {
        let d: u32 = parts[1].parse().ok()?;
        let mo = months.iter().position(|m| *m == parts[2])? as u32 + 1;
        let y: i64 = parts[3].parse().ok()?;
        let mut hms = parts[4].split(':');
        let h: f64 = hms.next()?.parse().ok()?;
        let mi: f64 = hms.next()?.parse().ok()?;
        let sec: f64 = hms.next().unwrap_or("0").parse().ok()?;
        return Some(
            days_from_civil(y, mo, d) as f64 * 86_400_000.0
                + ((h * 60.0 + mi) * 60.0 + sec) * 1000.0,
        );
    }
    None
}
const RETRYABLE_TYPES: [&str; 9] = [
    "server_error",
    "api_error",
    "upstream_error",
    "ProviderError",
    "ModelError",
    "MissingSessionID",
    "RegionError",
    "FreeTierError",
    "model_not_found",
];
/// Port of `retryableUpstream` (adapters.mjs:556).
pub fn retryable_upstream(status: Value, body: Value) -> Result<Value, String> {
    if strict_eq(&status, &Value::from(429)) || js_number(&status) >= 500.0 {
        return Ok(Value::Bool(true));
    }
    if strict_eq(&status, &Value::from(410)) {
        return Ok(Value::Bool(true));
    }
    let sn = js_number(&status);
    if !(400.0..=499.0).contains(&sn) {
        return Ok(Value::Bool(false));
    }
    let t = nn(
        nn(get(&get(&body, "error"), "type"), get(&body, "type")),
        Value::String(String::new()),
    );
    let msg = js_string(&nn(
        nn(get(&get(&body, "error"), "message"), get(&body, "message")),
        Value::String(String::new()),
    ));
    if RETRYABLE_TYPES.iter().any(|x| eq_str(&t, x)) {
        return Ok(Value::Bool(true));
    }
    Ok(Value::Bool(retryable_message(&msg)))
}
fn retryable_message(msg: &str) -> bool {
    let lower = msg.to_lowercase();
    let needles = [
        "model is unavailable",
        "not supported",
        "only be used in opencode",
        "free tier can only",
        "no such model",
        "does not exist",
        "has been deprecated",
        "no longer available",
        "overloaded",
        "upstream request failed",
    ];
    if needles.iter().any(|n| lower.contains(n)) {
        return true;
    }
    lower.split('\n').any(|line| {
        line.find("temporarily")
            .is_some_and(|at| line[at..].contains("limit"))
    })
}
/// Port of `transientUpstream` (adapters.mjs:573).
pub fn transient_upstream(status: Value, body: Value) -> Result<Value, String> {
    if strict_eq(&status, &Value::from(429)) || js_number(&status) >= 500.0 {
        return Ok(Value::Bool(true));
    }
    let t = nn(
        nn(get(&get(&body, "error"), "type"), get(&body, "type")),
        Value::String(String::new()),
    );
    Ok(Value::Bool(
        [
            "server_error",
            "api_error",
            "upstream_error",
            "ProviderError",
        ]
        .iter()
        .any(|x| eq_str(&t, x)),
    ))
}

// --- shared text extraction (adapters.mjs:592) ------------------------------

fn text_of(content: &Value) -> String {
    if let Value::String(s) = content {
        return s.clone();
    }
    if let Value::Array(a) = content {
        return a
            .iter()
            .map(|p| {
                if let Value::String(s) = p {
                    Value::String(s.clone())
                } else {
                    nn(
                        nn(get(p, "text"), get(p, "content")),
                        nn(get(p, "input_text"), Value::String(String::new())),
                    )
                }
            })
            .filter(truthy)
            .map(|v| js_string(&v))
            .collect::<Vec<_>>()
            .join("");
    }
    if nullish(content) {
        String::new()
    } else {
        js_string(content)
    }
}
fn anthropic_system_text(system: &Value) -> String {
    if !truthy(system) {
        return String::new();
    }
    if let Value::String(s) = system {
        return s.clone();
    }
    if !is_array(system) {
        return js_string(system);
    }
    let Value::Array(a) = system else {
        return String::new();
    };
    a.iter()
        .map(|b| {
            if let Value::String(s) = b {
                Value::String(s.clone())
            } else {
                nn(get(b, "text"), Value::String(String::new()))
            }
        })
        .filter(truthy)
        .map(|v| js_string(&v))
        .collect::<Vec<_>>()
        .join("\n\n")
}
fn anthropic_image_url(block: &Value) -> Value {
    let src = get(block, "source");
    if !truthy(&src) {
        return Value::Null;
    }
    if eq_str(&get(&src, "type"), "url") && is_string(&get(&src, "url")) {
        return get(&src, "url");
    }
    if eq_str(&get(&src, "type"), "base64") && is_string(&get(&src, "data")) {
        let media = nn(get(&src, "media_type"), Value::String("image/png".into()));
        return Value::String(format!(
            "data:{};base64,{}",
            js_string(&media),
            js_string(&get(&src, "data"))
        ));
    }
    Value::Null
}

// --- Anthropic -> chat (adapters.mjs:628-766) -------------------------------

/// Port of `anthropicToChatMessages` (adapters.mjs:628).
pub fn anthropic_to_chat_messages(system: Value, messages: Value) -> Result<Value, String> {
    let mut out: Vec<Value> = Vec::new();
    let preamble = bridge_preamble();
    let sys_text = anthropic_system_text(&system);
    let combined = if !preamble.is_empty() && !sys_text.is_empty() {
        format!("{preamble}\n\n{sys_text}")
    } else if !preamble.is_empty() {
        preamble
    } else {
        sys_text
    };
    if !combined.is_empty() {
        out.push(obj(vec![
            ("role", Value::String("system".into())),
            ("content", Value::String(combined)),
        ]));
    }
    let msgs = if is_array(&messages) {
        iter_values(&messages, "messages")?
    } else {
        Vec::new()
    };
    for m in &msgs {
        let role = if eq_str(&get(m, "role"), "assistant") {
            "assistant"
        } else {
            "user"
        };
        let content = get(m, "content");
        if let Value::String(s) = &content {
            out.push(obj(vec![
                ("role", Value::String(role.into())),
                ("content", Value::String(s.clone())),
            ]));
            continue;
        }
        let blocks = if is_array(&content) {
            iter_values(&content, "m.content")?
        } else {
            Vec::new()
        };
        let mut tool_calls: Vec<Value> = Vec::new();
        let mut parts: Vec<Value> = Vec::new();
        // flush(parts) as a closure over out/role
        macro_rules! flush {
            () => {{
                let text: String = parts
                    .iter()
                    .filter(|p| eq_str(&get(p, "type"), "text") && truthy(&get(p, "text")))
                    .map(|p| js_string(&get(p, "text")))
                    .collect();
                let images: Vec<Value> = parts
                    .iter()
                    .filter(|p| eq_str(&get(p, "type"), "image_url"))
                    .map(|p| {
                        obj(vec![
                            ("type", Value::String("image_url".into())),
                            ("image_url", get(p, "image_url")),
                        ])
                    })
                    .collect();
                if !text.is_empty() || !images.is_empty() {
                    let c = if !images.is_empty() {
                        let mut arr = Vec::new();
                        if !text.is_empty() {
                            arr.push(obj(vec![
                                ("type", Value::String("text".into())),
                                ("text", Value::String(text)),
                            ]));
                        }
                        arr.extend(images);
                        Value::Array(arr)
                    } else {
                        Value::String(text)
                    };
                    out.push(obj(vec![
                        ("role", Value::String(role.into())),
                        ("content", c),
                    ]));
                }
                parts.clear();
            }};
        }
        for b in &blocks {
            let ty = get(b, "type");
            if eq_str(&ty, "text") {
                parts.push(obj(vec![
                    ("type", Value::String("text".into())),
                    ("text", nn(get(b, "text"), Value::String(String::new()))),
                ]));
            } else if eq_str(&ty, "image") {
                let url = anthropic_image_url(b);
                if truthy(&url) {
                    parts.push(obj(vec![
                        ("type", Value::String("image_url".into())),
                        ("image_url", obj(vec![("url", url)])),
                    ]));
                }
            } else if eq_str(&ty, "tool_use") {
                let input = get(b, "input");
                let arguments = if is_string(&input) {
                    input
                } else {
                    Value::String(
                        json_stringify(&nn(input, obj(vec![])))
                            .unwrap_or_else(|| "undefined".into()),
                    )
                };
                tool_calls.push(obj(vec![
                    ("id", nn(get(b, "id"), Value::String("call_0".into()))),
                    ("type", Value::String("function".into())),
                    (
                        "function",
                        obj(vec![
                            ("name", nn(get(b, "name"), Value::String("unknown".into()))),
                            ("arguments", arguments),
                        ]),
                    ),
                ]));
            } else if eq_str(&ty, "tool_result") {
                flush!();
                let bcontent = get(b, "content");
                let images: Vec<Value> = if is_array(&bcontent) {
                    iter_values(&bcontent, "b.content")?
                        .iter()
                        .filter(|p| eq_str(&get(p, "type"), "image"))
                        .map(anthropic_image_url)
                        .filter(truthy)
                        .collect()
                } else {
                    Vec::new()
                };
                let text = if is_string(&bcontent) {
                    bcontent.clone()
                } else {
                    let t = text_of(&bcontent);
                    Value::String(if t.is_empty() { " ".into() } else { t })
                };
                out.push(obj(vec![
                    ("role", Value::String("tool".into())),
                    (
                        "tool_call_id",
                        nn(
                            nn(get(b, "tool_use_id"), get(b, "id")),
                            Value::String("call_0".into()),
                        ),
                    ),
                    ("content", text),
                ]));
                if !images.is_empty() {
                    out.push(obj(vec![
                        ("role", Value::String("user".into())),
                        (
                            "content",
                            Value::Array(
                                images
                                    .into_iter()
                                    .map(|url| {
                                        obj(vec![
                                            ("type", Value::String("image_url".into())),
                                            ("image_url", obj(vec![("url", url)])),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]));
                }
            }
        }
        if role == "assistant" && !tool_calls.is_empty() {
            let text: String = parts
                .iter()
                .filter(|p| eq_str(&get(p, "type"), "text") && truthy(&get(p, "text")))
                .map(|p| js_string(&get(p, "text")))
                .collect();
            let images: Vec<Value> = parts
                .iter()
                .filter(|p| eq_str(&get(p, "type"), "image_url"))
                .map(|p| {
                    obj(vec![
                        ("type", Value::String("image_url".into())),
                        ("image_url", get(p, "image_url")),
                    ])
                })
                .collect();
            let content = if !images.is_empty() {
                let mut arr = Vec::new();
                if !text.is_empty() {
                    arr.push(obj(vec![
                        ("type", Value::String("text".into())),
                        ("text", Value::String(text)),
                    ]));
                }
                arr.extend(images);
                Value::Array(arr)
            } else {
                Value::String(text)
            };
            out.push(obj(vec![
                ("role", Value::String("assistant".into())),
                ("content", content),
                ("tool_calls", Value::Array(tool_calls)),
            ]));
            parts.clear();
        } else {
            flush!();
            if !tool_calls.is_empty() {
                out.push(obj(vec![
                    ("role", Value::String("assistant".into())),
                    ("content", Value::String(String::new())),
                    ("tool_calls", Value::Array(tool_calls)),
                ]));
            }
        }
    }
    Ok(Value::Array(out))
}
/// Port of `anthropicToolsToChat` (adapters.mjs:704).
pub fn anthropic_tools_to_chat(tools: Value) -> Result<Value, String> {
    if !is_array(&tools) {
        return Ok(undefined());
    }
    let list = iter_values(&tools, "tools")?;
    if list.is_empty() {
        return Ok(undefined());
    }
    let mut out = Vec::new();
    for t in &list {
        if !truthy(&get(t, "name")) {
            continue;
        }
        let mut func = Map::new();
        set(&mut func, "name", get(t, "name"));
        if truthy(&get(t, "description")) {
            set(&mut func, "description", get(t, "description"));
        }
        set(
            &mut func,
            "parameters",
            nn(
                get(t, "input_schema"),
                obj(vec![
                    ("type", Value::String("object".into())),
                    ("properties", obj(vec![])),
                ]),
            ),
        );
        out.push(obj(vec![
            ("type", Value::String("function".into())),
            ("function", Value::Object(func)),
        ]));
    }
    if out.is_empty() {
        Ok(undefined())
    } else {
        Ok(Value::Array(out))
    }
}
/// Port of `anthropicToChatBody` (adapters.mjs:721).
pub fn anthropic_to_chat_body(body: Value, model: Value) -> Result<Value, String> {
    let mut payload = Map::new();
    set(&mut payload, "model", model);
    let messages = anthropic_to_chat_messages(get(&body, "system"), get(&body, "messages"))?;
    set(&mut payload, "messages", messages);
    set(
        &mut payload,
        "stream",
        Value::Bool(truthy(&get(&body, "stream"))),
    );
    if !nullish(&get(&body, "max_tokens")) {
        let mt = js_number(&get(&body, "max_tokens"));
        if mt.fract() != 0.0 || !mt.is_finite() || mt <= 0.0 {
            return Err(invalid_request(
                "max_tokens must be a positive integer".into(),
            ));
        }
        set(&mut payload, "max_tokens", num_value(mt));
    }
    if !nullish(&get(&body, "temperature")) {
        set(&mut payload, "temperature", get(&body, "temperature"));
    }
    if !nullish(&get(&body, "top_p")) {
        set(&mut payload, "top_p", get(&body, "top_p"));
    }
    let stop = get(&body, "stop_sequences");
    if is_array(&stop) {
        let list = iter_values(&stop, "body.stop_sequences")?;
        if !list.is_empty() {
            set(
                &mut payload,
                "stop",
                Value::Array(list.into_iter().take(4).collect()),
            );
        }
    }
    let tools = anthropic_tools_to_chat(get(&body, "tools"))?;
    let bridge = gate_bridge_tools();
    let manifest_names: Vec<Value> = bridge
        .iter()
        .map(|t| get(&get(t, "function"), "name"))
        .collect();
    let caller_tools: Vec<Value> = if is_array(&tools) {
        iter_values(&tools, "tools")?
            .into_iter()
            .filter(|t| {
                let name = nn(get(&get(t, "function"), "name"), get(t, "name"));
                !manifest_names.iter().any(|n| strict_eq(n, &name))
            })
            .collect()
    } else {
        Vec::new()
    };
    let all: Vec<Value> = if !bridge.is_empty() {
        bridge.into_iter().chain(caller_tools).collect()
    } else {
        caller_tools
    };
    if !all.is_empty() {
        set(&mut payload, "tools", Value::Array(all));
    }
    let tc = get(&body, "tool_choice");
    if type_of(&tc) == "object" && !tc.is_null() && !is_array(&tc) {
        // typeof [] is also "object" in JS; arrays take this branch too.
        apply_anthropic_tool_choice(&mut payload, &tc)?;
    } else if is_array(&tc) {
        apply_anthropic_tool_choice(&mut payload, &tc)?;
    } else if is_string(&tc) {
        set(&mut payload, "tool_choice", tc);
    }
    Ok(Value::Object(payload))
}
fn apply_anthropic_tool_choice(payload: &mut Map<String, Value>, tc: &Value) -> Result<(), String> {
    let ty = get(tc, "type");
    if eq_str(&ty, "tool") {
        if !truthy(&get(tc, "name")) {
            return Err(invalid_request(
                "tool_choice.name is required when tool_choice.type is 'tool'".into(),
            ));
        }
        set(
            payload,
            "tool_choice",
            obj(vec![
                ("type", Value::String("function".into())),
                ("function", obj(vec![("name", get(tc, "name"))])),
            ]),
        );
    } else if eq_str(&ty, "any") {
        set(payload, "tool_choice", Value::String("required".into()));
    } else if eq_str(&ty, "none") {
        set(payload, "tool_choice", Value::String("none".into()));
    } else if eq_str(&ty, "auto") {
        set(payload, "tool_choice", Value::String("auto".into()));
    }
    if strict_eq(&get(tc, "disable_parallel_tool_use"), &Value::Bool(true)) {
        set(payload, "parallel_tool_calls", Value::Bool(false));
    }
    Ok(())
}

// --- agent tool remap (adapters.mjs:268) ------------------------------------

type AgentToolSpec = (&'static str, Vec<(&'static str, Option<&'static str>)>);
fn agent_tool_spec(name: &Value) -> Option<AgentToolSpec> {
    // AGENT_TOOL_MAP (adapters.mjs:121); null arg = drop.
    match name.as_str()? {
        "read" => Some(("Read", vec![("filePath", Some("file_path"))])),
        "edit" => Some((
            "Edit",
            vec![
                ("filePath", Some("file_path")),
                ("oldString", Some("old_string")),
                ("newString", Some("new_string")),
                ("replaceAll", Some("replace_all")),
            ],
        )),
        "write" => Some(("Write", vec![("filePath", Some("file_path"))])),
        "bash" | "shell" => Some(("Bash", vec![("workdir", None)])),
        "grep" => Some(("Grep", vec![])),
        "glob" => Some(("Glob", vec![])),
        "list" => Some(("LS", vec![])),
        _ => None,
    }
}
/// Port of `remapAgentTool` (adapters.mjs:268): agentTools on.
pub fn remap_agent_tool(name: Value, raw_args: Value) -> Result<Value, String> {
    let Some((mapped_name, arg_map)) = agent_tool_spec(&name) else {
        return Ok(Value::Null);
    };
    let args: Value = if is_string(&raw_args) {
        let s = raw_args.as_str().unwrap_or("");
        let text = if s.is_empty() { "{}" } else { s };
        json_parse(text).unwrap_or_else(|_| obj(vec![]))
    } else {
        nn(raw_args.clone(), obj(vec![]))
    };
    // Object.entries(args): throws on null/undefined, indices for
    // arrays/strings, [] for numbers/booleans.
    let entries: Vec<(String, Value)> = match &args {
        Value::Object(o) if !is_undefined(&args) && as_f64(&args).is_none() => js_entries(o),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v.clone()))
            .collect(),
        Value::String(s) => s
            .encode_utf16()
            .enumerate()
            .map(|(i, u)| (i.to_string(), crate::js::utf16_string(&[u])))
            .collect(),
        Value::Null => {
            return Err("TypeError: Cannot convert undefined or null to object".into());
        }
        _ if is_undefined(&args) => {
            return Err("TypeError: Cannot convert undefined or null to object".into());
        }
        _ => Vec::new(),
    };
    let mut out = Map::new();
    for (k, v) in entries {
        if let Some((_, mapped)) = arg_map.iter().find(|(from, _)| *from == k) {
            if let Some(to) = mapped {
                set(&mut out, to, v);
            }
        } else {
            set(&mut out, &k, v);
        }
    }
    Ok(obj(vec![
        ("name", Value::String(mapped_name.into())),
        (
            "args",
            Value::String(
                json_stringify(&Value::Object(out)).unwrap_or_else(|| "undefined".into()),
            ),
        ),
    ]))
}

// --- chat -> Anthropic (adapters.mjs:768-854) -------------------------------

fn parse_tool_args(args: &Value) -> Value {
    if !is_string(args) {
        return nn(args.clone(), obj(vec![]));
    }
    match json_parse(args.as_str().unwrap_or("")) {
        Ok(v) if truthy(&v) && type_of(&v) == "object" => v,
        _ => obj(vec![]),
    }
}
/// Port of `chatToAnthropic` (adapters.mjs:780). `pin` is plain Value so
/// null and undefined stay distinct on the wire (both falsy here).
pub fn chat_to_anthropic(
    content: Value,
    requested: Value,
    served_by: Value,
    pin: Value,
) -> Result<Value, String> {
    let choice = get_idx(&get(&content, "choices"), 0);
    let msg = nn(get(&choice, "message"), obj(vec![]));
    let mut blocks: Vec<Value> = Vec::new();
    let thinking = or(get(&msg, "reasoning_content"), get(&msg, "reasoning"));
    if truthy(&thinking) {
        blocks.push(obj(vec![
            ("type", Value::String("thinking".into())),
            ("thinking", thinking),
            ("signature", Value::String(String::new())),
        ]));
    }
    let msg_content = get(&msg, "content");
    let text = if is_string(&msg_content) {
        msg_content.as_str().unwrap_or("").to_string()
    } else {
        text_of(&msg_content)
    };
    if !text.is_empty() {
        blocks.push(obj(vec![
            ("type", Value::String("text".into())),
            ("text", Value::String(text)),
        ]));
    }
    let tool_calls = nn(get(&msg, "tool_calls"), Value::Array(Vec::new()));
    for tc in iter_values(&tool_calls, "msg.tool_calls ?? []")? {
        let raw_name = nn(get(&get(&tc, "function"), "name"), get(&tc, "name"));
        let raw_args = nn(
            get(&get(&tc, "function"), "arguments"),
            get(&tc, "arguments"),
        );
        let mapped = remap_agent_tool(raw_name.clone(), raw_args.clone())?;
        let name = if truthy(&mapped) {
            get(&mapped, "name")
        } else {
            nn(raw_name, Value::String("unknown".into()))
        };
        if truthy(&pin) && !strict_eq(&name, &pin) {
            continue;
        }
        let input = if truthy(&mapped) {
            parse_tool_args(&get(&mapped, "args"))
        } else {
            parse_tool_args(&raw_args)
        };
        blocks.push(obj(vec![
            ("type", Value::String("tool_use".into())),
            (
                "id",
                nn(
                    get(&tc, "id"),
                    Value::String(format!("toolu_{}", random_hex(8))),
                ),
            ),
            ("name", name),
            ("input", input),
        ]));
    }
    if blocks.is_empty() {
        blocks.push(obj(vec![
            ("type", Value::String("text".into())),
            ("text", Value::String(String::new())),
        ]));
    }
    let u = nn(get(&content, "usage"), obj(vec![]));
    let finish = get(&choice, "finish_reason");
    let stop = match finish.as_str() {
        Some("stop") => "end_turn",
        Some("length") => "max_tokens",
        Some("tool_calls") | Some("function_call") => "tool_use",
        Some("content_filter") => "end_turn",
        _ => "end_turn",
    };
    let has_tool_use = blocks.iter().any(|b| eq_str(&get(b, "type"), "tool_use"));
    let stop_reason = if stop == "tool_use" && !has_tool_use {
        "end_turn"
    } else {
        stop
    };
    let mut out = Map::new();
    set(
        &mut out,
        "id",
        nn(
            get(&content, "id"),
            Value::String(format!("msg_{}", random_hex(12))),
        ),
    );
    set(&mut out, "type", Value::String("message".into()));
    set(&mut out, "role", Value::String("assistant".into()));
    set(&mut out, "model", requested.clone());
    set(&mut out, "content", Value::Array(blocks));
    set(&mut out, "stop_reason", Value::String(stop_reason.into()));
    set(&mut out, "stop_sequence", Value::Null);
    set(
        &mut out,
        "usage",
        obj(vec![
            ("input_tokens", nn(get(&u, "prompt_tokens"), Value::from(0))),
            (
                "output_tokens",
                nn(get(&u, "completion_tokens"), Value::from(0)),
            ),
        ]),
    );
    if truthy(&served_by) && !strict_eq(&served_by, &requested) {
        set(&mut out, "zen_served_by", served_by);
    }
    Ok(Value::Object(out))
}
/// Port of `anthropicError` (adapters.mjs:843).
pub fn anthropic_error(status: Value, err: Value) -> Result<Value, String> {
    let ty = js_string(&nn(
        nn(get(&get(&err, "error"), "type"), get(&err, "type")),
        Value::String(String::new()),
    ));
    let resolved = match ty.as_str() {
        "FreeTierError" | "RegionError" => "permission_error",
        "MissingSessionID" | "server_error" | "ProviderError" | "ModelError" => "api_error",
        "AuthError" => "authentication_error",
        "model_not_found" => "not_found_error",
        "invalid_request_error" => "invalid_request_error",
        "authentication_error" => "authentication_error",
        "permission_error" => "permission_error",
        "not_found_error" => "not_found_error",
        "request_too_large" => "request_too_large",
        "rate_limit_error" => "rate_limit_error",
        "api_error" => "api_error",
        "overload_error" => "overloaded_error",
        _ => {
            if strict_eq(&status, &Value::from(429)) {
                "rate_limit_error"
            } else if strict_eq(&status, &Value::from(401)) {
                "authentication_error"
            } else if js_number(&status) >= 500.0 {
                "api_error"
            } else {
                "invalid_request_error"
            }
        }
    };
    let message = js_string(&nn(
        nn(get(&get(&err, "error"), "message"), get(&err, "message")),
        Value::String("request failed".into()),
    ));
    Ok(obj(vec![
        ("status", status),
        (
            "body",
            obj(vec![
                ("type", Value::String("error".into())),
                (
                    "error",
                    obj(vec![
                        ("type", Value::String(resolved.into())),
                        ("message", Value::String(message)),
                    ]),
                ),
            ]),
        ),
    ]))
}

// --- chat <-> Responses (adapters.mjs:856-1235) -----------------------------

fn tool_call_items(m: &Value) -> Result<Vec<Value>, String> {
    let calls = nn(get(m, "tool_calls"), Value::Array(Vec::new()));
    let mut items = Vec::new();
    for tc in iter_values(&calls, "m?.tool_calls ?? []")? {
        items.push(obj(vec![
            ("type", Value::String("function_call".into())),
            (
                "call_id",
                nn(get(&tc, "id"), Value::String("call_0".into())),
            ),
            (
                "name",
                nn(
                    nn(get(&get(&tc, "function"), "name"), get(&tc, "name")),
                    Value::String("unknown".into()),
                ),
            ),
            (
                "arguments",
                nn(
                    nn(
                        get(&get(&tc, "function"), "arguments"),
                        get(&tc, "arguments"),
                    ),
                    Value::String("{}".into()),
                ),
            ),
        ]));
    }
    Ok(items)
}
/// Port of `chatMessagesToInput` (adapters.mjs:856).
pub fn chat_messages_to_input(messages: Value) -> Result<Value, String> {
    if !is_array(&messages) {
        return Ok(Value::String(js_string(&nn(
            messages,
            Value::String(String::new()),
        ))));
    }
    let mut items: Vec<Value> = Vec::new();
    for m in iter_values(&messages, "messages")? {
        let role = nn(get(&m, "role"), Value::String("user".into()));
        if eq_str(&role, "tool") || eq_str(&role, "function") {
            let call_id = nn(
                nn(
                    nn(get(&m, "tool_call_id"), get(&m, "call_id")),
                    get(&m, "id"),
                ),
                Value::String("call_0".into()),
            );
            let output = text_of(&get(&m, "content"));
            items.push(obj(vec![
                ("type", Value::String("function_call_output".into())),
                ("call_id", call_id),
                (
                    "output",
                    Value::String(if output.is_empty() {
                        " ".into()
                    } else {
                        output
                    }),
                ),
            ]));
            let content = get(&m, "content");
            if is_array(&content) {
                let imgs: Vec<Value> = iter_values(&content, "m.content")?
                    .into_iter()
                    .filter(|p| {
                        eq_str(&get(p, "type"), "image_url")
                            && truthy(&get(&get(p, "image_url"), "url"))
                    })
                    .collect();
                if !imgs.is_empty() {
                    items.push(obj(vec![
                        ("role", Value::String("user".into())),
                        (
                            "content",
                            Value::Array(
                                imgs.iter()
                                    .map(|p| {
                                        obj(vec![
                                            ("type", Value::String("input_image".into())),
                                            ("image_url", get(&get(p, "image_url"), "url")),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]));
                }
            }
            continue;
        }
        let content = get(&m, "content");
        if is_array(&content) {
            let mut parts: Vec<Value> = Vec::new();
            let mut has_image = false;
            for p in iter_values(&content, "m.content")? {
                if let Value::String(s) = &p {
                    if !s.is_empty() {
                        parts.push(obj(vec![
                            ("type", Value::String("input_text".into())),
                            ("text", Value::String(s.clone())),
                        ]));
                    }
                } else if eq_str(&get(&p, "type"), "text") && truthy(&get(&p, "text")) {
                    parts.push(obj(vec![
                        ("type", Value::String("input_text".into())),
                        ("text", get(&p, "text")),
                    ]));
                } else if eq_str(&get(&p, "type"), "image_url")
                    && truthy(&get(&get(&p, "image_url"), "url"))
                {
                    parts.push(obj(vec![
                        ("type", Value::String("input_image".into())),
                        ("image_url", get(&get(&p, "image_url"), "url")),
                    ]));
                    has_image = true;
                }
            }
            if has_image && !parts.is_empty() {
                items.push(obj(vec![
                    ("role", role.clone()),
                    ("content", Value::Array(parts)),
                ]));
                items.extend(tool_call_items(&m)?);
                continue;
            }
        }
        let text = text_of(&content);
        if !text.is_empty() {
            items.push(obj(vec![("role", role), ("content", Value::String(text))]));
        }
        items.extend(tool_call_items(&m)?);
    }
    if items.is_empty() {
        Ok(Value::Array(vec![obj(vec![
            ("role", Value::String("user".into())),
            ("content", Value::String(String::new())),
        ])]))
    } else {
        Ok(Value::Array(items))
    }
}
/// Port of `chatToolsToResponses` (adapters.mjs:916).
pub fn chat_tools_to_responses(tools: Value) -> Result<Value, String> {
    if !is_array(&tools) {
        return Ok(undefined());
    }
    let mut out = Vec::new();
    for t in iter_values(&tools, "tools")? {
        let func = if eq_str(&get(&t, "type"), "function") {
            nn(get(&t, "function"), t.clone())
        } else {
            Value::Null
        };
        if !truthy(&get(&func, "name")) {
            continue;
        }
        let mut item = Map::new();
        set(&mut item, "type", Value::String("function".into()));
        set(&mut item, "name", get(&func, "name"));
        if truthy(&get(&func, "description")) {
            set(&mut item, "description", get(&func, "description"));
        }
        if truthy(&get(&func, "parameters")) {
            set(&mut item, "parameters", get(&func, "parameters"));
        }
        if !nullish(&get(&func, "strict")) {
            set(&mut item, "strict", get(&func, "strict"));
        }
        out.push(Value::Object(item));
    }
    if out.is_empty() {
        Ok(undefined())
    } else {
        Ok(Value::Array(out))
    }
}
fn usage_obj(u: &Value, input_key: &str, output_key: &str) -> Value {
    let input = nn(get(u, input_key), Value::from(0));
    let output = nn(get(u, output_key), Value::from(0));
    let total = nn(get(u, "total_tokens"), js_add(&input, &output));
    obj(vec![
        ("prompt_tokens", input),
        ("completion_tokens", output),
        ("total_tokens", total),
    ])
}
/// Port of `usageToChat` (adapters.mjs:1218). Plain Value: null throws,
/// undefined defaults to {}.
pub fn usage_to_chat(u: Value) -> Result<Value, String> {
    let u = if is_undefined(&u) { obj(vec![]) } else { u };
    // u.input_tokens on null throws with this wording.
    let _ = get_strict(&u, "input_tokens")?;
    Ok(usage_obj(&u, "input_tokens", "output_tokens"))
}
/// Port of `responsesToChat` (adapters.mjs:934).
pub fn responses_to_chat(data: Value, requested: Value, served_by: Value) -> Result<Value, String> {
    let output = if is_array(&get(&data, "output")) {
        iter_values(&get(&data, "output"), "data.output")?
    } else {
        Vec::new()
    };
    let mut text = if is_string(&get(&data, "output_text")) {
        get(&data, "output_text").as_str().unwrap_or("").to_string()
    } else {
        String::new()
    };
    if text.is_empty() {
        let mut parts: Vec<Value> = Vec::new();
        for item in &output {
            if eq_str(&get(item, "type"), "message") && is_array(&get(item, "content")) {
                for c in iter_values(&get(item, "content"), "item.content")? {
                    if eq_str(&get(&c, "type"), "output_text") && truthy(&get(&c, "text")) {
                        parts.push(get(&c, "text"));
                    }
                }
            }
        }
        text = parts.iter().map(js_string).collect();
    }
    let mut tool_calls: Vec<Value> = Vec::new();
    for (n, item) in output
        .iter()
        .filter(|i| eq_str(&get(i, "type"), "function_call"))
        .enumerate()
    {
        let args = get(item, "arguments");
        let arguments = if is_string(&args) {
            args
        } else {
            Value::String(
                json_stringify(&nn(args, obj(vec![]))).unwrap_or_else(|| "undefined".into()),
            )
        };
        tool_calls.push(obj(vec![
            (
                "id",
                nn(
                    nn(get(item, "call_id"), get(item, "id")),
                    Value::String(format!("call_{n}")),
                ),
            ),
            ("type", Value::String("function".into())),
            (
                "function",
                obj(vec![
                    (
                        "name",
                        nn(get(item, "name"), Value::String("unknown".into())),
                    ),
                    ("arguments", arguments),
                ]),
            ),
        ]));
    }
    let reasoning: String = output
        .iter()
        .filter(|i| eq_str(&get(i, "type"), "reasoning"))
        .flat_map(|i| {
            if is_array(&get(i, "summary")) {
                iter_values(&get(i, "summary"), "i.summary")
                    .unwrap_or_default()
                    .iter()
                    .map(|s| nn(get(s, "text"), Value::String(String::new())))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            }
        })
        .filter(truthy)
        .map(|v| js_string(&v))
        .collect::<Vec<_>>()
        .join("\n");
    let u = nn(get(&data, "usage"), obj(vec![]));
    let mut message = Map::new();
    set(&mut message, "role", Value::String("assistant".into()));
    set(
        &mut message,
        "content",
        if text.is_empty() {
            Value::Null
        } else {
            Value::String(text)
        },
    );
    if !reasoning.is_empty() {
        set(&mut message, "reasoning_content", Value::String(reasoning));
    }
    let has_calls = !tool_calls.is_empty();
    if has_calls {
        set(&mut message, "tool_calls", Value::Array(tool_calls));
    }
    let mut out = Map::new();
    set(
        &mut out,
        "id",
        nn(
            get(&data, "id"),
            Value::String(format!("chatcmpl-{}", random_hex(12))),
        ),
    );
    set(&mut out, "object", Value::String("chat.completion".into()));
    set(
        &mut out,
        "created",
        num_value((pinned::now_ms() / 1000.0).floor()),
    );
    set(&mut out, "model", requested.clone());
    if truthy(&served_by) && !strict_eq(&served_by, &requested) {
        set(&mut out, "zen_served_by", served_by);
    }
    let finish = if has_calls {
        "tool_calls"
    } else if eq_str(&get(&data, "status"), "incomplete") {
        "length"
    } else {
        "stop"
    };
    set(
        &mut out,
        "choices",
        Value::Array(vec![obj(vec![
            ("index", Value::from(0)),
            ("message", Value::Object(message)),
            ("finish_reason", Value::String(finish.into())),
        ])]),
    );
    set(
        &mut out,
        "usage",
        usage_obj(&u, "input_tokens", "output_tokens"),
    );
    Ok(Value::Object(out))
}
fn image_url_obj(image: &Value, detail: &Value) -> Value {
    let mut m = if is_string(image) {
        let mut m = Map::new();
        set(&mut m, "url", image.clone());
        m
    } else {
        spread(image)
    };
    if !nullish(detail) {
        set(&mut m, "detail", detail.clone());
    }
    Value::Object(m)
}
/// Port of `responsesInputToMessages` (adapters.mjs:989).
pub fn responses_input_to_messages(input: Value) -> Result<Value, String> {
    if let Value::String(s) = &input {
        if s.is_empty() {
            return Ok(Value::Array(Vec::new()));
        }
        return Ok(Value::Array(vec![obj(vec![
            ("role", Value::String("user".into())),
            ("content", Value::String(s.clone())),
        ])]));
    }
    if !is_array(&input) {
        if nullish(&input) {
            return Ok(Value::Array(Vec::new()));
        }
        return Ok(Value::Array(vec![obj(vec![
            ("role", Value::String("user".into())),
            ("content", Value::String(text_of(&input))),
        ])]));
    }
    let mut messages: Vec<Value> = Vec::new();
    // Index of the open assistant tool_calls message, if any.
    let mut calls_at: Option<usize> = None;
    for item in iter_values(&input, "input")? {
        let ty = get(&item, "type");
        let is_message = eq_str(&ty, "message")
            || (nullish(&ty) && truthy(&or(get(&item, "role"), get(&item, "content"))));
        if is_message {
            calls_at = None;
            let role = nn(get(&item, "role"), Value::String("user".into()));
            let content = get(&item, "content");
            if let Value::String(s) = &content {
                if !s.is_empty() {
                    messages.push(obj(vec![
                        ("role", role),
                        ("content", Value::String(s.clone())),
                    ]));
                }
            } else if is_array(&content) {
                let mut parts: Vec<Value> = Vec::new();
                for p in iter_values(&content, "content")? {
                    if let Value::String(s) = &p {
                        if !s.is_empty() {
                            parts.push(obj(vec![
                                ("type", Value::String("text".into())),
                                ("text", Value::String(s.clone())),
                            ]));
                        }
                    } else if eq_str(&get(&p, "type"), "input_text")
                        || eq_str(&get(&p, "type"), "output_text")
                        || eq_str(&get(&p, "type"), "text")
                    {
                        if truthy(&get(&p, "text")) {
                            parts.push(obj(vec![
                                ("type", Value::String("text".into())),
                                ("text", get(&p, "text")),
                            ]));
                        }
                    } else if eq_str(&get(&p, "type"), "input_image") {
                        let image = nn(get(&p, "image_url"), get(&p, "url"));
                        if truthy(&image) {
                            parts.push(obj(vec![
                                ("type", Value::String("image_url".into())),
                                ("image_url", image_url_obj(&image, &get(&p, "detail"))),
                            ]));
                        } else if truthy(&get(&p, "file_id")) {
                            return Err(invalid_request(
                                "input_image with file_id is not supported; provide image_url or a data URL."
                                    .into(),
                            ));
                        } else {
                            return Err(invalid_request("input_image requires image_url.".into()));
                        }
                    } else if eq_str(&get(&p, "type"), "input_file") {
                        if truthy(&get(&p, "file_data")) || truthy(&get(&p, "file_id")) {
                            let mut file = Map::new();
                            if truthy(&get(&p, "file_id")) {
                                set(&mut file, "file_id", get(&p, "file_id"));
                            }
                            if truthy(&get(&p, "file_data")) {
                                set(&mut file, "file_data", get(&p, "file_data"));
                            }
                            if truthy(&get(&p, "filename")) {
                                set(&mut file, "filename", get(&p, "filename"));
                            }
                            parts.push(obj(vec![
                                ("type", Value::String("file".into())),
                                ("file", Value::Object(file)),
                            ]));
                        } else if truthy(&get(&p, "file_url")) {
                            return Err(invalid_request(
                                "input_file with file_url is not supported; provide file_data or file_id."
                                    .into(),
                            ));
                        } else {
                            return Err(invalid_request(
                                "input_file requires file_data or file_id.".into(),
                            ));
                        }
                    } else {
                        let shown = nn(get(&p, "type"), Value::String(type_of(&p).into()));
                        return Err(invalid_request(format!(
                            "Unsupported Responses input content part type: {}",
                            js_string(&shown)
                        )));
                    }
                }
                if !parts.is_empty() {
                    messages.push(obj(vec![("role", role), ("content", Value::Array(parts))]));
                }
            }
            continue;
        }
        if eq_str(&ty, "function_call") {
            if calls_at.is_none() {
                messages.push(obj(vec![
                    ("role", Value::String("assistant".into())),
                    ("content", Value::String(String::new())),
                    ("tool_calls", Value::Array(Vec::new())),
                ]));
                calls_at = Some(messages.len() - 1);
            }
            let args = get(&item, "arguments");
            let arguments = if is_string(&args) {
                args
            } else {
                Value::String(
                    json_stringify(&nn(args, obj(vec![]))).unwrap_or_else(|| "undefined".into()),
                )
            };
            let call = obj(vec![
                (
                    "id",
                    nn(
                        nn(get(&item, "call_id"), get(&item, "id")),
                        Value::String("call_0".into()),
                    ),
                ),
                ("type", Value::String("function".into())),
                (
                    "function",
                    obj(vec![
                        (
                            "name",
                            nn(get(&item, "name"), Value::String("unknown".into())),
                        ),
                        ("arguments", arguments),
                    ]),
                ),
            ]);
            if let Some(at) = calls_at
                && let Some(Value::Object(m)) = messages.get_mut(at)
                && let Some(Value::Array(calls)) = m.get_mut("tool_calls")
            {
                calls.push(call);
            }
            continue;
        }
        if eq_str(&ty, "function_call_output") {
            calls_at = None;
            let output = get(&item, "output");
            if is_array(&output) {
                let mut text_parts: Vec<Value> = Vec::new();
                let mut images: Vec<Value> = Vec::new();
                for p in iter_values(&output, "item.output")? {
                    if let Value::String(s) = &p {
                        if !s.is_empty() {
                            text_parts.push(Value::String(s.clone()));
                        }
                    } else if (eq_str(&get(&p, "type"), "input_text")
                        || eq_str(&get(&p, "type"), "output_text")
                        || eq_str(&get(&p, "type"), "text"))
                        && truthy(&get(&p, "text"))
                    {
                        text_parts.push(get(&p, "text"));
                    } else if eq_str(&get(&p, "type"), "input_image")
                        && truthy(&nn(get(&p, "image_url"), get(&p, "url")))
                    {
                        let image = nn(get(&p, "image_url"), get(&p, "url"));
                        images.push(obj(vec![
                            ("type", Value::String("image_url".into())),
                            ("image_url", image_url_obj(&image, &get(&p, "detail"))),
                        ]));
                    } else if eq_str(&get(&p, "type"), "input_image") && truthy(&get(&p, "file_id"))
                    {
                        return Err(invalid_request(
                            "function_call_output input_image with file_id is not supported; provide image_url or a data URL."
                                .into(),
                        ));
                    } else {
                        let shown = nn(get(&p, "type"), Value::String(type_of(&p).into()));
                        return Err(invalid_request(format!(
                            "Unsupported function_call_output content part type: {}",
                            js_string(&shown)
                        )));
                    }
                }
                let joined = text_parts
                    .iter()
                    .map(js_string)
                    .collect::<Vec<_>>()
                    .join("\n");
                messages.push(obj(vec![
                    ("role", Value::String("tool".into())),
                    (
                        "tool_call_id",
                        nn(
                            nn(get(&item, "call_id"), get(&item, "id")),
                            Value::String("call_0".into()),
                        ),
                    ),
                    (
                        "content",
                        Value::String(if joined.is_empty() {
                            " ".into()
                        } else {
                            joined
                        }),
                    ),
                ]));
                if !images.is_empty() {
                    messages.push(obj(vec![
                        ("role", Value::String("user".into())),
                        ("content", Value::Array(images)),
                    ]));
                }
            } else {
                messages.push(obj(vec![
                    ("role", Value::String("tool".into())),
                    (
                        "tool_call_id",
                        nn(
                            nn(get(&item, "call_id"), get(&item, "id")),
                            Value::String("call_0".into()),
                        ),
                    ),
                    ("content", nn(output, Value::String(" ".into()))),
                ]));
            }
            continue;
        }
        // reasoning / unknown items are skipped
    }
    Ok(Value::Array(messages))
}
/// Port of `responsesInputToChatBody` (adapters.mjs:1088). Note the
/// original reads body.input etc. without optional chaining past `model`.
pub fn responses_input_to_chat_body(body: Value) -> Result<Value, String> {
    let mut chat = Map::new();
    set(&mut chat, "model", get(&body, "model"));
    let input = get_strict(&body, "input")?;
    let messages = responses_input_to_messages(input)?;
    let instructions = get_strict(&body, "instructions")?;
    let sys = if is_string(&instructions) && truthy(&instructions) {
        vec![obj(vec![
            ("role", Value::String("system".into())),
            ("content", instructions),
        ])]
    } else {
        Vec::new()
    };
    let msg_list = iter_values(&messages, "messages")?;
    let all: Vec<Value> = sys.into_iter().chain(msg_list).collect();
    set(&mut chat, "messages", Value::Array(all));
    if !nullish(&get_strict(&body, "stream")?) {
        set(
            &mut chat,
            "stream",
            Value::Bool(truthy(&get(&body, "stream"))),
        );
    }
    if !nullish(&get(&body, "temperature")) {
        set(&mut chat, "temperature", get(&body, "temperature"));
    }
    if !nullish(&get(&body, "top_p")) {
        set(&mut chat, "top_p", get(&body, "top_p"));
    }
    let raw_max = nn(get(&body, "max_output_tokens"), get(&body, "max_tokens"));
    if !nullish(&raw_max) {
        let mt = js_number(&raw_max);
        if mt.fract() != 0.0 || !mt.is_finite() || mt <= 0.0 {
            return Err(invalid_request(
                "max_output_tokens must be a positive integer".into(),
            ));
        }
        set(&mut chat, "max_completion_tokens", num_value(mt));
    }
    if !nullish(&get(&body, "parallel_tool_calls")) {
        set(
            &mut chat,
            "parallel_tool_calls",
            get(&body, "parallel_tool_calls"),
        );
    }
    let format = get(&get(&body, "text"), "format");
    if !nullish(&format) {
        if eq_str(&get(&format, "type"), "json_schema") {
            let name = get(&format, "name");
            let schema = get(&format, "schema");
            if !is_string(&name)
                || name.as_str().unwrap_or("").trim().is_empty()
                || !truthy(&schema)
                || type_of(&schema) != "object"
            {
                return Err(invalid_request(
                    "text.format json_schema requires name and schema.".into(),
                ));
            }
            let mut inner = Map::new();
            set(&mut inner, "name", name);
            if !nullish(&get(&format, "description")) {
                set(&mut inner, "description", get(&format, "description"));
            }
            set(&mut inner, "schema", schema);
            if !nullish(&get(&format, "strict")) {
                set(&mut inner, "strict", get(&format, "strict"));
            }
            set(
                &mut chat,
                "response_format",
                obj(vec![
                    ("type", Value::String("json_schema".into())),
                    ("json_schema", Value::Object(inner)),
                ]),
            );
        } else if eq_str(&get(&format, "type"), "json_object") {
            set(
                &mut chat,
                "response_format",
                obj(vec![("type", Value::String("json_object".into()))]),
            );
        } else if !eq_str(&get(&format, "type"), "text") {
            let shown = nn(get(&format, "type"), Value::String(type_of(&format).into()));
            return Err(invalid_request(format!(
                "Unsupported text.format type: {}",
                js_string(&shown)
            )));
        }
    }
    let tools = get(&body, "tools");
    if is_array(&tools) {
        let list = iter_values(&tools, "body.tools")?;
        if !list.is_empty() {
            let mut converted: Vec<Value> = Vec::new();
            for t in &list {
                let name = nn(get(t, "name"), get(&get(t, "function"), "name"));
                if !truthy(&name) {
                    continue;
                }
                if eq_str(&get(t, "type"), "function") && truthy(&get(t, "function")) {
                    converted.push(t.clone());
                    continue;
                }
                let mut func = Map::new();
                set(&mut func, "name", name);
                if truthy(&get(t, "description")) {
                    set(&mut func, "description", get(t, "description"));
                }
                set(
                    &mut func,
                    "parameters",
                    nn(
                        get(t, "parameters"),
                        obj(vec![
                            ("type", Value::String("object".into())),
                            ("properties", obj(vec![])),
                        ]),
                    ),
                );
                converted.push(obj(vec![
                    ("type", Value::String("function".into())),
                    ("function", Value::Object(func)),
                ]));
            }
            if !converted.is_empty() {
                set(&mut chat, "tools", Value::Array(converted));
            }
        }
    }
    let tc = get(&body, "tool_choice");
    if is_string(&tc) {
        set(&mut chat, "tool_choice", tc);
    } else if truthy(&tc)
        && type_of(&tc) == "object"
        && (eq_str(&get(&tc, "type"), "function") || truthy(&get(&tc, "name")))
    {
        set(
            &mut chat,
            "tool_choice",
            obj(vec![
                ("type", Value::String("function".into())),
                (
                    "function",
                    obj(vec![(
                        "name",
                        nn(get(&get(&tc, "function"), "name"), get(&tc, "name")),
                    )]),
                ),
            ]),
        );
    }
    Ok(Value::Object(chat))
}
/// Port of `chatToResponses` (adapters.mjs:1151).
pub fn chat_to_responses(
    content: Value,
    requested: Value,
    served_by: Value,
) -> Result<Value, String> {
    let choice = get_idx(&get(&content, "choices"), 0);
    let msg = nn(get(&choice, "message"), obj(vec![]));
    let finish = get(&choice, "finish_reason");
    let incomplete_reason = if eq_str(&finish, "length") {
        Some("max_output_tokens")
    } else if eq_str(&finish, "content_filter") {
        Some("content_filter")
    } else {
        None
    };
    let mut output: Vec<Value> = Vec::new();
    let thinking = or(get(&msg, "reasoning_content"), get(&msg, "reasoning"));
    if truthy(&thinking) {
        output.push(obj(vec![
            ("type", Value::String("reasoning".into())),
            ("summary", Value::Array(vec![obj(vec![("text", thinking)])])),
        ]));
    }
    let msg_content = get(&msg, "content");
    let text = if is_string(&msg_content) {
        msg_content.as_str().unwrap_or("").to_string()
    } else {
        text_of(&msg_content)
    };
    if !text.is_empty() {
        output.push(obj(vec![
            ("type", Value::String("message".into())),
            ("role", Value::String("assistant".into())),
            (
                "content",
                Value::Array(vec![obj(vec![
                    ("type", Value::String("output_text".into())),
                    ("text", Value::String(text)),
                    ("annotations", Value::Array(Vec::new())),
                ])]),
            ),
        ]));
    }
    let calls = nn(get(&msg, "tool_calls"), Value::Array(Vec::new()));
    // (msg.tool_calls ?? []).entries()
    let call_list = match &calls {
        Value::Array(a) => a.clone(),
        _ => {
            return Err("TypeError: (msg.tool_calls ?? []).entries is not a function".into());
        }
    };
    for (i, tc) in call_list.iter().enumerate() {
        let args = nn(get(&get(tc, "function"), "arguments"), get(tc, "arguments"));
        // original: tc?.function?.arguments only for arguments fallback
        let func_args = get(&get(tc, "function"), "arguments");
        let arguments = if is_string(&func_args) {
            func_args
        } else {
            let _ = args;
            Value::String(
                json_stringify(&nn(func_args, obj(vec![]))).unwrap_or_else(|| "undefined".into()),
            )
        };
        output.push(obj(vec![
            ("type", Value::String("function_call".into())),
            (
                "id",
                nn(
                    get(tc, "id"),
                    Value::String(format!("fc_{}", random_hex(8))),
                ),
            ),
            (
                "call_id",
                nn(get(tc, "id"), Value::String(format!("call_{i}"))),
            ),
            (
                "name",
                nn(
                    nn(get(&get(tc, "function"), "name"), get(tc, "name")),
                    Value::String("unknown".into()),
                ),
            ),
            ("arguments", arguments),
        ]));
    }
    let u = nn(get(&content, "usage"), obj(vec![]));
    let mut out = Map::new();
    let content_id = get(&content, "id");
    let id = if truthy(&content_id) {
        // content.id.replace(/^resp_/, ""): throws if id is not a string.
        match &content_id {
            Value::String(s) => {
                Value::String(format!("resp_{}", s.strip_prefix("resp_").unwrap_or(s)))
            }
            _ => return Err("TypeError: content.id.replace is not a function".into()),
        }
    } else {
        Value::String(format!("resp_{}", random_hex(12)))
    };
    set(&mut out, "id", id);
    set(&mut out, "object", Value::String("response".into()));
    set(
        &mut out,
        "created_at",
        nn(
            get(&content, "created"),
            num_value((pinned::now_ms() / 1000.0).floor()),
        ),
    );
    set(
        &mut out,
        "status",
        Value::String(
            if incomplete_reason.is_some() {
                "incomplete"
            } else {
                "completed"
            }
            .into(),
        ),
    );
    if let Some(reason) = incomplete_reason {
        set(
            &mut out,
            "incomplete_details",
            obj(vec![("reason", Value::String(reason.into()))]),
        );
    }
    set(&mut out, "model", requested.clone());
    if output.is_empty() {
        output.push(obj(vec![
            ("type", Value::String("message".into())),
            ("role", Value::String("assistant".into())),
            (
                "content",
                Value::Array(vec![obj(vec![
                    ("type", Value::String("output_text".into())),
                    ("text", Value::String(String::new())),
                    ("annotations", Value::Array(Vec::new())),
                ])]),
            ),
        ]));
    }
    set(&mut out, "output", Value::Array(output));
    let input = nn(get(&u, "prompt_tokens"), Value::from(0));
    let output_tokens = nn(get(&u, "completion_tokens"), Value::from(0));
    let total = nn(get(&u, "total_tokens"), js_add(&input, &output_tokens));
    set(
        &mut out,
        "usage",
        obj(vec![
            ("input_tokens", input),
            ("output_tokens", output_tokens),
            ("total_tokens", total),
        ]),
    );
    if truthy(&served_by) && !strict_eq(&served_by, &requested) {
        set(&mut out, "zen_served_by", served_by);
    }
    Ok(Value::Object(out))
}
/// Port of `responsesEventToDeltas` (adapters.mjs:1198); mutates `state`.
pub fn responses_event_to_deltas(
    event: Value,
    data: Value,
    state: &mut Value,
) -> Result<Value, String> {
    let ty = or(event, or(get(&data, "type"), Value::String(String::new())));
    let mut out: Vec<Value> = Vec::new();
    if eq_str(&ty, "response.output_text.delta") && truthy(&get(&data, "delta")) {
        out.push(obj(vec![("content", get(&data, "delta"))]));
    } else if (eq_str(&ty, "response.reasoning_text.delta")
        || eq_str(&ty, "response.reasoning_summary_text.delta"))
        && truthy(&get(&data, "delta"))
    {
        out.push(obj(vec![("reasoning_content", get(&data, "delta"))]));
    } else if eq_str(&ty, "response.output_item.added")
        && eq_str(&get(&get(&data, "item"), "type"), "function_call")
    {
        let item = get(&data, "item");
        let tools = get_strict(state, "tools")?;
        let index = match &tools {
            Value::Array(a) => a.len(),
            _ => {
                // state.tools.length is undefined for plain objects; push
                // then throws. Domain states are {tools:[...]}.
                return Err("TypeError: state.tools.push is not a function".into());
            }
        };
        let id = nn(
            nn(get(&item, "call_id"), get(&item, "id")),
            Value::String(format!("call_{index}")),
        );
        if let Value::Object(m) = state
            && let Some(Value::Array(tools)) = m.get_mut("tools")
        {
            tools.push(obj(vec![("id", id.clone())]));
        }
        out.push(obj(vec![(
            "tool_calls",
            Value::Array(vec![obj(vec![
                ("index", Value::from(index)),
                ("id", id),
                ("type", Value::String("function".into())),
                (
                    "function",
                    obj(vec![
                        (
                            "name",
                            nn(get(&item, "name"), Value::String("unknown".into())),
                        ),
                        ("arguments", Value::String(String::new())),
                    ]),
                ),
            ])]),
        )]));
    } else if eq_str(&ty, "response.function_call_arguments.delta") && truthy(&get(&data, "delta"))
    {
        let tools = get_strict(state, "tools")?;
        let list = match &tools {
            Value::Array(a) => a.clone(),
            _ => return Err("TypeError: state.tools.findIndex is not a function".into()),
        };
        let wanted = nn(get(&data, "item_id"), get(&data, "call_id"));
        let mut index = list
            .iter()
            .position(|t| strict_eq(&get(t, "id"), &wanted))
            .map(|i| i as i64)
            .unwrap_or(-1);
        if index < 0 {
            index = 0;
        }
        let idx = index as usize;
        if list.get(idx).map(|v| !truthy(v)).unwrap_or(true)
            && let Value::Object(m) = state
            && let Some(Value::Array(tools)) = m.get_mut("tools")
        {
            while tools.len() <= idx {
                tools.push(undefined());
            }
            tools[idx] = obj(vec![(
                "id",
                nn(get(&data, "call_id"), Value::String(format!("call_{idx}"))),
            )]);
        }
        out.push(obj(vec![(
            "tool_calls",
            Value::Array(vec![obj(vec![
                ("index", Value::from(idx)),
                ("function", obj(vec![("arguments", get(&data, "delta"))])),
            ])]),
        )]));
    }
    Ok(Value::Array(out))
}
/// Port of `responsesRequest` (adapters.mjs:2607).
pub fn responses_request(body: Value, model: Value, is_stream: Value) -> Result<Value, String> {
    let mut payload = Map::new();
    set(&mut payload, "model", model);
    let messages = get_strict(&body, "messages")?;
    set(&mut payload, "input", chat_messages_to_input(messages)?);
    set(&mut payload, "stream", Value::Bool(truthy(&is_stream)));
    if !nullish(&get(&body, "temperature")) {
        set(&mut payload, "temperature", get(&body, "temperature"));
    }
    if !nullish(&get(&body, "top_p")) {
        set(&mut payload, "top_p", get(&body, "top_p"));
    }
    if !nullish(&get(&body, "parallel_tool_calls")) {
        set(
            &mut payload,
            "parallel_tool_calls",
            get(&body, "parallel_tool_calls"),
        );
    }
    let tools = chat_tools_to_responses(get(&body, "tools"))?;
    if truthy(&tools) {
        set(&mut payload, "tools", tools);
    }
    if !nullish(&get(&body, "tool_choice")) {
        let tc = get(&body, "tool_choice");
        let choice = if is_string(&tc) {
            tc
        } else {
            obj(vec![
                ("type", Value::String("function".into())),
                (
                    "name",
                    nn(get(&get(&tc, "function"), "name"), get(&tc, "name")),
                ),
            ])
        };
        set(&mut payload, "tool_choice", choice);
    }
    let mt = nn(
        get(&body, "max_completion_tokens"),
        get(&body, "max_tokens"),
    );
    if !nullish(&mt) {
        let n = js_number(&mt);
        if n.is_finite() && n > 0.0 {
            set(&mut payload, "max_output_tokens", num_value(n));
        }
    }
    Ok(Value::Object(payload))
}

// --- SSE rewrite (adapters.mjs:2446, 3190) ----------------------------------

fn strip_tool_calls(chunk: &mut Value, strip: &Value) -> Result<(), String> {
    if !truthy(strip) {
        return Ok(());
    }
    let choices = nn(get(chunk, "choices"), Value::Array(Vec::new()));
    let list = iter_values(&choices, "chunk?.choices ?? []")?;
    // Mutate by index into the original value.
    for (i, choice) in list.iter().enumerate() {
        let body_key = if !nullish(&get(choice, "delta")) {
            "delta"
        } else {
            "message"
        };
        if truthy(&get(&get(choice, body_key), "tool_calls"))
            && let Value::Object(root) = &mut *chunk
            && let Some(Value::Array(choices)) = root.get_mut("choices")
            && let Some(Value::Object(ch)) = choices.get_mut(i)
            && let Some(Value::Object(body)) = ch.get_mut(body_key)
        {
            body.shift_remove("tool_calls");
        }
        if eq_str(&get(choice, "finish_reason"), "tool_calls")
            && let Value::Object(root) = &mut *chunk
            && let Some(Value::Array(choices)) = root.get_mut("choices")
            && let Some(Value::Object(ch)) = choices.get_mut(i)
        {
            set(ch, "finish_reason", Value::String("stop".into()));
        }
    }
    Ok(())
}
/// Port of `rewriteSSE` (adapters.mjs:3190). pinState is plain Value;
/// a real pin state carries a Map and stays JS-side with the relays —
/// a truthy plain-data pinState throws as the original does when it
/// reaches for pinState.byChoice.get.
pub fn rewrite_sse(
    block: Value,
    requested: Value,
    strip: Value,
    pin_state: Value,
) -> Result<Value, String> {
    let block_str = match &block {
        Value::String(s) => s.clone(),
        _ => {
            // block.trim()
            if block.is_null() {
                return Err("TypeError: Cannot read properties of null (reading 'trim')".into());
            }
            if is_undefined(&block) {
                return Err(
                    "TypeError: Cannot read properties of undefined (reading 'trim')".into(),
                );
            }
            return Err("TypeError: block.trim is not a function".into());
        }
    };
    if block_str.trim().is_empty() {
        return Ok(Value::Null);
    }
    let mut out: Vec<String> = Vec::new();
    for line in block_str.split('\n') {
        if let Some(rest) = line.strip_prefix("data:") {
            let payload = rest.trim_start();
            if payload == "[DONE]" {
                out.push(line.to_string());
                continue;
            }
            match json_parse(payload) {
                Ok(mut parsed) => {
                    if truthy(&parsed)
                        && type_of(&parsed) == "object"
                        && !is_array(&parsed)
                        && parsed.as_object().is_some_and(|o| o.contains_key("model"))
                        && let Value::Object(m) = &mut parsed
                    {
                        set(m, "model", requested.clone());
                    }
                    if is_array(&parsed) && parsed.as_array().is_some_and(|_| false) {
                        // "model" in [] is false; nothing to do
                    }
                    // The original's try/catch covers strip + pin filter:
                    // a throw there pushes the original line unchanged.
                    let filtered = strip_tool_calls(&mut parsed, &strip).and_then(|()| {
                        if truthy(&pin_state) {
                            let choices = nn(get(&parsed, "choices"), Value::Array(Vec::new()));
                            let list = iter_values(&choices, "parsed?.choices ?? []")?;
                            if !list.is_empty() {
                                return Err("TypeError: pinState.byChoice.get is not a function"
                                    .to_string());
                            }
                        }
                        Ok(())
                    });
                    if filtered.is_err() {
                        out.push(line.to_string());
                        continue;
                    }
                    out.push(format!(
                        "data: {}",
                        json_stringify(&parsed).unwrap_or_else(|| "undefined".into())
                    ));
                }
                Err(_) => out.push(line.to_string()),
            }
        } else {
            out.push(line.to_string());
        }
    }
    Ok(Value::String(format!("{}\n\n", out.join("\n"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn anthropic_body_tool_choice_none() {
        let body = json!({"messages":[{"role":"user","content":"hi"}],
            "tool_choice":{"type":"none","disable_parallel_tool_use":true}});
        let out = anthropic_to_chat_body(body, json!("fixture")).unwrap_or(Value::Null);
        assert_eq!(out["tool_choice"], json!("none"));
        assert_eq!(out["parallel_tool_calls"], json!(false));
    }
    #[test]
    fn responses_input_file_and_schema() {
        let body = json!({"model":"fixture","input":[{"role":"user","content":[
            {"type":"input_file","file_data":"data:text/plain;base64,QQ==","filename":"a.txt"}]}],
            "text":{"format":{"type":"json_schema","name":"answer","schema":{"type":"object"},"strict":true}}});
        let out = responses_input_to_chat_body(body).unwrap_or(Value::Null);
        assert_eq!(
            out["messages"][0]["content"][0]["file"]["filename"],
            json!("a.txt")
        );
        assert_eq!(out["response_format"]["type"], json!("json_schema"));
    }
    #[test]
    fn remap_read_and_shell() {
        let out =
            remap_agent_tool(json!("read"), json!("{\"filePath\":\"a\"}")).unwrap_or(Value::Null);
        assert_eq!(out, json!({"name":"Read","args":"{\"file_path\":\"a\"}"}));
        let out = remap_agent_tool(
            json!("shell"),
            json!("{\"command\":\"pwd\",\"workdir\":\"/p\"}"),
        )
        .unwrap_or(Value::Null);
        assert_eq!(out["args"], json!("{\"command\":\"pwd\"}"));
    }
    #[test]
    fn usage_null_throws_undefined_defaults() {
        assert!(usage_to_chat(Value::Null).is_err());
        let out = usage_to_chat(undefined()).unwrap_or(Value::Null);
        assert_eq!(out["total_tokens"], json!(0));
    }
    #[test]
    fn rewrite_sse_model_and_done() {
        let out = rewrite_sse(
            json!("data: {\"model\":\"up\",\"choices\":[]}"),
            json!("fixture"),
            json!(false),
            Value::Null,
        )
        .unwrap_or(Value::Null);
        assert_eq!(
            out,
            json!("data: {\"model\":\"fixture\",\"choices\":[]}\n\n")
        );
        let out = rewrite_sse(json!("data: [DONE]"), json!("f"), json!(false), Value::Null)
            .unwrap_or(Value::Null);
        assert_eq!(out, json!("data: [DONE]\n\n"));
    }
    #[test]
    fn model_format_and_resolve() {
        assert_eq!(
            model_format(json!("gpt-5-mini")).unwrap_or(Value::Null),
            json!("responses")
        );
        assert_eq!(
            model_format(json!("big-pickle")).unwrap_or(Value::Null),
            json!("chat")
        );
        let out = resolve_model(json!("provider/big-pickle")).unwrap_or(Value::Null);
        assert_eq!(out["candidates"][0], json!("big-pickle"));
    }
}
