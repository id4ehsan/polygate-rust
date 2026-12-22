//! Rust port of `original/src/mini-logic.ts` (compact-view helpers).
//! Ports JS semantics as written, bugs included: JS `Number()`, `Math.round`
//! (halves toward +inf), `toFixed(1)` (exact decimal, ties toward +inf — Rust
//! `{:.1}` rounds half-to-even), JS `trim`/`\s` (U+FEFF in, U+0085 out, unlike
//! Rust `is_whitespace`), UTF-16 indexing, V8 error texts. `firstSentence`
//! is scanned by hand in UTF-16 units: the split is "`[.!?]` followed by JS
//! whitespace", and Rust's `\s` would miss U+FEFF after a full stop.
//! `clock` is `toLocaleTimeString([], {hour12:false})` in the local zone
//! (this machine is UTC); `chrono::Local` reads the same system zone.
//! The unit answers no HTTP route and is not wired into the front door.
#![forbid(unsafe_code)]
use crate::js;
use serde_json::{Value, json};

// 0.8.0-beta.3 (original-latest/src/mini-logic.ts) adds QwenWork, WorkBuddy
// and Freebuff between DeepAI and Proxies; the only other upstream change is
// the type-only FreebuffMiniAvail, which has no runtime export to port.
const TARGET_PAGES: &str = "Overview Models Providers Z.ai DeepAI QwenWork WorkBuddy Freebuff Proxies Relays WARP Psiphon Surfshark Routing Doctor Playground Requests Settings";
/// JS WhiteSpace + LineTerminator, the set `trim`/`trimEnd`/`\s` use.
const JS_WS: [u32; 25] = [
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0xA0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
    0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF,
];
fn is_js_space(code: u32) -> bool {
    JS_WS.contains(&code)
}
fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| is_js_space(c as u32))
}
fn js_trim_end_units(units: &[u16]) -> &[u16] {
    let mut end = units.len();
    while end > 0 && is_js_space(units[end - 1] as u32) {
        end -= 1;
    }
    &units[..end]
}
fn prop_err(kind: &str, key: &str) -> String {
    format!("TypeError: Cannot read properties of {kind} (reading '{key}')")
}
/// JS property read `v[key]`: null/undefined throw, primitives box to "no
/// such property", objects read the key.
fn get_prop<'a>(v: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    match v {
        Value::Null => Err(prop_err("null", key)),
        Value::Object(_) if js::is_undefined(v) => Err(prop_err("undefined", key)),
        _ => Ok(opt_prop(v, key)),
    }
}
/// Optional-chaining read `v?.[key]`: null/undefined/primitives yield None.
/// (Marker objects have none of the keys this unit reads, so a plain get is
/// exact here.)
fn opt_prop<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object().and_then(|o| o.get(key))
}
fn opt_field<'a>(v: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    v.and_then(|v| opt_prop(v, key))
}
/// `v[key]` read as a bool (`None` is falsy).
fn truthy_prop(v: &Value, key: &str) -> Result<bool, String> {
    Ok(get_prop(v, key)?.is_some_and(js_truthy))
}
/// JS truthiness (`$undefined` / `$num` markers included).
fn js_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(_) if js::is_undefined(v) => false,
        Value::Object(_) => js::as_number(v).is_none_or(|n| n != 0.0 && !n.is_nan()),
    }
}
/// JS `String(v)`.
fn js_to_string(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(_) => js::as_number(v).map_or("NaN".to_string(), js::number_to_string),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|x| {
                if x.is_null() || js::is_undefined(x) {
                    String::new()
                } else {
                    js_to_string(x)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) if js::is_undefined(v) => "undefined".into(),
        Value::Object(_) => js::as_number(v).map_or(
            js::string_units(v)
                .as_deref()
                .map_or("[object Object]".into(), String::from_utf16_lossy),
            js::number_to_string,
        ),
    }
}
/// JS `Number(v)`: null is 0, undefined is NaN, strings parse (hex/binary/
/// octal/decimal, JS whitespace stripped), arrays go through `String(v)`,
/// plain objects are NaN.
#[expect(clippy::map_or_identity, reason = "unwrap_or banned in port functions")]
fn js_to_number(v: &Value) -> f64 {
    match v {
        Value::Null => 0.0,
        Value::Bool(b) => (*b as u8) as f64,
        Value::Number(_) => js::as_number(v).map_or(f64::NAN, |f| f),
        Value::String(s) => parse_js_number_str(s),
        Value::Array(_) => parse_js_number_str(&js_to_string(v)),
        Value::Object(_) if js::is_undefined(v) => f64::NAN,
        // A lone-surrogate string can never parse as a number, so the
        // `$utf16` case needs no branch: it is NaN either way.
        Value::Object(_) => js::as_number(v).map_or(f64::NAN, |n| n),
    }
}
fn parse_js_number_str(s: &str) -> f64 {
    let t = js_trim(s);
    match t {
        "" => return 0.0,
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let neg = t.starts_with('-');
    let rest = t.strip_prefix(['-', '+']).map_or(t, |r| r);
    let sign = if neg { -1.0 } else { 1.0 };
    match rest.get(..2) {
        Some("0x") | Some("0X") => return sign * parse_radix(&rest[2..], 16),
        Some("0b") | Some("0B") => return sign * parse_radix(&rest[2..], 2),
        Some("0o") | Some("0O") => return sign * parse_radix(&rest[2..], 8),
        _ => {}
    }
    // Rust's parser also accepts "inf"/"nan", which JS rejects; those
    // cannot appear in a valid decimal, so reject any such string first.
    let lower = rest.to_ascii_lowercase();
    if lower.contains("inf") || lower.contains("nan") {
        return f64::NAN;
    }
    match rest.parse::<f64>() {
        Ok(f) => sign * f,
        Err(_) => f64::NAN,
    }
}
fn parse_radix(digits: &str, radix: u32) -> f64 {
    // An invalid digit folds to NaN, which then propagates.
    match digits.is_empty() {
        true => f64::NAN,
        false => digits.chars().fold(0.0, |v, c| match c.to_digit(radix) {
            Some(d) => v * f64::from(radix) + f64::from(d),
            None => f64::NAN,
        }),
    }
}
/// JS `ToIntegerOrInfinity`: NaN is 0, infinities stay, else truncate.
fn js_to_integer(x: f64) -> f64 {
    match x.is_nan() {
        true => 0.0,
        false => x.trunc(),
    }
}
/// JS `slice(0, end)` end over `len` items; `end` is already
/// `ToIntegerOrInfinity` (so -0 is 0, NaN is 0).
fn slice_end(len: usize, end: f64) -> usize {
    let l = len as f64;
    match end {
        e if e.is_nan() || e == 0.0 || e == f64::NEG_INFINITY => 0,
        e if e < 0.0 => (l + e).max(0.0) as usize,
        e if e >= l => len,
        e => e as usize,
    }
}
/// JS `Number.prototype.toFixed(1)`, via the exact decimal: `{:.60}` prints
/// the exact expansion here (|x| in [0.05, 1e21) needs at most 56 fractional
/// digits), and the 2nd fractional digit plus its tail decide the rounding,
/// ties toward +inf. Larger / non-finite values print as `String(x)`.
fn js_to_fixed_1(x: f64) -> String {
    if x.is_nan() || x.is_infinite() || x.abs() >= 1e21 {
        return js::number_to_string(x);
    }
    if x.abs() < 0.05 {
        return if x < 0.0 { "-0.0".into() } else { "0.0".into() };
    }
    let neg = x < 0.0;
    let s = format!("{:.60}", x.abs());
    let frac = s.split_once('.').map_or("", |(_, b)| b);
    let f = frac.as_bytes();
    let d1 = f.first().map_or(0, |c| c - b'0');
    let d2 = f.get(1).map_or(0, |c| c - b'0');
    let tail = f.get(2..).is_some_and(|t| t.iter().any(|&c| c != b'0'));
    let int_val = x.abs().trunc() as u128;
    let up = u128::from(d2 > 5 || (d2 == 5 && (tail || !neg)));
    let scaled = int_val * 10 + u128::from(d1) + up;
    // (neg, scaled == 0) cannot happen here: |x| < 0.05 returns above.
    let sign = ["", "-"][neg as usize];
    format!("{sign}{}.{}", scaled / 10, scaled % 10)
}
/// `Number(x) || 0`, then `Math.max(0, ...)` — the compact formatters' opener.
fn nonneg_or_zero(n: f64) -> f64 {
    // Rust `max` drops NaN, so this is `Number(x) || 0` then Math.max(0, ..).
    n.max(0.0)
}
fn strip_dot_zero(s: String) -> String {
    s.strip_suffix(".0")
        .map_or_else(|| s.clone(), str::to_string)
}
/// Port of `warpLabel` (`original/src/mini-logic.ts:52`).
pub fn warp_label(state: Value, busy: bool) -> Result<String, String> {
    Ok(match (busy, state.as_str()) {
        (true, _) | (_, Some("connecting")) => "Connecting…".into(),
        (_, Some("connected")) => "Connected".into(),
        (_, Some("not_installed")) => "Helper missing".into(),
        (_, _) => "Off".into(),
    })
}
/// Port of `exitGroupLabel` (`original/src/mini-logic.ts:58`).
pub fn exit_group_label(info: Value, working: bool) -> Result<String, String> {
    // `working || info.busy` short-circuits: with `working` true, `busy` is
    // never read (so a null `info` throws on `running`, not `busy`).
    let busy = !working && truthy_prop(&info, "busy")?;
    if working || busy {
        return Ok(match truthy_prop(&info, "running")? {
            true => "Working…".into(),
            false => "Connecting…".into(),
        });
    }
    let live = get_prop(&info, "live")?;
    match (
        truthy_prop(&info, "installed")?,
        truthy_prop(&info, "running")?,
        live,
    ) {
        (false, _, _) => Ok("Helper missing".into()),
        (true, false, _) => Ok("Off".into()),
        (true, true, Some(v)) if js_to_number(v) > 0.0 => Ok(format!("{} live", js_to_string(v))),
        (true, true, _) => Ok("Connecting…".into()),
    }
}
fn cfg_child<'a>(cfg: &'a Option<Value>, key: &str) -> Option<&'a Value> {
    cfg.as_ref()
        .filter(|v| !js::is_undefined(v))
        .and_then(|v| opt_prop(v, key))
}
fn cfg_engine_disabled(cfg: &Option<Value>) -> bool {
    opt_field(cfg_child(cfg, "warp"), "engine").is_some_and(|e| e.as_str() == Some("disabled"))
}
fn cfg_flag_enabled(cfg: &Option<Value>, key: &str) -> bool {
    opt_field(cfg_child(cfg, key), "enabled").is_some_and(js_truthy)
}
/// `routes.some(...)` with a JS predicate; non-arrays throw as JS does.
fn routes_some(v: &Value, p: impl Fn(&Value) -> Result<bool, String>) -> Result<bool, String> {
    let items = match v {
        Value::Null => return Err(prop_err("null", "some")),
        Value::Object(_) if js::is_undefined(v) => return Err(prop_err("undefined", "some")),
        Value::Array(items) => items,
        _ => return Err("TypeError: routes.some is not a function".into()),
    };
    items.iter().try_fold(false, |hit, r| Ok(hit || p(r)?))
}
fn route_id_is(r: &Value, id: &str) -> Result<bool, String> {
    Ok(get_prop(r, "id")?.is_some_and(|v| v.as_str() == Some(id)))
}
fn route_id_enabled(r: &Value, id: &str) -> Result<bool, String> {
    Ok(route_id_is(r, id)? && truthy_prop(r, "enabled")?)
}
/// Port of `activeManagedExit` (`original/src/mini-logic.ts:66`).
pub fn active_managed_exit(
    id: String,
    rs: Value,
    cfg: Option<Value>,
) -> Result<Option<String>, String> {
    if id == "psiphon" || id == "surfshark" {
        return Ok(Some(id));
    }
    let warp_disabled = cfg_engine_disabled(&cfg);
    if !warp_disabled && (id == "warp" || routes_some(&rs, |r| route_id_is(r, "warp"))?) {
        return Ok(Some("warp".into()));
    }
    for id in ["psiphon", "surfshark"] {
        if cfg_flag_enabled(&cfg, id) || routes_some(&rs, |r| route_id_enabled(r, id))? {
            return Ok(Some(id.into()));
        }
    }
    Ok(None)
}
/// One `Number(model?.[key]) || 0`, clamped at 0, for `zaiQuotaSummary`.
fn num_field(o: Option<&Value>, key: &str) -> f64 {
    nonneg_or_zero(opt_field(o, key).map_or(f64::NAN, js_to_number))
}
/// Port of `zaiQuotaSummary` (`original/src/mini-logic.ts:79`).
pub fn zai_quota_summary(avail: Option<Value>) -> Result<Value, String> {
    let a = avail.as_ref().filter(|v| !js::is_undefined(v));
    let models = a.and_then(|v| opt_prop(v, "models"));
    let g = models.and_then(|m| opt_prop(m, "GLM-5.4"));
    let f = models.and_then(|m| opt_prop(m, "GLM-5.3-Flash"));
    let (gr, gt) = (num_field(g, "knownRemaining"), num_field(g, "knownTotal"));
    let (fr, ft) = (num_field(f, "knownRemaining"), num_field(f, "knownTotal"));
    let (ready, total) = (num_field(a, "ready"), num_field(a, "total"));
    Ok(json!({
        "ready": js::number(ready),
        "total": js::number(total),
        "glm54Rem": js::number(gr),
        "glm54Tot": js::number(gt),
        "flashRem": js::number(fr),
        "flashTot": js::number(ft),
        "hasQuota": gt > 0.0 || ft > 0.0,
    }))
}
/// Port of `formatTokensCompact` (`original/src/mini-logic.ts:105`).
pub fn format_tokens_compact(n: f64) -> Result<String, String> {
    let val = nonneg_or_zero(n);
    Ok(match val {
        v if v >= 1e9 => format!("{}B", js_to_fixed_1(v / 1e9)),
        v if v >= 1e6 => format!("{}M", js_to_fixed_1(v / 1e6)),
        v if v >= 1e5 => format!("{}k", js::number_to_string(js::math_round(v / 1e3))),
        v if v >= 1e3 => format!("{}k", strip_dot_zero(js_to_fixed_1(v / 1e3))),
        v => js::number_to_string(js::math_round(v)),
    })
}
/// Port of `formatTheosCompact` (`original/src/mini-logic.ts:114`).
pub fn format_theos_compact(n: f64) -> Result<String, String> {
    let val = nonneg_or_zero(n);
    Ok(match val {
        v if v >= 1e6 => format!("{}M", js_to_fixed_1(v / 1e6)),
        v if v >= 1e3 => format!("{}k", strip_dot_zero(js_to_fixed_1(v / 1e3))),
        v => js::number_to_string(js::math_round(v * 100.0) / 100.0),
    })
}
/// Port of `formatLatencyCompact` (`original/src/mini-logic.ts:121`).
pub fn format_latency_compact(ms_val: f64) -> Result<String, String> {
    // `Number(x) || 0` without the clamp: Rust `max` drops NaN to -inf,
    // which the `<= 0` arm below catches, exactly as JS's 0 does.
    let val = ms_val.max(f64::NEG_INFINITY);
    Ok(match val {
        v if v <= 0.0 => "-".to_string(),
        v if v >= 10000.0 => format!("{}s", js::number_to_string(js::math_round(v / 1000.0))),
        v if v >= 1000.0 => format!("{}s", js_to_fixed_1(js::math_round(v / 100.0) / 10.0)),
        v => format!("{}ms", js::number_to_string(js::math_round(v))),
    })
}
/// Port of `issueTargetPage` (`original/src/mini-logic.ts:129`).
pub fn issue_target_page(page: Option<String>) -> Result<String, String> {
    let raw = page
        .as_deref()
        .map_or(String::new(), |s| js_trim(s).to_lowercase());
    match TARGET_PAGES.split(' ').find(|p| p.to_lowercase() == raw) {
        Some(p) => Ok(p.to_string()),
        None => Ok("Overview".into()),
    }
}
/// The `onlyErrors` branch of `filterMiniLogs`: throws exactly as JS does
/// on a non-array `logs` or a null element.
fn filter_errors(logs: &Value) -> Result<Vec<Value>, String> {
    let items = match logs {
        Value::Null => return Err(prop_err("null", "filter")),
        Value::Object(_) if js::is_undefined(logs) => return Err(prop_err("undefined", "filter")),
        Value::Array(items) => items,
        _ => return Err("TypeError: logs.filter is not a function".into()),
    };
    match items.iter().find(|r| r.is_null() || js::is_undefined(r)) {
        Some(Value::Null) => return Err(prop_err("null", "status")),
        Some(_) => return Err(prop_err("undefined", "status")),
        None => {}
    }
    Ok(items
        .iter()
        .filter(|r| num_field(Some(r), "status") >= 400.0)
        .cloned()
        .collect())
}
/// Port of `filterMiniLogs` (`original/src/mini-logic.ts:135`).
pub fn filter_mini_logs(logs: Value, err: bool, limit: Option<f64>) -> Result<Value, String> {
    let cap = limit.map_or(30.0, |l| match l.is_nan() {
        true => f64::NAN,
        false => l.max(1.0),
    });
    let rows = match err {
        true => Value::Array(filter_errors(&logs)?),
        false => logs,
    };
    let end = js_to_integer(cap);
    match &rows {
        Value::Array(items) => Ok(Value::Array(items[..slice_end(items.len(), end)].to_vec())),
        Value::String(s) => {
            let units = crate::utf16::units(s);
            let end = slice_end(units.len(), end);
            Ok(js::utf16_string(crate::utf16::slice_units(&units, 0, end)))
        }
        Value::Null => Err(prop_err("null", "slice")),
        Value::Object(_) if js::is_undefined(&rows) => Err(prop_err("undefined", "slice")),
        _ => Err("TypeError: rows.slice is not a function".into()),
    }
}
/// Port of `firstSentence` (`original/src/mini-logic.ts:142`).
#[expect(
    clippy::manual_unwrap_or,
    reason = "unwrap_or banned in port functions"
)]
pub fn first_sentence(text: String, max: Option<f64>) -> Result<Value, String> {
    let units = crate::utf16::units(js_trim(&text));
    let cut_at = units
        .windows(2)
        .position(|w| (w[0] == 0x2E || w[0] == 0x21 || w[0] == 0x3F) && is_js_space(w[1] as u32));
    let first = match cut_at {
        Some(i) => &units[..=i],
        None => &units[..],
    };
    let max = match max {
        Some(m) => m,
        None => 110.0,
    };
    match (first.len() as f64) > max {
        false => Ok(js::utf16_string(first)),
        true => {
            let cut = slice_end(first.len(), js_to_integer(max - 1.0));
            let mut out: Vec<u16> = js_trim_end_units(&first[..cut]).to_vec();
            out.push(0x2026); // '…'
            Ok(js::utf16_string(&out))
        }
    }
}
/// Case-insensitive match of a healthy word, as JS `/.../i` (no `u` flag)
/// canonicalizes. Whole-string `to_uppercase` agrees with the per-char
/// canonicalization for these five ASCII words: none of them has a position
/// where a multi-char uppercase expansion could match, so `ſ` folds to `s`
/// and Turkish `İ` does not fold to `i`, exactly as the regex does.
fn ci_word(label: &str, word: &str) -> bool {
    label.to_uppercase() == word.to_uppercase()
}
const HEALTHY: [&str; 5] = ["healthy", "selected", "active", "ready", "not tested"];
/// Port of `routeOptionLabel` (`original/src/mini-logic.ts:147`).
pub fn route_option_label(name: String, info: Option<Value>) -> Result<String, String> {
    let label = match info.as_ref().and_then(|v| opt_prop(v, "label")) {
        Some(v) if js_truthy(v) => js_to_string(v),
        _ => return Ok(name),
    };
    match HEALTHY.iter().any(|w| ci_word(&label, w)) {
        true => Ok(name),
        false => Ok(format!("{name} · {label}")),
    }
}
/// Port of `clock` (`original/src/mini-logic.ts:152`): `new Date(ms)` in the
/// local zone, `toLocaleTimeString([], {hour12:false})` — `HH:MM:SS`, or
/// `Invalid Date` outside the Date range (TimeClip, |ms| > 8.64e15).
pub fn clock(ms: f64) -> Result<String, String> {
    use chrono::{Local, TimeZone};
    match ms.is_nan() || ms.is_infinite() || ms.abs() > 8.64e15 {
        true => Ok("Invalid Date".into()),
        false => match Local.timestamp_millis_opt(js_to_integer(ms) as i64) {
            chrono::LocalResult::Single(dt) => Ok(dt.format("%H:%M:%S").to_string()),
            _ => Ok("Invalid Date".into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn js_number_and_fixed() {
        // (1.25).toFixed(1) is "1.3" (tie toward +inf); (0.15) is "0.1"
        // because 0.15 is stored as 0.14999....
        assert_eq!(js_to_fixed_1(1.25), "1.3");
        assert_eq!(js_to_fixed_1(0.15), "0.1");
        assert_eq!(js_to_fixed_1(0.05), "0.1");
        assert_eq!(js_to_fixed_1(0.0), "0.0");
        assert_eq!(js_to_fixed_1(f64::INFINITY), "Infinity");
        assert_eq!(js_to_fixed_1(1e21), "1e+21");
        assert_eq!(js_to_number(&json!("0x10")), 16.0);
        assert_eq!(js_to_number(&json!("")), 0.0);
        assert!(js_to_number(&json!("12px")).is_nan());
        assert_eq!(js_to_number(&json!([5])), 5.0);
        assert!(js_to_number(&json!([1, 2])).is_nan());
        assert!(js_to_number(&json!({})).is_nan());
        assert_eq!(js_to_number(&Value::Null), 0.0);
        assert_eq!(js_to_number(&json!(true)), 1.0);
        assert_eq!(format_tokens_compact(1500.0), Ok("1.5k".to_string()));
        assert_eq!(format_tokens_compact(1000.0), Ok("1k".to_string()));
        assert_eq!(format_tokens_compact(125000.0), Ok("125k".to_string()));
        assert_eq!(format_tokens_compact(1e9), Ok("1.0B".to_string()));
        assert_eq!(
            format_tokens_compact(f64::INFINITY),
            Ok("InfinityB".to_string())
        );
        assert_eq!(format_theos_compact(42.567), Ok("42.57".to_string()));
        assert_eq!(format_latency_compact(1450.0), Ok("1.5s".to_string()));
        assert_eq!(format_latency_compact(0.0), Ok("-".to_string()));
        // 'a😀b' is 4 UTF-16 units; max -1 cuts slice(0, -2) = 'a' + lone
        // high surrogate, which must come back as a $utf16 marker.
        assert_eq!(
            first_sentence("a😀b".into(), Some(-1.0)),
            Ok(json!({ "$utf16": [97, 55357, 8230] }))
        );
        assert_eq!(
            first_sentence("Could not start. Rest.".into(), None),
            Ok(json!("Could not start."))
        );
        assert_eq!(
            first_sentence("  padded  ".into(), Some(-1.0)),
            Ok(json!("padd…"))
        );
        assert_eq!(clock(f64::NAN), Ok("Invalid Date".to_string()));
        assert_eq!(
            clock(9_007_199_254_740_992.0),
            Ok("Invalid Date".to_string())
        );
        assert_eq!(clock(0.0), Ok("00:00:00".to_string()));
        assert_eq!(clock(2_147_483_648.0), Ok("20:31:23".to_string()));
        assert!(ci_word("HEALTHY", "healthy"));
        assert!(ci_word("ſelected", "selected"));
        assert!(!ci_word("actİve", "active"));
    }
}
