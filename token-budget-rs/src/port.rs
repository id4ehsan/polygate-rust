//! The Rust port of `original/vendor/bridge/token-budget.js`.
//!
//! The unit answers no HTTP route itself: `server.js` requires
//! `effectiveMaxTokens` and calls it while building an upstream request, so
//! this scaffold crate has no front-door wiring.
//!
//! # The `identity.js` dependency: shared state, placeholder deleted
//!
//! `isReasoningModel` and `effectiveMaxTokens` call
//! `require("./identity").getModelFacts(id)` inside `try`/`catch` and fall
//! through when it throws or returns nothing. This crate now depends on
//! `identity-rs` as a library (its `crate-type` includes `rlib`) and calls
//! `identity_rs::port::get_model_facts` directly, so both units share one
//! module state in one Rust process — exactly the JS arrangement. The
//! bounded catalog-cache slice this crate carried while identity was a
//! separate napi scaffold (re-reading `catalog.json` on mtime change) is
//! deleted: a catalog refresh, `applyRecipe`, `__reset`, or the boot
//! warm-start in identity-rs is now visible here immediately, with none
//! of the slice's divergences (stale facts after a failed cache write,
//! external cache edits picked up early, `__reset` invisibility).
//!
//! The first facts lookup runs `identity_rs::port::boot_warm_start()`
//! (once per process), mirroring JS module load: with a warm catalog
//! cache, facts work on the first request; with `OPENCODE_CACHE_DIR=off`
//! (the recorded environment) it is a no-op, so the 386 recorded cases
//! are unaffected. A caller that boots identity itself makes this a
//! no-op too.
//!
//! The non-function exports (`MIN_ANSWER_TOKENS`, `THINKING_BUDGET`,
//! `MAX_OUTPUT_TOKENS`, `MIN_PLAIN_TOKENS`, `REASONING_MODEL_HINTS`) were
//! not bridged; the constants live below as Rust constants and the frozen
//! empty hints array has no reader in the original either.

#![forbid(unsafe_code)]

use serde_json::Value;

const MIN_ANSWER_TOKENS: f64 = 1024.0;
const THINKING_BUDGET: f64 = 4096.0;
const MAX_OUTPUT_TOKENS: f64 = 131072.0;
const MIN_PLAIN_TOKENS: f64 = 512.0;

// ---------------------------------------------------------------------------
// JS value semantics for serde_json::Value arguments (markers included)
// ---------------------------------------------------------------------------

/// The single-key marker object kind, e.g. `{"$num": "NaN"}` -> `"$num"`.
fn marker(value: &Value) -> Option<(&str, &Value)> {
    let map = value.as_object()?;
    if map.len() != 1 {
        return None;
    }
    let (key, inner) = map.iter().next()?;
    key.starts_with('$').then_some((key.as_str(), inner))
}

/// JS truthiness.
fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(_) => crate::js::as_number(value).is_some_and(|n| n != 0.0 && !n.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(_) => match marker(value) {
            Some(("$undefined", _)) => false,
            Some(("$num", _)) => {
                crate::js::as_number(value).is_some_and(|n| n != 0.0 && !n.is_nan())
            }
            Some(("$bigint", digits)) => digits
                .as_str()
                .is_some_and(|d| !d.trim_start_matches(['-', '0']).is_empty()),
            Some(("$utf16", units)) => units.as_array().is_some_and(|u| !u.is_empty()),
            _ => true,
        },
    }
}

/// JS `String(value)`.
fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(_) => match crate::js::as_number(value) {
            Some(n) => crate::js::number_to_string(n),
            None => "NaN".to_string(),
        },
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                if item.is_null() || crate::js::is_undefined(item) {
                    String::new()
                } else {
                    js_string(item)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => match marker(value) {
            Some(("$undefined", _)) => "undefined".to_string(),
            Some(("$num", _)) => match crate::js::as_number(value) {
                Some(n) => crate::js::number_to_string(n),
                None => "NaN".to_string(),
            },
            Some(("$bigint", digits)) => digits.as_str().unwrap_or_default().to_string(),
            Some(("$utf16", _)) => match crate::js::string_units(value) {
                Some(units) => String::from_utf16_lossy(&units),
                None => String::new(),
            },
            Some(("$date", iso)) => match iso.as_str() {
                // `String(date)` is the locale form; no recorded case reaches
                // it, and a date model id matches no catalog entry either way.
                Some("Invalid") => "Invalid Date".to_string(),
                Some(text) => text.to_string(),
                None => "Invalid Date".to_string(),
            },
            Some(("$regexp", re)) => {
                let source = re.get("source").and_then(Value::as_str).unwrap_or("");
                let flags = re.get("flags").and_then(Value::as_str).unwrap_or("");
                format!("/{source}/{flags}")
            }
            Some(("$bytes" | "$buffer", bytes)) => match bytes.as_array() {
                Some(items) => js_string(&Value::Array(items.clone())),
                None => String::new(),
            },
            Some(("$map", _)) => "[object Map]".to_string(),
            Some(("$set", _)) => "[object Set]".to_string(),
            _ => "[object Object]".to_string(),
        },
    }
}

/// JS `String(value || "")`, the model-id coercion both modules use.
fn js_id_string(value: &Value) -> String {
    if js_truthy(value) {
        js_string(value)
    } else {
        String::new()
    }
}

/// JS `Number(string)`: the StringNumericLiteral grammar.
fn js_number_from_string(text: &str) -> f64 {
    // JS trims WhiteSpace + line terminators (incl. U+FEFF); Rust's
    // `trim` covers the Unicode White_Space set, so add U+FEFF explicitly.
    let s = text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if s.is_empty() {
        return 0.0;
    }
    match s {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    // Non-decimal literals take no sign: Number("-0x10") is NaN.
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(digits) = s.strip_prefix(prefix) {
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return f64::NAN;
            }
            // Accumulate in f64 like JS: exact to 2^53, rounded beyond.
            return digits.chars().fold(0.0, |acc, c| {
                acc * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0))
            });
        }
    }
    // Decimal: [+-]? (digits [. digits?]? | . digits) ([eE] [+-]? digits)?
    let bytes = s.as_bytes();
    let mut i = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let int_digits = take_digits(bytes, &mut i);
    let mut frac_digits = 0;
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        frac_digits = take_digits(bytes, &mut i);
    }
    if int_digits == 0 && frac_digits == 0 {
        return f64::NAN;
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if take_digits(bytes, &mut i) == 0 {
            return f64::NAN;
        }
    }
    if i != bytes.len() {
        return f64::NAN;
    }
    s.parse::<f64>().unwrap_or(f64::NAN)
}

fn take_digits(bytes: &[u8], i: &mut usize) -> usize {
    let start = *i;
    while bytes.get(*i).is_some_and(u8::is_ascii_digit) {
        *i += 1;
    }
    *i - start
}

/// JS `Number(value)`.
fn js_number(value: &Value) -> f64 {
    match value {
        Value::Null => 0.0,
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::Number(_) => crate::js::as_number(value).unwrap_or(f64::NAN),
        Value::String(s) => js_number_from_string(s),
        // Number(array) is Number(String(array)).
        Value::Array(_) => js_number_from_string(&js_string(value)),
        Value::Object(_) => match marker(value) {
            Some(("$num", _)) => crate::js::as_number(value).unwrap_or(f64::NAN),
            Some(("$bigint", digits)) => digits
                .as_str()
                .and_then(|d| d.parse::<f64>().ok())
                .unwrap_or(f64::NAN),
            Some(("$bytes" | "$buffer", _)) => js_number_from_string(&js_string(value)),
            // undefined, plain objects, RegExp, Map, Set: NaN. A Date would
            // be its epoch ms; the marker carries ISO text, and no recorded
            // or realistic case passes a Date as a token count or a catalog
            // `limit.output`, so it reads as NaN here.
            _ => f64::NAN,
        },
    }
}

// ---------------------------------------------------------------------------
// The identity.js dependency: shared state via identity-rs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
struct ModelFacts {
    reasoning: bool,
    max_output: Option<f64>,
}

/// `require("./identity").getModelFacts(modelId)`, over the shared
/// identity-rs state. `None` is JS `undefined` (catalog does not
/// describe the model) or a facts value whose `reasoning` is not a
/// boolean, which both callers treat as "no facts".
fn get_model_facts(model_id: &Value) -> Option<ModelFacts> {
    // JS boot warm-start, once per process; no-op when identity was
    // already booted or the cache is off.
    identity_rs::port::boot_warm_start();
    let facts = identity_rs::port::get_model_facts(model_id.clone()).ok()?;
    if !js_truthy(&facts) {
        return None;
    }
    let reasoning = facts.get("reasoning").and_then(Value::as_bool)?;
    // `facts.maxOutput > 0 ? facts.maxOutput : null` at the ceiling site;
    // a missing/non-numeric maxOutput reads as NaN and never caps.
    let max_output = facts.get("maxOutput").map_or(f64::NAN, js_number);
    Some(ModelFacts {
        reasoning,
        max_output: (max_output > 0.0).then_some(max_output),
    })
}

// ---------------------------------------------------------------------------
// token-budget.js itself
// ---------------------------------------------------------------------------

/// Port of `isReasoningModel` (`original/vendor/bridge/token-budget.js:43`).
pub fn is_reasoning_model(model_id: Value) -> Result<Value, String> {
    let id = js_id_string(&model_id).to_lowercase();
    if id.is_empty() {
        return Ok(Value::Bool(false));
    }
    // try { facts = getModelFacts(id); if (facts && typeof facts.reasoning
    // === "boolean") return facts.reasoning; } catch {} return false;
    // Our facts only ever hold a boolean reasoning, by construction.
    Ok(Value::Bool(
        get_model_facts(&Value::String(id)).is_some_and(|facts| facts.reasoning),
    ))
}

/// Port of `isReasoningRequest` (`original/vendor/bridge/token-budget.js:57`).
pub fn is_reasoning_request(body: Value, model_id: Value) -> Result<Value, String> {
    if is_reasoning_model(model_id)? == Value::Bool(true) {
        return Ok(Value::Bool(true));
    }
    // const effort = body && body.reasoning_effort;
    // return Boolean(effort) && effort !== "none";
    let effort = if js_truthy(&body) {
        match &body {
            Value::Object(map) if marker(&body).is_none() => map
                .get("reasoning_effort")
                .cloned()
                .unwrap_or_else(crate::js::undefined),
            // Strings, arrays, numbers, booleans and marker objects have no
            // reasoning_effort property in JS either.
            _ => crate::js::undefined(),
        }
    } else {
        body.clone()
    };
    Ok(Value::Bool(
        js_truthy(&effort) && effort != Value::String("none".to_string()),
    ))
}

/// `parseRequestedTokens` (not exported).
fn parse_requested_tokens(requested: &Value) -> f64 {
    if crate::js::is_undefined(requested) || requested.is_null() || requested.is_boolean() {
        return MAX_OUTPUT_TOKENS;
    }
    if let Value::String(s) = requested
        && s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .is_empty()
    {
        return MAX_OUTPUT_TOKENS;
    }
    let raw = js_number(requested);
    if !raw.is_finite() || raw < 0.0 {
        return MAX_OUTPUT_TOKENS;
    }
    raw.floor()
}

/// Port of `effectiveMaxTokens` (`original/vendor/bridge/token-budget.js:80`).
pub fn effective_max_tokens(
    requested: Value,
    model_id: Value,
    body: Value,
) -> Result<Value, String> {
    let wanted = parse_requested_tokens(&requested);
    let effective = if is_reasoning_request(body, model_id.clone())? == Value::Bool(true) {
        wanted.max(MIN_ANSWER_TOKENS) + THINKING_BUDGET
    } else {
        wanted.max(MIN_PLAIN_TOKENS)
    };
    // let ceiling = MAX_OUTPUT_TOKENS; try { facts = getModelFacts(modelId);
    // if (facts && facts.maxOutput > 0) ceiling = min(ceiling, maxOutput) }
    let mut ceiling = MAX_OUTPUT_TOKENS;
    if let Some(facts) = get_model_facts(&model_id)
        && let Some(max_output) = facts.max_output
        && max_output > 0.0
    {
        ceiling = ceiling.min(max_output);
    }
    Ok(crate::js::number(effective.min(ceiling)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    // Identity state is global and shared with identity-rs; serialize
    // and reset around each test (which also marks identity boot done,
    // so no real cache is read).
    static LOCK: Mutex<()> = Mutex::new(());
    struct Guard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = identity_rs::port::__reset();
        }
    }
    fn lock() -> Guard {
        let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _ = identity_rs::port::__reset();
        Guard(guard)
    }

    fn apply_catalog() {
        let parsed = identity_rs::port::parse_catalog_data(json!({"opencode": {"models": {
            "Muse-Spark": {"reasoning": true, "limit": {"output": 8192},
                           "cost": {"input": 0, "output": 0}},
            "plain": {"reasoning": false, "limit": {"output": 4096},
                      "cost": {"input": 0, "output": 0}},
            "no-limit": {"reasoning": true, "cost": {"input": 0, "output": 0}}
        }}}))
        .unwrap();
        identity_rs::port::apply_recipe(parsed, Value::Null, crate::js::undefined()).unwrap();
    }

    #[test]
    fn facts_come_from_shared_identity_state() {
        let _g = lock();
        // No catalog yet: no facts, plain floor only.
        assert_eq!(
            is_reasoning_model(json!("muse-spark")).unwrap(),
            json!(false)
        );
        assert_eq!(
            effective_max_tokens(json!(50), json!("muse-spark"), json!({})).unwrap(),
            json!(512)
        );
        apply_catalog();
        // The same state identity's accessors see, case-insensitively.
        assert_eq!(
            is_reasoning_model(json!("MUSE-SPARK")).unwrap(),
            json!(true)
        );
        assert_eq!(is_reasoning_model(json!("plain")).unwrap(), json!(false));
        assert_eq!(is_reasoning_model(json!("unknown")).unwrap(), json!(false));
        assert_eq!(is_reasoning_model(json!("")).unwrap(), json!(false));
        // Reasoning headroom, capped by the catalog output ceiling.
        assert_eq!(
            effective_max_tokens(json!(50), json!("muse-spark"), json!({})).unwrap(),
            json!(5120)
        );
        assert_eq!(
            effective_max_tokens(json!(100000), json!("muse-spark"), json!({})).unwrap(),
            json!(8192)
        );
        assert_eq!(
            effective_max_tokens(json!(100000), json!("plain"), json!({})).unwrap(),
            json!(4096)
        );
        // No catalog limit: the global ceiling applies.
        assert_eq!(
            effective_max_tokens(json!(100000), json!("no-limit"), json!({})).unwrap(),
            json!(104096)
        );
        // __reset in identity is visible here (the deleted placeholder
        // slice could not see it).
        identity_rs::port::__reset().unwrap();
        assert_eq!(
            is_reasoning_model(json!("muse-spark")).unwrap(),
            json!(false)
        );
    }

    #[test]
    fn reasoning_request_effort_and_floors() {
        let _g = lock();
        assert_eq!(
            is_reasoning_request(json!({"reasoning_effort": "high"}), json!("plain")).unwrap(),
            json!(true)
        );
        assert_eq!(
            is_reasoning_request(json!({"reasoning_effort": "none"}), json!("plain")).unwrap(),
            json!(false)
        );
        assert_eq!(
            is_reasoning_request(json!({}), json!("plain")).unwrap(),
            json!(false)
        );
        assert_eq!(
            is_reasoning_request(Value::Null, json!("plain")).unwrap(),
            json!(false)
        );
        // Explicit effort gets thinking headroom even without facts.
        assert_eq!(
            effective_max_tokens(
                json!(50),
                json!("plain"),
                json!({"reasoning_effort": "low"})
            )
            .unwrap(),
            json!(5120)
        );
    }

    #[test]
    fn js_number_string_grammar() {
        assert_eq!(js_number_from_string(" 100 "), 100.0);
        assert_eq!(js_number_from_string(""), 0.0);
        assert_eq!(js_number_from_string("0x10"), 16.0);
        assert!(js_number_from_string("-0x10").is_nan());
        assert_eq!(js_number_from_string("0b101"), 5.0);
        assert_eq!(js_number_from_string("010"), 10.0);
        assert!(js_number_from_string("12px").is_nan());
        assert!(js_number_from_string("1_000").is_nan());
        assert_eq!(js_number_from_string(".5e2"), 50.0);
        assert_eq!(js_number_from_string("5."), 5.0);
        assert!(js_number_from_string(".").is_nan());
        assert!(js_number_from_string("1e").is_nan());
        assert_eq!(js_number_from_string("Infinity"), f64::INFINITY);
    }

    #[test]
    fn parse_requested_tokens_edges() {
        assert_eq!(parse_requested_tokens(&json!(null)), MAX_OUTPUT_TOKENS);
        assert_eq!(parse_requested_tokens(&json!(true)), MAX_OUTPUT_TOKENS);
        assert_eq!(parse_requested_tokens(&json!("  ")), MAX_OUTPUT_TOKENS);
        assert_eq!(parse_requested_tokens(&json!(-1)), MAX_OUTPUT_TOKENS);
        assert_eq!(parse_requested_tokens(&json!(511.9)), 511.0);
        assert_eq!(parse_requested_tokens(&json!([])), 0.0);
        assert_eq!(parse_requested_tokens(&json!([100])), 100.0);
        assert_eq!(parse_requested_tokens(&json!([1, 2])), MAX_OUTPUT_TOKENS);
        assert_eq!(parse_requested_tokens(&json!({})), MAX_OUTPUT_TOKENS);
    }
}
