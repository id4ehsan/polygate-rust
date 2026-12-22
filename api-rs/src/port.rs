//! Rust port of `adapter/api.ts` — the logic of `original/src/api.ts`
//! with browser globals injected (ADR-015). The thin TS shim in
//! `shim/api.ts` supplies `location`/`sessionStorage`/`history`/`fetch`
//! and throws `ApiError`; everything decidable lives here.

#![forbid(unsafe_code)]

use serde_json::{Map, Value, json};

fn is_undefined(v: &Value) -> bool {
    crate::js::is_undefined(v)
}

fn query_get(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if form_decode(k) == key {
            return Some(form_decode(v));
        }
    }
    None
}

fn form_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| (b as char).to_digit(16);
                match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn slice_from_1(s: &str) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    if units.len() <= 1 {
        return String::new();
    }
    String::from_utf16_lossy(&units[1..])
}

pub fn init_from_location(
    hash: String,
    href: String,
    pathname: String,
    search: String,
) -> Result<Value, String> {
    let token = query_get(&slice_from_1(&hash), "token").unwrap_or_default();
    let replace_hash = hash.contains("token=");
    let base_url = url::Url::parse(&href)
        .and_then(|base| base.join("."))
        .map_err(|_| "TypeError: Invalid URL".to_string())?;
    let mut base = base_url.path().to_string();
    if base.ends_with('/') {
        base.pop();
    }
    Ok(json!({
        "token": token,
        "base": base,
        "replaceHash": replace_hash,
        "replaceUrl": if replace_hash { Value::String(format!("{pathname}{search}")) } else { Value::Null },
    }))
}

pub fn at_path(base: String, path: String) -> Result<Value, String> {
    Ok(Value::String(format!("{base}{path}")))
}

pub fn has_token_value(token: String) -> Result<Value, String> {
    Ok(Value::Bool(!token.is_empty()))
}

pub fn auth_headers(token: String) -> Result<Value, String> {
    if token.is_empty() {
        Ok(json!({}))
    } else {
        Ok(json!({ "authorization": format!("Bearer {token}") }))
    }
}

fn json_stringify(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("null".to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if f.is_finite() {
                Some(crate::js::number_to_string(f))
            } else {
                Some("null".to_string())
            }
        }
        Value::String(s) => serde_json::to_string(s).ok(),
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
            if let Some(f) = o.get("$num").and_then(Value::as_str).and_then(|k| match k {
                "NaN" => Some(f64::NAN),
                "Infinity" => Some(f64::INFINITY),
                "-Infinity" => Some(f64::NEG_INFINITY),
                "-0" => Some(-0.0),
                _ => None,
            }) {
                return if f.is_finite() {
                    Some(crate::js::number_to_string(f))
                } else {
                    Some("null".to_string())
                };
            }
            let mut ints: Vec<(u64, &String, &Value)> = Vec::new();
            let mut rest: Vec<(&String, &Value)> = Vec::new();
            for (k, val) in o {
                match k.parse::<u64>() {
                    Ok(n) if n.to_string() == *k && n < 4_294_967_295 => ints.push((n, k, val)),
                    _ => rest.push((k, val)),
                }
            }
            ints.sort_by_key(|(n, _, _)| *n);
            let parts: Vec<String> = ints
                .into_iter()
                .map(|(_, k, val)| (k, val))
                .chain(rest)
                .filter_map(|(k, val)| {
                    json_stringify(val)
                        .map(|s| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), s))
                })
                .collect();
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}

pub fn plan_request(
    base: String,
    token: String,
    path: String,
    body: Value,
) -> Result<Value, String> {
    let mut headers = Map::new();
    if !token.is_empty() {
        headers.insert(
            "authorization".to_string(),
            Value::String(format!("Bearer {token}")),
        );
    }
    let (method, body_text) = if is_undefined(&body) {
        ("GET", Value::Null)
    } else {
        headers.insert(
            "content-type".to_string(),
            Value::String("application/json".to_string()),
        );
        (
            "POST",
            json_stringify(&body).map_or(Value::Null, Value::String),
        )
    };
    Ok(json!({
        "url": format!("{base}{path}"),
        "method": method,
        "headers": Value::Object(headers),
        "bodyText": body_text,
    }))
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(_) => !is_undefined(v),
    }
}

pub fn interpret_response(status: f64, ok: bool, text: String) -> Result<Value, String> {
    let (data, parsed) = if text.is_empty() {
        (json!({}), true)
    } else {
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => (v, true),
            Err(_) => (crate::js::undefined(), false),
        }
    };
    let status_value = crate::js::number(status);
    if !ok {
        let e = match &data {
            Value::Object(o) => o.get("error").cloned().unwrap_or_else(crate::js::undefined),
            _ => crate::js::undefined(),
        };
        let fallback = format!("Request failed ({})", crate::js::number_to_string(status));
        // `typeof e === 'string' ? e : e?.message || fallback` — a truthy
        // non-string message is returned as-is (the shim's ApiError coerces).
        let message = match &e {
            Value::String(s) => Value::String(s.clone()),
            Value::Object(o) => match o.get("message") {
                Some(v) if truthy(v) => v.clone(),
                _ => Value::String(fallback),
            },
            _ => Value::String(fallback),
        };
        return Ok(json!({ "ok": false, "message": message, "status": status_value }));
    }
    if !parsed || !matches!(data, Value::Object(_) | Value::Array(_)) {
        return Ok(json!({
            "ok": false,
            "message": format!(
                "Unexpected response from the gateway (HTTP {})",
                crate::js::number_to_string(status)
            ),
            "status": status_value,
        }));
    }
    Ok(json!({ "ok": true, "data": data }))
}

pub fn cancelled_error() -> Result<Value, String> {
    Ok(json!({ "message": "Cancelled.", "status": 499 }))
}

pub fn is_cancelled_status(status: Value) -> Result<Value, String> {
    Ok(Value::Bool(status.as_f64() == Some(499.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_and_plan() {
        let out = init_from_location(
            "#token=abc".into(),
            "http://host/polygate/index.html".into(),
            "/polygate/".into(),
            "".into(),
        )
        .unwrap();
        assert_eq!(out["token"], json!("abc"));
        assert_eq!(out["base"], json!("/polygate"));
        assert_eq!(out["replaceUrl"], json!("/polygate/"));
        let plan = plan_request("".into(), "t".into(), "/api/x".into(), json!({"a": 1})).unwrap();
        assert_eq!(plan["method"], json!("POST"));
        assert_eq!(plan["bodyText"], json!("{\"a\":1}"));
        let get = plan_request(
            "".into(),
            "".into(),
            "/api/x".into(),
            crate::js::undefined(),
        )
        .unwrap();
        assert_eq!(get["method"], json!("GET"));
    }

    #[test]
    fn interpret() {
        assert_eq!(
            interpret_response(200.0, true, "{\"a\":1}".into()).unwrap()["data"],
            json!({"a": 1})
        );
        assert_eq!(
            interpret_response(500.0, false, "nope".into()).unwrap()["message"],
            json!("Request failed (500)")
        );
    }
}
