//! The Rust port of `original/vendor/bridge/transport-fingerprint.js`.
//!
//! Only `parseClientHello` is ported: it is a pure byte parser. `capture`
//! (opens a TCP listener and fetches it to measure the host runtime's TLS
//! ClientHello) and `describe` (reads `process.versions`) stay in
//! JavaScript via `bridge --keep`: both report host/machine state, and a
//! recording of them holds this machine's fingerprint and runtime version,
//! which must not be baked into the port. The shadow module re-exports the
//! originals, so callers keep the full API.

#![forbid(unsafe_code)]

use serde_json::{Map, Value};

/// The single marker key of a marker object, if `value` is one. A plain
/// object that merely looks like a marker arrives escaped under `$object`,
/// so a `$buffer` key here really was a Node `Buffer`.
fn marker(value: &Value) -> Option<(&str, &Value)> {
    let map = value.as_object()?;
    if map.len() != 1 {
        return None;
    }
    let (key, inner) = map.iter().next()?;
    match key.as_str() {
        "$undefined" | "$utf16" | "$num" | "$bigint" | "$date" | "$regexp" | "$bytes"
        | "$buffer" | "$map" | "$set" | "$object" => Some((key.as_str(), inner)),
        _ => None,
    }
}

/// JS `ToUint8` for one element of a `$buffer` array (the bridge normally
/// delivers plain bytes; this keeps mutated values panic-free and JS-true).
fn to_uint8(value: &Value) -> u8 {
    let n = match value {
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::Bool(true) => 1.0,
        Value::Bool(false) | Value::Null => 0.0,
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                0.0
            } else {
                trimmed.parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        _ => f64::NAN,
    };
    if n.is_finite() {
        n.trunc().rem_euclid(256.0) as u8
    } else {
        0
    }
}

/// The bytes of a `$buffer` marker; `None` for anything that is not a Buffer
/// (a `$bytes` Uint8Array included: `Buffer.isBuffer` rejects it too).
fn buffer_bytes(value: &Value) -> Option<Vec<u8>> {
    let (key, inner) = marker(value)?;
    if key != "$buffer" {
        return None;
    }
    inner
        .as_array()
        .map(|items| items.iter().map(to_uint8).collect())
}

fn u16be(buf: &[u8], offset: usize) -> usize {
    // Callers keep the original's bounds checks, so both bytes exist.
    let hi = buf.get(offset).copied().unwrap_or(0) as usize;
    let lo = buf.get(offset + 1).copied().unwrap_or(0) as usize;
    (hi << 8) | lo
}

/// Port of `parseClientHello` (`original/vendor/bridge/transport-fingerprint.js:34`).
///
/// Checks run in the original's order, bugs included: the record and
/// handshake length fields are ignored, trailing bytes after the extensions
/// are ignored, and `o + csLen >= buf.length` demands at least one byte
/// after the cipher list (so a hello ending exactly at the ciphers is
/// "truncated"). Error class and message match the original exactly.
pub fn parse_client_hello(buf: Value) -> Result<Value, String> {
    let Some(buf) = buffer_bytes(&buf) else {
        return Err("Error: not a TLS handshake record".to_string());
    };
    if buf.len() < 43 || buf.first() != Some(&0x16) {
        return Err("Error: not a TLS handshake record".to_string());
    }
    if buf.get(5) != Some(&0x01) {
        return Err("Error: not a ClientHello".to_string());
    }
    let truncated = || "Error: truncated ClientHello".to_string();
    let legacy_version = u16be(&buf, 9);
    let mut o = 43usize; // 5 record + 4 handshake + 2 version + 32 random
    if o >= buf.len() {
        return Err(truncated());
    }
    o += 1 + buf[o] as usize; // session id
    if o + 2 > buf.len() {
        return Err(truncated());
    }
    let cs_len = u16be(&buf, o);
    o += 2;
    if !cs_len.is_multiple_of(2) || o + cs_len >= buf.len() {
        return Err(truncated());
    }
    let mut ciphers = Vec::with_capacity(cs_len / 2);
    let mut i = 0;
    while i < cs_len {
        ciphers.push(Value::String(format!("{:04x}", u16be(&buf, o + i))));
        i += 2;
    }
    o += cs_len;
    o += 1 + buf[o] as usize; // compression methods; buf[o] exists (see >=)
    if o + 2 > buf.len() {
        return Err(truncated());
    }
    let ext_len = u16be(&buf, o);
    o += 2;
    if o + ext_len > buf.len() {
        return Err(truncated());
    }
    let mut extensions = Vec::new();
    let end = o + ext_len;
    while o < end {
        if o + 4 > end {
            return Err(truncated());
        }
        let kind = u16be(&buf, o);
        let len = u16be(&buf, o + 2);
        if o + 4 + len > end {
            return Err(truncated());
        }
        extensions.push(Value::String(format!("{kind:04x}")));
        o += 4 + len;
    }
    let mut out = Map::new();
    out.insert(
        "legacyVersion".to_string(),
        Value::String(format!("0x{legacy_version:x}")),
    );
    out.insert("ciphers".to_string(), Value::Array(ciphers));
    out.insert("extensions".to_string(), Value::Array(extensions));
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hello() -> Vec<u8> {
        let mut buf = vec![0x16, 3, 1, 0, 0, 1, 0, 0, 0, 0x03, 0x03];
        buf.extend_from_slice(&[7u8; 32]);
        buf.push(0); // session id
        buf.extend_from_slice(&[0, 4, 0x13, 0x01, 0xc0, 0x2f]); // ciphers
        buf.extend_from_slice(&[1, 0]); // compression
        buf.extend_from_slice(&[0, 6, 0, 0, 0, 2, 0, 0]); // one extension
        buf
    }

    #[test]
    fn parses_a_client_hello() {
        assert_eq!(
            parse_client_hello(json!({ "$buffer": hello() })),
            Ok(json!({
                "legacyVersion": "0x303",
                "ciphers": ["1301", "c02f"],
                "extensions": ["0000"],
            }))
        );
        // Trailing bytes after the extensions are ignored, as in the original.
        let mut trailing = hello();
        trailing.extend_from_slice(&[9, 9, 9]);
        assert_eq!(
            parse_client_hello(json!({ "$buffer": trailing })),
            parse_client_hello(json!({ "$buffer": hello() }))
        );
    }

    #[test]
    fn rejects_non_buffers_and_bad_records() {
        for value in [json!(null), json!("x"), json!({ "$bytes": hello() })] {
            assert_eq!(
                parse_client_hello(value),
                Err("Error: not a TLS handshake record".to_string())
            );
        }
        let mut wrong_type = hello();
        wrong_type[5] = 2;
        assert_eq!(
            parse_client_hello(json!({ "$buffer": wrong_type })),
            Err("Error: not a ClientHello".to_string())
        );
        assert_eq!(
            parse_client_hello(json!({ "$buffer": hello()[..59].to_vec() })),
            Err("Error: truncated ClientHello".to_string())
        );
        // Ending exactly at the cipher list is truncated (the `>=` check).
        assert_eq!(
            parse_client_hello(json!({ "$buffer": hello()[..50].to_vec() })),
            Err("Error: truncated ClientHello".to_string())
        );
    }
}
