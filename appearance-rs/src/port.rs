//! The Rust port of `original/src/appearance.ts`.
//!
//! Pure functions only. The DOM functions (`saveAppearance`, `applyAppearance`,
//! `followSystem`) stay in TypeScript: they return nothing or take/return
//! functions, and the recording cannot verify them. `readAppearance` reads
//! `localStorage`, which has no Rust equivalent here; the recorded case (empty
//! storage) is the default appearance, which is what this returns.

#![forbid(unsafe_code)]

use crate::js;
use serde_json::{Value, json};

const THEMES: [&str; 6] = ["mono", "sea", "graphite", "sand", "violet", "contrast"];
const FONTS: [&str; 7] = [
    "inter",
    "barlow",
    "geist",
    "instrument",
    "dm-sans",
    "figtree",
    "system",
];
const TEXT_SIZES: [&str; 4] = ["small", "default", "large", "larger"];
const MODES: [&str; 3] = ["system", "light", "dark"];

/// The JS property access `raw.<key>`: `null` throws, anything else that is
/// not an object (or lacks the key) yields `undefined`.
fn field<'a>(value: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    if value.is_null() {
        return Err(format!(
            "TypeError: Cannot read properties of null (reading '{key}')"
        ));
    }
    Ok(value.get(key))
}

fn field_str<'a>(value: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    Ok(match field(value, key)? {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    })
}

/// `pick(value, allowed, fallback)`: keep a string only if it is offered.
fn pick(value: Option<&str>, allowed: &[&str], fallback: &str) -> String {
    match value {
        Some(v) if allowed.contains(&v) => v.to_string(),
        _ => fallback.to_string(),
    }
}

/// Port of `normalizeAppearance` (`original/src/appearance.ts:40`).
pub fn normalize_appearance(raw: serde_json::Value) -> Result<serde_json::Value, String> {
    let mode = pick(field_str(&raw, "mode")?, &MODES, "system");
    let theme = pick(field_str(&raw, "theme")?, &THEMES, "mono");
    let font = pick(field_str(&raw, "font")?, &FONTS, "inter");
    let text = pick(field_str(&raw, "text")?, &TEXT_SIZES, "default");
    Ok(json!({ "mode": mode, "theme": theme, "font": font, "text": text }))
}

/// Port of `resolveMode` (`original/src/appearance.ts:50`).
pub fn resolve_mode(mode: String, system_dark: bool) -> Result<String, String> {
    Ok(if mode == "system" {
        if system_dark {
            "dark".to_string()
        } else {
            "light".to_string()
        }
    } else {
        mode
    })
}

/// Port of `appearanceAttributes` (`original/src/appearance.ts:53`).
pub fn appearance_attributes(
    a: serde_json::Value,
    system_dark: bool,
) -> Result<serde_json::Value, String> {
    let mode = field_str(&a, "mode")?;
    let data_mode = match mode {
        Some(m) => Value::String(resolve_mode(m.to_string(), system_dark)?),
        None => js::undefined(),
    };
    let attr = |key: &str, omit: &str| -> Result<Value, String> {
        Ok(match field_str(&a, key)? {
            Some(v) if v == omit => Value::Null,
            Some(v) => Value::String(v.to_string()),
            None => js::undefined(),
        })
    };
    Ok(json!({
        "data-mode": data_mode,
        "data-theme": attr("theme", "sea")?,
        "data-font": attr("font", "barlow")?,
        "data-text": attr("text", "default")?,
    }))
}

/// Port of `readAppearance` (`original/src/appearance.ts:64`).
/// With empty storage this is the default appearance (the recorded case).
/// Stored values are read by the TypeScript side, which still owns
/// `localStorage`; this function must not invent a stored value.
pub fn read_appearance() -> Result<serde_json::Value, String> {
    normalize_appearance(json!({}))
}
