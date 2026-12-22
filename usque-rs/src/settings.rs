//! Polygate's `WarpSettings` normalisation and validation
//! (`warpConfig` / `setWarpSettings` in `backend/warp.ts`), so the Rust
//! backend core can accept exactly the same settings shape.

use crate::{Error, Result};
use serde_json::Value;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Embedded,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    Auto,
    Off,
    On,
}

impl SplitMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SplitMode::Auto => "auto",
            SplitMode::Off => "off",
            SplitMode::On => "on",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WarpSettings {
    pub engine: Engine,
    pub auto_start: bool,
    /// Tunnel pool size, clamped to 1..=4 when saved.
    pub pool: u32,
    pub rotate_minutes: u32,
    pub helper_path: String,
    /// Preferred MASQUE endpoint IPv4, or empty for the built-in pair.
    pub endpoint: String,
    pub split: SplitMode,
}

impl Default for WarpSettings {
    fn default() -> Self {
        WarpSettings {
            engine: Engine::Embedded,
            auto_start: false,
            pool: 2,
            rotate_minutes: 0,
            helper_path: String::new(),
            endpoint: String::new(),
            split: SplitMode::Auto,
        }
    }
}

/// Lenient read of stored settings, mirroring `warpConfig`: unknown engines
/// become `embedded`, unknown split modes become `auto`, legacy `host` /
/// `wireproxyPath` keys are dropped.
pub fn normalize(stored: Option<&Value>) -> WarpSettings {
    let mut s = WarpSettings::default();
    let Some(obj) = stored.and_then(Value::as_object) else {
        return s;
    };
    if obj.get("engine").and_then(Value::as_str) == Some("disabled") {
        s.engine = Engine::Disabled;
    }
    if let Some(v) = obj.get("autoStart").and_then(Value::as_bool) {
        s.auto_start = v;
    }
    if let Some(v) = obj.get("pool").and_then(Value::as_f64) {
        s.pool = v as u32;
    }
    if let Some(v) = obj.get("rotateMinutes").and_then(Value::as_f64) {
        s.rotate_minutes = v as u32;
    }
    if let Some(v) = obj.get("helperPath").and_then(Value::as_str) {
        s.helper_path = v.to_owned();
    }
    if let Some(v) = obj.get("endpoint").and_then(Value::as_str) {
        s.endpoint = v.trim().to_owned();
    }
    s.split = match obj.get("split").and_then(Value::as_str) {
        Some("off") => SplitMode::Off,
        Some("on") => SplitMode::On,
        _ => SplitMode::Auto,
    };
    s
}

/// Strict validation of a settings patch, mirroring `setWarpSettings`.
/// Returns the settings to persist. `port` is `settings.warpProxyPort`.
pub fn validate_patch(
    current: &WarpSettings,
    patch: &Value,
    port: Option<i64>,
) -> Result<WarpSettings> {
    let mut next = current.clone();
    let obj = patch
        .as_object()
        .ok_or_else(|| Error::Invalid("Unknown WARP setting".into()))?;
    if let Some(engine) = obj.get("engine") {
        next.engine = match engine.as_str() {
            Some("embedded") => Engine::Embedded,
            Some("disabled") => Engine::Disabled,
            _ => return Err(Error::Invalid("Unknown WARP setting".into())),
        };
    }
    if let Some(v) = obj.get("autoStart") {
        next.auto_start = v.as_bool().unwrap_or(false);
    }
    if let Some(v) = obj.get("pool") {
        let n = v.as_f64().unwrap_or(0.0).floor();
        next.pool = if n.is_finite() && n > 0.0 {
            (n as u32).clamp(1, 4)
        } else {
            1
        };
    }
    if let Some(v) = obj.get("rotateMinutes") {
        let n = v.as_f64().unwrap_or(0.0).floor();
        next.rotate_minutes = if n.is_finite() && n > 0.0 {
            (n as u32).min(10080)
        } else {
            0
        };
    }
    if let Some(v) = obj.get("helperPath") {
        next.helper_path = v.as_str().unwrap_or("").chars().take(500).collect();
    }
    if let Some(v) = obj.get("endpoint") {
        next.endpoint = v.as_str().unwrap_or("").trim().chars().take(200).collect();
    }
    if let Some(v) = obj.get("split") {
        next.split = match v.as_str() {
            Some("auto") => SplitMode::Auto,
            Some("off") => SplitMode::Off,
            Some("on") => SplitMode::On,
            _ => {
                return Err(Error::Invalid(
                    "Handshake splitting must be auto, off or on".into(),
                ))
            }
        };
    }
    if !next.endpoint.is_empty() && next.endpoint.parse::<Ipv4Addr>().is_err() {
        return Err(Error::Invalid(
            "The MASQUE endpoint must be an IPv4 address such as 162.159.198.183".into(),
        ));
    }
    if let Some(port) = port {
        if !(1024..=65535).contains(&port) {
            return Err(Error::Invalid(
                "The SOCKS port must be between 1024 and 65535".into(),
            ));
        }
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalize_defaults_and_legacy() {
        assert_eq!(normalize(None), WarpSettings::default());
        let s = normalize(Some(&json!({
            "engine": "wireguard", "host": "x", "wireproxyPath": "/old",
            "split": "bogus", "endpoint": " 162.159.198.2 ", "pool": 3
        })));
        assert_eq!(s.engine, Engine::Embedded);
        assert_eq!(s.split, SplitMode::Auto);
        assert_eq!(s.endpoint, "162.159.198.2");
        assert_eq!(s.pool, 3);
        let s = normalize(Some(&json!({"engine": "disabled", "split": "on"})));
        assert_eq!(s.engine, Engine::Disabled);
        assert_eq!(s.split, SplitMode::On);
    }

    #[test]
    fn validate_clamps_and_rejects() {
        let cur = WarpSettings::default();
        let s =
            validate_patch(&cur, &json!({"pool": 99, "rotateMinutes": -5}), Some(40000)).unwrap();
        assert_eq!(s.pool, 4);
        assert_eq!(s.rotate_minutes, 0);
        assert!(validate_patch(&cur, &json!({"engine": "nope"}), None).is_err());
        assert!(validate_patch(&cur, &json!({"split": "maybe"}), None).is_err());
        assert!(validate_patch(&cur, &json!({"endpoint": "example.com"}), None).is_err());
        assert!(validate_patch(&cur, &json!({}), Some(80)).is_err());
        assert!(validate_patch(&cur, &json!({"endpoint": "162.159.198.183"}), None).is_ok());
    }
}
