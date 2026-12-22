//! usque identity/config file (`identity-<n>.json` in Polygate).
//!
//! Field names are usque's config format. Unknown fields are preserved
//! verbatim so a file written by the Go helper round-trips through here
//! (Polygate itself only reads `private_key`, `access_token`,
//! `endpoint_pub_key` and rewrites `endpoint_h2_v4`).

use crate::{Error, Result};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

pub const DEFAULT_ENDPOINT_H2_V4: &str = "162.159.198.2";
/// The two HTTP/2 MASQUE anycast endpoints Polygate tries, in order.
pub const H2_ENDPOINTS: [&str; 2] = ["162.159.198.183", "162.159.198.2"];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Identity {
    /// Base64 ECDSA P-256 private key, ASN.1 DER. Confidential.
    pub private_key: Option<String>,
    pub endpoint_v4: Option<String>,
    pub endpoint_v6: Option<String>,
    pub endpoint_h2_v4: Option<String>,
    pub endpoint_h2_v6: Option<String>,
    /// PEM ECDSA P-256 public key of the MASQUE endpoint (pinned).
    pub endpoint_pub_key: Option<String>,
    /// Account license. Confidential.
    pub license: Option<String>,
    pub id: Option<String>,
    /// Confidential.
    pub access_token: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// Any other fields present in the file, preserved on write.
    pub extra: Map<String, Value>,
}

const KNOWN: [&str; 11] = [
    "private_key",
    "endpoint_v4",
    "endpoint_v6",
    "endpoint_h2_v4",
    "endpoint_h2_v6",
    "endpoint_pub_key",
    "license",
    "id",
    "access_token",
    "ipv4",
    "ipv6",
];

impl Identity {
    pub fn from_json(text: &str) -> Result<Self> {
        let v: Value = serde_json::from_str(text)?;
        Self::from_value(&v)
    }

    pub fn from_value(v: &Value) -> Result<Self> {
        let obj = v
            .as_object()
            .ok_or_else(|| Error::Invalid("identity is not a JSON object".into()))?;
        let get = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_owned);
        let mut extra = Map::new();
        for (k, val) in obj {
            if !KNOWN.contains(&k.as_str()) {
                extra.insert(k.clone(), val.clone());
            }
        }
        Ok(Identity {
            private_key: get("private_key"),
            endpoint_v4: get("endpoint_v4"),
            endpoint_v6: get("endpoint_v6"),
            endpoint_h2_v4: get("endpoint_h2_v4"),
            endpoint_h2_v6: get("endpoint_h2_v6"),
            endpoint_pub_key: get("endpoint_pub_key"),
            license: get("license"),
            id: get("id"),
            access_token: get("access_token"),
            ipv4: get("ipv4"),
            ipv6: get("ipv6"),
            extra,
        })
    }

    pub fn to_value(&self) -> Value {
        let mut obj = self.extra.clone();
        let fields: [(&str, &Option<String>); 11] = [
            ("private_key", &self.private_key),
            ("endpoint_v4", &self.endpoint_v4),
            ("endpoint_v6", &self.endpoint_v6),
            ("endpoint_h2_v4", &self.endpoint_h2_v4),
            ("endpoint_h2_v6", &self.endpoint_h2_v6),
            ("endpoint_pub_key", &self.endpoint_pub_key),
            ("license", &self.license),
            ("id", &self.id),
            ("access_token", &self.access_token),
            ("ipv4", &self.ipv4),
            ("ipv6", &self.ipv6),
        ];
        for (k, v) in fields {
            match v {
                Some(s) => {
                    obj.insert(k.to_owned(), Value::String(s.clone()));
                }
                None => {
                    obj.remove(k);
                }
            }
        }
        Value::Object(obj)
    }

    /// Same validity rule as Polygate's `validIdentity`.
    pub fn is_valid(&self) -> bool {
        [
            &self.private_key,
            &self.access_token,
            &self.endpoint_pub_key,
        ]
        .iter()
        .all(|f| f.as_deref().is_some_and(|s| !s.is_empty()))
    }

    /// Set the HTTP/2 endpoint; returns true if the value changed
    /// (Polygate rewrites the file only then).
    pub fn set_endpoint_h2_v4(&mut self, endpoint: &str) -> bool {
        if self.endpoint_h2_v4.as_deref() == Some(endpoint) {
            return false;
        }
        self.endpoint_h2_v4 = Some(endpoint.to_owned());
        true
    }

    pub fn read_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_json(&text)
    }

    /// Write pretty JSON (2-space, like Polygate) with mode 0600 on Unix.
    pub fn write_file(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(&self.to_value())?;
        std::fs::write(path, text)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

/// `<warpDir>/identity-<index+1>.json`, as in Polygate.
pub fn identity_file(warp_dir: &Path, index: usize) -> PathBuf {
    warp_dir.join(format!("identity-{}.json", index + 1))
}

/// Preferred endpoint first, then the built-in anycast pair, de-duplicated
/// (Polygate's `endpointCandidates`).
pub fn endpoint_candidates(preferred: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in [preferred, H2_ENDPOINTS[0], H2_ENDPOINTS[1]] {
        let e = e.trim();
        if !e.is_empty() && !out.iter().any(|x| x == e) {
            out.push(e.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "private_key": "AAAA",
      "endpoint_v4": "162.159.198.1",
      "endpoint_v6": "2606:4700:103::",
      "endpoint_h2_v4": "162.159.198.2",
      "endpoint_h2_v6": "",
      "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
      "license": "LIC",
      "id": "00000000-0000-0000-0000-000000000000",
      "access_token": "tok",
      "ipv4": "172.16.0.2",
      "ipv6": "2606:4700:110::1",
      "future_field": {"x": 1}
    }"#;

    #[test]
    fn round_trip_preserves_unknown_fields() {
        let id = Identity::from_json(SAMPLE).unwrap();
        assert!(id.is_valid());
        assert_eq!(id.extra["future_field"]["x"], 1);
        let again = Identity::from_value(&id.to_value()).unwrap();
        assert_eq!(id, again);
    }

    #[test]
    fn validity_needs_all_three_secrets() {
        for missing in ["private_key", "access_token", "endpoint_pub_key"] {
            let mut v: Value = serde_json::from_str(SAMPLE).unwrap();
            v.as_object_mut().unwrap().remove(missing);
            assert!(!Identity::from_value(&v).unwrap().is_valid(), "{missing}");
        }
        assert!(!Identity::default().is_valid());
    }

    #[test]
    fn endpoint_update_reports_change() {
        let mut id = Identity::from_json(SAMPLE).unwrap();
        assert!(!id.set_endpoint_h2_v4("162.159.198.2"));
        assert!(id.set_endpoint_h2_v4("162.159.198.183"));
        assert_eq!(id.endpoint_h2_v4.as_deref(), Some("162.159.198.183"));
    }

    #[test]
    fn candidates_preferred_first_deduped() {
        assert_eq!(
            endpoint_candidates("162.159.198.2"),
            ["162.159.198.2", "162.159.198.183"]
        );
        assert_eq!(endpoint_candidates(""), H2_ENDPOINTS);
        assert_eq!(
            endpoint_candidates(" 203.0.113.9 "),
            ["203.0.113.9", "162.159.198.183", "162.159.198.2"]
        );
    }
}
