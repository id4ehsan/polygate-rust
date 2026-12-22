//! WARP registration / MASQUE enrolment, offline parts only: device-key
//! generation, request construction, and response parsing. No network
//! calls are made here; the caller supplies an HTTP client. That is
//! deliberate — registration is rate-limited and fingerprint-sensitive,
//! and this crate's tests must never contact Cloudflare.
//!
//! Flow (as usque performs it): POST a registration with a throwaway
//! WireGuard key, then PATCH the device to enrol a P-256 MASQUE key
//! (`key_type: secp256r1`, `tunnel_type: masque`). The response carries
//! the assigned tunnel addresses and the endpoint peer (whose public key
//! becomes the pinned `endpoint_pub_key`).
//!
//! UNVERIFIED details (flagged in `rust/research/usque.md`): exact header
//! values and body fields of the pinned usque v4.2.1 were not read from
//! its source in this pass; they follow the documented constants
//! (`v0a4471`, `a-6.35-4471`, `WARP for Android`) and fork documentation.
//! Confirm against upstream source / a recorded fixture before sending.

use crate::config::Identity;
use crate::{Error, Result};
use base64::Engine as _;
use serde_json::{json, Value};

/// Registration API base. Polygate's patched helper uses
/// `api.devices.cloudflare.com` (the stock usque host
/// `api.cloudflareclient.com` is filtered on some networks).
pub const API_BASE: &str = "https://api.devices.cloudflare.com";
pub const API_VERSION: &str = "v0a4471";
pub const CLIENT_VERSION: &str = "a-6.35-4471";
pub const USER_AGENT: &str = "WARP for Android";

#[derive(Debug, Clone, PartialEq)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

fn base_headers() -> Vec<(String, String)> {
    vec![
        ("User-Agent".into(), USER_AGENT.into()),
        ("CF-Client-Version".into(), CLIENT_VERSION.into()),
        ("Content-Type".into(), "application/json".into()),
    ]
}

/// A fresh MASQUE device keypair, in usque's config encodings:
/// private key = base64 ASN.1 DER, public key = base64 PKIX/SPKI DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueKeypair {
    pub private_key_b64: String,
    pub public_key_b64: String,
}

pub fn generate_masque_keypair() -> Result<MasqueKeypair> {
    use p256::elliptic_curve::pkcs8::EncodePublicKey;
    let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let private_der = secret
        .to_sec1_der()
        .map_err(|e| Error::Invalid(format!("SEC1 encode: {e}")))?;
    let public_der = secret
        .public_key()
        .to_public_key_der()
        .map_err(|e| Error::Invalid(format!("SPKI encode: {e}")))?;
    let b64 = base64::engine::general_purpose::STANDARD;
    Ok(MasqueKeypair {
        private_key_b64: b64.encode(private_der.as_slice()),
        public_key_b64: b64.encode(public_der.as_bytes()),
    })
}

/// Validate that a stored `private_key` parses as a P-256 SEC1 key and
/// return its public key (base64 SPKI), e.g. for re-enrolment.
pub fn public_key_from_private(private_key_b64: &str) -> Result<String> {
    use p256::elliptic_curve::pkcs8::EncodePublicKey;
    let der = base64::engine::general_purpose::STANDARD
        .decode(private_key_b64.trim())
        .map_err(|e| Error::Invalid(format!("private_key base64: {e}")))?;
    let secret = p256::SecretKey::from_sec1_der(&der)
        .map_err(|e| Error::Invalid(format!("private_key SEC1: {e}")))?;
    let public_der = secret
        .public_key()
        .to_public_key_der()
        .map_err(|e| Error::Invalid(format!("SPKI encode: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(public_der.as_bytes()))
}

/// POST /{version}/reg — initial device registration. `tos` is the
/// RFC 3339 timestamp at which the user accepted Cloudflare's terms
/// (Polygate passes `--accept-tos` to the helper; a native implementation
/// must surface that acceptance to the user, not assume it).
#[allow(clippy::too_many_arguments)]
pub fn build_register_request(
    wireguard_public_key_b64: &str,
    install_id: &str,
    fcm_token: &str,
    tos_rfc3339: &str,
    model: &str,
    serial_number: &str,
    locale: &str,
) -> HttpRequest {
    HttpRequest {
        method: "POST",
        url: format!("{API_BASE}/{API_VERSION}/reg"),
        headers: base_headers(),
        body: json!({
            "key": wireguard_public_key_b64,
            "install_id": install_id,
            "fcm_token": fcm_token,
            "tos": tos_rfc3339,
            "model": model,
            "serial_number": serial_number,
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "locale": locale,
        }),
    }
}

/// PATCH /{version}/reg/{id} — enrol the MASQUE key on the device.
pub fn build_enroll_request(
    device_id: &str,
    access_token: &str,
    masque_public_key_b64: &str,
    device_name: Option<&str>,
) -> HttpRequest {
    let mut headers = base_headers();
    headers.push(("Authorization".into(), format!("Bearer {access_token}")));
    let mut body = json!({
        "key": masque_public_key_b64,
        "key_type": "secp256r1",
        "tunnel_type": "masque",
    });
    if let Some(name) = device_name.filter(|n| !n.is_empty()) {
        body["name"] = json!(name);
    }
    HttpRequest {
        method: "PATCH",
        url: format!("{API_BASE}/{API_VERSION}/reg/{device_id}"),
        headers,
        body,
    }
}

/// Map a registration/enrolment response onto an [`Identity`], keeping
/// the locally generated private key. Missing pieces are an error, never
/// a half-valid identity (Polygate: "registration finished without a
/// usable identity").
pub fn identity_from_response(response: &Value, private_key_b64: &str) -> Result<Identity> {
    let get = |path: &[&str]| -> Option<String> {
        let mut cur = response;
        for key in path {
            cur = cur.get(key)?;
        }
        cur.as_str().map(str::to_owned).filter(|s| !s.is_empty())
    };
    let peer = response
        .get("config")
        .and_then(|c| c.get("peers"))
        .and_then(Value::as_array)
        .and_then(|peers| peers.first());
    let peer_get = |path: &[&str]| -> Option<String> {
        let mut cur = peer?;
        for key in path {
            cur = cur.get(key)?;
        }
        cur.as_str().map(str::to_owned).filter(|s| !s.is_empty())
    };
    let identity = Identity {
        private_key: Some(private_key_b64.to_owned()),
        endpoint_v4: peer_get(&["endpoint", "v4"]),
        endpoint_v6: peer_get(&["endpoint", "v6"]),
        endpoint_h2_v4: Some(crate::config::DEFAULT_ENDPOINT_H2_V4.to_owned()),
        endpoint_h2_v6: Some(String::new()),
        endpoint_pub_key: peer_get(&["public_key"]),
        license: get(&["account", "license"]),
        id: get(&["id"]),
        access_token: get(&["token"]),
        ipv4: get(&["config", "interface", "addresses", "v4"]),
        ipv6: get(&["config", "interface", "addresses", "v6"]),
        extra: Default::default(),
    };
    if identity.is_valid() {
        Ok(identity)
    } else {
        Err(Error::Invalid(
            "registration finished without a usable identity".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_round_trip() {
        let kp = generate_masque_keypair().unwrap();
        assert_eq!(
            public_key_from_private(&kp.private_key_b64).unwrap(),
            kp.public_key_b64
        );
        let kp2 = generate_masque_keypair().unwrap();
        assert_ne!(kp.private_key_b64, kp2.private_key_b64);
        assert!(public_key_from_private("not-base64!!").is_err());
    }

    #[test]
    fn register_and_enroll_requests() {
        let req = build_register_request(
            "WGKEY",
            "install",
            "fcm",
            "2026-12-12T00:00:00.000Z",
            "PC",
            "serial",
            "en_US",
        );
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://api.devices.cloudflare.com/v0a4471/reg");
        assert_eq!(req.body["key_type"], "curve25519");
        assert_eq!(req.body["tunnel_type"], "wireguard");

        let req = build_enroll_request("dev-1", "tok", "P256KEY", Some("polygate"));
        assert_eq!(req.method, "PATCH");
        assert_eq!(
            req.url,
            "https://api.devices.cloudflare.com/v0a4471/reg/dev-1"
        );
        assert_eq!(req.body["key_type"], "secp256r1");
        assert_eq!(req.body["tunnel_type"], "masque");
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer tok"));
    }

    #[test]
    fn response_mapping() {
        let response = json!({
            "id": "dev-1",
            "token": "tok",
            "account": {"license": "LIC"},
            "config": {
                "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::1"}},
                "peers": [{
                    "public_key": "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
                    "endpoint": {"v4": "162.159.198.1", "v6": "2606:4700:103::"}
                }]
            }
        });
        let id = identity_from_response(&response, "PRIV").unwrap();
        assert!(id.is_valid());
        assert_eq!(id.ipv4.as_deref(), Some("172.16.0.2"));
        assert_eq!(id.endpoint_h2_v4.as_deref(), Some("162.159.198.2"));
        assert!(identity_from_response(&json!({"id": "x"}), "PRIV").is_err());
    }
}
