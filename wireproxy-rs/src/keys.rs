//! WireGuard key handling, mirroring `backend/surfshark.ts` (`KEY`,
//! `publicKeyOf`): keys are 32 bytes in base64, 44 chars ending in `=`, and
//! the public key is derived from the private one so a mismatched pasted
//! pair is caught before a tunnel silently never connects.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);
impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for KeyError {}

/// Exact user-facing wording from `publicKeyOf` in the original.
pub const NOT_A_KEY: &str = "That is not a WireGuard private key: it is 44 characters ending in \"=\". Copy it again from your Surfshark account.";

/// Equivalent of the original regex `/^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/`
/// plus a 32-byte decode check. The restricted 43rd character is what makes
/// the encoding canonical for 32 bytes (only 2 bits are used there).
pub fn is_valid_key(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return false;
    }
    if !b[..42]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
    {
        return false;
    }
    if !matches!(
        b[42],
        b'A' | b'E'
            | b'I'
            | b'M'
            | b'Q'
            | b'U'
            | b'Y'
            | b'c'
            | b'g'
            | b'k'
            | b'o'
            | b's'
            | b'w'
            | b'0'
            | b'4'
            | b'8'
    ) {
        return false;
    }
    decode_key(s).is_some()
}

pub fn decode_key(s: &str) -> Option<[u8; 32]> {
    let raw = STANDARD.decode(s).ok()?;
    raw.try_into().ok()
}

pub fn encode_key(bytes: &[u8; 32]) -> String {
    STANDARD.encode(bytes)
}

/// Derive the X25519 public key (base64) from a WireGuard private key
/// (base64). Clamping is applied by x25519-dalek exactly as OpenSSL does for
/// the original's `createPrivateKey`/`createPublicKey` derivation.
pub fn public_key_of(private_key: &str) -> Result<String, KeyError> {
    if !is_valid_key(private_key) {
        return Err(KeyError(NOT_A_KEY.to_string()));
    }
    let raw = decode_key(private_key).ok_or_else(|| KeyError(NOT_A_KEY.to_string()))?;
    let secret = StaticSecret::from(raw);
    Ok(encode_key(PublicKey::from(&secret).as_bytes()))
}

/// The pair check from `setSurfsharkKeys`: a supplied public key must belong
/// to the private key. Returns the derived public key.
pub fn check_key_pair(private_key: &str, public_key: Option<&str>) -> Result<String, KeyError> {
    let derived = public_key_of(private_key)?;
    if let Some(pubkey) = public_key {
        if !pubkey.is_empty() && pubkey != derived {
            return Err(KeyError(
                "The public key does not belong to this private key. Copy both from the same key pair in your Surfshark account."
                    .to_string(),
            ));
        }
    }
    Ok(derived)
}

/// Redact anything key-shaped from a log/output line, as `clean()` in the
/// original does for wireproxy output (`[A-Za-z0-9+/]{42,}={0,2}` -> `•••`),
/// then collapse whitespace. Hand-scanned; no regex crate.
pub fn clean_output_line(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'+' || bytes[i] == b'/')
        {
            i += 1;
        }
        let run = i - start;
        if run >= 42 {
            // Swallow up to two trailing '=' as the regex does.
            let mut eq = 0;
            while eq < 2 && i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                eq += 1;
            }
            out.push_str("•••");
        } else {
            out.push_str(&s[start..i]);
            if i < bytes.len() {
                // Push one full UTF-8 char.
                let ch_len = s[i..].chars().next().map_or(1, |c| c.len_utf8());
                out.push_str(&s[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7748 §6.1 Alice keypair, base64-encoded (32 raw bytes each).
    const PRIV: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const PUB: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

    #[test]
    fn derives_public_key() {
        assert!(is_valid_key(PRIV));
        assert!(is_valid_key(PUB));
        assert_eq!(public_key_of(PRIV).unwrap(), PUB);
    }

    #[test]
    fn rejects_non_keys_with_original_wording() {
        for bad in [
            "not-a-key",
            "",
            "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo",
        ] {
            assert_eq!(public_key_of(bad).unwrap_err().0, NOT_A_KEY, "{bad:?}");
        }
        // 44 chars, ends '=', but 43rd char not in the canonical set.
        let mut bad = PRIV.to_string();
        bad.replace_range(42..43, "B");
        assert!(!is_valid_key(&bad));
    }

    #[test]
    fn pair_check() {
        assert_eq!(check_key_pair(PRIV, Some(PUB)).unwrap(), PUB);
        assert_eq!(check_key_pair(PRIV, None).unwrap(), PUB);
        assert_eq!(check_key_pair(PRIV, Some("")).unwrap(), PUB);
        // Bob's RFC 7748 public key does not belong to Alice's private key.
        let err =
            check_key_pair(PRIV, Some("5ttoZ1gwMNs1lMGkJLFffHJmJOwmszU7EKkDptCrHEw=")).unwrap_err();
        assert!(err.0.contains("does not belong"));
    }

    #[test]
    fn clean_redacts_keys() {
        let line = format!("  error   key={PRIV}  retry  ");
        assert_eq!(clean_output_line(&line), "error key=••• retry");
        assert_eq!(
            clean_output_line("Received handshake response"),
            "Received handshake response"
        );
    }
}
