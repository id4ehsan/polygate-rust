//! Netlify relay + gzipped JSON body (Bob 2026-12-20: relay
//! connected, chat canary HTTP 400 "Upstream error 400").
//!
//! Netlify Functions do not base64-encode `application/json`
//! request bodies into the function event, so a gzipped JSON body
//! arrives as a lossy UTF-8 string and the relay template forwards
//! corrupt bytes still labelled `content-encoding: gzip`. Upstream
//! answers 400 with an empty/non-JSON body. The port must send the
//! JSON uncompressed through Netlify relays (works with the
//! already-deployed template); other exits keep gzip.

use backend_rs::transport::{is_netlify_relay, relay_safe_body, ExitPlan};
use serde_json::json;
use std::io::Write;

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn netlify_route() -> serde_json::Value {
    json!({
        "id": "r-1", "name": "Netlify relay (gateway-3822)", "kind": "relay",
        "url": "https://gateway-3822.netlify.app/.netlify/functions/relay",
        "token": "secret", "enabled": true,
        "deployed": {"platform": "netlify", "name": "gateway-3822"}
    })
}

#[test]
fn netlify_detection() {
    assert!(is_netlify_relay(&netlify_route()));
    // Name pattern only (older deployments, no stored record).
    assert!(is_netlify_relay(&json!({
        "name": "Netlify relay (gateway-3822)", "kind": "relay",
        "url": "https://example.com/relay"
    })));
    // URL only (manually added).
    assert!(is_netlify_relay(&json!({
        "name": "mine", "kind": "relay",
        "url": "https://x.netlify.app/.netlify/functions/relay"
    })));
    assert!(!is_netlify_relay(&json!({
        "name": "Vercel relay fra1 (polygate-relay-fra1-a2d9)", "kind": "relay",
        "url": "https://polygate-relay-fra1-a2d9.vercel.app",
        "deployed": {"platform": "vercel", "name": "polygate-relay-fra1-a2d9"}
    })));
    assert!(!is_netlify_relay(&json!({
        "name": "Direct connection", "kind": "direct", "url": ""
    })));
}

#[test]
fn gzipped_json_goes_plain_through_netlify_only() {
    let plain =
        br#"{"model":"x","messages":[{"role":"user","content":"Reply with OK."}],"stream":true}"#;
    let headers = vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("Content-Encoding".to_string(), "gzip".to_string()),
        (
            "User-Agent".to_string(),
            "opencode/latest/2.0.0/cli".to_string(),
        ),
    ];

    let plan = ExitPlan::Relay {
        route: netlify_route(),
    };
    let (out_headers, out_body) = relay_safe_body(&plan, &headers, Some(gzip(plain)));
    assert_eq!(out_body.as_deref(), Some(plain.as_slice()));
    assert!(!out_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding")));
    assert!(out_headers
        .iter()
        .any(|(k, v)| k == "Content-Type" && v == "application/json"));

    // Vercel relay and direct keep the compressed body untouched.
    for plan in [
        ExitPlan::Relay {
            route: json!({
                "name": "Vercel relay fra1 (x)", "kind": "relay",
                "url": "https://x.vercel.app",
                "deployed": {"platform": "vercel", "name": "x"}
            }),
        },
        ExitPlan::Direct,
    ] {
        let (out_headers, out_body) = relay_safe_body(&plan, &headers, Some(gzip(plain)));
        assert_eq!(out_headers, headers);
        assert_ne!(out_body.as_deref(), Some(plain.as_slice()));
    }

    // Plain body through Netlify is unchanged; a body that is not
    // really gzip despite the label is sent as-is, never invented.
    let (h, b) = relay_safe_body(
        &ExitPlan::Relay {
            route: netlify_route(),
        },
        &[("Content-Type".into(), "application/json".into())],
        Some(plain.to_vec()),
    );
    assert_eq!(b.as_deref(), Some(plain.as_slice()));
    assert_eq!(h.len(), 1);
    let (_, b) = relay_safe_body(
        &ExitPlan::Relay {
            route: netlify_route(),
        },
        &headers,
        Some(b"not gzip".to_vec()),
    );
    assert_eq!(b.as_deref(), Some(b"not gzip".as_slice()));
}
