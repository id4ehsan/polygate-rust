//! Relay instance rotation (Bob 2026-12-21: every Vercel relay
//! "used up very fast after about 20 requests", original fine).
//! Root cause: the port never ported transport.ts's spin loop —
//! a spent Bun-relay instance retired the whole relay instead of
//! recycling to a fresh egress address and retrying.

use backend_rs::transport::{
    relay_avoid_header, relay_is_bun, relay_mark_spent_global, relay_note_response,
    relay_spin_decision, relay_used_up_until, RelaySpin,
};

#[test]
fn relay_rotation_regression_2026_12_21() {
    let now = 1_700_000_000_000i64;
    // Unambiguous used-up: 429 + FreeUsageLimit + Retry-After.
    let until = relay_used_up_until(
        429,
        r#"{"error":{"type":"FreeUsageLimitError"}}"#,
        Some(3600),
        now,
    );
    assert_eq!(until, Some(now + 3_600_000));
    // Ambiguous 429s never rotate here (canary judges those).
    assert_eq!(relay_used_up_until(429, "slow down", Some(60), now), None);
    assert_eq!(
        relay_used_up_until(429, "FreeUsageLimitError", None, now),
        None
    );
    assert_eq!(
        relay_used_up_until(200, "FreeUsageLimitError", Some(60), now),
        None
    );

    // Spent trusted Bun instance: rotate and retry, up to 4 spins.
    assert_eq!(
        relay_spin_decision(429, false, true, true, until, 0, 4),
        RelaySpin::Rotate
    );
    assert_eq!(
        relay_spin_decision(429, false, true, true, until, 4, 4),
        RelaySpin::Done
    );
    // Instance refused pre-upstream via x-relay-rotate: another
    // instance, or the synthetic used-up answer when exhausted.
    assert_eq!(
        relay_spin_decision(409, true, true, true, None, 0, 4),
        RelaySpin::Rotate
    );
    assert_eq!(
        relay_spin_decision(409, true, true, true, None, 4, 4),
        RelaySpin::UsedUp
    );
    // Platform 5xx with no runtime header from a known Bun relay.
    assert_eq!(
        relay_spin_decision(502, false, false, true, None, 0, 4),
        RelaySpin::Rotate
    );
    // Non-Bun relays (Netlify/Cloudflare/Deno) never rotate:
    // original has no instance to recycle there either.
    assert_eq!(
        relay_spin_decision(429, false, true, false, until, 0, 4),
        RelaySpin::Done
    );
    assert_eq!(
        relay_spin_decision(502, false, false, false, None, 0, 4),
        RelaySpin::Done
    );
    // Success stands.
    assert_eq!(
        relay_spin_decision(200, false, true, true, None, 0, 4),
        RelaySpin::Done
    );
}

#[test]
fn relay_spent_egress_avoid_list() {
    let now = 1_700_000_000_000i64;
    let id = "relay-rotation-test-avoid";
    assert!(!relay_is_bun(id));
    assert_eq!(relay_avoid_header(id, now), None);
    relay_note_response(id, Some("203.0.113.7"), Some("bun"));
    assert!(relay_is_bun(id));
    assert_eq!(relay_avoid_header(id, now), None);
    relay_mark_spent_global(id, "203.0.113.7", now + 3_600_000);
    assert_eq!(relay_avoid_header(id, now).as_deref(), Some("203.0.113.7"));
    // Expired spent marks drop off the avoid list.
    assert_eq!(relay_avoid_header(id, now + 3_600_001), None);
}
