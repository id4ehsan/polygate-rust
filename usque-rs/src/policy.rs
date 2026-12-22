//! Supervisor policy ported from `backend/warp.ts`: handshake-split order,
//! `USQUE_FRAGMENT` spec parsing (the local usque patch's format), free-port
//! scanning, restart backoff, health-failure thresholds, and the
//! registration rate-limit gate. All pure / clock-injected for offline tests.

use crate::settings::SplitMode;
use crate::{Error, Result};
use std::collections::HashSet;
use std::net::TcpListener;
use std::time::Duration;

pub const DEFAULT_FRAGMENT: &str = "64:2:2048";

/// Order of handshake modes to try: `""` = plain, otherwise the fragment
/// spec. `auto` tries plain first, then split, remembering what worked.
pub fn split_order(mode: SplitMode, working: Option<&str>, fragment: &str) -> Vec<String> {
    match mode {
        SplitMode::Off => vec![String::new()],
        SplitMode::On => vec![fragment.to_owned()],
        SplitMode::Auto => {
            let both = [String::new(), fragment.to_owned()];
            match working {
                None => both.to_vec(),
                Some(w) => {
                    let mut out = vec![w.to_owned()];
                    out.extend(both.into_iter().filter(|x| x != w));
                    out
                }
            }
        }
    }
}

/// Parsed `USQUE_FRAGMENT=chunk:delay_ms:bytes`, with the Go patch's
/// lenient semantics: missing/invalid parts keep the defaults 64/2/2048.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentSpec {
    pub chunk: usize,
    pub delay: Duration,
    pub total: usize,
}

pub fn parse_fragment(spec: &str) -> Option<FragmentSpec> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let mut out = FragmentSpec {
        chunk: 64,
        delay: Duration::from_millis(2),
        total: 2048,
    };
    let parts: Vec<&str> = spec.split(':').collect();
    if let Some(v) = parts.first().and_then(|p| p.parse::<i64>().ok()) {
        if v > 0 {
            out.chunk = v as usize;
        }
    }
    if let Some(v) = parts.get(1).and_then(|p| p.parse::<i64>().ok()) {
        if v >= 0 {
            out.delay = Duration::from_millis(v as u64);
        }
    }
    if let Some(v) = parts.get(2).and_then(|p| p.parse::<i64>().ok()) {
        if v > 0 {
            out.total = v as usize;
        }
    }
    Some(out)
}

/// First free loopback port at or after `from` (scanning 300 ports),
/// skipping `avoid`. A port another program holds is never taken over.
pub fn free_port(from: u16, avoid: &HashSet<u16>) -> Result<u16> {
    let end = (from as u32 + 300).min(65535) as u16;
    for port in from..end {
        if avoid.contains(&port) {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err(Error::Invalid(format!(
        "No free local port was found from {from} up. Free one or choose another SOCKS port."
    )))
}

/// Restart delay after a tunnel process exits. A tunnel that stayed up at
/// least 60 s restarts after 5 s with the counter reset; otherwise the
/// delay doubles from 5 s, capped at 60 s. Returns (delay, next_restarts).
pub fn restart_delay(stable_for: Duration, restarts: u32) -> (Duration, u32) {
    if stable_for >= Duration::from_secs(60) {
        (Duration::from_secs(5), 1)
    } else {
        let secs = (5u64 << restarts.min(4)).min(60);
        (Duration::from_secs(secs), restarts + 1)
    }
}

/// Whether a failed restart should be retried, and after how long
/// (Polygate gives up after 6 restarts).
pub fn restart_retry(restarts: u32) -> Option<Duration> {
    if restarts < 6 {
        Some(Duration::from_secs((5u64 << restarts.min(5)).min(120)))
    } else {
        None
    }
}

/// Failure accounting: 3 consecutive failures cool a tunnel down for 30 s
/// (request path) or retire it for restart (probe path).
#[derive(Debug, Default, Clone, Copy)]
pub struct FailureTracker {
    pub failures: u32,
    pub probe_failures: u32,
}

impl FailureTracker {
    /// Returns true when the cooldown threshold is reached (counter reset).
    pub fn record_failure(&mut self) -> bool {
        self.failures += 1;
        if self.failures >= 3 {
            self.failures = 0;
            true
        } else {
            false
        }
    }

    pub fn record_success(&mut self) {
        self.failures = 0;
        self.probe_failures = 0;
    }

    /// Returns true when the tunnel should be stopped for restart.
    pub fn record_probe_failure(&mut self) -> bool {
        self.probe_failures += 1;
        self.probe_failures >= 3
    }
}

pub const COOLDOWN: Duration = Duration::from_secs(30);
pub const MONITOR_INTERVAL: Duration = Duration::from_secs(20);

/// Registration pacing: at least 12 s between registrations, and a 15 min
/// backoff after Cloudflare rate-limits (429 / error 1015).
#[derive(Debug, Default, Clone, Copy)]
pub struct RegistrationGate {
    pub last_registration_ms: i64,
    pub backoff_until_ms: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GateDecision {
    Proceed,
    /// Wait this long before registering (spacing rule).
    Wait(Duration),
    /// Rate-limited; minutes remaining (rounded up, as in the UI message).
    RateLimited {
        minutes_left: i64,
    },
}

impl RegistrationGate {
    pub fn check(&self, now_ms: i64) -> GateDecision {
        if now_ms < self.backoff_until_ms {
            let minutes_left = (self.backoff_until_ms - now_ms + 59_999) / 60_000;
            return GateDecision::RateLimited { minutes_left };
        }
        let wait = 12_000 - (now_ms - self.last_registration_ms);
        if self.last_registration_ms > 0 && wait > 0 {
            GateDecision::Wait(Duration::from_millis(wait as u64))
        } else {
            GateDecision::Proceed
        }
    }

    pub fn record_attempt(&mut self, now_ms: i64) {
        self.last_registration_ms = now_ms;
    }

    pub fn record_rate_limited(&mut self, now_ms: i64) {
        self.backoff_until_ms = now_ms + 15 * 60_000;
    }
}

/// Whether registration output indicates Cloudflare rate limiting
/// (Polygate's `/\b429\b|1015|rate.?limit|too many/i`).
pub fn is_rate_limited(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("1015")
        || lower.contains("rate limit")
        || lower.contains("rate-limit")
        || lower.contains("ratelimit")
        || lower.contains("too many")
        || lower
            .split(|c: char| !c.is_ascii_digit())
            .any(|tok| tok == "429")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_orders() {
        assert_eq!(split_order(SplitMode::Off, None, DEFAULT_FRAGMENT), [""]);
        assert_eq!(
            split_order(SplitMode::On, None, DEFAULT_FRAGMENT),
            [DEFAULT_FRAGMENT]
        );
        assert_eq!(
            split_order(SplitMode::Auto, None, DEFAULT_FRAGMENT),
            ["", DEFAULT_FRAGMENT]
        );
        assert_eq!(
            split_order(SplitMode::Auto, Some(DEFAULT_FRAGMENT), DEFAULT_FRAGMENT),
            [DEFAULT_FRAGMENT, ""]
        );
        assert_eq!(
            split_order(SplitMode::Auto, Some(""), DEFAULT_FRAGMENT),
            ["", DEFAULT_FRAGMENT]
        );
    }

    #[test]
    fn fragment_parsing_lenient() {
        assert_eq!(parse_fragment(""), None);
        let f = parse_fragment("64:2:2048").unwrap();
        assert_eq!(
            (f.chunk, f.delay, f.total),
            (64, Duration::from_millis(2), 2048)
        );
        let f = parse_fragment("junk").unwrap();
        assert_eq!((f.chunk, f.total), (64, 2048));
        let f = parse_fragment("128:0").unwrap();
        assert_eq!((f.chunk, f.delay), (128, Duration::ZERO));
    }

    #[test]
    fn free_port_skips_taken_and_avoided() {
        let held = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        if port < 65235 {
            let got = free_port(port, &HashSet::new()).unwrap();
            assert_ne!(got, port);
            let got = free_port(port, &HashSet::from([port + 1])).unwrap();
            assert!(got > port + 1 || got == port + 2);
        }
    }

    #[test]
    fn restart_policy() {
        assert_eq!(
            restart_delay(Duration::from_secs(61), 4),
            (Duration::from_secs(5), 1)
        );
        assert_eq!(
            restart_delay(Duration::from_secs(1), 0),
            (Duration::from_secs(5), 1)
        );
        assert_eq!(
            restart_delay(Duration::from_secs(1), 3),
            (Duration::from_secs(40), 4)
        );
        assert_eq!(
            restart_delay(Duration::from_secs(1), 9),
            (Duration::from_secs(60), 10)
        );
        assert!(restart_retry(5).is_some());
        assert!(restart_retry(6).is_none());
    }

    #[test]
    fn failure_thresholds() {
        let mut t = FailureTracker::default();
        assert!(!t.record_failure());
        assert!(!t.record_failure());
        assert!(t.record_failure());
        assert_eq!(t.failures, 0);
        assert!(!t.record_probe_failure());
        t.record_success();
        assert_eq!(t.probe_failures, 0);
    }

    #[test]
    fn registration_gate() {
        let mut g = RegistrationGate::default();
        assert_eq!(g.check(1_000_000), GateDecision::Proceed);
        g.record_attempt(1_000_000);
        assert_eq!(
            g.check(1_005_000),
            GateDecision::Wait(Duration::from_millis(7_000))
        );
        assert_eq!(g.check(1_012_000), GateDecision::Proceed);
        g.record_rate_limited(1_012_000);
        assert_eq!(
            g.check(1_012_000),
            GateDecision::RateLimited { minutes_left: 15 }
        );
        assert!(is_rate_limited("HTTP 429 Too Many Requests"));
        assert!(is_rate_limited("error code: 1015"));
        assert!(!is_rate_limited("connection reset"));
    }
}
