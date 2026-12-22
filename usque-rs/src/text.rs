//! Classification of helper output for the dashboard, ported from
//! `shortReason` / `helperProblem` / `explainTunnelFailure` in
//! `backend/warp.ts` (same strings, regexes replaced by substring checks).

/// Short reason from raw helper output.
pub fn short_reason(raw: &str) -> String {
    let lower = raw.to_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| lower.contains(n));
    if has(&[
        "forcibly closed",
        "connection reset",
        "reset by peer",
        "econnreset",
    ]) {
        return "connection reset".into();
    }
    if has(&[
        "eof",
        "connection was closed",
        "connection closed",
        "closed by",
        "broken pipe",
    ]) && (lower.contains("eof") || lower.contains("closed") || lower.contains("broken pipe"))
    {
        // The original regex is /\bEOF\b|connection (was )?closed|closed by|broken pipe/i.
        if contains_word(&lower, "eof")
            || lower.contains("connection closed")
            || lower.contains("connection was closed")
            || lower.contains("closed by")
            || lower.contains("broken pipe")
        {
            return "connection closed".into();
        }
    }
    if has(&[
        "timed out",
        "timeout",
        "deadline",
        "no request passed",
        "did not open",
    ]) {
        return "no answer in time".into();
    }
    if has(&["no such host", "lookup ", "dns"]) {
        return "name lookup failed".into();
    }
    if has(&["certificate", "x509"]) {
        return "certificate error".into();
    }
    let problem = helper_problem(raw, 90);
    if problem.is_empty() {
        "helper stopped".into()
    } else {
        problem
    }
}

fn contains_word(haystack: &str, word: &str) -> bool {
    haystack.match_indices(word).any(|(i, _)| {
        let before_ok = i == 0 || !haystack.as_bytes()[i - 1].is_ascii_alphanumeric();
        let after = i + word.len();
        let after_ok =
            after >= haystack.len() || !haystack.as_bytes()[after].is_ascii_alphanumeric();
        before_ok && after_ok
    })
}

/// What the helper said went wrong: last 3 meaningful lines, timestamps and
/// the echoed command line stripped, truncated to the last `max` chars.
pub fn helper_problem(raw: &str, max: usize) -> String {
    let lines: Vec<String> = raw
        .lines()
        .map(|l| strip_log_timestamp(l).trim().to_owned())
        .filter(|l| {
            !l.is_empty()
                && !l.to_lowercase().starts_with("command failed:")
                && !l.to_lowercase().contains("config file not found")
        })
        .collect();
    let joined = if lines.is_empty() {
        raw.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        lines[lines.len().saturating_sub(3)..].join(" · ")
    };
    let chars: Vec<char> = joined.chars().collect();
    if chars.len() > max {
        chars[chars.len() - max..].iter().collect()
    } else {
        joined
    }
}

/// Strip a Go log prefix `2026/12/12 10:00:00 +0330 ` if present.
fn strip_log_timestamp(line: &str) -> &str {
    let b = line.as_bytes();
    // YYYY/MM/DD HH:MM:SS ±ZZZZ<space> = 26 bytes.
    if b.len() > 26
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b' '
        && (b[20] == b'+' || b[20] == b'-')
        && b[25] == b' '
        && b[..4].iter().all(u8::is_ascii_digit)
    {
        &line[26..]
    } else {
        line
    }
}

pub fn last_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .map(|l| l.chars().take(260).collect())
        .unwrap_or_default()
}

/// User-facing explanation of a failed tunnel start, given the per-attempt
/// short reasons (`"<endpoint> <plain|split>: <reason>"`).
pub fn explain_tunnel_failure(tried: &[String]) -> String {
    let all = tried.join(" ");
    let cause = if all.contains("connection reset") {
        "Your network reset the connection to Cloudflare's WARP servers, so it is probably blocking them."
    } else if all.contains("connection closed") {
        "The connection to Cloudflare's WARP servers was closed before it was ready. A VPN or proxy on the way, or a network that blocks them, is the usual cause."
    } else if all.contains("no answer in time") {
        "Cloudflare's WARP servers did not answer in time, so the network may be dropping this traffic or is very slow."
    } else if all.contains("name lookup failed") {
        "A name could not be looked up. Check this computer's DNS."
    } else if all.contains("certificate error") {
        "The secure connection to Cloudflare failed. Something on the network may be interfering with it."
    } else {
        "The WARP helper could not open its tunnel."
    };
    format!(
        "Could not start a WARP tunnel. {cause} Tried {}. If a VPN or proxy program is running on this computer, turn it off and try again. Otherwise try another network, or use a proxy or relay route instead.",
        tried.join("; ")
    )
}

/// Parsed `https://1.1.1.1/cdn-cgi/trace` body (egress identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    pub ip: String,
    pub colo: String,
    pub warp: String,
    pub loc: Option<String>,
}

pub fn parse_trace(text: &str) -> Option<Egress> {
    let pick = |key: &str| -> Option<String> {
        text.lines().find_map(|line| {
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
    };
    let ip = pick("ip")?;
    Some(Egress {
        ip,
        colo: pick("colo").unwrap_or_default(),
        warp: pick("warp").unwrap_or_default(),
        loc: pick("loc"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reasons() {
        assert_eq!(
            short_reason("read tcp: connection reset by peer"),
            "connection reset"
        );
        assert_eq!(short_reason("EOF"), "connection closed");
        assert_eq!(short_reason("dial tcp: i/o timeout"), "no answer in time");
        assert_eq!(
            short_reason("lookup api: no such host"),
            "name lookup failed"
        );
        assert_eq!(
            short_reason("x509: certificate expired"),
            "certificate error"
        );
        assert_eq!(short_reason(""), "helper stopped");
    }

    #[test]
    fn helper_problem_strips_noise() {
        let raw = "2026/12/12 10:00:00 +0330 config file not found, using defaults\n\
                   Command failed: usque socks\n\
                   2026/12/12 10:00:01 +0330 Failed to connect tunnel: EOF";
        assert_eq!(helper_problem(raw, 300), "Failed to connect tunnel: EOF");
    }

    #[test]
    fn explain_mentions_attempts() {
        let msg = explain_tunnel_failure(&[
            "162.159.198.183 plain: connection reset".into(),
            "162.159.198.2 split: connection reset".into(),
        ]);
        assert!(msg.contains("probably blocking them"));
        assert!(msg.contains("162.159.198.2 split"));
    }

    #[test]
    fn trace_parsing() {
        let e = parse_trace("fl=1\nip=203.0.113.7\ncolo=FRA\nwarp=on\nloc=DE\n").unwrap();
        assert_eq!(e.ip, "203.0.113.7");
        assert_eq!(e.colo, "FRA");
        assert_eq!(e.warp, "on");
        assert_eq!(e.loc.as_deref(), Some("DE"));
        assert!(parse_trace("colo=FRA\n").is_none());
    }
}
