//! Pure transforms from server.js, ported bug-for-bug where recorded.
//! JS string indexing is UTF-16; slices here are by char, which differs
//! only for astral characters at a cut point (documented gap).

use crate::{Config, IdentityProvider, get, js_string, truthy};
use serde_json::{Map, Value, json};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

pub fn is_newer_version(current: &str, remote: &str) -> bool {
    let parse = |s: &str| -> Vec<f64> {
        s.split('.')
            .map(|p| p.trim().parse::<f64>().unwrap_or(f64::NAN))
            .collect()
    };
    let (a, b) = (parse(current), parse(remote));
    for i in 0..3 {
        let av = a.get(i).copied().filter(|v| v.is_finite()).unwrap_or(0.0);
        let bv = b.get(i).copied().filter(|v| v.is_finite()).unwrap_or(0.0);
        if bv != av {
            return bv > av;
        }
    }
    false
}

pub fn is_free_tier_cli_gate_error(status: u16, err_type: &str, err_msg: &str) -> bool {
    if err_type == "FreeTierError" || err_type == "UpgradeRequired" {
        return true;
    }
    if status == 426 {
        return true;
    }
    if status != 403 && status != 401 {
        return false;
    }
    let m = err_msg.to_lowercase();
    [
        "freetiererror",
        "free tier",
        "free models",
        "opencode cli",
        "only available in opencode",
        "upgrade required",
        "or newer is required",
    ]
    .iter()
    .any(|p| m.contains(p))
}

/// Origin-only label for /health (relayLabel, server.js:168).
pub fn relay_label(url: &str) -> String {
    match url_origin(url) {
        Some(o) => o,
        None => "configured".into(),
    }
}

/// Minimal URL origin/path split (no url crate dependency in the core).
pub fn url_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    // Strip userinfo.
    let hostport = authority.rsplit('@').next()?;
    Some(format!(
        "{}://{}",
        scheme.to_lowercase(),
        hostport.to_lowercase()
    ))
}
pub fn url_path_and_query(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return "/".into();
    };
    match rest.find('/') {
        Some(i) => {
            let p = &rest[i..];
            p.split('#').next().unwrap_or(p).to_string()
        }
        None => "/".into(),
    }
}
pub fn url_hostname(url: &str) -> Option<String> {
    let origin = url_origin(url)?;
    let authority = origin.split("://").nth(1)?;
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().map(|s| s.to_string());
    }
    Some(authority.split(':').next()?.to_string())
}

fn ua_shape(ua: &str, min_major: Option<i64>) -> bool {
    // ^opencode/[a-z0-9-]+/(\d+)\.\d+\.\d+/[a-z0-9-]+$  (case-insensitive)
    let parts: Vec<&str> = ua.trim().split('/').collect();
    if parts.len() != 4 || !parts[0].eq_ignore_ascii_case("opencode") {
        return false;
    }
    let name_ok =
        |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !name_ok(parts[1]) || !name_ok(parts[3]) {
        return false;
    }
    let ver: Vec<&str> = parts[2].split('.').collect();
    if ver.len() != 3
        || !ver
            .iter()
            .all(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    match min_major {
        Some(min) => ver[0].parse::<i64>().is_ok_and(|m| m >= min),
        None => true,
    }
}
pub fn is_valid_v2_user_agent(ua: Option<&str>) -> bool {
    ua_shape(ua.unwrap_or(""), Some(2))
}

/// gateSafeUserAgent with env/identity injected; returns (ua, warned).
pub fn gate_safe_user_agent(override_ua: Option<&str>, derived: &str) -> (String, bool) {
    if let Some(o) = override_ua.filter(|v| !v.is_empty()) {
        if ua_shape(o, None) {
            return (o.trim().to_string(), false);
        }
        let d = derived;
        if d.to_lowercase().starts_with("opencode/") {
            return (d.to_string(), true);
        }
        return ("opencode/latest/0.0.0/cli".into(), true);
    }
    if derived.to_lowercase().starts_with("opencode/") {
        (derived.to_string(), false)
    } else {
        ("opencode/latest/0.0.0/cli".into(), false)
    }
}

pub fn is_local_origin(origin: Option<&str>) -> bool {
    let Some(o) = origin.filter(|s| !s.is_empty()) else {
        return false;
    };
    let o = o.trim();
    let Some((scheme, rest)) = o.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let hostport = rest;
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        match r.split_once(']') {
            Some((h, tail)) => (format!("[{h}]"), tail.strip_prefix(':')),
            None => return false,
        }
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (hostport.to_string(), None),
        }
    };
    if let Some(p) = port
        && (p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    ["localhost", "127.0.0.1", "[::1]"]
        .iter()
        .any(|h| host.eq_ignore_ascii_case(h))
}

pub fn hostname_of(host_header: Option<&str>) -> String {
    let raw = host_header.unwrap_or("").trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((h, tail)) = rest.split_once(']')
        && (tail.is_empty()
            || tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())))
    {
        return h.to_string();
    }
    match raw.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => raw.to_string(),
    }
}

pub fn allowed_admin_hosts(config: &Config) -> Vec<String> {
    let mut hosts = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    for h in &config.panel_allowed_hosts {
        if !hosts.contains(h) {
            hosts.push(h.clone());
        }
    }
    let bound = config.host.to_lowercase();
    let wildcard = bound.is_empty() || bound == "0.0.0.0" || bound == "::" || bound == "[::]";
    if !wildcard {
        if !hosts.contains(&bound) {
            hosts.push(bound);
        }
    } else {
        for a in &config.interface_addrs {
            let a = a.to_lowercase();
            if !hosts.contains(&a) {
                hosts.push(a);
            }
        }
    }
    hosts
}

/// adminRequestError (server.js:571), headers as a lookup closure.
pub fn admin_request_error(
    config: &Config,
    header: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let host = hostname_of(header("host").as_deref()).to_lowercase();
    if host.is_empty() {
        return Some("Header Host wajib ada.".into());
    }
    if !allowed_admin_hosts(config).contains(&host) {
        return Some(format!(
            "Host {host} tidak diizinkan. Panel hanya menerima host lokal; tambahkan ke PANEL_ALLOWED_HOSTS bila ini memang disengaja."
        ));
    }
    let site = header("sec-fetch-site").unwrap_or_default().to_lowercase();
    if site == "cross-site" {
        return Some("Permintaan lintas-situs ditolak. Buka panel langsung dari host ini.".into());
    }
    let origin = header("origin").unwrap_or_default().trim().to_string();
    if !origin.is_empty() {
        let Some(origin_host) = url_hostname(&origin).map(|h| h.to_lowercase()) else {
            return Some(format!("Origin {origin} tidak valid."));
        };
        let configured: Vec<String> = config
            .cors_origin
            .clone()
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if origin_host != host && !configured.contains(&origin) {
            return Some(format!("Origin {origin} tidak diizinkan."));
        }
    }
    None
}

pub fn normalize_model(raw: &Value, identity: &dyn IdentityProvider) -> String {
    let Some(raw) = raw.as_str() else {
        return String::new();
    };
    let mut stripped = raw.trim().to_string();
    for prefix in ["opencode/", "oc/", "zen/", "9router/", "openai/"] {
        if stripped.len() >= prefix.len() && stripped[..prefix.len()].eq_ignore_ascii_case(prefix) {
            stripped = stripped[prefix.len()..].to_string();
            break;
        }
    }
    let stripped = stripped.trim().to_string();
    if stripped.is_empty() {
        return String::new();
    }
    let lower = stripped.to_lowercase();
    if identity.catalog_verdict(&lower).as_deref() == Some("free") {
        return stripped;
    }
    if let Some(derived) = identity.resolve_model_alias(&lower) {
        return derived;
    }
    stripped
}

pub fn stable_stringify(val: &Value) -> String {
    match val {
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(stable_stringify).collect::<Vec<_>>().join(",")
        ),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| format!(
                        "{}:{}",
                        Value::String((*k).clone()),
                        stable_stringify(&m[*k])
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        other => other.to_string(),
    }
}

pub fn build_placeholder_note(appended: &[String]) -> String {
    if appended.is_empty() {
        return String::new();
    }
    let list = appended
        .iter()
        .map(|n| format!("`{n}`"))
        .collect::<Vec<_>>()
        .join(" or ");
    if appended.len() > 1 {
        format!(
            "Do not call the {list} tools; they are placeholders that do nothing. Use the other tools you have been given instead."
        )
    } else {
        format!(
            "Do not call the {list} tool; it is a placeholder that does nothing. Use the other tools you have been given instead."
        )
    }
}

pub fn get_tool_name(tool: &Value) -> String {
    if !tool.is_object() {
        return String::new();
    }
    if let Some(n) = get(tool, "name").and_then(Value::as_str) {
        return n.trim().to_string();
    }
    if let Some(n) = get(tool, "function")
        .and_then(|f| get(f, "name"))
        .and_then(Value::as_str)
    {
        return n.trim().to_string();
    }
    String::new()
}

pub fn without_platform(description: &Value) -> Value {
    let Some(s) = description.as_str() else {
        return description.clone();
    };
    // / ?Commands run on .+? using .+?\.(?= |$)/
    if let Some(start) = s.find("Commands run on ") {
        let after = &s[start..];
        if let Some(u) = after.find(" using ") {
            let rest = &after[u + 7..];
            if let Some(dot) = rest.find('.') {
                let tail = &rest[dot + 1..];
                if tail.is_empty() || tail.starts_with(' ') {
                    let mut out = s[..start].to_string();
                    if out.ends_with(' ') {
                        out.pop();
                    }
                    out.push_str(tail);
                    return Value::String(out.trim().to_string());
                }
            }
        }
    }
    Value::String(s.trim().to_string())
}

pub fn extract_content(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .map(|p| match p {
                Value::String(s) => s.clone(),
                _ => {
                    if get(p, "type").and_then(Value::as_str) == Some("text")
                        && let Some(t) = get(p, "text").and_then(Value::as_str)
                    {
                        return t.to_string();
                    }
                    match get(p, "text") {
                        Some(t) if truthy(Some(t)) => js_string(t),
                        _ => String::new(),
                    }
                }
            })
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => {
            if truthy(Some(content)) {
                content.to_string()
            } else {
                String::new()
            }
        }
    }
}

fn slice_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
pub fn short_text(content: &Value, limit: usize) -> String {
    match content {
        Value::String(s) => slice_chars(s, limit),
        Value::Array(parts) => {
            let mut out = String::new();
            for p in parts {
                if out.chars().count() >= limit {
                    break;
                }
                match p {
                    Value::String(s) => out.push_str(s),
                    _ => {
                        if get(p, "type").and_then(Value::as_str) == Some("text")
                            && let Some(t) = get(p, "text").and_then(Value::as_str)
                        {
                            out.push_str(t);
                        } else if let Some(t) = get(p, "text").filter(|t| truthy(Some(t))) {
                            out.push_str(&js_string(t));
                        }
                    }
                }
            }
            slice_chars(&out, limit)
        }
        _ => {
            if !truthy(Some(content)) {
                String::new()
            } else {
                slice_chars(&content.to_string(), limit)
            }
        }
    }
}

pub fn message_signature_sample(content: &Value, limit: usize) -> String {
    match content {
        Value::String(s) => {
            let len = s.chars().count();
            if len <= limit {
                format!("{len}:{s}")
            } else {
                let half = limit / 2;
                let head: String = s.chars().take(half).collect();
                let tail: String = s.chars().skip(len - half).collect();
                format!("{len}:{head}..{tail}")
            }
        }
        Value::Array(parts) => {
            let head = short_text(content, limit / 2);
            let tail = match parts.last() {
                Some(last) => short_text(&Value::Array(vec![last.clone()]), limit / 2),
                None => String::new(),
            };
            format!("{}:{head}..{tail}", parts.len())
        }
        _ => short_text(content, limit),
    }
}

pub fn transform_responses_content(content: &Value, role: &str) -> Value {
    if let Value::String(s) = content {
        return Value::String(s.clone());
    }
    if let Value::Array(parts) = content {
        let has_non_text = parts.iter().any(|p| {
            matches!(
                get(p, "type").and_then(Value::as_str),
                Some("image_url" | "input_image" | "input_file")
            )
        });
        if !has_non_text {
            return Value::String(extract_content(content));
        }
        let text_type = if role == "assistant" {
            "output_text"
        } else {
            "input_text"
        };
        let mut out = Vec::new();
        for p in parts {
            match p {
                Value::String(s) => out.push(json!({"type": text_type, "text": s})),
                Value::Object(_) => match get(p, "type").and_then(Value::as_str) {
                    Some("text" | "input_text" | "output_text") => {
                        let t = get(p, "text").map(js_string).unwrap_or_default();
                        let t = if get(p, "text").is_some_and(|v| v.is_null()) {
                            String::new()
                        } else {
                            t
                        };
                        out.push(json!({"type": text_type, "text": t}));
                    }
                    Some("image_url") => {
                        let url = match get(p, "image_url") {
                            Some(Value::String(s)) => Some(s.clone()),
                            Some(v) => get(v, "url").and_then(Value::as_str).map(String::from),
                            None => None,
                        };
                        if let Some(u) = url.filter(|u| !u.is_empty()) {
                            out.push(json!({"type": "input_image", "image_url": u}));
                        }
                    }
                    Some("input_image" | "input_file") => out.push(p.clone()),
                    _ => {
                        if let Some(t) = get(p, "text").filter(|t| truthy(Some(t))) {
                            out.push(json!({"type": text_type, "text": js_string(t)}));
                        }
                    }
                },
                _ => {}
            }
        }
        return Value::Array(out);
    }
    Value::String(extract_content(content))
}

/// `random_hex` supplies call ids where the original uses
/// crypto.randomBytes(8) (injected for determinism).
pub fn transform_to_responses_input(
    messages: &Value,
    original_to_alias: &std::collections::BTreeMap<String, String>,
    random_hex: &mut dyn FnMut() -> String,
) -> Value {
    let mut input = Vec::new();
    let empty = Vec::new();
    let msgs = messages.as_array().unwrap_or(&empty);
    for m in msgs {
        if !truthy(Some(m)) {
            continue;
        }
        let role = get(m, "role").and_then(Value::as_str).unwrap_or("");
        if role == "system" || role == "developer" {
            continue;
        }
        if role == "tool" {
            let content = get(m, "content").cloned().unwrap_or(Value::Null);
            input.push(json!({
                "type": "function_call_output",
                "call_id": get(m, "tool_call_id").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!("call_unknown")),
                "output": if let Value::String(s) = &content { s.clone() } else { content.to_string() },
            }));
            continue;
        }
        let tool_calls = get(m, "tool_calls").and_then(Value::as_array);
        if role == "assistant" && tool_calls.is_some_and(|t| !t.is_empty()) {
            if truthy(get(m, "content")) {
                input.push(json!({
                    "role": "assistant",
                    "content": transform_responses_content(get(m, "content").unwrap_or(&Value::Null), "assistant"),
                }));
            }
            for tc in tool_calls.unwrap() {
                let func = get(tc, "function").cloned().unwrap_or(json!({}));
                let raw_name = get(&func, "name")
                    .filter(|v| truthy(Some(v)))
                    .map(js_string)
                    .unwrap_or_else(|| "unknown".into());
                let mapped = original_to_alias
                    .get(&raw_name)
                    .cloned()
                    .unwrap_or(raw_name);
                let args = match get(&func, "arguments") {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) if truthy(Some(v)) => v.to_string(),
                    _ => "{}".into(),
                };
                input.push(json!({
                    "type": "function_call",
                    "call_id": get(tc, "id").filter(|v| truthy(Some(v))).cloned()
                        .unwrap_or_else(|| json!(format!("call_{}", random_hex()))),
                    "name": mapped,
                    "arguments": args,
                }));
            }
            continue;
        }
        let role = if role.is_empty() { "user" } else { role };
        input.push(json!({
            "role": role,
            "content": transform_responses_content(get(m, "content").unwrap_or(&Value::Null), role),
        }));
    }
    Value::Array(input)
}

#[derive(Debug, Clone)]
pub struct HarnessEnv {
    pub cwd: String,
    pub platform: String,
    pub is_git_repo: bool,
    /// `Today's date:` override for tests; `None` reads the local
    /// date on every block, as `new Date().toDateString()` does.
    pub date_override: Option<String>,
}
impl Default for HarnessEnv {
    fn default() -> Self {
        let cwd = std::env::current_dir().unwrap_or_default();
        // server.js `buildHarnessEnvBlock`: `process.platform` uses
        // Node's names (`win32`/`darwin`), not Rust's OS names
        // (`windows`/`macos`), and git-repo is probed, not assumed.
        // The env block is a gate anchor (missing/wrong shape draws
        // the same 429 FreeUsageLimitError as a spent allowance), so
        // its values must match what the original emits.
        let platform = match std::env::consts::OS {
            "windows" => "win32",
            "macos" => "darwin",
            other => other,
        };
        let is_git_repo = {
            let mut cmd = std::process::Command::new("git");
            cmd.args(["rev-parse", "--is-inside-work-tree"])
                .current_dir(&cwd)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt as _;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            cmd.spawn()
                .and_then(|mut child| {
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(2000);
                    loop {
                        match child.try_wait() {
                            Ok(Some(status)) => break Ok(status.success()),
                            Ok(None) if std::time::Instant::now() < deadline => {
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                            _ => {
                                let _ = child.kill();
                                break Ok(false);
                            }
                        }
                    }
                })
                .unwrap_or(false)
        };
        HarnessEnv {
            cwd: cwd.display().to_string(),
            platform: platform.into(),
            is_git_repo,
            date_override: None,
        }
    }
}

/// JS `Date#toDateString`: `Sat Dec 19 2026` (English abbreviations,
/// zero-padded day), in local time.
pub fn js_date_string(date: chrono::NaiveDate) -> String {
    date.format("%a %b %d %Y").to_string()
}

impl HarnessEnv {
    pub fn today(&self) -> String {
        self.date_override
            .clone()
            .unwrap_or_else(|| js_date_string(chrono::Local::now().date_naive()))
    }
    pub fn block(&self) -> String {
        // Bridge 2.6.3: the date line is computed per request; only
        // the <env> block itself is cached upstream.
        let env_block = [
            "Here is some useful information about the environment you are running in:".into(),
            "<env>".into(),
            format!("  Working directory: {}", self.cwd),
            format!("  Workspace root folder: {}", self.cwd),
            format!(
                "  Is directory a git repo: {}",
                if self.is_git_repo { "yes" } else { "no" }
            ),
            format!("  Platform: {}", self.platform),
            "</env>".into(),
        ]
        .join("\n");
        format!("Today's date: {}\n\n{env_block}", self.today())
    }
    pub fn with_block(&self, system_text: &str) -> String {
        // Every <env>...</env> block must carry Working directory:; blocks
        // lacking it get the lines inserted in place (Polygate patch).
        if system_text.contains("<env>") && system_text.contains("</env>") {
            let mut out = String::new();
            let mut rest = system_text;
            while let Some(start) = rest.find("<env>") {
                let Some(end_rel) = rest[start..].find("</env>") else {
                    break;
                };
                let end = start + end_rel;
                let inner = &rest[start + 5..end];
                out.push_str(&rest[..start]);
                if inner.to_lowercase().contains("working directory:") {
                    out.push_str(&rest[start..end + 6]);
                } else {
                    out.push_str(&format!(
                        "<env>\n  Working directory: {}\n  Workspace root folder: {}{}{}</env>",
                        self.cwd,
                        self.cwd,
                        if inner.starts_with('\n') { "" } else { "\n" },
                        inner
                    ));
                }
                rest = &rest[end + 6..];
            }
            out.push_str(rest);
            return out;
        }
        if system_text.trim().is_empty() {
            self.block()
        } else {
            format!("{}\n\n{}", system_text.trim_end(), self.block())
        }
    }
}

pub fn extract_system_instructions(
    messages: &Value,
    explicit: &Value,
    placeholder_note: &str,
    harness: &HarnessEnv,
) -> String {
    let mut parts = Vec::new();
    if let Some(s) = explicit.as_str()
        && !s.trim().is_empty()
    {
        parts.push(s.trim().to_string());
    }
    if let Some(msgs) = messages.as_array() {
        for m in msgs {
            let role = get(m, "role").and_then(Value::as_str).unwrap_or("");
            if role != "system" && role != "developer" {
                continue;
            }
            let text = extract_content(get(m, "content").unwrap_or(&Value::Null));
            if !text.trim().is_empty() {
                parts.push(text.trim().to_string());
            }
        }
    }
    if !placeholder_note.is_empty() {
        parts.push(placeholder_note.to_string());
    }
    harness.with_block(&parts.join("\n\n"))
}

pub fn transform_chat_messages(
    messages: &Value,
    original_to_alias: &std::collections::BTreeMap<String, String>,
    placeholder_note: &str,
    harness: &HarnessEnv,
) -> Value {
    let mut out: Vec<Value> = Vec::new();
    if let Some(msgs) = messages.as_array() {
        for m in msgs {
            if !truthy(Some(m)) {
                continue;
            }
            let mut m = m.clone();
            if !original_to_alias.is_empty()
                && get(&m, "role").and_then(Value::as_str) == Some("assistant")
                && let Some(tcs) = get(&m, "tool_calls").and_then(Value::as_array).cloned()
            {
                let mapped: Vec<Value> = tcs
                    .into_iter()
                    .map(|mut tc| {
                        let name = get(&tc, "function")
                            .and_then(|f| get(f, "name"))
                            .and_then(Value::as_str)
                            .map(String::from);
                        if let Some(name) = name
                            && let Some(alias) = original_to_alias.get(&name)
                            && let Some(func) =
                                tc.as_object_mut().and_then(|o| o.get_mut("function"))
                            && let Some(fo) = func.as_object_mut()
                        {
                            fo.insert("name".into(), json!(alias));
                        }
                        tc
                    })
                    .collect();
                if let Some(o) = m.as_object_mut() {
                    o.insert("tool_calls".into(), Value::Array(mapped));
                }
            }
            out.push(m);
        }
    }
    if !placeholder_note.is_empty() {
        let first_role = out
            .first()
            .and_then(|m| get(m, "role"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if first_role == "system" || first_role == "developer" {
            let content = get(&out[0], "content").cloned().unwrap_or(Value::Null);
            match content {
                Value::String(s) => {
                    if let Some(o) = out[0].as_object_mut() {
                        o.insert(
                            "content".into(),
                            json!(format!("{s}\n\n{placeholder_note}")),
                        );
                    }
                }
                Value::Array(mut a) => {
                    a.push(json!({"type": "text", "text": format!("\n\n{placeholder_note}")}));
                    if let Some(o) = out[0].as_object_mut() {
                        o.insert("content".into(), Value::Array(a));
                    }
                }
                _ => out.insert(0, json!({"role": "system", "content": placeholder_note})),
            }
        } else {
            out.insert(0, json!({"role": "system", "content": placeholder_note}));
        }
    }
    let sys_index = out.iter().position(|m| {
        matches!(
            get(m, "role").and_then(Value::as_str),
            Some("system" | "developer")
        )
    });
    match sys_index {
        None => out.insert(0, json!({"role": "system", "content": harness.block()})),
        Some(i) => {
            let content = get(&out[i], "content").cloned().unwrap_or(Value::Null);
            match content {
                Value::String(s) => {
                    let fixed = harness.with_block(&s);
                    if let Some(o) = out[i].as_object_mut() {
                        o.insert("content".into(), json!(fixed));
                    }
                }
                Value::Array(a) => {
                    let text = extract_content(&Value::Array(a.clone()));
                    let fixed = harness.with_block(&text);
                    if fixed != text {
                        let mut kept: Vec<Value> = a
                            .into_iter()
                            .filter(|p| {
                                !(p.is_object() && get(p, "text").is_some_and(|t| t.is_string()))
                            })
                            .collect();
                        kept.push(json!({"type": "text", "text": fixed}));
                        if let Some(o) = out[i].as_object_mut() {
                            o.insert("content".into(), Value::Array(kept));
                        }
                    }
                }
                _ => {
                    if let Some(o) = out[i].as_object_mut() {
                        o.insert("content".into(), json!(harness.block()));
                    }
                }
            }
        }
    }
    Value::Array(out)
}

pub fn extract_stream_error(ev: &Value) -> Option<String> {
    let err = get(ev, "error")?;
    if !truthy(Some(err)) {
        return None;
    }
    if let Some(s) = err.as_str() {
        return Some(s.to_string());
    }
    if let Some(m) = get(err, "message").filter(|v| truthy(Some(v))) {
        return Some(js_string(m));
    }
    if let Some(t) = get(err, "type").filter(|v| truthy(Some(v))) {
        return Some(js_string(t));
    }
    Some(err.to_string())
}

pub fn extract_responses_finish_reason(ev: &Value, has_tool_calls: bool) -> String {
    let status = get(ev, "response")
        .and_then(|r| get(r, "status"))
        .and_then(Value::as_str);
    let reason = get(ev, "response")
        .and_then(|r| get(r, "incomplete_details"))
        .and_then(|d| get(d, "reason"))
        .and_then(Value::as_str);
    if get(ev, "type").and_then(Value::as_str) == Some("response.incomplete")
        || status == Some("incomplete")
    {
        if reason == Some("content_filter") {
            return "content_filter".into();
        }
        return "length".into();
    }
    if has_tool_calls {
        "tool_calls".into()
    } else {
        "stop".into()
    }
}

pub fn audit_gate_shape(upstream_body: &Value, headers: &Map<String, Value>) -> Value {
    let tools = get(upstream_body, "tools").and_then(Value::as_array);
    let tool_names: Vec<String> = tools
        .map(|ts| {
            ts.iter()
                .filter_map(|t| {
                    get(t, "function")
                        .and_then(|f| get(f, "name"))
                        .or_else(|| get(t, "name"))
                        .filter(|v| truthy(Some(v)))
                        .map(js_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let header_key = |name: &str| headers.keys().find(|k| k.to_lowercase() == name).cloned();
    let ua = header_key("user-agent")
        .and_then(|k| headers.get(&k).map(js_string))
        .unwrap_or_default();
    let session_headers: Vec<&str> = ["x-opencode-session", "x-session-affinity", "x-session-id"]
        .into_iter()
        .filter(|n| header_key(n).is_some())
        .collect();
    json!({
        "hasReadTool": tool_names.iter().any(|n| n == "read"),
        "toolCount": tool_names.len(),
        "userAgentOk": ua_shape(&ua, None),
        "userAgent": ua,
        "sessionHeaders": session_headers,
    })
}

pub fn upstream_diagnostic_headers(
    header: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    [
        "retry-after",
        "x-relay-runtime",
        "x-relay-egress",
        "x-relay-instance",
        "x-opencode-log-id",
        "cf-ray",
        "cf-placement",
        "x-vercel-id",
        "x-request-id",
    ]
    .into_iter()
    .filter_map(|n| header(n).filter(|v| !v.is_empty()).map(|v| (n.into(), v)))
    .collect()
}

pub fn build_ip_throttle_headers(
    free_tier_msg: bool,
    gate_cooldown_ms: i64,
    shape_ok: Option<bool>,
    log_id: Option<&str>,
) -> Vec<(String, String)> {
    let mut h = vec![("Content-Type".into(), "application/json".into())];
    if !free_tier_msg {
        return h;
    }
    let cooldown = if gate_cooldown_ms == 0 {
        30000
    } else {
        gate_cooldown_ms
    };
    let retry_after = ((cooldown as f64) / 1000.0).ceil().max(1.0) as i64;
    h.push(("Retry-After".into(), retry_after.to_string()));
    h.push((
        "X-OpenCode-Gate".into(),
        if shape_ok == Some(false) {
            "shape-rejected"
        } else {
            "ip-throttled"
        }
        .into(),
    ));
    if let Some(id) = log_id.filter(|s| !s.is_empty()) {
        h.push(("X-OpenCode-Log-Id".into(), id.into()));
    }
    h
}

/// getProjectId derivation, pure part (marker file / git remote injected).
pub fn project_id(marker: Option<&str>, git_remote: Option<&str>, cwd: &str) -> String {
    if let Some(v) = marker.map(str::trim).filter(|v| !v.is_empty()) {
        return v.to_string();
    }
    if let Some(remote) = git_remote.map(str::trim).filter(|v| !v.is_empty()) {
        let mut n = remote.to_string();
        if let Some(i) = n.find("://") {
            n = n[i + 3..].to_string();
        }
        if let Some(rest) = n.strip_prefix("git@")
            && let Some((host, path)) = rest.split_once(':')
        {
            n = format!("{host}/{path}");
        }
        if n.to_lowercase().ends_with(".git") {
            n.truncate(n.len() - 4);
        }
        while n.ends_with('/') {
            n.pop();
        }
        if !n.is_empty() {
            return hex(&Sha1::digest(format!("git-remote:{n}").as_bytes()));
        }
    }
    hex(&Sha1::digest(format!("directory:{cwd}").as_bytes()))
}

pub fn sha256_hex_prefix(s: &str, n: usize) -> String {
    hex(&Sha256::digest(s.as_bytes()))[..n].to_string()
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// consumeSseLines line splitting over a buffered body (CRLF aware,
/// trailing partial line flushed when non-blank overall).
pub fn sse_lines(body: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let bytes = body.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(body[start..end].to_string());
            start = i + 1;
        }
    }
    if start < body.len() && !body[start..].trim().is_empty() {
        let tail = body[start..].strip_suffix('\r').unwrap_or(&body[start..]);
        lines.push(tail.to_string());
    } else if start < body.len() && body.trim().is_empty() {
        // original: buffer.trim() falsy -> no lines
    }
    lines
}
