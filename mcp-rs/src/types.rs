//! Config types mirroring `backend/types.ts:103-107` and the management
//! validation in `backend/mcp.ts` (`cleanServer`, `slug`, `parseImport`,
//! secret masking). Settings/key/route storage stays with the coordinator:
//! validation that needs it goes through [`Directory`].

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const MASK: &str = "••••••••";
pub const PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Http,
    Sse,
    Stdio,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServer {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub enabled: bool,
    pub transport: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
}

impl McpServer {
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_sec.unwrap_or(60).clamp(5, 600) * 1000
    }
    /// Connection identity (original `signature`): any change reconnects.
    /// `route` is the resolved route id (see [`Directory::route_of`]).
    pub fn signature(&self, route: &str) -> String {
        serde_json::to_string(&json!([
            self.transport,
            self.url,
            self.headers,
            self.command,
            self.args,
            self.env,
            self.cwd,
            route
        ]))
        .unwrap_or_default()
    }
    pub fn masked(&self) -> McpServer {
        let mask = |m: &Option<BTreeMap<String, String>>| {
            m.as_ref()
                .map(|m| m.keys().map(|k| (k.clone(), MASK.to_string())).collect())
        };
        McpServer {
            url: self.url.as_deref().map(mask_url),
            headers: mask(&self.headers),
            env: mask(&self.env),
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentMcpSelection {
    pub server: String,
    pub tool: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpSettings {
    pub enabled: bool,
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_keys: Option<Vec<String>>,
    pub servers: Vec<McpServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_tools: Option<Vec<AgentMcpSelection>>,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            builtin: true,
            builtin_keys: None,
            servers: Vec::new(),
            agent_tools: None,
        }
    }
}

/// A tool definition as downstream servers report it. Extra fields pass
/// through untouched (`#[serde(flatten)]`), exactly like the original.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, Value>,
}

impl McpTool {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            title: None,
            description: None,
            input_schema: None,
            output_schema: None,
            annotations: None,
            extra: Default::default(),
        }
    }
}

/// What management validation needs from settings (keys + routes).
pub trait Directory: Send + Sync {
    fn key_exists(&self, id: &str) -> bool;
    /// `Some(kind)` if the route exists; kind `"relay"` may not carry MCP.
    fn route_kind(&self, id: &str) -> Option<String>;
    /// Original `mcpDefaultRoute`.
    fn default_route(&self) -> String;
    /// Original `routeOf`: a chosen non-direct route is sticky.
    fn route_of(&self, server: &McpServer) -> String {
        match &server.route_id {
            Some(r) if r != "direct" => r.clone(),
            _ => self.default_route(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManageError {
    pub message: String,
    pub status: u16,
    pub code: Option<&'static str>,
}
impl ManageError {
    fn bad(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: 400,
            code: None,
        }
    }
}
impl std::fmt::Display for ManageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for ManageError {}

fn name_ok(name: &str) -> bool {
    // /^[a-z][a-z0-9-]{0,23}$/
    !name.is_empty()
        && name.len() <= 24
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn slug(raw: &str, taken: &[String]) -> String {
    let mut base: String = raw
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while base.starts_with(|c: char| !c.is_ascii_lowercase()) && !base.is_empty() {
        base.remove(0);
    }
    while base.contains("--") {
        base = base.replace("--", "-");
    }
    let mut base = base
        .trim_end_matches('-')
        .chars()
        .take(24)
        .collect::<String>();
    if base.is_empty() {
        base = "server".into();
    }
    if base == "polygate" {
        base = "polygate-tools".into();
    }
    let mut name = base.clone();
    let mut i = 2;
    while taken.contains(&name) {
        let suffix = format!("-{i}");
        name = format!("{}{suffix}", &base[..base.len().min(24 - suffix.len())]);
        i += 1;
    }
    name
}

fn strings(v: &Value, max: usize) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| match x {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .filter(|s| s.len() <= 4000)
                .take(max)
                .collect()
        })
        .unwrap_or_default()
}

fn secrets(
    input: &Value,
    saved: Option<&BTreeMap<String, String>>,
    kind: &str,
) -> Result<Option<BTreeMap<String, String>>, ManageError> {
    let Some(obj) = input.as_object() else {
        return Ok(None);
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj.iter().take(50) {
        let name = k.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let valid = if kind == "header" {
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b))
        } else {
            (name.as_bytes()[0].is_ascii_alphabetic() || name.starts_with('_'))
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if !valid {
            return Err(ManageError::bad(format!(
                "\"{name}\" is not a valid {} name",
                if kind == "header" {
                    "header"
                } else {
                    "variable"
                }
            )));
        }
        let value = match v {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        if value == MASK && saved.and_then(|s| s.get(&name)).is_none() {
            return Err(ManageError::bad(format!(
                "Enter the value of \"{name}\" again: it has no saved value under this name"
            )));
        }
        out.insert(
            name.clone(),
            if value == MASK {
                saved.unwrap()[&name].clone()
            } else {
                value
            },
        );
    }
    Ok(if out.is_empty() { None } else { Some(out) })
}

/// Original `knownKeys`: a deleted key is refused, never silently dropped
/// (dropping the only one would widen access to every key).
pub fn known_keys(list: &[Value], dir: &dyn Directory) -> Result<Vec<String>, ManageError> {
    let ids: Vec<String> = list
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string())
        })
        .collect();
    if ids.iter().any(|id| !dir.key_exists(id)) {
        return Err(ManageError {
            message: "A client key chosen here was deleted since this editor opened. Reopen it and choose the keys again.".into(),
            status: 409,
            code: Some("stale_keys"),
        });
    }
    Ok(ids)
}

const SECRET_PARAM: &[&str] = &[
    "key",
    "token",
    "secret",
    "auth",
    "pass",
    "sig",
    "credential",
];
fn secret_param(k: &str) -> bool {
    let k = k.to_lowercase();
    SECRET_PARAM.iter().any(|p| k.contains(p))
}

/// Original `maskUrl`/`redactUrl` (state.ts).
pub fn mask_url(raw: &str) -> String {
    let Ok(mut u) = url::Url::parse(raw) else {
        return raw.to_string();
    };
    if !u.username().is_empty() || u.password().is_some() {
        let _ = u.set_username("redacted");
        let _ = u.set_password(Some("<redacted>"));
    }
    let pairs: Vec<(String, String)> = u
        .query_pairs()
        .map(|(k, v)| {
            (
                k.clone().into_owned(),
                if secret_param(&k) && !v.is_empty() {
                    MASK.to_string()
                } else {
                    v.into_owned()
                },
            )
        })
        .collect();
    if !pairs.is_empty() {
        u.query_pairs_mut().clear().extend_pairs(pairs);
    }
    u.to_string()
}

/// Original `cleanServer`. `local` = caller may manage local programs
/// (desktop app or root manager CLI; never the web dashboard).
/// `new_id`/`now_ms` are injected so the crate needs no clock/UUID policy
/// beyond session ids.
#[allow(clippy::too_many_arguments)]
pub fn clean_server(
    input: &Value,
    saved: Option<&McpServer>,
    local: bool,
    cfg: &McpSettings,
    dir: &dyn Directory,
    new_id: String,
    now_ms: i64,
) -> Result<McpServer, ManageError> {
    let Some(input) = input.as_object() else {
        return Err(ManageError::bad("Server details are missing"));
    };
    let get = |k: &str| input.get(k);
    let transport = match get("transport") {
        None => saved.map(|s| s.transport),
        Some(Value::String(s)) => match s.as_str() {
            "http" => Some(TransportKind::Http),
            "sse" => Some(TransportKind::Sse),
            "stdio" => Some(TransportKind::Stdio),
            _ => None,
        },
        Some(_) => None,
    }
    .ok_or_else(|| {
        ManageError::bad("Choose how to connect: remote (HTTP), remote (SSE) or a local program")
    })?;
    if let Some(saved) = saved {
        if (saved.transport == TransportKind::Stdio) != (transport == TransportKind::Stdio) {
            return Err(ManageError::bad(
                "Create a new server to change between a remote server and a local program",
            ));
        }
    }
    let name = get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| saved.map(|s| s.name.clone()))
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if !name_ok(&name) {
        return Err(ManageError::bad(
            "Name: 1–24 lowercase letters, digits or dashes, starting with a letter. Tool names start with it.",
        ));
    }
    if name == "polygate" {
        return Err(ManageError::bad(
            "The name \"polygate\" is used by Polygate's own tools",
        ));
    }
    if cfg
        .servers
        .iter()
        .any(|s| s.name == name && Some(&s.id) != saved.map(|s| &s.id))
    {
        return Err(ManageError::bad(format!(
            "Another server is already named \"{name}\""
        )));
    }
    let keys = match get("keys") {
        Some(Value::Array(a)) => Some(known_keys(a, dir)?),
        _ => saved.and_then(|s| s.keys.clone()),
    };
    let disabled_tools = match get("disabledTools") {
        Some(v @ Value::Array(_)) => Some(strings(v, 500)),
        _ => saved.and_then(|s| s.disabled_tools.clone()),
    };
    let timeout_sec = match get("timeoutSec") {
        None => saved.and_then(|s| s.timeout_sec),
        Some(v) => Some((v.as_f64().unwrap_or(60.0).floor() as i64).clamp(5, 600) as u64),
    };
    let title = get("title")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| saved.and_then(|s| s.title.clone()))
        .map(|t| t.trim().chars().take(80).collect::<String>())
        .filter(|t| !t.is_empty());
    let mut base = McpServer {
        id: saved.map(|s| s.id.clone()).unwrap_or(new_id),
        name,
        title,
        enabled: get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| saved.map(|s| s.enabled).unwrap_or(true)),
        transport,
        url: None,
        headers: None,
        command: None,
        args: None,
        env: None,
        cwd: None,
        route_id: None,
        timeout_sec,
        keys: keys.filter(|k| !k.is_empty()),
        disabled_tools: disabled_tools.filter(|k| !k.is_empty()),
        created: Some(saved.and_then(|s| s.created).unwrap_or(now_ms)),
    };
    if transport == TransportKind::Stdio {
        let command = get("command")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| saved.and_then(|s| s.command.clone()))
            .unwrap_or_default()
            .trim()
            .to_string();
        let args = match get("args") {
            None => saved.and_then(|s| s.args.clone()).unwrap_or_default(),
            Some(v) => strings(v, 100),
        };
        let env = match get("env") {
            None => saved.and_then(|s| s.env.clone()),
            Some(v) => secrets(v, saved.and_then(|s| s.env.as_ref()), "env")?,
        };
        let cwd = get("cwd")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| saved.and_then(|s| s.cwd.clone()))
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        if command.is_empty() {
            return Err(ManageError::bad(
                "Enter the program to start, for example npx",
            ));
        }
        let changed = saved.is_none()
            || saved.unwrap().command.as_deref() != Some(&command)
            || saved.unwrap().args.clone().unwrap_or_default() != args
            || saved.unwrap().env != env
            || saved.unwrap().cwd != cwd;
        if changed && !local {
            return Err(ManageError {
                message: "Local programs can only be added or changed in the Windows app, or on the server with: sudo polygate mcp add-local".into(),
                status: 403,
                code: Some("local_mcp_not_allowed"),
            });
        }
        base.command = Some(command);
        base.args = Some(args);
        base.env = env;
        base.cwd = cwd;
        return Ok(base);
    }
    let mut url = get("url")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| saved.and_then(|s| s.url.clone()))
        .unwrap_or_default()
        .trim()
        .to_string();
    if let Some(saved_url) = saved.and_then(|s| s.url.clone()) {
        if url == mask_url(&saved_url) {
            url = saved_url.clone();
        }
        if let (Ok(mut u), Ok(old)) = (url::Url::parse(&url), url::Url::parse(&saved_url)) {
            let pairs: Vec<(String, String)> = u
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let mut rebuilt = Vec::new();
            for (k, v) in pairs {
                if v == MASK {
                    let had = old
                        .query_pairs()
                        .find(|(ok, _)| *ok == k)
                        .map(|(_, ov)| ov.into_owned());
                    match had {
                        Some(had) if u.origin() == old.origin() => rebuilt.push((k, had)),
                        _ => {
                            return Err(ManageError::bad(format!(
                                "Enter the value of \"{k}\" in the address again"
                            )))
                        }
                    }
                } else {
                    rebuilt.push((k, v));
                }
            }
            if !rebuilt.is_empty() {
                u.query_pairs_mut().clear().extend_pairs(rebuilt);
                url = u.to_string();
            }
        }
    }
    let inherits_headers = match get("headers") {
        None => saved
            .and_then(|s| s.headers.as_ref())
            .is_some_and(|h| !h.is_empty()),
        Some(v) => v
            .as_object()
            .is_some_and(|o| o.values().any(|x| x.as_str() == Some(MASK))),
    };
    if let Some(saved_url) = saved.and_then(|s| s.url.as_deref()) {
        if inherits_headers {
            if let (Ok(u), Ok(old)) = (url::Url::parse(&url), url::Url::parse(saved_url)) {
                if u.origin() != old.origin() {
                    return Err(ManageError::bad("You changed the server address. Enter its header values again so the saved ones are not sent to the new server."));
                }
            }
        }
    }
    match url::Url::parse(&url) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => {}
        _ => {
            return Err(ManageError::bad(
                "Enter the server's full address, starting with https://",
            ))
        }
    }
    let route_id = get("routeId")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| saved.and_then(|s| s.route_id.clone()))
        .unwrap_or_else(|| dir.default_route());
    match dir.route_kind(&route_id).as_deref() {
        None => return Err(ManageError::bad("That route does not exist")),
        Some("relay") => {
            return Err(ManageError::bad(
                "Relays only forward OpenCode and Kilo traffic. Choose Direct, a proxy, the proxy pool or WARP.",
            ))
        }
        _ => {}
    }
    base.url = Some(url);
    base.headers = match get("headers") {
        None => saved.and_then(|s| s.headers.clone()),
        Some(v) => secrets(v, saved.and_then(|s| s.headers.as_ref()), "header")?,
    };
    base.route_id = Some(route_id);
    Ok(base)
}

/// Original `parseImport`: Claude Desktop/Code + Cursor (`mcpServers`),
/// VS Code (`servers`), OpenCode (`mcp`).
pub fn parse_import(raw: &Value) -> Result<Vec<Value>, ManageError> {
    let parsed;
    let data = match raw {
        Value::String(s) => {
            parsed = serde_json::from_str::<Value>(s)
                .map_err(|_| ManageError::bad("That is not valid JSON"))?;
            &parsed
        }
        other => other,
    };
    let table = data
        .get("mcpServers")
        .or_else(|| data.get("servers"))
        .or_else(|| data.get("mcp"))
        .or_else(|| data.as_object().map(|_| data));
    let Some(table) = table.and_then(Value::as_object) else {
        return Err(ManageError::bad(
            "No servers found. Paste a block with \"mcpServers\", \"servers\" or \"mcp\".",
        ));
    };
    Ok(table
        .iter()
        .filter(|(_, v)| v.is_object())
        .map(|(name, v)| {
            let remote = v
                .get("url")
                .or_else(|| v.get("serverUrl"))
                .or_else(|| v.get("httpUrl"))
                .and_then(Value::as_str);
            if let Some(remote) = remote {
                let sse = v.get("type").and_then(Value::as_str) == Some("sse")
                    || v.get("transport").and_then(Value::as_str) == Some("sse")
                    || remote.contains("/sse?") || remote.ends_with("/sse") || remote.ends_with("/sse/");
                return json!({"name": name, "transport": if sse {"sse"} else {"http"}, "url": remote,
                    "headers": v.get("headers"), "enabled": v.get("enabled") != Some(&json!(false)) && v.get("disabled") != Some(&json!(true))});
            }
            let command: Vec<String> = match v.get("command") {
                Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
                Some(Value::String(c)) => {
                    let mut out = vec![c.clone()];
                    if let Some(args) = v.get("args").and_then(Value::as_array) {
                        out.extend(args.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())));
                    }
                    out
                }
                _ => Vec::new(),
            };
            if !command.is_empty() {
                return json!({"name": name, "transport": "stdio", "command": command[0],
                    "args": &command[1..], "env": v.get("env").or_else(|| v.get("environment")),
                    "cwd": v.get("cwd"), "enabled": v.get("enabled") != Some(&json!(false)) && v.get("disabled") != Some(&json!(true))});
            }
            json!({"name": name, "invalid": "It has neither an address nor a command"})
        })
        .collect())
}
