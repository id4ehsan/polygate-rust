//! Downstream transports + client (original `Channel`/`HttpChannel`/
//! `SseChannel`/`StdioChannel`/`McpClient`).
//!
//! Why not rmcp's client transports: downstream HTTP must travel through a
//! Polygate route (proxy/pool/WARP, never a relay) and the route is part of
//! the connection identity; rmcp's reqwest transport cannot be given
//! Polygate's routed fetcher (research §2.4 gap 2, still unverified upstream),
//! it has no legacy HTTP+SSE transport at all (gap 1), and stdio needs
//! `POLYGATE_*` env stripping + process-group kill (gap 3). So the channels
//! are ported 1:1 behind [`HttpTransport`], which the coordinator implements
//! over the routed fetcher. [`crate::rmcp_glue::LegacySseTransport`] also
//! exposes the SSE channel as an rmcp `Transport<RoleClient>`.

use crate::types::{McpServer, McpTool, TransportKind, PROTOCOLS};
use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub type Msg = Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}
impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for RpcError {}

#[derive(Debug)]
pub enum ChannelError {
    Message(String),
    /// HTTP 404 with a known session id (original `SessionExpired`).
    SessionExpired,
}
impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Message(m) => write!(f, "{m}"),
            Self::SessionExpired => write!(f, "The server ended the session"),
        }
    }
}
impl std::error::Error for ChannelError {}
impl From<String> for ChannelError {
    fn from(m: String) -> Self {
        Self::Message(m)
    }
}
impl From<&str> for ChannelError {
    fn from(m: &str) -> Self {
        Self::Message(m.into())
    }
}

// ---------------------------------------------------------------- HTTP seam

pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: BoxStream<'static, Result<Bytes, String>>,
}
impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Routed HTTP for downstream servers. Implementations must refuse a route
/// they cannot honour rather than silently rerouting (original invariant).
#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn execute(
        &self,
        route_id: &str,
        req: HttpRequest,
        timeout: Duration,
    ) -> Result<HttpResponse, String>;
}

/// Direct-only reqwest transport, kept for standalone mcp-rs use.
/// The gateway injects its routed fetcher instead
/// (backend-rs `integration::RoutedMcpTransport`, resolving exit
/// plans with fail-closed WARP/Psiphon/relay/unknown routes); a
/// non-`direct` route here is an explicit error, never a silent
/// direct dial.
pub struct ReqwestTransport {
    client: reqwest::Client,
}
impl ReqwestTransport {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            client: reqwest::Client::builder()
                .build()
                .map_err(|e| e.to_string())?,
        })
    }
    pub fn with_client(client: reqwest::Client) -> Self {
        Self { client }
    }
}
#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn execute(
        &self,
        route_id: &str,
        req: HttpRequest,
        timeout: Duration,
    ) -> Result<HttpResponse, String> {
        if route_id != "direct" {
            return Err(format!(
                "501 Route \"{route_id}\" needs Polygate's routed fetcher (backend-rs RoutedMcpTransport); refusing to send direct instead"
            ));
        }
        let method =
            reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|e| e.to_string())?;
        let mut builder = self.client.request(method, &req.url).timeout(timeout);
        for (k, v) in &req.headers {
            builder = builder.header(k, v);
        }
        if let Some(body) = req.body {
            builder = builder.body(body);
        }
        let resp = builder.send().await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let body = resp
            .bytes_stream()
            .map(|r| r.map_err(|e| e.to_string()))
            .boxed();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

// ---------------------------------------------------------------- SSE parse

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

/// Incremental SSE parser (original `readSse` block splitting).
#[derive(Default)]
pub struct SseParser {
    buffer: String,
}
impl SseParser {
    pub fn push(&mut self, chunk: &str) -> Vec<SseEvent> {
        self.buffer.push_str(chunk);
        let mut out = Vec::new();
        while let Some((idx, sep_len)) = find_block_sep(&self.buffer) {
            let block: String = self.buffer.drain(..idx).collect();
            self.buffer.drain(..sep_len);
            let mut event = "message".to_string();
            let mut data = Vec::new();
            for line in block.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if let Some(rest) = line.strip_prefix("event:") {
                    event = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
                }
            }
            out.push(SseEvent {
                event,
                data: data.join("\n"),
            });
        }
        out
    }
}
fn find_block_sep(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            if bytes.get(i + 1) == Some(&b'\n') {
                return Some((i, 2));
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                return Some((i, 3));
            }
        }
        if bytes[i] == b'\r'
            && bytes.get(i + 1) == Some(&b'\n')
            && bytes.get(i + 2) == Some(&b'\r')
            && bytes.get(i + 3) == Some(&b'\n')
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

fn each_message(v: &Value, mut f: impl FnMut(Msg)) {
    match v {
        Value::Array(a) => {
            for m in a {
                if m.is_object() {
                    f(m.clone());
                }
            }
        }
        m if m.is_object() => f(m.clone()),
        _ => {}
    }
}

// ---------------------------------------------------------------- channels

#[derive(Debug)]
pub enum ChannelEvent {
    Message(Msg),
    Closed(String),
}

#[async_trait]
pub trait Channel: Send + Sync {
    async fn open(&self) -> Result<(), ChannelError>;
    async fn send(&self, msg: &Msg, timeout: Option<Duration>) -> Result<(), ChannelError>;
    fn close(&self);
    fn set_protocol_version(&self, _version: &str) {}
}

pub fn channel_for(
    server: &McpServer,
    route_id: String,
    http: Arc<dyn HttpTransport>,
    events: mpsc::UnboundedSender<ChannelEvent>,
    log: Arc<dyn Fn(String) + Send + Sync>,
) -> Arc<dyn Channel> {
    match server.transport {
        TransportKind::Stdio => Arc::new(StdioChannel::new(server.clone(), events, log)),
        TransportKind::Sse => Arc::new(SseChannel::new(server.clone(), route_id, http, events)),
        TransportKind::Http => Arc::new(HttpChannel::new(server.clone(), route_id, http, events)),
    }
}

fn server_headers(server: &McpServer) -> Vec<(String, String)> {
    server
        .headers
        .as_ref()
        .map(|h| h.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

// Streamable HTTP: POST per message, answer as JSON or a short SSE stream.
pub struct HttpChannel {
    server: McpServer,
    route_id: String,
    http: Arc<dyn HttpTransport>,
    events: mpsc::UnboundedSender<ChannelEvent>,
    session: Mutex<String>,
    protocol: Mutex<Option<String>>,
    closed: AtomicBool,
}
impl HttpChannel {
    pub fn new(
        server: McpServer,
        route_id: String,
        http: Arc<dyn HttpTransport>,
        events: mpsc::UnboundedSender<ChannelEvent>,
    ) -> Self {
        Self {
            server,
            route_id,
            http,
            events,
            session: Mutex::new(String::new()),
            protocol: Mutex::new(None),
            closed: AtomicBool::new(false),
        }
    }
    fn headers(&self) -> Vec<(String, String)> {
        let mut h = vec![
            ("content-type".into(), "application/json".into()),
            (
                "accept".into(),
                "application/json, text/event-stream".into(),
            ),
        ];
        h.extend(server_headers(&self.server));
        let session = self.session.lock().unwrap().clone();
        if !session.is_empty() {
            h.push(("mcp-session-id".into(), session));
        }
        if let Some(p) = self.protocol.lock().unwrap().clone() {
            h.push(("mcp-protocol-version".into(), p));
        }
        h
    }
    fn end_session(&self, sid: String) {
        let http = self.http.clone();
        let route = self.route_id.clone();
        let url = self.server.url.clone().unwrap_or_default();
        let mut headers = self.headers();
        headers.retain(|(k, _)| k != "mcp-session-id");
        headers.push(("mcp-session-id".into(), sid));
        tokio::spawn(async move {
            let _ = http
                .execute(
                    &route,
                    HttpRequest {
                        method: "DELETE".into(),
                        url,
                        headers,
                        body: None,
                    },
                    Duration::from_secs(5),
                )
                .await;
        });
    }
}
#[async_trait]
impl Channel for HttpChannel {
    async fn open(&self) -> Result<(), ChannelError> {
        let url = self.server.url.as_deref().unwrap_or_default();
        url::Url::parse(url).map_err(|e| ChannelError::Message(e.to_string()))?;
        Ok(())
    }
    async fn send(&self, msg: &Msg, timeout: Option<Duration>) -> Result<(), ChannelError> {
        let deadline = timeout.unwrap_or(Duration::from_secs(30));
        let mut resp = self
            .http
            .execute(
                &self.route_id,
                HttpRequest {
                    method: "POST".into(),
                    url: self.server.url.clone().unwrap_or_default(),
                    headers: self.headers(),
                    body: Some(serde_json::to_vec(msg).unwrap_or_default()),
                },
                deadline,
            )
            .await?;
        let sid = resp.header("mcp-session-id").map(str::to_string);
        if self.closed.load(Ordering::SeqCst) {
            if let Some(sid) = sid {
                self.end_session(sid);
            }
            return Err("The connection was closed".into());
        }
        if let Some(sid) = sid {
            *self.session.lock().unwrap() = sid;
        }
        let is_initialize = msg.get("method").and_then(Value::as_str) == Some("initialize");
        if resp.status == 404 && !self.session.lock().unwrap().is_empty() && !is_initialize {
            *self.session.lock().unwrap() = String::new();
            return Err(ChannelError::SessionExpired);
        }
        if !(200..300).contains(&resp.status) {
            let mut text = String::new();
            while let Some(chunk) = resp.body.next().await {
                if let Ok(chunk) = chunk {
                    text.push_str(&String::from_utf8_lossy(&chunk));
                    if text.len() > 240 {
                        break;
                    }
                }
            }
            let text: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
            let text = &text[..text.len().min(240)];
            return Err(ChannelError::Message(
                if resp.status == 401 || resp.status == 403 {
                    format!(
                        "The server refused the credentials (HTTP {}). Check the headers or the address.{}",
                        resp.status,
                        if text.is_empty() {
                            String::new()
                        } else {
                            format!(" {text}")
                        }
                    )
                } else {
                    format!(
                        "The server answered HTTP {}{}",
                        resp.status,
                        if text.is_empty() {
                            String::new()
                        } else {
                            format!(": {text}")
                        }
                    )
                },
            ));
        }
        if resp.status == 202 || msg.get("id").is_none() || msg["id"].is_null() {
            return Ok(());
        }
        let content_type = resp.header("content-type").unwrap_or_default().to_string();
        if content_type.contains("text/event-stream") {
            // Answer may follow other messages; keep reading in background
            // until it arrives (original behaviour).
            let events = self.events.clone();
            let want_id = msg["id"].clone();
            tokio::spawn(async move {
                let mut parser = SseParser::default();
                let mut answered = false;
                let mut body = resp.body;
                while let Some(chunk) = body.next().await {
                    let Ok(chunk) = chunk else { break };
                    for ev in parser.push(&String::from_utf8_lossy(&chunk)) {
                        if ev.data.is_empty() {
                            continue;
                        }
                        if let Ok(v) = serde_json::from_str::<Value>(&ev.data) {
                            each_message(&v, |x| {
                                if x.get("id") == Some(&want_id) && x.get("method").is_none() {
                                    answered = true;
                                }
                                let _ = events.send(ChannelEvent::Message(x));
                            });
                        }
                        if answered {
                            return;
                        }
                    }
                }
                if !answered {
                    let _ = events.send(ChannelEvent::Message(json!({
                        "jsonrpc": "2.0", "id": want_id,
                        "error": {"code": -32000, "message": "The server closed the answer stream before answering"}
                    })));
                }
            });
            return Ok(());
        }
        let mut text = String::new();
        while let Some(chunk) = resp.body.next().await {
            if let Ok(chunk) = chunk {
                text.push_str(&String::from_utf8_lossy(&chunk));
            }
        }
        if !text.trim().is_empty() {
            let v: Value =
                serde_json::from_str(&text).map_err(|e| ChannelError::Message(e.to_string()))?;
            let events = self.events.clone();
            each_message(&v, |x| {
                let _ = events.send(ChannelEvent::Message(x));
            });
        }
        Ok(())
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let sid = std::mem::take(&mut *self.session.lock().unwrap());
        if !sid.is_empty() {
            self.end_session(sid);
        }
    }
    fn set_protocol_version(&self, version: &str) {
        *self.protocol.lock().unwrap() = Some(version.to_string());
    }
}

// Legacy HTTP+SSE (2024-11-05): long GET stream, endpoint event gives the
// POST URL, which must be same-origin or credentials would leak.
pub struct SseChannel {
    server: McpServer,
    route_id: String,
    http: Arc<dyn HttpTransport>,
    events: mpsc::UnboundedSender<ChannelEvent>,
    endpoint: Mutex<String>,
    abort: Mutex<Option<oneshot::Sender<()>>>,
}
impl SseChannel {
    pub fn new(
        server: McpServer,
        route_id: String,
        http: Arc<dyn HttpTransport>,
        events: mpsc::UnboundedSender<ChannelEvent>,
    ) -> Self {
        Self {
            server,
            route_id,
            http,
            events,
            endpoint: Mutex::new(String::new()),
            abort: Mutex::new(None),
        }
    }
}
#[async_trait]
impl Channel for SseChannel {
    async fn open(&self) -> Result<(), ChannelError> {
        let url = self.server.url.clone().unwrap_or_default();
        let mut headers = vec![("accept".into(), "text/event-stream".into())];
        headers.extend(server_headers(&self.server));
        // No per-request deadline on the long-lived stream; close() aborts.
        let mut resp = self
            .http
            .execute(
                &self.route_id,
                HttpRequest {
                    method: "GET".into(),
                    url: url.clone(),
                    headers,
                    body: None,
                },
                Duration::from_secs(24 * 3600),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(ChannelError::Message(
                if resp.status == 401 || resp.status == 403 {
                    format!("The server refused the credentials (HTTP {})", resp.status)
                } else {
                    format!("The server answered HTTP {}", resp.status)
                },
            ));
        }
        let (ready_tx, ready_rx) = oneshot::channel::<Result<String, String>>();
        let (abort_tx, mut abort_rx) = oneshot::channel::<()>();
        *self.abort.lock().unwrap() = Some(abort_tx);
        let events = self.events.clone();
        tokio::spawn(async move {
            let mut parser = SseParser::default();
            let mut ready_tx = Some(ready_tx);
            loop {
                tokio::select! {
                    _ = &mut abort_rx => return,
                    chunk = resp.body.next() => {
                        let Some(chunk) = chunk else { break };
                        let Ok(chunk) = chunk else { break };
                        for ev in parser.push(&String::from_utf8_lossy(&chunk)) {
                            if ev.event == "endpoint" {
                                match url::Url::parse(&url).and_then(|base| base.join(ev.data.trim())) {
                                    Ok(target) => {
                                        let same_origin = url::Url::parse(&url)
                                            .map(|base| base.origin() == target.origin())
                                            .unwrap_or(false);
                                        if !same_origin {
                                            if let Some(tx) = ready_tx.take() {
                                                let _ = tx.send(Err("The server asked for messages on another site; refused".into()));
                                            }
                                            return;
                                        }
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(Ok(target.to_string()));
                                        }
                                    }
                                    Err(e) => {
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(Err(e.to_string()));
                                        }
                                        return;
                                    }
                                }
                            } else if !ev.data.is_empty() {
                                if let Ok(v) = serde_json::from_str::<Value>(&ev.data) {
                                    each_message(&v, |x| {
                                        let _ = events.send(ChannelEvent::Message(x));
                                    });
                                }
                            }
                        }
                    }
                }
            }
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(
                    "The server closed the event stream before it was ready".into(),
                ));
            } else {
                let _ = events.send(ChannelEvent::Closed(
                    "The server closed the event stream".into(),
                ));
            }
        });
        let endpoint = ready_rx.await.map_err(|_| {
            ChannelError::Message("The server closed the event stream before it was ready".into())
        })??;
        *self.endpoint.lock().unwrap() = endpoint;
        Ok(())
    }
    async fn send(&self, msg: &Msg, timeout: Option<Duration>) -> Result<(), ChannelError> {
        let mut headers = vec![("content-type".into(), "application/json".into())];
        headers.extend(server_headers(&self.server));
        let endpoint = self.endpoint.lock().unwrap().clone();
        let resp = self
            .http
            .execute(
                &self.route_id,
                HttpRequest {
                    method: "POST".into(),
                    url: endpoint,
                    headers,
                    body: Some(serde_json::to_vec(msg).unwrap_or_default()),
                },
                timeout.unwrap_or(Duration::from_secs(30)),
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(ChannelError::Message(format!(
                "The server answered HTTP {}",
                resp.status
            )));
        }
        Ok(())
    }
    fn close(&self) {
        if let Some(tx) = self.abort.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

// Local program over stdio. POLYGATE_* secrets are never passed on.
pub struct StdioChannel {
    server: McpServer,
    events: mpsc::UnboundedSender<ChannelEvent>,
    log: Arc<dyn Fn(String) + Send + Sync>,
    child: Mutex<Option<tokio::process::Child>>,
    stdin: tokio::sync::Mutex<Option<tokio::process::ChildStdin>>,
}

/// Windows `.cmd`/`.bat` shim quoting (original `quote`): `%` doubled so
/// cmd.exe never expands variables, quotes escaped per CRT rules.
pub fn quote_cmd_arg(a: &str) -> String {
    let safe = a.replace('%', "%%");
    if safe
        .chars()
        .any(|c| c.is_whitespace() || "\"&|<>^%".contains(c))
    {
        let mut out = String::from("\"");
        let mut backslashes = 0;
        for c in safe.chars() {
            if c == '\\' {
                backslashes += 1;
                out.push(c);
            } else if c == '"' {
                out.push_str(&"\\".repeat(backslashes + 1));
                out.push('"');
                backslashes = 0;
            } else {
                backslashes = 0;
                out.push(c);
            }
        }
        out.push_str(&"\\".repeat(backslashes));
        out.push('"');
        out
    } else {
        safe
    }
}

impl StdioChannel {
    pub fn new(
        server: McpServer,
        events: mpsc::UnboundedSender<ChannelEvent>,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Self {
        Self {
            server,
            events,
            log,
            child: Mutex::new(None),
            stdin: tokio::sync::Mutex::new(None),
        }
    }
}
#[async_trait]
impl Channel for StdioChannel {
    async fn open(&self) -> Result<(), ChannelError> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
        let command = self.server.command.clone().unwrap_or_default();
        let args = self.server.args.clone().unwrap_or_default();
        let mut cmd;
        #[cfg(windows)]
        {
            // Native .exe/.com spawn directly; shims go through cmd.exe with
            // explicit quoting. (Resolution via PATH mirrors Bun.which.)
            let resolved = which_windows(&command);
            let direct = resolved.as_deref().is_some_and(|r| {
                r.to_lowercase().ends_with(".exe") || r.to_lowercase().ends_with(".com")
            });
            if direct {
                cmd = tokio::process::Command::new(resolved.unwrap());
                cmd.args(&args);
            } else {
                let line = std::iter::once(&command)
                    .chain(args.iter())
                    .map(|a| quote_cmd_arg(a))
                    .collect::<Vec<_>>()
                    .join(" ");
                cmd = tokio::process::Command::new("cmd.exe");
                cmd.args(["/d", "/s", "/c", &line]);
            }
        }
        #[cfg(not(windows))]
        {
            cmd = tokio::process::Command::new(&command);
            cmd.args(&args);
            cmd.process_group(0);
        }
        cmd.env_clear();
        for (k, v) in std::env::vars() {
            if !k.starts_with("POLYGATE_") {
                cmd.env(k, v);
            }
        }
        if let Some(env) = &self.server.env {
            for (k, v) in env {
                cmd.env(k, v);
            }
        }
        if let Some(cwd) = &self.server.cwd {
            cmd.current_dir(cwd);
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(false);
        #[cfg(windows)]
        {
            // Original: windowsHide:true — no console window for
            // stdio MCP servers spawned from the GUI shell.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| ChannelError::Message(format!("Could not start \"{command}\": {e}")))?;
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        *self.stdin.lock().await = child.stdin.take();
        *self.child.lock().unwrap() = Some(child);

        let events = self.events.clone();
        let log = self.log.clone();
        let name = self.server.name.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(line) {
                        Ok(v) => each_message(&v, |x| {
                            let _ = events.send(ChannelEvent::Message(x));
                        }),
                        Err(_) => log(format!("{name}: {}", &line[..line.len().min(500)])),
                    }
                }
            }
            let _ = events.send(ChannelEvent::Closed("The program exited".into()));
        });
        let log = self.log.clone();
        let name = self.server.name.clone();
        tokio::spawn(async move {
            // Rate-limited in the original (20 lines/min); the log sink owns
            // rate limiting here — every line is forwarded trimmed.
            let mut reader = BufReader::new(stderr);
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = reader.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                {
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = buf.drain(..=pos).collect();
                        let line = String::from_utf8_lossy(&line).trim().to_string();
                        if !line.is_empty() {
                            log(format!("{name}: {}", &line[..line.len().min(500)]));
                        }
                    }
                    if buf.len() > 8192 {
                        let line = String::from_utf8_lossy(&buf).trim().to_string();
                        buf.clear();
                        if !line.is_empty() {
                            log(format!("{name}: {line}"));
                        }
                    }
                }
            }
        });
        Ok(())
    }
    async fn send(&self, msg: &Msg, _timeout: Option<Duration>) -> Result<(), ChannelError> {
        use tokio::io::AsyncWriteExt;
        let mut stdin = self.stdin.lock().await;
        let Some(stdin) = stdin.as_mut() else {
            return Err("The program is not running".into());
        };
        let mut line = serde_json::to_vec(msg).unwrap_or_default();
        line.push(b'\n');
        stdin
            .write_all(&line)
            .await
            .map_err(|e| ChannelError::Message(format!("The program is not running ({e})")))?;
        stdin
            .flush()
            .await
            .map_err(|e| ChannelError::Message(format!("The program is not running ({e})")))
    }
    fn close(&self) {
        let child = self.child.lock().unwrap().take();
        if let Some(mut child) = child {
            #[cfg(windows)]
            {
                if let Some(pid) = child.id() {
                    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
                    let mut cmd =
                        std::process::Command::new(format!("{root}\\System32\\taskkill.exe"));
                    cmd.args(["/pid", &pid.to_string(), "/T", "/F"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());
                    {
                        use std::os::windows::process::CommandExt as _;
                        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                        cmd.creation_flags(CREATE_NO_WINDOW);
                    }
                    let status = cmd.status();
                    if status.map(|s| !s.success()).unwrap_or(true) {
                        let _ = child.start_kill();
                    }
                }
            }
            #[cfg(not(windows))]
            {
                if let Some(pid) = child.id() {
                    // SIGTERM to the whole process group (original semantics).
                    let _ = std::process::Command::new("kill")
                        .args(["-TERM", &format!("-{pid}")])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                } else {
                    let _ = child.start_kill();
                }
            }
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
        }
    }
}

#[cfg(windows)]
fn which_windows(command: &str) -> Option<String> {
    if command.contains('\\') || command.contains('/') {
        return Some(command.to_string());
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for ext in [".exe", ".com", ".cmd", ".bat", ""] {
            let candidate = dir.join(format!("{command}{ext}"));
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

// ---------------------------------------------------------------- client

type Pending = HashMap<i64, oneshot::Sender<Result<Value, RpcError>>>;

pub struct McpClient {
    channel: Arc<dyn Channel>,
    pending: Arc<Mutex<Pending>>,
    next: AtomicI64,
    closed: Arc<AtomicBool>,
    pub info: Mutex<Option<Value>>,
    version: String,
    on_tools_changed: Arc<dyn Fn() + Send + Sync>,
}

impl McpClient {
    /// `on_tools_changed` / `on_closed` mirror the original callbacks.
    pub fn new(
        channel: Arc<dyn Channel>,
        mut events: mpsc::UnboundedReceiver<ChannelEvent>,
        on_tools_changed: Arc<dyn Fn() + Send + Sync>,
        on_closed: Arc<dyn Fn(String) + Send + Sync>,
        version: String,
    ) -> Arc<Self> {
        let client = Arc::new(Self {
            channel,
            pending: Arc::new(Mutex::new(HashMap::new())),
            next: AtomicI64::new(1),
            closed: Arc::new(AtomicBool::new(false)),
            info: Mutex::new(None),
            version,
            on_tools_changed,
        });
        let weak = Arc::downgrade(&client);
        tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                let Some(client) = weak.upgrade() else { return };
                match event {
                    ChannelEvent::Message(m) => client.on_message(m).await,
                    ChannelEvent::Closed(why) => {
                        let was_closed = client.closed.swap(true, Ordering::SeqCst);
                        client.fail_all(&why);
                        if !was_closed {
                            client.channel.close();
                            on_closed(why);
                        }
                    }
                }
            }
        });
        client
    }

    async fn on_message(&self, m: Msg) {
        let id = m.get("id").cloned();
        let method = m.get("method").and_then(Value::as_str).map(str::to_string);
        if let (Some(id), None) = (&id, &method) {
            if !id.is_null() {
                if let Some(tx) = id
                    .as_i64()
                    .and_then(|id| self.pending.lock().unwrap().remove(&id))
                {
                    let result = match m.get("error") {
                        Some(e) => Err(RpcError::new(
                            e.get("code").and_then(Value::as_i64).unwrap_or(-32000),
                            e.get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("The server reported an error"),
                        )),
                        None => Ok(m.get("result").cloned().unwrap_or(Value::Null)),
                    };
                    let _ = tx.send(result);
                }
                return;
            }
        }
        if let (Some(method), Some(id)) = (&method, &id) {
            if !id.is_null() {
                // Server-initiated requests: ping + empty roots only.
                let reply = match method.as_str() {
                    "ping" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
                    "roots/list" => {
                        json!({"jsonrpc": "2.0", "id": id, "result": {"roots": []}})
                    }
                    other => json!({"jsonrpc": "2.0", "id": id,
                        "error": {"code": -32601, "message": format!("Polygate does not support {other}")}}),
                };
                let _ = self.channel.send(&reply, None).await;
                return;
            }
        }
        if method.as_deref() == Some("notifications/tools/list_changed") {
            (self.on_tools_changed)();
        }
    }

    fn fail_all(&self, why: &str) {
        let pending: Vec<_> = self.pending.lock().unwrap().drain().collect();
        for (_, tx) in pending {
            let _ = tx.send(Err(RpcError::new(-32000, why)));
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, RequestError> {
        if self.is_closed() {
            return Err(RequestError::Message("Disconnected".into()));
        }
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        if let Err(e) = self.channel.send(&msg, Some(timeout)).await {
            self.pending.lock().unwrap().remove(&id);
            return Err(match e {
                ChannelError::SessionExpired => RequestError::SessionExpired,
                ChannelError::Message(m) => RequestError::Message(m),
            });
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result.map_err(RequestError::Rpc),
            Ok(Err(_)) => Err(RequestError::Message("Disconnected".into())),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": id, "reason": "Timed out in Polygate"}});
                let _ = self.channel.send(&cancel, None).await;
                Err(RequestError::Message(format!(
                    "No answer within {} s",
                    (timeout.as_millis() as f64 / 1000.0).round() as u64
                )))
            }
        }
    }

    pub async fn connect(&self, timeout: Duration) -> Result<(), RequestError> {
        tokio::time::timeout(timeout, self.channel.open())
            .await
            .map_err(|_| {
                RequestError::Message(format!(
                    "Not ready within {} s",
                    (timeout.as_millis() as f64 / 1000.0).round() as u64
                ))
            })?
            .map_err(|e| RequestError::Message(e.to_string()))?;
        if self.is_closed() {
            return Err(RequestError::Message("Disconnected".into()));
        }
        let info = self
            .request(
                "initialize",
                json!({
                    "protocolVersion": PROTOCOLS[0],
                    "capabilities": {"roots": {"listChanged": false}},
                    "clientInfo": {"name": "Polygate", "title": "Polygate MCP hub", "version": self.version}
                }),
                timeout,
            )
            .await?;
        let negotiated = info
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|v| PROTOCOLS.contains(v))
            .unwrap_or(PROTOCOLS[0]);
        self.channel.set_protocol_version(negotiated);
        *self.info.lock().unwrap() = Some(info);
        let _ = self
            .channel
            .send(
                &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                None,
            )
            .await;
        Ok(())
    }

    pub async fn list_tools(&self, timeout: Duration) -> Result<Vec<McpTool>, RequestError> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let r = self.request("tools/list", params, timeout).await?;
            if let Some(list) = r.get("tools").and_then(Value::as_array) {
                for t in list {
                    if t.get("name").and_then(Value::as_str).is_some() {
                        if let Ok(tool) = serde_json::from_value::<McpTool>(t.clone()) {
                            tools.push(tool);
                        }
                    }
                }
            }
            cursor = r
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(tools)
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.fail_all("Disconnected");
        self.channel.close();
    }
}

#[derive(Debug)]
pub enum RequestError {
    Rpc(RpcError),
    Message(String),
    SessionExpired,
}
impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc(e) => write!(f, "{}", e.message),
            Self::Message(m) => write!(f, "{m}"),
            Self::SessionExpired => write!(f, "The server ended the session"),
        }
    }
}
impl std::error::Error for RequestError {}

#[cfg(test)]
mod tests {
    use super::quote_cmd_arg;
    #[test]
    fn cmd_quoting_doubles_percent_and_escapes() {
        assert_eq!(quote_cmd_arg("npx"), "npx");
        assert_eq!(quote_cmd_arg("%PATH%"), "\"%%PATH%%\"");
        assert_eq!(quote_cmd_arg("a b"), "\"a b\"");
        assert_eq!(quote_cmd_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_cmd_arg("a&b"), "\"a&b\"");
    }
}
