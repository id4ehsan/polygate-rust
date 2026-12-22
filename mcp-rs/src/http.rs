//! The `/mcp` endpoint (original `handleMcp`), as an axum Router the
//! coordinator merges into the gateway.
//!
//! This is deliberately NOT rmcp's `StreamableHttpService`: that service
//! enforces strict sessions and single-message POST bodies, while Polygate
//! accepts JSON-RPC batches of 1–100 and issues session ids it never
//! validates (research/mcp.md traps 1–2). Changing that is a client-visible
//! behaviour change for Bob to approve, not a porting detail. The dispatch
//! underneath is shared with the rmcp `ServerHandler`
//! ([`crate::rmcp_glue::HubHandler`]), so mounting the rmcp service later
//! is a routing change, not a rewrite.

use crate::channel::RpcError;
use crate::hub::{now_ms, Hub, Principal};
use crate::types::PROTOCOLS;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const BODY_CAP: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct McpHttpState {
    hub: Arc<Hub>,
    sessions: Arc<Mutex<HashMap<String, Session>>>,
}
struct Session {
    #[allow(dead_code)]
    key_id: String,
    #[allow(dead_code)]
    client: String,
    last: i64,
}

pub fn router(hub: Arc<Hub>) -> Router {
    let state = McpHttpState {
        hub,
        sessions: Arc::new(Mutex::new(HashMap::new())),
    };
    Router::new()
        .route("/mcp", any(handle_root))
        .route("/mcp/", any(handle_root))
        .route("/mcp/{scope}", any(handle_scope))
        .with_state(state)
}

async fn handle_root(
    State(state): State<McpHttpState>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle(state, method, headers, body, String::new()).await
}
async fn handle_scope(
    State(state): State<McpHttpState>,
    Path(scope): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle(state, method, headers, body, scope).await
}

fn cors(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert("access-control-allow-origin", "*".parse().unwrap());
    h.insert(
        "access-control-allow-headers",
        "authorization, content-type, x-api-key, mcp-session-id, mcp-protocol-version, last-event-id"
            .parse()
            .unwrap(),
    );
    h.insert(
        "access-control-allow-methods",
        "GET, POST, DELETE, OPTIONS".parse().unwrap(),
    );
    h.insert(
        "access-control-expose-headers",
        "mcp-session-id".parse().unwrap(),
    );
    resp
}

fn gateway_error(status: u16, code: &str, message: &str) -> Response {
    cors(
        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            axum::Json(json!({"error": {"type": code, "message": message}})),
        )
            .into_response(),
    )
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn new_session_id() -> String {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        // Session ids are never validated; fall back to time+pid mixing.
        let seed = (now_ms() as u64) ^ (std::process::id() as u64) << 32;
        b[..8].copy_from_slice(&seed.to_be_bytes());
        b[8..].copy_from_slice(&seed.rotate_left(17).to_be_bytes());
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
        b[13], b[14], b[15]
    )
}

async fn handle(
    state: McpHttpState,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    scope: String,
) -> Response {
    if method == Method::OPTIONS {
        return cors(StatusCode::NO_CONTENT.into_response());
    }
    let hub = &state.hub;
    let cfg = hub.config();
    if !cfg.enabled {
        return gateway_error(
            404,
            "mcp_disabled",
            "The MCP hub is turned off. Turn it on in Polygate, on the MCP page.",
        );
    }
    let header_pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
        .collect();
    let principal: Principal = match hub.deps().access.authenticate(&header_pairs) {
        Ok(p) => p,
        Err((status, message)) => return gateway_error(status, "unauthorized", &message),
    };
    if !scope.is_empty() && scope != "polygate" && !cfg.servers.iter().any(|s| s.name == scope) {
        return gateway_error(
            404,
            "not_found",
            &format!("No MCP server named \"{scope}\" on this hub"),
        );
    }
    // No server-initiated stream: tool changes are picked up on re-list.
    if method == Method::GET {
        let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
        resp.headers_mut()
            .insert(header::ALLOW, "POST, DELETE".parse().unwrap());
        return cors(resp);
    }
    if method == Method::DELETE {
        if let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            state.sessions.lock().unwrap().remove(sid);
        }
        return cors(StatusCode::NO_CONTENT.into_response());
    }
    if method != Method::POST {
        let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
        resp.headers_mut()
            .insert(header::ALLOW, "POST, DELETE".parse().unwrap());
        return cors(resp);
    }
    if body.len() > BODY_CAP {
        return gateway_error(413, "request_too_large", "Request exceeds 4 MiB");
    }
    let parsed: Value = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() || v.is_array() => v,
        _ => {
            return cors(
                (
                    StatusCode::BAD_REQUEST,
                    axum::Json(rpc_error(Value::Null, -32700, "The body is not JSON")),
                )
                    .into_response(),
            )
        }
    };
    let is_batch = parsed.is_array();
    let messages: Vec<Value> = if is_batch {
        parsed.as_array().cloned().unwrap_or_default()
    } else {
        vec![parsed]
    };
    if is_batch && (messages.is_empty() || messages.len() > 100) {
        return cors(
            (
                StatusCode::BAD_REQUEST,
                axum::Json(rpc_error(
                    Value::Null,
                    -32600,
                    "A batch must contain 1–100 requests",
                )),
            )
                .into_response(),
        );
    }
    let mut out: Vec<Value> = Vec::new();
    let mut session_id = String::new();
    for m in &messages {
        let id = m.get("id").cloned();
        let method_name = m.get("method").and_then(Value::as_str);
        if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || method_name.is_none() {
            if let Some(id) = id {
                out.push(rpc_error(id, -32600, "Invalid request"));
            }
            continue;
        }
        let Some(id) = id.filter(|i| !i.is_null()) else {
            continue; // notification: no answer
        };
        let method_name = method_name.unwrap();
        let result: Result<Value, RpcError> = async {
            hub.deps().access.check_access(&principal)?;
            if !hub.config().enabled {
                return Err(RpcError::new(-32602, "The MCP hub is switched off"));
            }
            match method_name {
                "initialize" => {
                    let asked = m
                        .pointer("/params/protocolVersion")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let client = [
                        m.pointer("/params/clientInfo/name").and_then(Value::as_str),
                        m.pointer("/params/clientInfo/version")
                            .and_then(Value::as_str),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                    let client = if client.is_empty() {
                        "An MCP client".to_string()
                    } else {
                        client
                    };
                    session_id = new_session_id();
                    {
                        let mut sessions = state.sessions.lock().unwrap();
                        sessions.insert(
                            session_id.clone(),
                            Session {
                                key_id: principal.key_id.clone(),
                                client: client.clone(),
                                last: now_ms(),
                            },
                        );
                        if sessions.len() > 2000 {
                            let now = now_ms();
                            sessions.retain(|_, s| now - s.last <= 86_400_000);
                            while sessions.len() > 2000 {
                                if let Some(oldest) = sessions
                                    .iter()
                                    .min_by_key(|(_, s)| s.last)
                                    .map(|(k, _)| k.clone())
                                {
                                    sessions.remove(&oldest);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                    (hub.deps().log)(
                        "info",
                        format!(
                            "{client} connected to {} with key \"{}\"",
                            if scope.is_empty() {
                                "the hub".to_string()
                            } else {
                                format!("/mcp/{scope}")
                            },
                            principal.key_name
                        ),
                    );
                    Ok(json!({
                        "protocolVersion": if PROTOCOLS.contains(&asked) { asked } else { PROTOCOLS[0] },
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {
                            "name": if scope.is_empty() { "polygate".to_string() } else { format!("polygate-{scope}") },
                            "title": if scope.is_empty() { "Polygate MCP hub".to_string() } else { format!("{scope} via Polygate") },
                            "version": hub.deps().version,
                        },
                        "instructions": if scope.is_empty() {
                            json!("Tools from the MCP servers connected to Polygate. Each name starts with its server, as in server__tool; polygate__ tools report on the gateway itself.")
                        } else { Value::Null },
                    }))
                }
                "ping" => Ok(json!({})),
                "tools/list" => {
                    let tools = hub.list_tools(&principal, &scope).await?;
                    Ok(json!({"tools": serde_json::to_value(tools).unwrap_or_default()}))
                }
                "tools/call" => {
                    let name = m
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if name.is_empty() {
                        return Err(RpcError::new(-32602, "Tool name missing"));
                    }
                    if let Some(sid) = headers
                        .get("mcp-session-id")
                        .and_then(|v| v.to_str().ok())
                    {
                        if let Some(s) = state.sessions.lock().unwrap().get_mut(sid) {
                            s.last = now_ms();
                        }
                    }
                    let args = m
                        .pointer("/params/arguments")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    hub.call_tool(name, &args, Some(&principal), &scope, "client")
                        .await
                }
                other => Err(RpcError::new(
                    -32601,
                    format!("Polygate does not offer {other}"),
                )),
            }
        }
        .await;
        match result {
            Ok(result) => out.push(json!({"jsonrpc": "2.0", "id": id, "result": result})),
            Err(e) => out.push(rpc_error(id, e.code, &e.message)),
        }
    }
    if out.is_empty() {
        return cors(StatusCode::ACCEPTED.into_response());
    }
    let payload = if is_batch {
        Value::Array(out)
    } else {
        out.into_iter().next().unwrap()
    };
    let mut resp = axum::Json(payload).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    if !session_id.is_empty() {
        resp.headers_mut()
            .insert("mcp-session-id", session_id.parse().unwrap());
    }
    cors(resp)
}
