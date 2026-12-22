#![allow(clippy::field_reassign_with_default)]
//! Offline tests: mock downstream (in-process channel + loopback HTTP/SSE),
//! hub dispatch, HTTP surface, management validation, naming, rmcp glue.

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use mcp_rs::builtin::BuiltinProvider;
use mcp_rs::channel::{
    Channel, ChannelError, ChannelEvent, HttpRequest, HttpResponse, HttpTransport,
    ReqwestTransport, RpcError, SseParser,
};
use mcp_rs::hub::{AccessControl, Hub, HubDeps, Principal};
use mcp_rs::naming::{hub_name, sha1_hex};
use mcp_rs::types::{
    clean_server, parse_import, slug, Directory, McpServer, McpSettings, TransportKind,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tower::ServiceExt;

// ------------------------------------------------------------ mocks

struct TestDirectory;
impl Directory for TestDirectory {
    fn key_exists(&self, id: &str) -> bool {
        ["key1", "agentkey"].contains(&id)
    }
    fn route_kind(&self, id: &str) -> Option<String> {
        match id {
            "direct" => Some("direct".into()),
            "relay1" => Some("relay".into()),
            _ => None,
        }
    }
    fn default_route(&self) -> String {
        "direct".into()
    }
}

struct TestAccess;
impl AccessControl for TestAccess {
    fn authenticate(&self, headers: &[(String, String)]) -> Result<Principal, (u16, String)> {
        let auth = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        match auth.as_str() {
            "Bearer good" => Ok(Principal::new("key1", "main", false, "good")),
            "Bearer agent" => Ok(Principal::new("agentkey", "agent", true, "agent")),
            _ => Err((401, "A client API key is required".into())),
        }
    }
    fn check_access(&self, _principal: &Principal) -> Result<(), RpcError> {
        Ok(())
    }
}

struct TestBuiltins;
#[async_trait]
impl BuiltinProvider for TestBuiltins {
    async fn call(&self, name: &str, _args: &Value) -> Result<Value, String> {
        match name {
            "gateway_status" => Ok(json!({"version": "0.7.2", "usableModels": 3})),
            "test_route" => {
                Err("No route with that id or name. Call list_routes to see them.".into())
            }
            _ => Ok(json!([])),
        }
    }
}

/// In-process downstream MCP server speaking the 4-method surface.
struct MockChannel {
    events: mpsc::UnboundedSender<ChannelEvent>,
    tools: Vec<Value>,
    fail_call: bool,
}
#[async_trait]
impl Channel for MockChannel {
    async fn open(&self) -> Result<(), ChannelError> {
        Ok(())
    }
    async fn send(&self, msg: &Value, _timeout: Option<Duration>) -> Result<(), ChannelError> {
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = msg.get("id").cloned();
        let reply = |result: Value| {
            let _ = self.events.send(ChannelEvent::Message(
                json!({"jsonrpc": "2.0", "id": id, "result": result}),
            ));
        };
        match method {
            "initialize" => reply(json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1"}
            })),
            "tools/list" => reply(json!({"tools": self.tools})),
            "tools/call" => {
                if self.fail_call {
                    let _ = self.events.send(ChannelEvent::Message(json!({
                        "jsonrpc": "2.0", "id": id,
                        "error": {"code": -32000, "message": "boom"}
                    })));
                } else {
                    reply(json!({
                        "content": [{"type": "text", "text": "echo"}],
                        "structuredContent": {"echo": msg.pointer("/params/arguments")}
                    }));
                }
            }
            "ping" => reply(json!({})),
            _ => {}
        }
        Ok(())
    }
    fn close(&self) {}
}

#[allow(clippy::field_reassign_with_default)]
fn server(id: &str, name: &str) -> McpServer {
    McpServer {
        id: id.into(),
        name: name.into(),
        title: None,
        enabled: true,
        transport: TransportKind::Http,
        url: Some("http://127.0.0.1:9/mcp".into()),
        headers: None,
        command: None,
        args: None,
        env: None,
        cwd: None,
        route_id: Some("direct".into()),
        timeout_sec: None,
        keys: None,
        disabled_tools: None,
        created: None,
    }
}

fn hub_with(tools: Vec<Value>, config: McpSettings) -> Arc<Hub> {
    Hub::new(
        HubDeps {
            directory: Arc::new(TestDirectory),
            access: Arc::new(TestAccess),
            builtins: Arc::new(TestBuiltins),
            http: Arc::new(ReqwestTransport::new().unwrap()),
            version: "0.7.2".into(),
            log: Arc::new(|_, _| {}),
            channel_factory: Some(Arc::new(move |_server, _route, tx| {
                Arc::new(MockChannel {
                    events: tx,
                    tools: tools.clone(),
                    fail_call: false,
                }) as Arc<dyn Channel>
            })),
        },
        config,
    )
}

fn echo_tools() -> Vec<Value> {
    vec![
        json!({"name": "echo", "description": "Echo", "inputSchema": {"type": "object", "properties": {}}}),
        json!({"name": "secret_tool", "inputSchema": {"type": "object"}}),
    ]
}

// ------------------------------------------------------------ tests

#[test]
fn sha1_vectors_and_hub_names() {
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(hub_name("srv", "echo"), "srv__echo");
    assert_eq!(hub_name("srv", "a/b c"), "srv__a_b_c");
    let long = hub_name("srv", &"x".repeat(100));
    assert_eq!(long.len(), 64);
    assert_eq!(hub_name("srv", &"x".repeat(100)), long);
}

#[tokio::test]
async fn hub_list_and_call_with_builtins() {
    let mut cfg = McpSettings::default();
    cfg.servers = vec![server("s1", "mock")];
    let hub = hub_with(echo_tools(), cfg);
    let principal = Principal::new("key1", "main", false, "good");
    let tools = hub.list_tools(&principal, "").await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert!(names.contains(&"polygate__gateway_status"), "{names:?}");
    assert!(names.contains(&"mock__echo"), "{names:?}");
    assert_eq!(
        names.iter().filter(|n| n.starts_with("polygate__")).count(),
        25
    );

    let result = hub
        .call_tool(
            "mock__echo",
            &json!({"a": 1}),
            Some(&principal),
            "",
            "client",
        )
        .await
        .unwrap();
    assert_eq!(result["structuredContent"]["echo"]["a"], 1);

    let status = hub
        .call_tool(
            "polygate__gateway_status",
            &json!({}),
            Some(&principal),
            "",
            "client",
        )
        .await
        .unwrap();
    assert_eq!(status["structuredContent"]["usableModels"], 3);
    assert!(status["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("0.7.2"));

    // Tool failure -> isError result, unknown tool -> protocol error.
    let failed = hub
        .call_tool(
            "polygate__test_route",
            &json!({"route": "x"}),
            Some(&principal),
            "",
            "client",
        )
        .await
        .unwrap();
    assert_eq!(failed["isError"], true);
    // Prefix fallback (original): mock__nope reaches the downstream,
    // whose error would be an isError result; a name with no known
    // server prefix is the protocol error.
    let unknown = hub
        .call_tool("nope__x", &json!({}), Some(&principal), "", "client")
        .await
        .unwrap_err();
    assert_eq!(unknown.code, -32602);

    // Scoped listing uses bare names.
    let scoped = hub.list_tools(&principal, "mock").await.unwrap();
    assert!(scoped.iter().any(|t| t.name == "echo"));
    assert!(!scoped.iter().any(|t| t.name.starts_with("polygate__")));
}

#[tokio::test]
async fn agent_consent_fingerprint() {
    let mut cfg = McpSettings::default();
    cfg.servers = vec![server("s1", "mock")];
    let hub = hub_with(echo_tools(), cfg.clone());
    let principal = Principal::new("key1", "main", false, "good");
    let _ = hub.list_tools(&principal, "").await.unwrap(); // connect

    let catalog = hub.agent_catalog(Some(("agentkey", true)));
    let mock = catalog["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "s1")
        .unwrap()
        .clone();
    let echo = mock["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "echo")
        .unwrap()
        .clone();
    let selections = hub
        .validate_agent_selection(
            &json!([{"server": "s1", "tool": "echo", "fingerprint": echo["fingerprint"]}]),
            Some(("agentkey", true)),
        )
        .unwrap();
    assert_eq!(selections.len(), 1);
    // Stale fingerprint refused.
    assert!(hub
        .validate_agent_selection(
            &json!([{"server": "s1", "tool": "echo", "fingerprint": "deadbeef"}]),
            Some(("agentkey", true)),
        )
        .is_err());

    cfg.agent_tools = Some(selections);
    hub.sync(cfg);
    let agent = Principal::new("agentkey", "agent", true, "agent");
    let tools = hub.list_tools(&agent, "").await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert!(names.contains(&"mock__echo"), "{names:?}");
    assert!(!names.contains(&"mock__secret_tool"), "{names:?}");
    let denied = hub
        .call_tool("mock__secret_tool", &json!({}), Some(&agent), "", "client")
        .await
        .unwrap_err();
    assert_eq!(denied.code, -32602);
}

#[tokio::test]
async fn http_surface_batch_sessions_and_methods() {
    let mut cfg = McpSettings::default();
    cfg.servers = vec![server("s1", "mock")];
    let hub = hub_with(echo_tools(), cfg);
    let app = mcp_rs::http::router(hub);

    let post = |body: Value| {
        Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("authorization", "Bearer good")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // initialize: session header + tools-only capabilities
    let resp = app
        .clone()
        .oneshot(post(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "t", "version": "1"}}})))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("mcp-session-id"));
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(
        body["result"]["capabilities"],
        json!({"tools": {"listChanged": false}})
    );

    // batch: ping + unknown method + notification
    let resp = app
        .clone()
        .oneshot(post(json!([
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        ])))
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body.as_array().unwrap().len(), 2);
    assert_eq!(body[1]["error"]["code"], -32601);

    // GET 405, DELETE 204, OPTIONS 204, unauthenticated 401
    for (method, want) in [
        ("GET", StatusCode::METHOD_NOT_ALLOWED),
        ("DELETE", StatusCode::NO_CONTENT),
        ("OPTIONS", StatusCode::NO_CONTENT),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/mcp")
                    .header("authorization", "Bearer good")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), want, "{method}");
    }
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn management_validation() {
    let cfg = McpSettings::default();
    let dir = TestDirectory;
    // Relay route refused
    let err = clean_server(
        &json!({"name": "x", "transport": "http", "url": "https://example.com/mcp", "routeId": "relay1"}),
        None, false, &cfg, &dir, "id1".into(), 0,
    )
    .unwrap_err();
    assert!(err.message.contains("Relays only forward"), "{err}");
    // Local program from web dashboard refused
    let err = clean_server(
        &json!({"name": "x", "transport": "stdio", "command": "npx"}),
        None,
        false,
        &cfg,
        &dir,
        "id1".into(),
        0,
    )
    .unwrap_err();
    assert_eq!(err.status, 403);
    assert_eq!(err.code, Some("local_mcp_not_allowed"));
    // ...but allowed locally
    let ok = clean_server(
        &json!({"name": "x", "transport": "stdio", "command": "npx", "args": ["-y", "srv"]}),
        None,
        true,
        &cfg,
        &dir,
        "id1".into(),
        0,
    )
    .unwrap();
    assert_eq!(ok.command.as_deref(), Some("npx"));
    // Reserved name, bad name, stale keys
    assert!(clean_server(
        &json!({"name": "polygate", "transport": "http", "url": "https://e.com"}),
        None,
        false,
        &cfg,
        &dir,
        "id".into(),
        0,
    )
    .is_err());
    let err = clean_server(
        &json!({"name": "x", "transport": "http", "url": "https://e.com", "keys": ["gone"]}),
        None,
        false,
        &cfg,
        &dir,
        "id".into(),
        0,
    )
    .unwrap_err();
    assert_eq!(err.code, Some("stale_keys"));
    // Masked header keeps saved value; renamed masked header refused
    let mut saved = server("s1", "mock");
    saved.headers = Some(
        [("Authorization".into(), "Bearer secret".into())]
            .into_iter()
            .collect(),
    );
    let ok = clean_server(
        &json!({"name": "mock", "transport": "http", "url": "http://127.0.0.1:9/mcp",
                 "headers": {"Authorization": "••••••••"}}),
        Some(&saved),
        false,
        &cfg,
        &dir,
        "id".into(),
        0,
    )
    .unwrap();
    assert_eq!(ok.headers.unwrap()["Authorization"], "Bearer secret");
    assert!(clean_server(
        &json!({"name": "mock", "transport": "http", "url": "http://127.0.0.1:9/mcp",
                 "headers": {"X-Other": "••••••••"}}),
        Some(&saved),
        false,
        &cfg,
        &dir,
        "id".into(),
        0,
    )
    .is_err());
    // slug + import formats
    assert_eq!(slug("My Server!", &[]), "my-server");
    assert_eq!(slug("polygate", &[]), "polygate-tools");
    let imported = parse_import(&json!({"mcpServers": {
        "a": {"command": "npx", "args": ["-y", "x"]},
        "b": {"url": "https://e.com/sse"},
        "c": {"url": "https://e.com/mcp"}
    }}))
    .unwrap();
    assert_eq!(imported.len(), 3);
    assert!(imported.iter().any(|v| v["transport"] == "stdio"));
    assert!(imported.iter().any(|v| v["transport"] == "sse"));
    assert!(imported.iter().any(|v| v["transport"] == "http"));
}

#[test]
fn sse_parser_blocks() {
    let mut p = SseParser::default();
    let events = p.push("event: endpoint\ndata: /messages?sid=1\n\ndata: {\"a\":1}\r\n\r\n");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event, "endpoint");
    assert_eq!(events[0].data, "/messages?sid=1");
    assert_eq!(events[1].data, "{\"a\":1}");
    // Split across chunks
    let mut p = SseParser::default();
    assert!(p.push("data: hel").is_empty());
    let events = p.push("lo\n\n");
    assert_eq!(events[0].data, "hello");
}

// Loopback legacy SSE downstream through the real SseChannel + rmcp Transport.
#[tokio::test]
async fn legacy_sse_loopback_and_rmcp_transport() {
    use axum::response::sse::{Event, Sse};
    use axum::routing::{get, post};
    use futures::stream;
    use rmcp::transport::Transport;

    let seen: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let app = axum::Router::new()
        .route(
            "/sse",
            get(|| async {
                let events = stream::iter(vec![
                    Ok::<_, std::convert::Infallible>(
                        Event::default().event("endpoint").data("/messages"),
                    ),
                    Ok(Event::default().data(
                        json!({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}})
                            .to_string(),
                    )),
                ]);
                Sse::new(events)
            }),
        )
        .route(
            "/messages",
            post(move |body: String| {
                let seen = seen2.clone();
                async move {
                    seen.lock()
                        .unwrap()
                        .push(serde_json::from_str(&body).unwrap_or_default());
                    StatusCode::ACCEPTED
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let mut srv = server("s1", "legacy");
    srv.transport = TransportKind::Sse;
    srv.url = Some(format!("http://{addr}/sse"));
    let transport = mcp_rs::rmcp_glue::LegacySseTransport::connect(
        srv,
        "direct".into(),
        Arc::new(ReqwestTransport::new().unwrap()),
    )
    .await
    .unwrap();
    let mut transport = transport;
    // Receive the initialize result pushed on the stream.
    let msg = tokio::time::timeout(Duration::from_secs(5), transport.receive())
        .await
        .unwrap()
        .expect("message");
    let value = serde_json::to_value(&msg).unwrap();
    assert_eq!(value["result"]["protocolVersion"], "2024-11-05");
    transport.close().await.unwrap();
}

// Streamable HTTP downstream over loopback (real HttpChannel via hub factory=None path
// is covered by ReqwestTransport direct-route refusal + session handling unit below).
#[tokio::test]
async fn reqwest_transport_refuses_non_direct_route() {
    let transport = ReqwestTransport::new().unwrap();
    let err = transport
        .execute(
            "warp",
            HttpRequest {
                method: "POST".into(),
                url: "http://127.0.0.1:9/mcp".into(),
                headers: vec![],
                body: Some(b"{}".to_vec()),
            },
            Duration::from_secs(1),
        )
        .await
        .err()
        .unwrap();
    assert!(err.contains("refusing to send direct"), "{err}");
    let _ = HttpResponse {
        status: 200,
        headers: vec![],
        body: Box::pin(futures::stream::empty()),
    };
}

#[test]
fn rmcp_handler_info_is_tools_only() {
    use rmcp::ServerHandler;
    let hub = hub_with(echo_tools(), McpSettings::default());
    let handler = mcp_rs::rmcp_glue::HubHandler::new(
        hub,
        Principal::new("key1", "main", false, "good"),
        String::new(),
    );
    let info = handler.get_info();
    assert!(info.capabilities.tools.is_some());
    assert!(info.capabilities.resources.is_none());
    assert!(info.capabilities.prompts.is_none());
    let versions: Vec<String> = handler
        .supported_protocol_versions()
        .iter()
        .map(|v| v.as_str().to_string())
        .collect();
    assert_eq!(versions, vec!["2025-06-18", "2025-03-26", "2024-11-05"]);
}

#[tokio::test]
async fn stdio_downstream_real_process_env_stripped() {
    std::env::set_var("POLYGATE_TEST_SECRET", "should-not-leak");
    let mut cfg = McpSettings::default();
    let mut srv = server("s1", "stdio");
    srv.transport = TransportKind::Stdio;
    srv.url = None;
    srv.command = Some("python3".into());
    srv.args = Some(vec![concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mock_mcp.py"
    )
    .into()]);
    cfg.servers = vec![srv];
    let hub = Hub::new(
        HubDeps {
            directory: Arc::new(TestDirectory),
            access: Arc::new(TestAccess),
            builtins: Arc::new(TestBuiltins),
            http: Arc::new(ReqwestTransport::new().unwrap()),
            version: "0.7.2".into(),
            log: Arc::new(|_, _| {}),
            channel_factory: None,
        },
        cfg,
    );
    let principal = Principal::new("key1", "main", false, "good");
    let tools = hub.list_tools(&principal, "").await.unwrap();
    assert!(tools.iter().any(|t| t.name == "stdio__echo"), "{tools:?}");
    let result = hub
        .call_tool("stdio__echo", &json!({}), Some(&principal), "", "client")
        .await
        .unwrap();
    assert_eq!(result["content"][0]["text"], "ok");
    hub.stop();
    std::env::remove_var("POLYGATE_TEST_SECRET");
}
