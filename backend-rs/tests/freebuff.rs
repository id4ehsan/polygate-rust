//! Freebuff provider: catalog (compiled + dynamic), account pool,
//! Ed25519 device signing, gzip, wire translation, bearer/web chat
//! against a mock upstream, probe, admin routes, workspace/device
//! helpers. Offline only (127.0.0.1 mock). One sequential async test:
//! pool/catalog/session/login runtime state is process-global.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method};
use backend_rs::admin_freebuff;
use backend_rs::config::Config;
use backend_rs::gateway::AppState;
use backend_rs::providers::{ChatRequest, RouteClient};
use backend_rs::providers_freebuff as fb;
use futures::StreamExt;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone)]
struct MockResp {
    status: u16,
    content_type: String,
    body: String,
}
fn resp(status: u16, content_type: &str, body: impl Into<String>) -> MockResp {
    MockResp {
        status,
        content_type: content_type.into(),
        body: body.into(),
    }
}
fn json_resp(body: Value) -> MockResp {
    resp(200, "application/json", body.to_string())
}

type MockRoutes = Arc<Mutex<Vec<(String, VecDeque<MockResp>)>>>;

#[derive(Clone, Default)]
struct Mock {
    routes: MockRoutes,
    seen: Arc<Mutex<Vec<Value>>>,
}
impl Mock {
    fn on(&self, prefix: &str, responses: Vec<MockResp>) {
        self.routes
            .lock()
            .unwrap()
            .push((prefix.to_string(), responses.into()));
    }
    fn seen_matching(&self, needle: &str) -> Vec<Value> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["path"].as_str().unwrap_or_default().contains(needle))
            .cloned()
            .collect()
    }
}
async fn start_mock(mock: Mock) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let mock = mock.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 8192];
                let header_end = loop {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut headers = serde_json::Map::new();
                let mut content_length = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        if key == "content-length" {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                        headers.insert(key, json!(v.trim()));
                    }
                }
                while buf.len() < header_end + content_length {
                    match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = String::from_utf8_lossy(
                    &buf[header_end..(header_end + content_length).min(buf.len())],
                )
                .to_string();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let path = parts.next().unwrap_or_default().to_string();
                mock.seen.lock().unwrap().push(json!({
                    "method": method, "path": path,
                    "headers": Value::Object(headers), "body": body,
                }));
                let response = {
                    let mut routes = mock.routes.lock().unwrap();
                    let mut found = None;
                    for (prefix, queue) in routes.iter_mut() {
                        if path.starts_with(prefix.as_str()) {
                            found = if queue.len() > 1 {
                                queue.pop_front()
                            } else {
                                queue.front().cloned()
                            };
                            break;
                        }
                    }
                    found.unwrap_or_else(|| {
                        resp(
                            404,
                            "application/json",
                            r#"{"error":{"message":"mock: no route"}}"#,
                        )
                    })
                };
                let reason = match response.status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    409 => "Conflict",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let out = format!(
                    "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    response.status,
                    reason,
                    response.content_type,
                    response.body.len(),
                    response.body
                );
                let _ = socket.write_all(out.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

fn settings_with(base: &str, accounts: Value) -> Value {
    json!({
        "providers": [
            { "id": "freebuff", "name": "Freebuff", "kind": "freebuff",
              "enabled": true, "baseUrl": "https://freebuff.com",
              "apiKey": "", "models": [], "routeId": "direct" },
        ],
        "routes": [
            { "id": "direct", "name": "Direct", "kind": "direct",
              "url": "", "enabled": true, "models": [] },
        ],
        "routeId": "direct",
        "freebuff": {
            "accounts": accounts,
            "transportMode": "auto",
            "baseUrl": base,
            "webHost": base,
            "catalogEnabled": true,
            "deviceSigningEnabled": false,
            "compressRequests": false,
            "multiSession": true,
            "installId": "11111111-2222-4333-8444-555555555555",
        },
    })
}
fn bearer_account(token: &str) -> Value {
    json!({
        "id": fb::cred_id(token), "name": "pat-1", "kind": "bearer",
        "token": token, "enabled": true, "addedAt": 1, "status": "unknown",
    })
}
fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
async fn collect_body(body: backend_rs::providers::ByteStream) -> String {
    let mut body = body;
    let mut out = String::new();
    while let Some(chunk) = body.next().await {
        out.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
    }
    out
}

#[test]
fn freebuff_units() {
    fb::reset_runtime_for_tests();
    let now = 1_767_225_600_000; // fixed instant
                                 // Compiled catalog + resolve + efforts.
    let entries = fb::catalog_entries(None, &[], now);
    assert!(entries.len() >= 20, "compiled models: {}", entries.len());
    assert!(entries.iter().any(|e| e["id"] == "z-ai/glm-5.3-flash"));
    assert_eq!(
        fb::resolve_model("z-ai/glm-5.3-flash", &[], now),
        "z-ai/glm-5.3-flash"
    );
    assert_eq!(
        fb::resolve_model("", &[], now),
        "deepseek/deepseek-v4-flash"
    );
    assert!(fb::supports_reasoning("z-ai/glm-5.3-flash"));
    let ws = fb::catalog_entries(Some("deepseek/deepseek-v4-flash"), &[], now);
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0]["tool_call"], false);

    // Pool CRUD / import / export / public shapes (no secrets).
    let mut settings = settings_with("http://127.0.0.1:9", json!([]));
    let (account, created) =
        fb::add_account(&mut settings, "pat-secret-token-123", None, None, now).unwrap();
    assert!(created);
    assert_eq!(account["kind"], "bearer");
    let (_, created_again) = fb::add_account(
        &mut settings,
        "pat-secret-token-123",
        Some("renamed"),
        None,
        now,
    )
    .unwrap();
    assert!(!created_again);
    let (cookie, _) = fb::add_account(
        &mut settings,
        "__Secure-next-auth.session-token=cookie-secret-value",
        None,
        None,
        now,
    )
    .unwrap();
    assert_eq!(cookie["kind"], "cookie");
    let imported = fb::import_accounts(
        &mut settings,
        &json!("pat-imported-token-456\n# comment\n"),
        now,
    )
    .unwrap();
    assert_eq!(imported["added"], 1);
    let public = fb::public_account(&account, now);
    let public_text = public.to_string();
    assert!(
        !public_text.contains("pat-secret-token-123"),
        "token leaked: {public_text}"
    );
    assert!(public["tokenHint"].as_str().unwrap().contains("..."));
    let public_settings = fb::public_settings(&settings).to_string();
    assert!(!public_settings.contains("cookie-secret-value"));
    let exported = fb::export_accounts(&settings, now);
    assert_eq!(exported["format"], "polygate-freebuff-accounts");
    assert!(exported.to_string().contains("pat-secret-token-123"));
    let availability = fb::availability(&settings, now);
    assert_eq!(availability["total"], 3);
    assert_eq!(availability["bearerCount"], 2);
    assert_eq!(availability["cookieCount"], 1);
    fb::remove_account(&mut settings, &fb::s(&cookie, "id")).unwrap();
    assert_eq!(fb::accounts(&settings).len(), 2);

    // Circuit breaker transitions.
    let mut breaker = fb::CircuitBreaker::default();
    for _ in 0..4 {
        breaker.record_failure("boom", now);
    }
    assert_eq!(breaker.state, "open");
    assert!(!breaker.can_allow(now));
    assert!(breaker.can_allow(now + 61_000));

    // Ed25519 known-answer (seed 00..1f; vector generated with
    // OpenSSL pkeyutl, cross-checked against RFC 8032 algorithm).
    let seed: [u8; 32] =
        hex_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
    let public = fb::ed25519::public_key(&seed);
    assert_eq!(
        public.to_vec(),
        hex_bytes("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
    );
    let signature = fb::ed25519::sign(&seed, b"abc");
    assert_eq!(
        signature.to_vec(),
        hex_bytes(
            "cc46d62d3754f41754b27b6ea2cb2c272bafa7a5a1f6062bd060f414e50caaeac2da66ad39cef4424a90236ea907b7d8057e3443dc5abfc9986967ee7213a407",
        )
    );
    assert!(fb::ed25519::verify(&public, b"abc", &signature));
    assert!(!fb::ed25519::verify(&public, b"x", &signature));

    // gzip framing.
    let plain = b"hello freebuff hello freebuff hello freebuff";
    let gz = fb::gzip_compress(plain);
    assert_eq!(&gz[..3], &[0x1f, 0x8b, 8]);
    let isize = u32::from_le_bytes(gz[gz.len() - 4..].try_into().unwrap());
    assert_eq!(isize as usize, plain.len());

    // Wire prepare + SSE tool translation.
    let body = json!({
        "model": "z-ai/glm-5.3-flash",
        "messages": [
            { "role": "system", "content": "be terse" },
            { "role": "user", "content": "read a.txt" },
        ],
        "tools": [{
            "type": "function",
            "function": { "name": "read_file", "parameters": { "type": "object" } },
        }],
    });
    let (prepared, plan) = fb::prepare_wire_payload(&body, Some("GLM"), now);
    let prepared_text = prepared.to_string();
    assert!(prepared_text.contains("Buffy"), "official prompt missing");
    assert!(prepared_text.contains("be terse"));
    assert!(
        prepared_text.contains("read_files"),
        "official tools missing"
    );
    let mut translator = fb::SseToolTranslator::new(plan);
    let upstream = concat!(
        "data: {\"id\":\"chatcmpl-1\",\"created\":1,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_files\",\"arguments\":\"{\\\"paths\\\":[\\\"a.txt\\\"]}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"created\":1,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let mut out = translator.push(upstream.as_bytes());
    out.push_str(&translator.finish());
    assert!(out.contains("read_file"), "client tool name: {out}");
    assert!(out.contains("a.txt"), "client args: {out}");
    assert!(out.contains("[DONE]"));

    // Workspace prompt validation + pending journal confinement.
    let cfg = json!({
        "enabled": true,
        "workspaceId": "11111111-2222-4333-8444-555555555555",
        "model": "deepseek/deepseek-v4-flash", "effort": "high",
    });
    let prompt = fb::extract_workspace_openai_prompt(
        &json!({
            "model": "deepseek/deepseek-v4-flash",
            "workspace_id": "11111111-2222-4333-8444-555555555555",
            "messages": [{ "role": "user", "content": "hi" }],
        }),
        &cfg,
        false,
    )
    .unwrap();
    assert_eq!(prompt, "hi");
    assert!(fb::extract_workspace_openai_prompt(
        &json!({ "messages": [{ "role": "system", "content": "x" }] }),
        &cfg,
        true,
    )
    .is_err());
    let state_dir = std::env::temp_dir().join(format!("fb-test-{}", std::process::id()));
    std::fs::create_dir_all(&state_dir).unwrap();
    assert!(fb::resolve_pending_path(&state_dir, Some("../escape.json")).is_err());
    assert!(fb::resolve_pending_path(&state_dir, Some("/etc/passwd")).is_err());
    let journal = fb::resolve_pending_path(&state_dir, None).unwrap();
    let _ = std::fs::remove_file(&journal);
    fb::write_pending_journal(&journal, "run-1", "ws-1").unwrap();
    assert!(fb::write_pending_journal(&journal, "run-2", "ws-1").is_err());
    assert_eq!(
        fb::read_pending_journal(&journal).unwrap()["runId"],
        "run-1"
    );
    assert!(fb::clear_pending_journal(&journal));

    // Device tools sandbox.
    let project = state_dir.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("a.txt"), "alpha\nbeta\n").unwrap();
    let read = fb::device_read_tools(&project, "read_file", &json!({ "path": "a.txt" })).unwrap();
    assert!(read.to_string().contains("alpha"));
    assert!(fb::device_read_tools(&project, "read_file", &json!({ "path": "../a.txt" })).is_err());
    assert!(fb::resolve_in_cwd(&project, "/etc/passwd", false).is_err());
    let search =
        fb::device_read_tools(&project, "code_search", &json!({ "pattern": "beta" })).unwrap();
    assert!(search.to_string().contains("a.txt"));
    let derived = fb::derive_device_binding(
        project.to_str().unwrap(),
        "11111111-2222-4333-8444-555555555555",
        "https://www.codebuff.com",
        "user-1",
    )
    .unwrap();
    assert!(fb::is_uuid(derived["bindingId"].as_str().unwrap()));
    assert_eq!(fb::cli_bind_proof("hash", "challenge").len(), 43);
    // Login deadline: live cli/code shape is epoch ms +1h; seconds,
    // string numerics and ISO must not instant-expire, and a past
    // value falls back to the original 10-minute lifetime.
    let now = 1_798_442_808_939i64;
    assert_eq!(fb::login_deadline_ms(&json!(now + 3_600_000), now), now + 3_600_000);
    assert_eq!(fb::login_deadline_ms(&json!((now + 3_600_000) / 1000), now), (now + 3_600_000) / 1000 * 1000);
    assert_eq!(fb::login_deadline_ms(&json!((now + 3_600_000).to_string()), now), now + 3_600_000);
    assert_eq!(fb::login_deadline_ms(&json!(now - 5_000), now), now + 600_000);
    assert_eq!(fb::login_deadline_ms(&Value::Null, now), now + 600_000);
    assert_eq!(fb::login_deadline_ms(&json!(now + 99 * 3_600_000), now), now + 7_200_000);
    // Confirm redirect must carry loopback_port + cli_bind and keep
    // auth_code/cli_flow (original hostedWithPort behaviour).
    let challenge = "a".repeat(43);
    let redirect = fb::cli_login_confirm_redirect(
        "https://www.codebuff.com/login?auth_code=xyz&cli_flow=flow-1#frag",
        "hash",
        &challenge,
        54321,
    );
    assert!(redirect.starts_with("https://www.codebuff.com/onboard?"), "{redirect}");
    assert!(redirect.contains("auth_code=xyz"), "{redirect}");
    assert!(redirect.contains("cli_flow=flow-1"), "{redirect}");
    assert!(redirect.contains("loopback_port=54321"), "{redirect}");
    assert!(redirect.contains(&format!("cli_bind={}", fb::cli_bind_proof("hash", &challenge))), "{redirect}");
    assert!(!redirect.contains("frag"), "{redirect}");
    // Auth moved to freebuff.com (Codebuff shut down, replaced by
    // Freebuff); stored legacy webHost values migrate, API base stays.
    assert_eq!(fb::auth_base_of(&json!({})), "https://freebuff.com");
    assert_eq!(
        fb::auth_base_of(&json!({"freebuff": {"webHost": "https://www.codebuff.com"}})),
        "https://freebuff.com"
    );
    assert_eq!(
        fb::auth_base_of(&json!({"freebuff": {"webHost": "https://www.freebuff.com/"}})),
        "https://freebuff.com"
    );
    assert_eq!(fb::codebuff_base_of(&json!({})), "https://www.codebuff.com");
}

#[tokio::test]
async fn freebuff_mock_upstream_and_admin() {
    fb::reset_runtime_for_tests();
    std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
    std::env::set_var("no_proxy", "127.0.0.1,localhost");
    let state_dir = std::env::temp_dir().join(format!("fb-test-async-{}", std::process::id()));
    std::fs::create_dir_all(&state_dir).unwrap();
    let mock = Mock::default();
    // Dynamic catalog.
    mock.on(
        "/api/v1/freebuff/models",
        vec![json_resp(json!({
            "protocol": 1, "version": "v1",
            "issuedAt": 1, "refreshAt": 9999999999999i64,
            "fetchId": "fetch-1", "recommendedKey": "glm-live",
            "rows": [{
                "key": "glm-live", "handle": "fbm1.abc123",
                "displayName": "GLM Live", "access": "open",
                "contextWindow": 200000, "efforts": ["low", "high"],
            }],
        }))],
    );
    // Session admission / runs / completions.
    mock.on(
        "/api/v1/freebuff/session/admission",
        vec![json_resp(json!({
            "status": "active", "instanceId": "inst-1",
            "expiresAt": "2999-01-01T00:00:00.000Z",
        }))],
    );
    mock.on(
        "/api/v1/freebuff/session",
        vec![json_resp(
            json!({ "status": "active", "instanceId": "inst-1" }),
        )],
    );
    mock.on(
        "/api/v1/agent-runs",
        vec![
            json_resp(json!({ "run_id": "run-1" })),
            json_resp(json!({ "ok": true })),
        ],
    );
    let sse = concat!(
        "data: {\"id\":\"chatcmpl-1\",\"created\":1,\"model\":\"fbm1.abc123\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello \"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"created\":1,\"model\":\"fbm1.abc123\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_files\",\"arguments\":\"{\\\"paths\\\":[\\\"a.txt\\\"]}\"}}]},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"created\":1,\"model\":\"fbm1.abc123\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    mock.on(
        "/api/v1/chat/completions",
        vec![resp(200, "text/event-stream", sse)],
    );
    // Probe endpoints.
    mock.on(
        "/api/v1/me",
        vec![json_resp(
            json!({ "id": "user-1", "email": "a@example.com" }),
        )],
    );
    mock.on(
        "/api/v1/freebuff/streak",
        vec![json_resp(json!({ "streak": 3, "todayUsed": true }))],
    );
    mock.on(
        "/api/v1/freebuff/cloud-turns",
        vec![json_resp(json!({ "cloudTurns": true, "arm": "a" }))],
    );
    // Web cookie chat.
    mock.on(
        "/api/chat/stream",
        vec![resp(
            200,
            "text/event-stream",
            "data: {\"type\":\"delta\",\"text\":\"web hello\"}\n\ndata: {\"type\":\"done\"}\n\n",
        )],
    );
    // Login code/poll.
    mock.on(
        "/api/auth/cli/code",
        vec![json_resp(json!({
            "loginUrl": "https://freebuff.com/login?x=1",
            "fingerprintHash": "hash-123",
            "expiresAt": 9999999999999i64,
        }))],
    );
    mock.on(
        "/api/auth/cli/status",
        vec![json_resp(json!({
            "user": { "authToken": "pat-login-token-789", "email": "b@example.com", "id": "user-2" },
        }))],
    );
    let base = start_mock(mock.clone()).await;

    let token = "pat-secret-token-123";
    let settings = settings_with(&base, json!([bearer_account(token)]));
    let shared: backend_rs::providers::SharedSettings = Arc::new(Mutex::new(settings.clone()));
    let client = RouteClient::direct();
    let account = bearer_account(token);

    // Catalog fetch + target resolution + entries.
    let outcome = fb::catalog_fetch_for_account(&client, &settings, &state_dir, &account).await;
    assert!(
        matches!(outcome, fb::CatalogOutcome::Ok(_)),
        "catalog fetch failed"
    );
    let target = fb::resolve_catalog_target(&settings, &account, "glm-live", fb_now());
    assert!(target.catalog_mode);
    assert_eq!(target.wire_model, "fbm1.abc123");
    assert_eq!(target.fetch_id.as_deref(), Some("fetch-1"));
    let entries = fb::catalog(
        &shared,
        &json!({ "kind": "freebuff" }),
        &json!({ "id": "direct", "kind": "direct" }),
    )
    .await
    .unwrap();
    assert!(
        entries.iter().any(|e| e["id"] == "glm-live"),
        "live row missing: {entries:?}"
    );
    assert!(fb::is_catalog_stale_error(
        &json!({ "error": "freebuff_catalog_stale" })
    ));

    // Bearer chat end-to-end (catalog handle on the wire).
    let persist: fb::PersistFn = Arc::new(|| {});
    let req = ChatRequest {
        provider: json!({ "id": "freebuff", "kind": "freebuff" }),
        model: json!({ "id": "glm-live", "upstreamId": "glm-live", "output": 16384 }),
        chat: json!({
            "model": "glm-live",
            "messages": [{ "role": "user", "content": "read a.txt" }],
            "tools": [{
                "type": "function",
                "function": { "name": "read_file", "parameters": { "type": "object" } },
            }],
            "stream": true,
        }),
        route: json!({ "id": "direct", "kind": "direct" }),
        session: String::new(),
        request_id: "req-1".into(),
        protocol: "chat".into(),
        raw_body: json!({}),
        workspace_id: String::new(),
        client_stream: true,
    };
    let response = fb::chat_with(&client, &shared, &state_dir, &persist, req)
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        response.account_id.as_deref(),
        Some(fb::cred_id(token).as_str())
    );
    let text = collect_body(response.body).await;
    assert!(text.contains("hello"), "chat text: {text}");
    assert!(text.contains("read_file"), "translated tool: {text}");
    assert!(text.contains("[DONE]"));
    let completions = mock.seen_matching("/api/v1/chat/completions");
    assert_eq!(completions.len(), 1);
    let sent: Value = serde_json::from_str(completions[0]["body"].as_str().unwrap()).unwrap();
    assert_eq!(sent["model"], "fbm1.abc123");
    assert_eq!(sent["codebuff_metadata"]["run_id"], "run-1");
    assert_eq!(sent["codebuff_metadata"]["cost_mode"], "free");
    // FINISH run is spawned at stream end; give it a moment.
    for _ in 0..50 {
        if mock.seen_matching("/api/v1/agent-runs").len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        mock.seen_matching("/api/v1/agent-runs").len() >= 2,
        "run not finished"
    );

    // Probe.
    let probe = fb::probe_account(&client, &shared, &state_dir, &account).await;
    assert_eq!(probe["ok"], true, "probe: {probe}");
    let snapshot = shared.lock().unwrap().clone();
    let stored = &fb::accounts(&snapshot)[0];
    assert_eq!(stored["email"], "a@example.com");
    assert_eq!(stored["streak"]["streak"], 3);

    // Web-cookie chat.
    let cookie = "__Secure-next-auth.session-token=cookie-secret-value";
    let mut web_settings = settings_with(
        &base,
        json!([{
            "id": fb::cred_id(cookie), "name": "web-1", "kind": "cookie",
            "token": cookie, "enabled": true, "addedAt": 1, "status": "unknown",
        }]),
    );
    web_settings["freebuff"]["transportMode"] = json!("web_cookie");
    let web_shared: backend_rs::providers::SharedSettings = Arc::new(Mutex::new(web_settings));
    let req = ChatRequest {
        provider: json!({ "id": "freebuff", "kind": "freebuff" }),
        model: json!({ "id": "z-ai/glm-5.3-flash", "upstreamId": "z-ai/glm-5.3-flash" }),
        chat: json!({
            "model": "z-ai/glm-5.3-flash",
            "messages": [{ "role": "user", "content": "hi" }],
            "stream": true,
        }),
        route: json!({ "id": "direct", "kind": "direct" }),
        session: String::new(),
        request_id: "req-2".into(),
        protocol: "chat".into(),
        raw_body: json!({}),
        workspace_id: String::new(),
        client_stream: true,
    };
    let response = fb::chat_with(&client, &web_shared, &state_dir, &persist, req)
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    let text = collect_body(response.body).await;
    assert!(text.contains("web hello"), "web chat: {text}");

    // Login code/poll primitives.
    let code = fb::cli_login_code(&client, &settings).await.unwrap();
    let hosted = fb::s(&code, "hostedLoginUrl");
    let cli_flow = hosted.rsplit("cli_flow=").next().unwrap_or("");
    assert_eq!(cli_flow.len(), 36, "cli_flow is a UUID: {hosted}");
    let user = fb::cli_login_poll_once(
        &client,
        &settings,
        &fb::s(&code, "fingerprintId"),
        &fb::s(&code, "fingerprintHash"),
        &code["expiresAt"],
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(user["authToken"], "pat-login-token-789");

    // Admin routes via handle() directly (router wiring is coordinator-side).
    let config = Config::from_lookup(|key| match key {
        "POLYGATE_STATE" => Some(state_dir.to_string_lossy().to_string()),
        _ => None,
    });
    let admin_settings = settings_with(&base, json!([bearer_account(token)]));
    let state = AppState::new(
        config,
        [7u8; 32],
        "test-admin-token-123".into(),
        admin_settings,
    );
    let call = |method: Method, path: &'static str, body: Value| {
        let state = state.clone();
        async move {
            let result = admin_freebuff::handle(
                &state,
                &method,
                path,
                "",
                &HeaderMap::new(),
                &Bytes::from(body.to_string()),
                true,
            )
            .await
            .expect("freebuff admin route");
            match result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                    (
                        status,
                        serde_json::from_slice::<Value>(&bytes).unwrap_or(json!({})),
                    )
                }
                Err(e) => (e.status, json!({ "error": e.message })),
            }
        }
    };
    let (status, payload) = call(Method::GET, "/admin/freebuff", json!({})).await;
    assert_eq!(status, 200);
    assert!(
        !payload.to_string().contains(token),
        "admin payload leaked token"
    );
    assert_eq!(payload["pool"]["total"], 1);
    let (status, payload) = call(
        Method::POST,
        "/admin/freebuff/add",
        json!({ "token": "pat-second-token-999" }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(payload["created"], true);
    assert_eq!(payload["pool"]["total"], 2);
    let (status, exported) = call(Method::POST, "/admin/freebuff/export", json!({})).await;
    assert_eq!(status, 200);
    assert!(exported.to_string().contains("pat-second-token-999"));
    let (status, payload) = call(
        Method::POST,
        "/admin/freebuff/settings",
        json!({ "transportMode": "bearer", "keepalive": true }),
    )
    .await;
    assert_eq!(status, 200, "settings patch: {payload}");
    assert_eq!(payload["settings"]["transportMode"], "bearer");
    let (status, _) = call(
        Method::POST,
        "/admin/freebuff/settings",
        json!({ "transportMode": "bogus" }),
    )
    .await;
    assert_eq!(status, 400);
    let (status, payload) = call(Method::GET, "/admin/freebuff/login/status", json!({})).await;
    assert_eq!(status, 200);
    assert!(payload["login"]["state"].is_string());
    let (status, _) = call(Method::POST, "/admin/freebuff/nope", json!({})).await;
    assert_eq!(status, 404);
    let second_id = fb::cred_id("pat-second-token-999");
    let (status, payload) = call(
        Method::POST,
        "/admin/freebuff/remove",
        json!({ "id": second_id }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(payload["pool"]["total"], 1);
}

fn fb_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
