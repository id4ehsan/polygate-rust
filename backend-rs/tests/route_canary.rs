//! Free-provider canary (transport.ts canaryResponse/checkChat) and
//! route-test chat check wiring. Offline scripted upstream.

use axum::body::Body;
use axum::http::Request;
use backend_rs::background::{check_chat_detailed, unfinished_reason};
use backend_rs::config::Config;
use backend_rs::gateway::{router, AppState};
use backend_rs::providers::{
    BoxFuture, CatalogRequest, ChatRequest, ChatResponse, RelayDiagnostics, Upstream, UpstreamError,
};
use bytes::Bytes;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

#[derive(Clone)]
enum Mode {
    Ok,
    Incomplete,
    Status(u16, String, Option<String>),
    /// Status answer carrying an `x-relay-runtime` (None = relay did
    /// not report one), plus egress/instance diagnostics.
    StatusRelay(u16, String, Option<String>, Option<&'static str>),
    Fail,
    ModelErrorThenOk,
}

struct Mock {
    mode: Mode,
    calls: Arc<Mutex<Vec<Value>>>,
}
impl Upstream for Mock {
    fn chat<'a>(&'a self, req: ChatRequest) -> BoxFuture<'a, Result<ChatResponse, UpstreamError>> {
        let mode = self.mode.clone();
        let n = {
            let mut c = self.calls.lock().unwrap();
            c.push(
                json!({"provider": req.provider["id"], "model": req.model["id"],
                          "route": req.route["id"], "chat": req.chat,
                          "session": req.session, "request_id": req.request_id}),
            );
            c.len()
        };
        Box::pin(async move {
            let resp = |status: u16,
                        text: String,
                        retry: Option<String>,
                        relay: RelayDiagnostics| ChatResponse {
                account_id: None,
                relay,
                status,
                content_type: "text/event-stream".into(),
                retry_after: retry,
                body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(text)) })),
            };
            let plain = RelayDiagnostics::default();
            match mode {
                Mode::Ok => Ok(resp(200, "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".into(), None, plain)),
                Mode::Incomplete => Ok(resp(200, "data: {\"choices\":[{\"delta\":{\"content\":\"O\"}}]}\n\n".into(), None, plain)),
                Mode::Status(s, t, r) => Ok(resp(s, t, r, plain)),
                Mode::StatusRelay(s, t, r, runtime) => Ok(resp(
                    s,
                    t,
                    r,
                    RelayDiagnostics::from_header_values(
                        runtime,
                        Some("203.0.113.7"),
                        Some("inst42"),
                    ),
                )),
                Mode::Fail => Err(UpstreamError::Transport("connection refused".into())),
                Mode::ModelErrorThenOk if n == 1 => {
                    Ok(resp(404, "model gone".into(), None, plain))
                }
                Mode::ModelErrorThenOk => Ok(resp(200, "data: [DONE]\n\n".into(), None, plain)),
            }
        })
    }
    fn catalog<'a>(
        &'a self,
        _r: CatalogRequest,
    ) -> BoxFuture<'a, Result<Vec<Value>, UpstreamError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

fn settings() -> Value {
    json!({
        "enabled": true, "routeId": "direct",
        "providers": [
            {"id":"opencode","name":"OpenCode Free","kind":"free","enabled":true,"baseUrl":"","apiKey":"","models":[],"routeId":""},
            {"id":"mine","name":"Mine","kind":"openai","enabled":true,"baseUrl":"","apiKey":"sk-x","models":[],"routeId":""}
        ],
        "routes": [{"id":"direct","name":"Direct connection","kind":"direct","url":"","enabled":true,"models":[],"exhaustedUntil":9999999999999i64}],
        "keys": [{"id":"k1","name":"Local","value":"pg_fixture","enabled":true,"limit":0}],
        "admin": {"epoch": 0}
    })
}
fn model(id: &str, pid: &str) -> Value {
    json!({"id":id,"upstreamId":id,"providerId":pid,"name":id,"context":128000,"output":4096,
           "reasoning":false,"tools":true,"state":"available","latency":100,"score":80,
           "priority":100,"failCount":0,"cooldownUntil":0,"checkedAt":0,"error":""})
}
fn state(mode: Mode, models: Vec<Value>) -> (AppState, Arc<Mutex<Vec<Value>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        "POLYGATE_NO_DISCOVERY" => Some("1".into()),
        _ => None,
    });
    let st = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings())
        .with_models(models)
        .with_upstream(Arc::new(Mock {
            mode,
            calls: calls.clone(),
        }));
    (st, calls)
}
fn route(st: &AppState) -> Value {
    st.settings_snapshot()["routes"][0].clone()
}
/// The stored route, judged as a relay (same id, so exhaustion
/// bookkeeping lands on it).
fn relay_route(st: &AppState) -> Value {
    let mut route = route(st);
    route["kind"] = json!("relay");
    route["name"] = json!("Vercel relay fra1 (fixture)");
    route["url"] = json!("https://relay.example");
    route
}
const FREE_LIMIT_BODY: &str = "{\"error\":{\"type\":\"FreeUsageLimitError\",\"message\":\"Free usage limit reached. Free models work in OpenCode\",\"code\":429}}";
fn free_models() -> Vec<Value> {
    vec![model("opencode/deepseek-v4.1-flash", "opencode")]
}

#[tokio::test]
async fn canary_ok_clears_mark_and_sends_exact_request() {
    let (st, calls) = state(Mode::Ok, free_models());
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "ok");
    assert_eq!(check.model.as_deref(), Some("opencode/deepseek-v4.1-flash"));
    assert!(check.unfinished.is_none());
    assert_eq!(
        st.settings_snapshot()["routes"][0]["exhaustedUntil"],
        json!(0)
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0]["chat"],
        json!({"messages":[{"role":"user","content":"Reply with OK."}],"max_tokens":8,"stream":true})
    );
    assert_eq!(calls[0]["route"], json!("direct"));
    assert!(calls[0]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("canary-"));
    assert!(calls[0]["session"]
        .as_str()
        .unwrap()
        .starts_with("polygate-"));
}

#[tokio::test]
async fn canary_incomplete_and_unfinished_parsing() {
    let (st, _) = state(Mode::Incomplete, free_models());
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "ok");
    assert_eq!(
        check.unfinished.as_deref(),
        Some("the answer ended before it was complete")
    );
    assert_eq!(
        unfinished_reason("data: {\"error\":{\"message\":\"boom  now\"}}\n").as_deref(),
        Some("the provider reported: boom now")
    );
    assert!(unfinished_reason("{\"choices\":[{\"finish_reason\":\"stop\"}]}").is_none());
}

#[tokio::test]
async fn canary_used_up_refused_and_unknown() {
    let (st, _) = state(
        Mode::Status(
            429,
            "{\"error\":{\"message\":\"FreeUsageLimit\"}}".into(),
            Some("3600".into()),
        ),
        free_models(),
    );
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "used-up");
    assert!(check.until.unwrap() > 0);

    let (st, _) = state(
        Mode::Status(429, "FreeUsageLimit".into(), None),
        free_models(),
    );
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "refused");
    assert!(check.note.unwrap().contains("without a retry time"));

    let (st, _) = state(Mode::Fail, free_models());
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "unknown");
    assert!(check.note.unwrap().contains("connection refused"));

    let (st, calls) = state(Mode::Ok, Vec::new());
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "unknown");
    assert_eq!(
        check.note.as_deref(),
        Some("no enabled OpenCode Free provider has an available model")
    );
    assert!(calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn canary_trusted_relay_runtime_is_used_up_not_refused() {
    // Bob's Vercel fra1 case: a Bun relay reporting x-relay-runtime
    // with a 429 + Retry-After is a used-up exit, judged like
    // Direct (transport.ts trustedRuntime) — not a refusal. The
    // advertised countdown is kept, not replaced by 15 minutes.
    for runtime in ["bun 1.4.4", "node-bun-ciphers 26.13.0", "Bun 1.4.4"] {
        let (st, _) = state(
            Mode::StatusRelay(
                429,
                FREE_LIMIT_BODY.into(),
                Some("3600".into()),
                Some(runtime),
            ),
            free_models(),
        );
        let check = check_chat_detailed(&st, &relay_route(&st), true).await;
        assert_eq!(check.chat, "used-up", "runtime {runtime}");
        let until = check.until.unwrap();
        assert!(until > 0);
        let note = check.note.unwrap();
        assert!(note.contains("HTTP 429"), "{note}");
        assert!(note.contains("FreeUsageLimitError"), "{note}");
        assert!(note.contains("Free usage limit reached"), "{note}");
        assert!(note.contains(runtime), "{note}");
        assert!(note.contains("trusted Bun-cipher runtime"), "{note}");
        assert!(note.contains("egress 203.0.113.7"), "{note}");
        assert!(note.contains("another relay region/exit"), "{note}");
        assert!(note.contains("compare with Direct"), "{note}");
        assert!(note.contains("exit address"), "{note}");
        assert!(note.contains("not a relay connection failure"), "{note}");
        // Route status records the limit, not a refusal.
        let status = st.settings_snapshot()["routes"][0]["status"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!status.starts_with("Refused"), "{status}");
    }
}

#[tokio::test]
async fn canary_untrusted_or_missing_relay_runtime_is_refused() {
    // Cloudflare/Deno templates and a relay that reports no runtime
    // cannot be judged like Direct: refused, 15-minute recheck,
    // with the runtime verdict and detail in the note.
    for runtime in [Some("cloudflare-worker"), Some("deno-deploy"), None] {
        let (st, _) = state(
            Mode::StatusRelay(429, FREE_LIMIT_BODY.into(), Some("3600".into()), runtime),
            free_models(),
        );
        let check = check_chat_detailed(&st, &relay_route(&st), true).await;
        assert_eq!(check.chat, "refused", "runtime {runtime:?}");
        let note = check.note.unwrap();
        assert!(note.contains("HTTP 429"), "{note}");
        assert!(note.contains("FreeUsageLimitError"), "{note}");
        match runtime {
            Some(runtime) => {
                assert!(note.contains(runtime), "{note}");
                assert!(note.contains("not a trusted Bun-cipher runtime"), "{note}");
            }
            None => assert!(note.contains("not reported (unverified)"), "{note}"),
        }
        assert!(note.contains("rechecking in 15 minutes"), "{note}");
        assert!(note.contains("another relay region/exit"), "{note}");
        let status = st.settings_snapshot()["routes"][0]["status"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(status.starts_with("Refused"), "{status}");
    }
}

#[tokio::test]
async fn canary_no_retry_after_is_refused_with_detail_even_for_trusted_relay() {
    let (st, _) = state(
        Mode::StatusRelay(429, FREE_LIMIT_BODY.into(), None, Some("bun 1.4.4")),
        free_models(),
    );
    let check = check_chat_detailed(&st, &relay_route(&st), true).await;
    assert_eq!(check.chat, "refused");
    let note = check.note.unwrap();
    assert!(note.contains("HTTP 429"), "{note}");
    assert!(note.contains("FreeUsageLimitError"), "{note}");
    assert!(note.contains("without a retry time"), "{note}");
    assert!(note.contains("bun 1.4.4"), "{note}");
    assert!(note.contains("rechecking in 15 minutes"), "{note}");
    assert!(note.contains("Next step:"), "{note}");
}

#[tokio::test]
async fn canary_model_level_error_tries_next_model() {
    let (st, calls) = state(
        Mode::ModelErrorThenOk,
        vec![
            model("opencode/deepseek-v4.1-flash", "opencode"),
            model("opencode/glm-5.3-flash", "opencode"),
        ],
    );
    let check = check_chat_detailed(&st, &route(&st), true).await;
    assert_eq!(check.chat, "ok");
    assert_eq!(calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn route_test_provider_chat_check_wired() {
    // Loopback catalog for the chosen provider; chat via mock upstream.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "{\"data\":[]}";
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let (st, calls) = state(Mode::Ok, vec![model("mine/model-a", "mine")]);
    let mut settings = st.settings_snapshot();
    settings["providers"][1]["baseUrl"] = json!(format!("http://{addr}/v1"));
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let calls2 = calls.clone();
    let st = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
        .with_models(vec![model("mine/model-a", "mine")])
        .with_upstream(Arc::new(Mock {
            mode: Mode::Ok,
            calls: calls2,
        }));
    let app = router(st);
    let req = Request::builder()
        .method("POST")
        .uri("/admin/routes/test")
        .header("host", "127.0.0.1:4317")
        .header(
            "authorization",
            concat!("Bearer ", "test-admin", "-token-123"),
        )
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"id":"direct","providerId":"mine"}).to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["chat"], json!("ok"), "{v}");
    assert_eq!(v["provider"], json!("Mine"));
    assert!(
        v["summary"]
            .as_str()
            .unwrap()
            .contains("answered a small Mine chat request"),
        "{v}"
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
}

/// Route test through a relay route whose catalog answers on
/// loopback; the canary answer is scripted. Returns the JSON body.
async fn relay_route_test(mode: Mode) -> Value {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "{\"data\":[]}";
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let mut settings = settings();
    settings["routes"] = json!([{
        "id":"relay1","name":"Vercel relay fra1 (fixture)","kind":"relay",
        "url":format!("http://{addr}/relay"),"token":"fixture-token",
        "enabled":true,"models":[],"exhaustedUntil":0
    }]);
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        "POLYGATE_NO_DISCOVERY" => Some("1".into()),
        _ => None,
    });
    let st = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
        .with_models(free_models())
        .with_upstream(Arc::new(Mock {
            mode,
            calls: Arc::new(Mutex::new(Vec::new())),
        }));
    let app = router(st);
    let req = Request::builder()
        .method("POST")
        .uri("/admin/routes/test")
        .header("host", "127.0.0.1:4317")
        .header(
            "authorization",
            concat!("Bearer ", "test-admin", "-token-123"),
        )
        .header("content-type", "application/json")
        .body(Body::from(json!({"id":"relay1"}).to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn route_test_summary_surfaces_status_detail_runtime_and_next_step() {
    // Trusted Bun relay, 429 + Retry-After: used-up, and the
    // summary says why instead of a bare verdict.
    let v = relay_route_test(Mode::StatusRelay(
        429,
        FREE_LIMIT_BODY.into(),
        Some("3600".into()),
        Some("bun 1.4.4"),
    ))
    .await;
    assert_eq!(v["chat"], json!("used-up"), "{v}");
    assert_eq!(v["provider"], json!("OpenCode Free"));
    assert!(v["until"].as_i64().unwrap() > 0, "{v}");
    let summary = v["summary"].as_str().unwrap();
    for needle in [
        "Vercel relay fra1 (fixture): connected",
        "used up",
        "provider retry time",
        "HTTP 429",
        "FreeUsageLimitError",
        "Free usage limit reached",
        "bun 1.4.4",
        "trusted Bun-cipher runtime",
        "another relay region/exit",
        "compare with Direct",
        "exit address",
        "not a relay connection failure",
    ] {
        assert!(summary.contains(needle), "missing {needle:?}: {summary}");
    }

    // No Retry-After: refused, with the detail, the 15-minute
    // recheck and the next step in the summary.
    let v = relay_route_test(Mode::StatusRelay(
        429,
        FREE_LIMIT_BODY.into(),
        None,
        Some("bun 1.4.4"),
    ))
    .await;
    assert_eq!(v["chat"], json!("refused"), "{v}");
    let summary = v["summary"].as_str().unwrap();
    for needle in [
        "refused a chat request",
        "HTTP 429",
        "FreeUsageLimitError",
        "without a retry time",
        "rechecking in 15 minutes",
        "Next step:",
        "Recheck ",
    ] {
        assert!(summary.contains(needle), "missing {needle:?}: {summary}");
    }
}

#[tokio::test]
async fn agent_models_enabled_tool_model_appears_after_with_activity() {
    // Regression (Bob 2026-12-20): with_activity replaced the models
    // Arc, leaving the agent service reading the empty original —
    // "No model can run the agent yet" with a provider switched on.
    use backend_rs::activity::Activity;
    use backend_rs::agent_service::agent_models;
    let mut settings = settings();
    settings["providers"].as_array_mut().unwrap().push(json!(
        {"id":"off","name":"Off","kind":"openai","enabled":false,"baseUrl":"","apiKey":"","models":[],"routeId":""}));
    let models = vec![
        json!({"id":"opencode/deepseek-v4.1-flash","providerId":"opencode","name":"DeepSeek","context":128000,"output":4096,"reasoning":true,"tools":true,"state":"available"}),
        json!({"id":"opencode/no-tools","providerId":"opencode","name":"NoTools","context":1,"output":1,"reasoning":false,"tools":false,"state":"available"}),
        json!({"id":"off/model","providerId":"off","name":"OffModel","context":1,"output":1,"reasoning":false,"tools":true,"state":"available"}),
        json!({"id":"opencode/gone","providerId":"opencode","name":"Gone","context":1,"output":1,"reasoning":false,"tools":true,"state":"unavailable"}),
    ];
    let listed = agent_models(&settings, &models);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0]["usable"], json!(true));
    assert_eq!(listed[0]["context"], json!(128000));
    assert_eq!(listed[0]["reasoning"], json!(true));
    assert_eq!(listed[0]["efforts"], json!(["low", "medium", "high"]));

    // Through the real wiring: desktop state + with_activity, then
    // discovery saves a model; /admin/agent/models must see it.
    let dir = std::env::temp_dir().join(format!("polygate-agent-models-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (activity, _) = Activity::open(&dir.join("activity.sqlite"), 0).unwrap();
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some(dir.to_string_lossy().into_owned()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        "POLYGATE_DESKTOP" => Some("1".into()),
        _ => None,
    });
    let st = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
        .with_activity(activity);
    st.save_model(&models[0]);
    let app = router(st);
    let req = Request::builder()
        .method("GET")
        .uri("/admin/agent/models")
        .header("host", "127.0.0.1:4317")
        .header(
            "authorization",
            concat!("Bearer ", "test-admin", "-token-123"),
        )
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let listed = v["models"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{v}");
    assert_eq!(listed[0]["id"], json!("opencode/deepseek-v4.1-flash"));
    assert_eq!(listed[0]["usable"], json!(true));
}

#[tokio::test]
async fn vercel_challenge_fails_fast_with_clear_error() {
    let body = "This request requires a challenge to be completed. arn1::1797717591-S5dS3SbvXjcQw8XRNKBYgJlLUB63G23Y-d718743c1c63";
    assert!(backend_rs::transport::is_vercel_challenge(429, &[], body));
    assert!(backend_rs::transport::is_vercel_challenge(
        429,
        &[("x-vercel-mitigated".into(), "challenge".into())],
        ""
    ));
    let (st, calls) = state(Mode::Status(429, body.into(), None), free_models());
    let app = router(st);
    let req = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("host", "127.0.0.1:4317")
        .header("authorization", "Bearer pg_fixture")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"model":"opencode/deepseek-v4.1-flash",
            "messages":[{"role":"user","content":"hi"}]})
            .to_string(),
        ))
        .unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(10), app.oneshot(req))
        .await
        .expect("bounded completion, no hang")
        .unwrap();
    assert_eq!(resp.status().as_u16(), 429);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("vercel_challenge"), "{text}");
    assert!(
        text.contains("browser check an API client cannot complete"),
        "{text}"
    );
    assert!(text.contains("Try another route or provider"), "{text}");
    assert_eq!(calls.lock().unwrap().len(), 1, "no retry loop");
}

#[tokio::test]
async fn bun_fetch_default_headers_on_wire() {
    // Bun 1.4.4 fetch defaults captured 2026-12-20: User-Agent
    // Bun/1.4.4, Accept */*, Accept-Encoding gzip/deflate/br/zstd,
    // HTTP/1.1. Reqwest previously sent no User-Agent at all.
    use std::sync::mpsc;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = s.read(&mut buf).unwrap();
        tx.send(String::from_utf8_lossy(&buf[..n]).into_owned())
            .unwrap();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    });
    let client =
        backend_rs::transport::client_for_plan(&backend_rs::transport::ExitPlan::Direct).unwrap();
    // Explicit per-request UA must still win over the default.
    let resp = client
        .get(format!("http://{addr}/x"))
        .header("user-agent", "opencode/2.3.0")
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let wire = rx.recv().unwrap().to_ascii_lowercase();
    assert!(wire.starts_with("get /x http/1.1"), "{wire}");
    assert!(wire.contains("user-agent: opencode/2.3.0"), "{wire}");
    assert!(wire.contains("accept: */*"), "{wire}");
    assert!(wire.contains("accept-encoding:"), "{wire}");
    for enc in ["gzip", "deflate", "br", "zstd"] {
        assert!(wire.contains(enc), "missing {enc}: {wire}");
    }
    // No explicit UA: Bun default goes on the wire (was: none).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 8192];
        let n = s.read(&mut buf).unwrap();
        tx.send(String::from_utf8_lossy(&buf[..n]).into_owned())
            .unwrap();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    });
    let resp = client.get(format!("http://{addr}/y")).send().await.unwrap();
    assert!(resp.status().is_success());
    let wire = rx.recv().unwrap().to_ascii_lowercase();
    assert!(wire.contains("user-agent: bun/1.4.4"), "{wire}");
}

#[tokio::test]
async fn route_test_provider_model_404_tries_next_model() {
    // Kilo lists nvidia/nemotron-3-ultra-550b-a55b:free but its
    // NVIDIA backend answers 404 Function not found (live 2026-12-27);
    // a model-level error must not fail the route test when the next
    // model answers.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "{\"data\":[]}";
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    let models = vec![model("mine/dead", "mine"), model("mine/alive", "mine")];
    let (st, calls) = state(Mode::ModelErrorThenOk, models.clone());
    let mut settings = st.settings_snapshot();
    settings["providers"][1]["baseUrl"] = json!(format!("http://{addr}/v1"));
    let config = Config::from_lookup(|k| match k {
        "POLYGATE_ADMIN_TOKEN" => Some("test-admin-token-123".into()),
        "POLYGATE_STATE" => Some("/nonexistent-backend-rs-state".into()),
        "POLYGATE_UI_DIST" => Some("/nonexistent-backend-rs-ui".into()),
        _ => None,
    });
    let st = AppState::new(config, [7u8; 32], "test-admin-token-123".into(), settings)
        .with_models(models)
        .with_upstream(Arc::new(Mock {
            mode: Mode::ModelErrorThenOk,
            calls: calls.clone(),
        }));
    let app = router(st);
    let req = Request::builder()
        .method("POST")
        .uri("/admin/routes/test")
        .header("host", "127.0.0.1:4317")
        .header(
            "authorization",
            concat!("Bearer ", "test-admin", "-token-123"),
        )
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"id":"direct","providerId":"mine"}).to_string(),
        ))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let v: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["chat"], json!("ok"), "{v}");
    assert!(
        v["summary"]
            .as_str()
            .unwrap()
            .contains("unavailable, tried next model"),
        "{v}"
    );
    assert_eq!(calls.lock().unwrap().len(), 2);
}
