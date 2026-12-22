//! Characterization tests: replay recorded cases.jsonl (offline mock
//! upstream, identity endpoints at 127.0.0.1:9, AUTO_UPDATE=0) against
//! the Rust core, plus registry/manifest unit checks.
//! Recorded-but-intentionally-different: __localRequires (registry
//! replaces self-scan), chat-badjson message wording (Bun vs serde),
//! panel HTML body (panel-rs owns it; status/shape checked),
//! proxy-get configPath (machine path, normalised in recording).

use serde_json::{Value, json};
use server_rs::adapters::*;
use server_rs::handler::Server;
use server_rs::pure::*;
use server_rs::stream::*;
use server_rs::tools::*;
use server_rs::update::*;
use server_rs::*;
use std::collections::BTreeMap;
use std::sync::Mutex;

fn cases() -> Vec<Value> {
    include_str!("../cases.jsonl")
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}
fn find<'a>(cases: &'a [Value], fn_name: &str) -> Vec<&'a Value> {
    cases.iter().filter(|c| c["fn"] == fn_name).collect()
}

#[test]
fn recorded_pure_cases_match() {
    let cases = cases();
    let identity = IdentityRsAdapter::new(None);
    let mut checked = 0;
    for c in &cases {
        let args = c["args"].as_array().unwrap();
        let expected = &c["result"];
        let got: Option<Value> = match c["fn"].as_str().unwrap() {
            "isNewerVersion" => Some(json!(is_newer_version(
                args[0].as_str().unwrap(),
                args[1].as_str().unwrap()
            ))),
            "isValidV2UserAgent" => Some(json!(is_valid_v2_user_agent(args[0].as_str()))),
            "normalizeModel" => Some(json!(normalize_model(&args[0], &identity))),
            "isFreeTierCliGateError" => Some(json!(is_free_tier_cli_gate_error(
                args[0].as_u64().unwrap() as u16,
                args[1].as_str().unwrap(),
                args[2].as_str().unwrap()
            ))),
            "isLocalOrigin" => Some(json!(is_local_origin(args[0].as_str()))),
            "extractContent" => Some(json!(extract_content(&args[0]))),
            "shortText" => Some(json!(short_text(
                &args[0],
                args[1].as_u64().unwrap() as usize
            ))),
            "messageSignatureSample" => Some(json!(message_signature_sample(
                &args[0],
                args[1].as_u64().unwrap() as usize
            ))),
            "transformResponsesContent" => Some(transform_responses_content(
                &args[0],
                args[1].as_str().unwrap(),
            )),
            "transformToResponsesInput" => {
                let mut hex = || "0123456789abcdef".to_string();
                Some(transform_to_responses_input(
                    &args[0],
                    &BTreeMap::new(),
                    &mut hex,
                ))
            }
            "extractStreamError" => Some(match extract_stream_error(&args[0]) {
                Some(s) => json!(s),
                None => Value::Null,
            }),
            "extractResponsesFinishReason" => Some(json!(extract_responses_finish_reason(
                &args[0],
                args[1].as_bool().unwrap()
            ))),
            "restoreClientToolName" => {
                let map = BTreeMap::from([("read_client".into(), "read".into())]);
                Some(json!(restore_client_tool_name(
                    args[0].as_str().unwrap(),
                    &map
                )))
            }
            "__auditGateShape" => {
                let headers = args[1].as_object().unwrap().clone();
                Some(audit_gate_shape(&args[0], &headers))
            }
            "upstreamDiagnosticHeaders" => {
                let h = upstream_diagnostic_headers(|n| match n {
                    "cf-ray" => Some("ray1".into()),
                    "retry-after" => Some("5".into()),
                    _ => None,
                });
                Some(Value::Object(
                    h.into_iter().map(|(k, v)| (k, json!(v))).collect(),
                ))
            }
            "__adminRequestError" => {
                let headers = args[0].clone();
                let cfg = Config::default();
                Some(
                    match admin_request_error(&cfg, |name| {
                        headers.get(name).and_then(Value::as_str).map(String::from)
                    }) {
                        Some(s) => json!(s),
                        None => Value::Null,
                    },
                )
            }
            _ => None,
        };
        if let Some(got) = got {
            assert_eq!(&got, expected, "case {} {:?}", c["fn"], args);
            checked += 1;
        }
    }
    assert!(checked >= 69, "only {checked} pure cases checked");
}

#[test]
fn recorded_tool_and_payload_cases_match() {
    let cases = cases();
    let identity = IdentityRsAdapter::new(None);
    let token = TokenBudgetRsAdapter;
    let harness = HarnessEnv {
        cwd: "/tmp".into(),
        platform: "linux".into(),
        is_git_repo: false,
        date_override: Some("Sat Dec 19 2026".into()),
    };
    for c in find(&cases, "prepareToolsWithFingerprint") {
        let client = if c["args"][0] == "mytool" {
            json!([{"type":"function","function":{"name":"mytool","description":"d","parameters":{"type":"object"}}}])
        } else {
            json!([])
        };
        let prep =
            prepare_tools_with_fingerprint(&client, false, None, Some("alpha-free"), &identity);
        let names: Vec<Value> = prep
            .tools
            .iter()
            .map(|t| t["function"]["name"].clone())
            .collect();
        assert_eq!(json!(names), c["result"]["tools"]);
        assert_eq!(json!(prep.appended), c["result"]["appended"]);
        assert_eq!(
            json!(
                prep.allowed_tools
                    .iter()
                    .map(|(a, b)| json!([a, b]))
                    .collect::<Vec<_>>()
            ),
            c["result"]["allowed"]
        );
        if c["args"][0] == "mytool" {
            assert_eq!(json!(prep.placeholder_note), c["result"]["note"]);
        }
    }
    let mut hex = || "0123456789abcdef".to_string();
    let payload = build_upstream_payload(
        &json!({"model":"alpha-free","messages":[{"role":"user","content":"hi"}],"max_tokens":100,"temperature":0.5}),
        "alpha-free",
        false,
        None,
        &identity,
        &token,
        &harness,
        &mut hex,
    );
    let chat_case = &find(&cases, "buildUpstreamPayload-chat")[0]["result"];
    let keys: Vec<Value> = payload
        .upstream_body
        .as_object()
        .unwrap()
        .keys()
        .map(|k| json!(k))
        .collect();
    // Bridge 2.6.3 supersedes the recorded case: `store: false` is
    // no longer sent, so the key list is the recorded one minus it.
    let recorded_keys: Vec<Value> = chat_case["keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k.as_str() != Some("store"))
        .cloned()
        .collect();
    assert_eq!(json!(keys), json!(recorded_keys));
    assert_eq!(
        payload.upstream_body["max_completion_tokens"],
        chat_case["max"]
    );
    assert_eq!(payload.upstream_body.get("store"), None);
    let payload_r = build_upstream_payload(
        &json!({"model":"resp-model","messages":[{"role":"system","content":"be nice"},{"role":"user","content":"hi"}]}),
        "resp-model",
        true,
        None,
        &identity,
        &token,
        &harness,
        &mut hex,
    );
    let resp_case = &find(&cases, "buildUpstreamPayload-responses")[0]["result"];
    let keys: Vec<Value> = payload_r
        .upstream_body
        .as_object()
        .unwrap()
        .keys()
        .map(|k| json!(k))
        .collect();
    assert_eq!(json!(keys), resp_case["keys"]);
    assert_eq!(
        payload_r.upstream_body["tool_choice"],
        resp_case["tool_choice"]
    );
}

#[test]
fn recorded_guard_cases_match() {
    let cases = cases();
    let mut guard = ChatToolGuard::new(vec![("mytool".into(), "mytool".into())], 10_000_000);
    let first = guard
        .feed(json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"my","arguments":"{\"a\":"}}]},"finish_reason":null}]}))
        .unwrap();
    let second = guard
        .feed(json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"tool","arguments":"1}"}}]},"finish_reason":"tool_calls"}]}))
        .unwrap();
    let seq = json!([first, second]);
    assert_eq!(seq, find(&cases, "__chatToolGuard")[0]["result"]);
    let mut guard2 = ChatToolGuard::new(vec![("mytool".into(), "mytool".into())], 10_000_000);
    let err = guard2
        .feed(json!({"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"evil","arguments":""}}]},"finish_reason":null}]}))
        .unwrap_err();
    assert_eq!(
        json!(format!("{}: {}", err.kind, err.message)),
        find(&cases, "__chatToolGuard")[1]["result"]
    );
}

// --- Mock upstream mirroring record.mjs ---
struct MockProxy {
    calls: Mutex<Vec<String>>,
    counters: Mutex<BTreeMap<String, usize>>,
}
impl MockProxy {
    fn bump(&self, k: &str) -> usize {
        let mut c = self.counters.lock().unwrap();
        let v = c.entry(k.into()).or_insert(0);
        *v += 1;
        *v
    }
}
fn sse(events: &[Value]) -> String {
    events
        .iter()
        .map(|e| format!("data: {e}\n\n"))
        .collect::<Vec<_>>()
        .join("")
}
impl EgressProxy for MockProxy {
    fn get_proxy_url(&self) -> String {
        String::new()
    }
    fn describe(&self) -> Value {
        json!({"mode":"direct","proxy":null,"hasCredentials":false,"source":"none",
               "locked":false,"configPath":"<configPath>","error":null})
    }
    fn set_proxy_url(&self, _url: &str) -> Value {
        json!({"ok": true})
    }
    fn test_proxy(&self, _url: &str, _probe: &str) -> Value {
        json!({"ok": true})
    }
    fn net_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, TransportError> {
        let path = url_path_and_query(url);
        // Bridge 2.6.3: POST bodies arrive gzipped; gunzip like the
        // upstream gate does before reading the payload.
        let raw = upstream_body_bytes(init).unwrap_or_default();
        let encoding = init
            .get("headers")
            .and_then(Value::as_object)
            .and_then(|h| {
                h.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
                    .and_then(|(_, v)| v.as_str().map(str::to_string))
            });
        if init.get("method").and_then(Value::as_str) == Some("POST") {
            assert_eq!(encoding.as_deref(), Some("gzip"), "POST must be gzipped");
        }
        let plain = if encoding.as_deref() == Some("gzip") {
            gunzip_bytes(&raw).expect("gzip body gunzips")
        } else {
            raw
        };
        let body: Value = serde_json::from_slice(&plain).unwrap_or(json!({}));
        assert_eq!(body.get("store"), None, "2.6.3 sends no store field");
        let model = body.get("model").and_then(Value::as_str).unwrap_or("");
        self.calls.lock().unwrap().push(format!("{path}:{model}"));
        let resp = |status: u16, body: String| UpstreamResponse {
            status,
            headers: vec![("x-opencode-log-id".into(), "log-123".into())],
            body,
        };
        if path == "/models" {
            return Ok(resp(
                200,
                json!({"data":[
                {"id":"alpha-free","owned_by":"opencode"},{"id":"jev-eval"},
                {"id":"paid-model"},{"id":"big-pickle","owned_by":"zen"},
                {"id":"beta-contributor-x"},{"id":"ALPHA-FREE"}]})
                .to_string(),
            ));
        }
        let chat_ok = sse(&[
            json!({"id":"chatcmpl-up","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"},"finish_reason":null}]}),
            json!({"id":"chatcmpl-up","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"lo","reasoning_content":"think"},"finish_reason":null}]}),
            json!({"id":"chatcmpl-up","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}),
            json!("[DONE]").as_str().map(|_| Value::String("[DONE]".into())).unwrap(),
        ])
        .replace("data: \"[DONE]\"", "data: [DONE]");
        let resp_ok = sse(&[
            json!({"type":"response.output_text.delta","delta":"Hi "}),
            json!({"type":"response.reasoning_text.delta","delta":"why"}),
            json!({"type":"response.output_text.delta","delta":"there"}),
            json!({"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":4,"output_tokens":6,"total_tokens":10}}}),
        ]);
        match model {
            "proto-model" if path == "/chat" => {
                self.bump("proto");
                Ok(resp(400, json!({"error":{"type":"ModelProtocolUnsupported","message":"does not support this protocol"}}).to_string()))
            }
            "flaky-model" if self.bump("flaky") == 1 => Ok(resp(503, String::new())),
            "gate-model" => {
                self.bump("gate");
                Ok(resp(403, json!({"error":{"type":"FreeTierError","message":"Free tier only available in OpenCode"}}).to_string()))
            }
            "abuse-model" => Ok(resp(
                403,
                json!({"error":{"type":"FreeTierError","message":"abusive traffic detected"}})
                    .to_string(),
            )),
            "err400-model" => Ok(resp(
                400,
                json!({"error":{"type":"BadThing","message":"nope"}}).to_string(),
            )),
            "instream-model" => Ok(resp(
                200,
                sse(&[json!({"error":{"message":"boom inside","type":"upstream_error"}})]),
            )),
            "truncated-model" => Ok(resp(
                200,
                sse(&[
                    json!({"choices":[{"index":0,"delta":{"content":"part"},"finish_reason":null}]}),
                ]),
            )),
            _ if path == "/responses" => Ok(resp(200, resp_ok)),
            _ => Ok(resp(200, chat_ok)),
        }
    }
}

fn test_server() -> Server {
    let mut env = BTreeMap::new();
    env.insert("AUTO_UPDATE".into(), "0".into());
    env.insert("OPENCODE_CHAT_URL".into(), "http://127.0.0.1:9/chat".into());
    env.insert(
        "OPENCODE_RESPONSES_URL".into(),
        "http://127.0.0.1:9/responses".into(),
    );
    env.insert(
        "OPENCODE_MODELS_URL".into(),
        "http://127.0.0.1:9/models".into(),
    );
    env.insert("RESPONSES_MODELS".into(), "resp-model".into());
    let config = Config::from_env_map(&env, "2.2.1");
    let server = Server::new(
        config,
        ModuleSet::Full {
            proxy: Box::new(MockProxy {
                calls: Mutex::new(Vec::new()),
                counters: Mutex::new(BTreeMap::new()),
            }),
            panel: Box::new(PanelRsAdapter),
        },
        Box::new(IdentityRsAdapter::new(None)),
        Box::new(TokenBudgetRsAdapter),
    );
    server.set_now_ms(1_700_000_000_000);
    server
}
fn req(method: &str, url: &str, body: Option<Value>) -> Request {
    Request {
        method: method.into(),
        url: url.into(),
        headers: vec![
            ("host".into(), "127.0.0.1:20129".into()),
            ("content-type".into(), "application/json".into()),
            ("x-session-id".into(), "sess-1".into()),
        ],
        body: body.map(|b| b.to_string().into_bytes()).unwrap_or_default(),
    }
}
fn chat_req(model: &str, extra: Value) -> Request {
    let mut body = json!({"model": model, "messages": [{"role":"user","content":"hi"}]});
    if let (Some(o), Some(e)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            o.insert(k.clone(), v.clone());
        }
    }
    req("POST", "/v1/chat/completions", Some(body))
}

#[test]
fn recorded_http_cases_match() {
    let cases = cases();
    let server = test_server();
    let check = |name: &str, res: &Response| {
        let case = find(&cases, &format!("http:{name}"))[0]["result"].clone();
        assert_eq!(json!(res.status), case["status"], "{name} status");
        if let Ok(mut body) = serde_json::from_str::<Value>(&res.body) {
            if let Some(o) = body.as_object_mut() {
                o.remove("id");
                o.remove("created");
            }
            assert_eq!(body, case["body"], "{name} body");
        }
        assert_eq!(
            res.header("x-opencode-gate")
                .map(|s| json!(s))
                .unwrap_or(Value::Null),
            case["gate"],
            "{name} gate header"
        );
    };
    check(
        "options",
        &server.handle(&req("OPTIONS", "/anything", None)),
    );
    check("notfound", &server.handle(&req("GET", "/nope", None)));
    let panel = server.handle(&req("GET", "/", None));
    assert_eq!(panel.status, 200);
    assert!(panel.body.contains("<!doctype html>"));
    check("proxy-get", &server.handle(&req("GET", "/api/proxy", None)));
    let mut bad_type = req("POST", "/api/proxy", Some(json!({})));
    bad_type.headers.retain(|(k, _)| k != "content-type");
    bad_type
        .headers
        .push(("content-type".into(), "text/plain".into()));
    check("proxy-badtype", &server.handle(&bad_type));
    check(
        "proxy-badbody",
        &server.handle(&req("POST", "/api/proxy", Some(json!({"url": 5})))),
    );
    let method = server.handle(&req("DELETE", "/api/proxy", None));
    check("proxy-method", &method);
    assert_eq!(method.header("allow"), Some("GET, POST"));
    check("models", &server.handle(&req("GET", "/v1/models", None)));
    check(
        "models-alias",
        &server.handle(&req("GET", "/models/", None)),
    );
    check(
        "chat-ok",
        &server.handle(&chat_req("alpha-free", json!({}))),
    );
    let stream = server.handle(&chat_req("alpha-free", json!({"stream": true})));
    assert_eq!(stream.status, 200);
    assert!(
        stream.body.contains("\"content\":\"Hel\"") && stream.body.ends_with("data: [DONE]\n\n")
    );
    check(
        "chat-responses",
        &server.handle(&chat_req("resp-model", json!({}))),
    );
    let rstream = server.handle(&chat_req(
        "resp-model",
        json!({"stream": true, "stream_options": {"include_usage": true}}),
    ));
    assert_eq!(rstream.status, 200);
    assert!(rstream.body.contains("Hi ") && rstream.body.contains("\"usage\""));
    check(
        "chat-proto-retry",
        &server.handle(&chat_req("proto-model", json!({}))),
    );
    check(
        "chat-flaky-5xx",
        &server.handle(&chat_req("flaky-model", json!({}))),
    );
    check(
        "chat-gate",
        &server.handle(&chat_req("gate-model", json!({}))),
    );
    check(
        "chat-abuse",
        &server.handle(&chat_req("abuse-model", json!({}))),
    );
    check(
        "chat-err400",
        &server.handle(&chat_req("err400-model", json!({}))),
    );
    check(
        "chat-instream",
        &server.handle(&chat_req("instream-model", json!({}))),
    );
    check(
        "chat-truncated",
        &server.handle(&chat_req("truncated-model", json!({}))),
    );
    check(
        "chat-nomodel",
        &server.handle(&req(
            "POST",
            "/v1/chat/completions",
            Some(json!({"messages": []})),
        )),
    );
    check(
        "chat-nomessages",
        &server.handle(&req(
            "POST",
            "/v1/chat/completions",
            Some(json!({"model": "alpha-free"})),
        )),
    );
    let mut bad_json = req("POST", "/v1/chat/completions", None);
    bad_json.body = b"{no".to_vec();
    let res = server.handle(&bad_json);
    assert_eq!(res.status, 400);
    let body: Value = serde_json::from_str(&res.body).unwrap();
    assert_eq!(body["error"]["code"], "invalid_json"); // message wording differs (Bun vs serde)
    let health = server.handle(&req("GET", "/health", None));
    assert_eq!(health.status, 200);
    let health: Value = serde_json::from_str(&health.body).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(
        health["identity"]["gate"]["anchors"]["tools"],
        json!(["read"])
    );
}

#[test]
fn registry_and_manifest_gate() {
    assert_eq!(route("GET", "/"), Route::Panel);
    assert_eq!(route("POST", "/chat/completions"), Route::ChatCompletions);
    assert_eq!(normalize_path("/models/?x=1"), "/models");
    assert_eq!(UPDATE_FILES.len(), 11);
    assert_eq!(update_file("server.js").unwrap().kind, FileKind::Js);
    let bytes = b"#!/usr/bin/env bun\nconsole.log(1);\n";
    let mut manifest = ReleaseManifest {
        version: "2.2.2".into(),
        sha256: BTreeMap::from([("server.js".into(), sha256_hex(bytes))]),
        signature: None,
    };
    assert!(validate_download("server.js", bytes, &manifest, None).is_ok());
    assert!(
        validate_download("server.js", b"tampered bytes, long enough", &manifest, None).is_err()
    );
    assert!(validate_download("evil.js", bytes, &manifest, None).is_err());
    manifest.sha256.clear();
    assert!(validate_download("server.js", bytes, &manifest, None).is_err());
    manifest.signature = Some("sig".into());
    manifest
        .sha256
        .insert("server.js".into(), sha256_hex(bytes));
    assert!(validate_download("server.js", bytes, &manifest, None).is_err());
    assert_eq!(
        update_decision(false, Some("0"), false, false, 10, 0, "2.2.1", "2.2.2"),
        UpdateDecision::Disabled
    );
    assert_eq!(
        update_decision(true, None, false, true, 10, 0, "2.2.1", "2.2.2"),
        UpdateDecision::GitCheckout
    );
    assert_eq!(
        update_decision(true, Some("1"), false, true, 10, 0, "2.2.1", "2.2.2"),
        UpdateDecision::Apply {
            version: "2.2.2".into()
        }
    );
    // Degraded fallbacks verbatim.
    let degraded = ModuleSet::degraded(Box::new(MockProxy {
        calls: Mutex::new(Vec::new()),
        counters: Mutex::new(BTreeMap::new()),
    }));
    assert_eq!(degraded.proxy().describe()["mode"], "direct");
    assert!(
        degraded
            .panel()
            .render_panel(&json!({}), "2.2.1", 20129)
            .contains("Instalasi belum lengkap")
    );
}

#[test]
fn bridge_2_6_3_gzip_defaults_and_recommended_lane() {
    // Config defaults point at the /inference/openai/v1 endpoints.
    let config = Config::default();
    assert_eq!(
        config.chat_url,
        "https://opencode.ai/inference/openai/v1/chat/completions"
    );
    assert_eq!(
        config.responses_url,
        "https://opencode.ai/inference/openai/v1/responses"
    );
    assert_eq!(
        config.models_url,
        "https://opencode.ai/inference/openai/v1/models"
    );

    // prepareUpstreamRequest: POST string bodies gzip; GETs and
    // already-encoded bodies pass through untouched.
    let prepared = prepare_upstream_request(&json!({
        "method": "POST",
        "headers": {"Content-Type": "application/json"},
        "body": "{\"model\":\"alpha-free\"}"
    }));
    assert_eq!(prepared["headers"]["Content-Encoding"], json!("gzip"));
    let wire = upstream_body_bytes(&prepared).expect("binary body");
    assert_eq!(&wire[..2], &[0x1f, 0x8b], "gzip magic");
    assert_eq!(
        gunzip_bytes(&wire).expect("gunzip"),
        b"{\"model\":\"alpha-free\"}".to_vec()
    );
    let get = prepare_upstream_request(&json!({"method": "GET", "headers": {}}));
    assert_eq!(get["headers"].get("Content-Encoding"), None);
    let preset = prepare_upstream_request(&json!({
        "method": "POST",
        "headers": {"content-encoding": "br"},
        "body": "x"
    }));
    assert_eq!(preset["body"], json!("x"));
    assert_eq!(preset["headers"]["content-encoding"], json!("br"));

    // Harness block carries the 2.6.3 date line.
    let harness = HarnessEnv {
        cwd: "/tmp".into(),
        platform: "linux".into(),
        is_git_repo: false,
        date_override: Some("Sat Dec 19 2026".into()),
    };
    assert!(
        harness
            .block()
            .starts_with("Today's date: Sat Dec 19 2026\n\nHere is some useful information")
    );
    assert_eq!(
        js_date_string(chrono::NaiveDate::from_ymd_opt(2026, 1, 5).unwrap()),
        "Mon Jan 05 2026"
    );

    // Recommended lane from catalog facts drives isResponsesModel
    // before any protocol learning; learned chat lane still wins.
    identity_rs::port::apply_recipe(
        json!({
            "modelFacts": {
                "ember-2-6-3-free": {"reasoning": false, "recommendedApi": "responses"},
                "chatty-2-6-3-free": {"reasoning": true, "recommendedApi": "chat-completions"}
            }
        }),
        Value::Null,
        json!({"catalogOnly": true}),
    )
    .expect("apply facts");
    let server = test_server();
    assert!(server.is_responses_model("ember-2-6-3-free"));
    assert!(!server.is_responses_model("chatty-2-6-3-free"));
    server.mark_protocol_support("ember-2-6-3-free", false);
    assert!(!server.is_responses_model("ember-2-6-3-free"));
    server.reset_protocol_lanes();
    assert!(server.is_responses_model("ember-2-6-3-free"));
}

#[test]
fn session_and_project_identity_match_original_shape() {
    // getPersistentSessionId mints via identity.createSessionId:
    // recipe prefix + 12 hex + 14 base62, never a counter shape
    // (ses_000...001), and the same lookup key reuses it.
    let server = test_server();
    let request = Request {
        method: "POST".into(),
        url: "/v1/chat/completions".into(),
        headers: vec![("x-session-id".into(), "polygate-canary-fixture".into())],
        body: Vec::new(),
    };
    let body = json!({"messages": [{"role": "user", "content": "Reply with OK."}]});
    let first = server.persistent_session_id(&request, &body);
    let second = server.persistent_session_id(&request, &body);
    assert_eq!(first, second, "session affinity reuses the minted id");
    let suffix = first.strip_prefix("ses_").expect("ses_ prefix");
    assert_eq!(suffix.len(), 26, "{first}");
    assert!(
        suffix[..12].chars().all(|c| c.is_ascii_hexdigit()),
        "{first}"
    );
    assert!(
        suffix[12..].chars().all(|c| c.is_ascii_alphanumeric()),
        "{first}"
    );
    assert!(
        !suffix.chars().all(|c| c == '0' || c == '1'),
        "counter shape leaked: {first}"
    );

    // getProjectId derives from marker/git-remote/directory; the
    // literal "global" is only the unreadable-cwd fallback and must
    // not be what a normal checkout presents.
    assert_ne!(server.project_id, "global");
    assert!(!server.project_id.is_empty());
    let headers = server.build_upstream_headers(&request, &first);
    assert_eq!(
        headers.get("x-opencode-project").and_then(Value::as_str),
        Some(server.project_id.as_str())
    );
    assert_eq!(
        headers.get("x-opencode-session").and_then(Value::as_str),
        Some(first.as_str())
    );
}
