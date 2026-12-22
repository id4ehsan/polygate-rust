//! Offline tests: route table completeness vs agent.ts, desktop gate,
//! native service Unsupported (no fake responses), event journal replay,
//! modes/notes/titles, mock service dispatch + SSE framing.

use agent_rs::events::EventJournals;
use agent_rs::routes::{check_mode, lookup, mode_of, note_for, session_title, ROUTES};
use agent_rs::service::{AgentError, AgentService, NativeAgentService};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures::stream;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

#[test]
fn route_table_covers_agent_api() {
    // 4 engine routes (admin.ts) + 40 agentApi routes (agent.ts; terminal prefix expanded, some paths GET+POST).
    assert_eq!(ROUTES.len(), 44);
    for (method, path) in [
        ("GET", "/admin/agent/engine"),
        ("POST", "/admin/agent/session/create"),
        ("POST", "/admin/agent/session/prompt"),
        ("POST", "/admin/agent/session/approve"),
        ("GET", "/admin/agent/events"),
        ("POST", "/admin/agent/session/terminal/run"),
        ("GET", "/admin/agent/mcp"),
        ("POST", "/admin/agent/mcp"),
    ] {
        assert!(lookup(method, path).is_some(), "{method} {path}");
    }
    assert!(lookup("DELETE", "/admin/agent/session").is_none());
    assert!(lookup("GET", "/admin/agent/nope").is_none());
    // No duplicates.
    let mut seen = std::collections::HashSet::new();
    for r in ROUTES {
        assert!(
            seen.insert((r.method, r.path)),
            "dup {} {}",
            r.method,
            r.path
        );
    }
}

#[test]
fn modes_notes_titles() {
    assert_eq!(check_mode(Some("plan")).unwrap(), "plan");
    let err = check_mode(Some("yolo")).unwrap_err();
    assert_eq!(err.2, "agent_mode");
    assert_eq!(mode_of("polygate-accept-edits"), "accept-edits");
    assert_eq!(mode_of("other"), "");

    assert!(note_for("shell", &["npm test".into()]).contains("project's code"));
    assert!(note_for("shell", &["./run.sh".into()]).contains("project's code"));
    assert_eq!(
        note_for("shell", &["ls -la".into()]),
        "This command runs with your account's access."
    );
    assert!(note_for("polygate_shared_mock__echo", &[]).contains("shared MCP tool"));
    assert_eq!(note_for("webfetch", &[]), "This goes to the internet.");
    assert_eq!(note_for("edit", &[]), "");

    assert_eq!(
        session_title(Some("<b>Hello</b>   world"), ""),
        "Hello world"
    );
    assert_eq!(
        session_title(Some("<thinking>"), "1/1/2026"),
        "Session 1/1/2026"
    );
    assert_eq!(session_title(None, ""), "Session");
}

#[test]
fn event_journal_replay_window() {
    let journals = EventJournals::new("epoch1".into());
    let f1 = journals.publish(
        "s1",
        json!({"type": "agent.mode", "data": {"sessionID": "s1", "mode": "ask"}}),
    );
    assert!(f1.starts_with("id: epoch1:1\n"));
    assert!(f1.contains("\"id\":\"pg_1\""));
    assert!(f1.contains("\"controller\":{\"epoch\":\"epoch1\",\"seq\":1}"));
    journals.publish(
        "s1",
        json!({"type": "agent.paused", "data": {"sessionID": "s1"}}),
    );
    journals.publish(
        "s2",
        json!({"type": "agent.mode", "data": {"sessionID": "s2"}}),
    );

    let replay = journals.replay("s1", Some("epoch1:1")).unwrap();
    assert_eq!(replay.len(), 1);
    assert!(replay[0].contains("agent.paused"));
    assert!(journals.replay("s1", Some("epoch1:2")).unwrap().is_empty());
    assert!(journals.replay("s1", Some("other:1")).is_none());
    assert!(journals.replay("s1", Some("epoch1:99")).is_none());
    assert!(journals.replay("s1", None).is_none());
    assert!(journals
        .replay_reset_frame("s1")
        .contains("\"type\":\"agent.replay\""));
    assert!(EventJournals::state_frame("s1", &json!([]), "", false)
        .contains("\"type\":\"agent.state\""));
}

#[tokio::test]
async fn native_service_never_fakes() {
    let service = NativeAgentService::new();
    assert!(!service.can_execute());
    for op in [
        "session_create",
        "session_prompt",
        "terminal_run",
        "models",
        "engine_start",
    ] {
        let err = service.call(op, &[], &json!({})).await.unwrap_err();
        assert_eq!(err.status, 501, "{op}");
        assert_eq!(err.code, "agent_unsupported");
        assert!(err.message.contains("unsupported"), "{op}: {}", err.message);
    }
    assert!(service.events("s1", None).await.is_err());
}

struct MockService;
#[async_trait]
impl AgentService for MockService {
    async fn call(
        &self,
        op: &str,
        _query: &[(String, String)],
        _body: &Value,
    ) -> Result<(u16, Value), AgentError> {
        match op {
            "models" => Ok((200, json!({"models": [], "modes": {"ask": "Ask"}}))),
            "engine_install" => Ok((202, json!({"state": "installing"}))),
            _ => Err(AgentError::unsupported(op)),
        }
    }
    async fn events(
        &self,
        session_id: &str,
        _last: Option<&str>,
    ) -> Result<futures::stream::BoxStream<'static, String>, AgentError> {
        let frame = format!(
            "data: {}\n\n",
            json!({"type": "agent.state", "data": {"sessionID": session_id}})
        );
        Ok(Box::pin(stream::iter(vec![frame])))
    }
}

#[tokio::test]
async fn router_desktop_gate_and_dispatch() {
    let service: Arc<dyn AgentService> = Arc::new(MockService);
    let off = agent_rs::http::router(service.clone(), Arc::new(|| false));
    let resp = off
        .oneshot(
            Request::builder()
                .uri("/admin/agent/models")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        body["error"]["message"],
        "The agent runs in the desktop app only"
    );

    let on = agent_rs::http::router(service, Arc::new(|| true));
    let resp = on
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/agent/models")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = on
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/agent/engine/install")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let resp = on
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/agent/events?id=s1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()["content-type"],
        "text/event-stream; charset=utf-8"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("agent.state"));
    let resp = on
        .oneshot(
            Request::builder()
                .uri("/admin/agent/unknown")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
