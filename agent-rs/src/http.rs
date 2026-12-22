//! axum Router for `/admin/agent/*`: desktop gate, route dispatch,
//! JSON error shape, SSE events with heartbeat. Admin auth itself stays
//! with the coordinator (merge this behind the admin gate).

use crate::events::PING_FRAME;
use crate::routes;
use crate::service::{AgentError, SharedAgentService};
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct AgentHttpState {
    service: SharedAgentService,
    desktop: Arc<dyn Fn() -> bool + Send + Sync>,
}

pub fn router(service: SharedAgentService, desktop: Arc<dyn Fn() -> bool + Send + Sync>) -> Router {
    Router::new()
        .route("/admin/agent/{*rest}", any(handle))
        .with_state(AgentHttpState { service, desktop })
}

fn error_response(err: &AgentError) -> Response {
    (
        StatusCode::from_u16(err.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        axum::Json(err.body()),
    )
        .into_response()
}

async fn handle(
    State(state): State<AgentHttpState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Response {
    if !(state.desktop)() {
        return error_response(&AgentError::new(
            404,
            "not_found",
            "The agent runs in the desktop app only",
        ));
    }
    let path = uri.path();
    let Some(route) = routes::lookup(method.as_str(), path) else {
        return error_response(&AgentError::new(
            404,
            "not_found",
            "Admin endpoint not found",
        ));
    };
    if route.op == "events" {
        let session_id = query.get("id").cloned().unwrap_or_default();
        let last = headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        return match state.service.events(&session_id, last.as_deref()).await {
            Ok(stream) => {
                // Heartbeat interleaved, but the body ends when the
                // event stream ends (select() would run forever).
                let merged = futures::stream::unfold(Box::pin(stream), |mut stream| async move {
                    tokio::select! {
                        next = stream.next() => {
                            next.map(|frame| (Ok::<_, std::io::Error>(frame), stream))
                        }
                        _ = tokio::time::sleep(Duration::from_secs(15)) => {
                            Some((Ok(PING_FRAME.to_string()), stream))
                        }
                    }
                });
                let mut resp = Body::from_stream(merged).into_response();
                let h = resp.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    "text/event-stream; charset=utf-8".parse().unwrap(),
                );
                h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
                h.insert(header::CONNECTION, "keep-alive".parse().unwrap());
                h.insert("x-accel-buffering", "no".parse().unwrap());
                resp
            }
            Err(e) => error_response(&e),
        };
    }
    let body_json: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                return error_response(&AgentError::new(400, "bad_json", "That is not valid JSON"))
            }
        }
    };
    let query_pairs: Vec<(String, String)> = query.into_iter().collect();
    match state.service.call(route.op, &query_pairs, &body_json).await {
        Ok((status, value)) => (
            StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            axum::Json(value),
        )
            .into_response(),
        Err(e) => error_response(&e),
    }
}
