//! Port-80 listener: HTTP-01 challenge answers + host-allow-listed
//! HTTP→HTTPS 301 redirect (original `createChallengeServer`).
//! A forged `Host` header must not turn this port into an open redirect:
//! only the configured domain/IP is ever redirected to.

use crate::config::{HttpsMode, HttpsSettings};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Clone, Default)]
pub struct ChallengeStore {
    answers: Arc<Mutex<HashMap<String, String>>>,
}
impl ChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set(&self, token: &str, key_authorization: &str) {
        self.answers
            .lock()
            .unwrap()
            .insert(token.to_string(), key_authorization.to_string());
    }
    pub fn remove(&self, token: &str) {
        self.answers.lock().unwrap().remove(token);
    }
    pub fn clear(&self) {
        self.answers.lock().unwrap().clear();
    }
    pub fn get(&self, token: &str) -> Option<String> {
        self.answers.lock().unwrap().get(token).cloned()
    }
}

#[derive(Clone)]
pub struct ChallengeState {
    pub store: ChallengeStore,
    /// Live settings, re-read per request like the original.
    pub config: Arc<RwLock<HttpsSettings>>,
}

pub fn router(state: ChallengeState) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(challenge))
        .fallback(redirect)
        .with_state(state)
}

async fn challenge(
    State(state): State<ChallengeState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if let Some(answer) = state.store.get(&token) {
        let mut resp = answer.into_response();
        resp.headers_mut()
            .insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        return resp;
    }
    redirect_inner(&state, &headers, &uri)
}

async fn redirect(State(state): State<ChallengeState>, headers: HeaderMap, uri: Uri) -> Response {
    redirect_inner(&state, &headers, &uri)
}

fn redirect_inner(state: &ChallengeState, headers: &HeaderMap, uri: &Uri) -> Response {
    let cfg = state.config.read().unwrap().clone();
    if !cfg.redirect || cfg.mode == HttpsMode::Off {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    let asked = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .rsplit_once(':')
        .map(|(h, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                // Not a port suffix; keep whole value (won't match allow-list).
                headers
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
            }
        })
        .unwrap_or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
        })
        .to_lowercase();
    let own: Vec<&str> = [cfg.domain.as_deref(), cfg.ip.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let host = own
        .iter()
        .find(|x| x.to_lowercase() == asked)
        .copied()
        .or_else(|| own.first().copied())
        .unwrap_or_default();
    if host.is_empty() {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }
    let port = cfg.port();
    let path = uri.path();
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    let location = format!(
        "https://{host}{}{path}{query}",
        if port == 443 {
            String::new()
        } else {
            format!(":{port}")
        }
    );
    let mut resp = StatusCode::MOVED_PERMANENTLY.into_response();
    if let Ok(value) = location.parse() {
        resp.headers_mut().insert(header::LOCATION, value);
    }
    resp
}
