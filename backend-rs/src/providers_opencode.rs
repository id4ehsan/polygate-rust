//! OpenCode server provider (kind "opencode"): realOpenCode() from
//! original/backend/providers.ts — a throwaway session per request on
//! the user's OpenCode server, Basic auth `opencode:<apiKey>`, reply
//! parts joined into one chat SSE answer, session deleted afterwards.
//! Catalog is the typed Model IDs (discover() in providers.ts).
//! Direct route only; non-direct transport is a parallel slice.

use crate::providers::{ChatRequest, ChatResponse, UpstreamError};
use crate::settings::new_uuid;
use base64::Engine;
use bytes::Bytes;
use serde_json::{json, Value};

fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn auth_header(provider: &Value) -> Option<String> {
    let key = s(provider, "apiKey");
    if key.is_empty() {
        None
    } else {
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("opencode:{key}"))
        ))
    }
}
fn passthrough(status: u16, content_type: String, text: String) -> ChatResponse {
    ChatResponse {
        account_id: None,
        relay: Default::default(),
        status,
        content_type,
        retry_after: None,
        body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(text)) })),
    }
}

pub async fn chat(
    client: &crate::providers::RouteClient,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    let upstream_id = s(&req.model, "upstreamId");
    let Some(slash) = upstream_id.find('/') else {
        return Err(UpstreamError::Gateway(
            400,
            "gateway_error",
            "OpenCode server models must be provider/model IDs".into(),
        ));
    };
    let base = s(&req.provider, "baseUrl")
        .trim_end_matches('/')
        .to_string();
    if base.is_empty() {
        return Err(UpstreamError::Gateway(
            400,
            "invalid_request_error",
            "Provider has no base URL".into(),
        ));
    }
    let auth = auth_header(&req.provider);
    let mut builder = client
        .post(format!("{base}/session"))
        .header("content-type", "application/json")
        .body(json!({ "title": "Polygate request" }).to_string());
    if let Some(auth) = &auth {
        builder = builder.header("authorization", auth);
    }
    let resp = builder
        .send()
        .await
        .map_err(|e| UpstreamError::Transport(e.to_string()))?;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let text = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        return Ok(passthrough(status, content_type, text));
    }
    let session: Value = serde_json::from_str(&text).unwrap_or(json!({}));
    let session_id = s(&session, "id");
    let session_url = format!("{base}/session/{}", percent_encode(&session_id));
    let result = async {
        let messages = req
            .chat
            .get("messages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let prompt = messages
            .iter()
            .map(|m| {
                let content = match m.get("content") {
                    Some(Value::String(text)) => text.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                format!("{}: {}", s(m, "role"), content)
            })
            .collect::<Vec<_>>()
            .join("\n\n");
        let payload = json!({
            "model": {
                "providerID": &upstream_id[..slash],
                "modelID": &upstream_id[slash + 1..],
            },
            "tools": {},
            "parts": [{ "type": "text", "text": prompt }],
        });
        let mut builder = client
            .post(format!("{session_url}/message"))
            .header("content-type", "application/json")
            .body(payload.to_string());
        if let Some(auth) = &auth {
            builder = builder.header("authorization", auth);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| UpstreamError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let text = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            return Ok(passthrough(status, content_type, text));
        }
        let data: Value = serde_json::from_str(&text).unwrap_or(json!({}));
        let answer: String = data
            .get("parts")
            .and_then(Value::as_array)
            .map(|parts| {
                parts
                    .iter()
                    .filter(|p| s(p, "type") == "text")
                    .map(|p| s(p, "text"))
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default();
        let mut usage = serde_json::Map::new();
        if let Some(input) = data.pointer("/info/tokens/input").and_then(Value::as_f64) {
            if input >= 0.0 {
                usage.insert("prompt_tokens".into(), json!(input));
            }
        }
        if let Some(output) = data.pointer("/info/tokens/output").and_then(Value::as_f64) {
            if output >= 0.0 {
                usage.insert("completion_tokens".into(), json!(output));
            }
        }
        let mut final_chunk = json!({
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
        });
        if !usage.is_empty() {
            final_chunk["usage"] = Value::Object(usage);
        }
        let body = format!(
            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({
                "id": format!("chatcmpl-{}", new_uuid()),
                "choices": [{
                    "index": 0,
                    "delta": { "role": "assistant", "content": answer },
                    "finish_reason": null,
                }],
            }),
            final_chunk
        );
        Ok(ChatResponse {
            account_id: None,
            relay: Default::default(),
            status: 200,
            content_type: "text/event-stream".into(),
            retry_after: None,
            body: Box::pin(futures::stream::once(async move { Ok(Bytes::from(body)) })),
        })
    }
    .await;
    // Throwaway session cleanup, fire-and-forget like the original.
    {
        let client = client.clone();
        tokio::spawn(async move {
            let mut builder = client
                .delete(session_url)
                .timeout(std::time::Duration::from_secs(5));
            if let Some(auth) = auth {
                builder = builder.header("authorization", auth);
            }
            let _ = builder.send().await;
        });
    }
    result
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Typed Model IDs as catalog entries.
pub fn catalog(provider: &Value) -> Vec<Value> {
    provider
        .get("models")
        .and_then(Value::as_array)
        .map(|models| {
            models
                .iter()
                .filter_map(Value::as_str)
                .map(|id| json!({ "id": id }))
                .collect()
        })
        .unwrap_or_default()
}
