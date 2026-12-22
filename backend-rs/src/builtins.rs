//! MCP built-in tool execution (original `BUILTIN` in mcp.ts): the 7
//! `polygate__*` tools over real gateway state — settings, models,
//! the in-memory event log, the admission queue and the hub itself.
//! Nothing is fabricated: a tool whose backend is not ported
//! (non-direct route transport for `test_route`) answers a tool
//! error naming the gap, as `UnwiredBuiltins` did for all seven.

use crate::config::VERSION;
use crate::gateway::{iso_now, now_ms, AdmissionQueue};
use crate::providers::{unsupported_kind, CatalogRequest, ChatRequest, Upstream};
use async_trait::async_trait;
use futures::StreamExt;
use mcp_rs::builtin::BuiltinProvider;
use mcp_rs::hub::Hub;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Instant;

pub struct GatewayBuiltins {
    settings: Arc<Mutex<Value>>,
    models: Arc<Mutex<Vec<Value>>>,
    events: Arc<Mutex<Vec<Value>>>,
    queue: Arc<AdmissionQueue>,
    started: Instant,
    /// Set after the hub is built (the hub owns this provider).
    hub: OnceLock<Weak<Hub>>,
    /// Kept in step with `AppState::with_upstream` for `test_route`.
    upstream: Mutex<Option<Arc<dyn Upstream>>>,
}

impl GatewayBuiltins {
    pub fn new(
        settings: Arc<Mutex<Value>>,
        models: Arc<Mutex<Vec<Value>>>,
        events: Arc<Mutex<Vec<Value>>>,
        queue: Arc<AdmissionQueue>,
        started: Instant,
    ) -> Arc<Self> {
        Arc::new(GatewayBuiltins {
            settings,
            models,
            events,
            queue,
            started,
            hub: OnceLock::new(),
            upstream: Mutex::new(None),
        })
    }
    pub fn set_hub(&self, hub: &Arc<Hub>) {
        let _ = self.hub.set(Arc::downgrade(hub));
    }
    pub fn set_upstream(&self, upstream: Arc<dyn Upstream>) {
        *self.upstream.lock().unwrap() = Some(upstream);
    }
    fn settings(&self) -> Value {
        self.settings.lock().unwrap().clone()
    }
    fn models(&self) -> Vec<Value> {
        self.models.lock().unwrap().clone()
    }
}

fn limit_of(v: Option<&Value>, fallback: i64, max: i64) -> usize {
    let n = v.and_then(Value::as_f64).unwrap_or(0.0);
    let n = if n == 0.0 { fallback } else { n.floor() as i64 };
    n.clamp(1, max) as usize
}

fn since_ms(minutes: Option<&Value>, fallback: i64) -> i64 {
    let n = minutes.and_then(Value::as_f64).unwrap_or(0.0);
    let n = if n == 0.0 { fallback } else { n as i64 };
    now_ms() - n.clamp(1, 10080) * 60_000
}

/// readiness() shape (gateway.rs `AppState::readiness`, simplified
/// checklist) computed from the shared handles the builtins own.
/// Keep the blocking conditions in step with gateway.rs.
fn readiness(
    settings: &Value,
    models: &[Value],
    queue: &AdmissionQueue,
    started: Instant,
) -> Value {
    let now = now_ms();
    let providers: Vec<&Value> = settings
        .get("providers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|p| p.get("enabled").and_then(Value::as_bool).unwrap_or(false))
                .collect()
        })
        .unwrap_or_default();
    let known: Vec<&Value> = models
        .iter()
        .filter(|m| {
            m.get("state").and_then(Value::as_str) != Some("unavailable")
                && providers.iter().any(|p| p.get("id") == m.get("providerId"))
        })
        .collect();
    let usable = known
        .iter()
        .filter(|m| m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now)
        .count();
    let routes = settings
        .get("routes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|r| {
                    r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                        && r.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) < now
                })
                .count()
        })
        .unwrap_or(0);
    let starting = started.elapsed().as_secs() < 30 && known.is_empty();
    let mut issues: Vec<Value> = Vec::new();
    let mut issue = |code: &str, message: &str, page: &str| {
        issues.push(json!({ "code": code, "message": message, "page": page }));
    };
    if providers.is_empty() {
        issue("no_provider", "No provider is switched on.", "Providers");
    } else if known.is_empty() && !starting {
        issue(
            "no_models",
            "No usable models are known yet. Refresh the model catalog.",
            "Models",
        );
    } else if usable == 0 && !known.is_empty() {
        issue(
            "models_resting",
            "All known models are resting after errors.",
            "Models",
        );
    }
    let has_key = settings
        .get("keys")
        .and_then(Value::as_array)
        .map(|keys| {
            keys.iter()
                .any(|k| k.get("enabled").and_then(Value::as_bool).unwrap_or(false))
        })
        .unwrap_or(false);
    if !has_key {
        issue("no_key", "No client API key is switched on.", "Settings");
    }
    if routes == 0 && usable > 0 {
        issue("no_route", "No network route is available.", "Routing");
    }
    let enabled = settings
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let state = if !enabled {
        "paused"
    } else if starting && issues.is_empty() {
        "starting"
    } else if !issues.is_empty() {
        "attention"
    } else {
        "ready"
    };
    let (active, waiting) = queue.counts();
    json!({
        "ready": state == "ready",
        "state": state,
        "issues": issues,
        "enabled": enabled,
        "models": usable,
        "routes": routes,
        "queue": { "active": active, "waiting": waiting },
    })
}

fn put_if(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        if !v.is_null() {
            map.insert(key.to_string(), v);
        }
    }
}

impl GatewayBuiltins {
    fn gateway_status(&self) -> Value {
        let settings = self.settings();
        let models = self.models();
        let now = now_ms();
        let count = |st: &str| {
            models
                .iter()
                .filter(|m| m.get("state").and_then(Value::as_str) == Some(st))
                .count()
        };
        let ready = readiness(&settings, &models, &self.queue, self.started);
        let routes = settings
            .get("routes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let (mcp_ready, mcp_total) = match self.hub.get().and_then(Weak::upgrade) {
            Some(hub) => {
                let cfg = hub.config();
                let ready = cfg
                    .servers
                    .iter()
                    .filter(|s| {
                        hub.server_status(s)
                            .pointer("/status/state")
                            .and_then(Value::as_str)
                            == Some("ready")
                    })
                    .count();
                (ready, cfg.servers.len())
            }
            None => (0, 0),
        };
        let mut out = Map::new();
        out.insert("version".into(), json!(VERSION));
        if let Some(obj) = ready.as_object() {
            for (k, v) in obj {
                if k != "models" && k != "routes" {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        out.insert("usableModels".into(), ready["models"].clone());
        out.insert("usableRoutes".into(), ready["routes"].clone());
        out.insert(
            "uptimeSeconds".into(),
            json!(self.started.elapsed().as_secs()),
        );
        out.insert(
            "models".into(),
            json!({
                "available": count("available"),
                "resting": models.iter()
                    .filter(|m| m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) > now)
                    .count(),
                "unchecked": count("unchecked"),
                "unavailable": count("unavailable"),
            }),
        );
        out.insert(
            "routes".into(),
            json!({
                "enabled": routes.iter()
                    .filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(false))
                    .count(),
                "paused": routes.iter()
                    .filter(|r| r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                        && r.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) > now)
                    .count(),
                "default": settings.get("routeId").cloned().unwrap_or(Value::Null),
            }),
        );
        out.insert(
            "mcpServers".into(),
            json!({ "ready": mcp_ready, "total": mcp_total }),
        );
        Value::Object(out)
    }

    fn list_models(&self, args: &Value) -> Value {
        let settings = self.settings();
        let now = now_ms();
        let state_filter = args.get("state").and_then(Value::as_str);
        let provider_filter = args.get("provider").and_then(Value::as_str);
        let mut models: Vec<Value> = self
            .models()
            .into_iter()
            .filter(|m| {
                state_filter.is_none_or(|s| m.get("state").and_then(Value::as_str) == Some(s))
                    && provider_filter
                        .is_none_or(|p| m.get("providerId").and_then(Value::as_str) == Some(p))
                    && settings
                        .get("providers")
                        .and_then(Value::as_array)
                        .is_some_and(|providers| {
                            providers.iter().any(|p| {
                                p.get("id") == m.get("providerId")
                                    && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                            })
                        })
            })
            .collect();
        // Original: priority asc, then score desc.
        models.sort_by(|a, b| {
            a.get("priority")
                .and_then(Value::as_i64)
                .unwrap_or(100)
                .cmp(&b.get("priority").and_then(Value::as_i64).unwrap_or(100))
                .then(
                    b.get("score")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        .cmp(&a.get("score").and_then(Value::as_i64).unwrap_or(0)),
                )
        });
        models.truncate(limit_of(args.get("limit"), 100, 500));
        Value::Array(
            models
                .iter()
                .map(|m| {
                    let mut o = Map::new();
                    o.insert("id".into(), m.get("id").cloned().unwrap_or(Value::Null));
                    o.insert(
                        "provider".into(),
                        m.get("providerId").cloned().unwrap_or(Value::Null),
                    );
                    o.insert(
                        "state".into(),
                        m.get("state").cloned().unwrap_or(Value::Null),
                    );
                    put_if(
                        &mut o,
                        "latencyMs",
                        m.get("latency")
                            .filter(|v| v.as_i64().unwrap_or(0) != 0)
                            .cloned(),
                    );
                    let until = m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0);
                    put_if(
                        &mut o,
                        "restingUntil",
                        (until > now).then(|| json!(iso_now(until))),
                    );
                    put_if(
                        &mut o,
                        "context",
                        m.get("context")
                            .filter(|v| v.as_i64().unwrap_or(0) != 0)
                            .cloned(),
                    );
                    o.insert(
                        "tools".into(),
                        m.get("tools").cloned().unwrap_or(Value::Null),
                    );
                    o.insert(
                        "reasoning".into(),
                        m.get("reasoning").cloned().unwrap_or(Value::Null),
                    );
                    put_if(
                        &mut o,
                        "error",
                        m.get("error")
                            .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                            .cloned(),
                    );
                    Value::Object(o)
                })
                .collect(),
        )
    }

    fn list_routes(&self) -> Value {
        let settings = self.settings();
        let now = now_ms();
        let default = settings.get("routeId").cloned();
        Value::Array(
            settings
                .get("routes")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|r| {
                    let mut o = Map::new();
                    o.insert("id".into(), r.get("id").cloned().unwrap_or(Value::Null));
                    o.insert("name".into(), r.get("name").cloned().unwrap_or(Value::Null));
                    o.insert("kind".into(), r.get("kind").cloned().unwrap_or(Value::Null));
                    o.insert(
                        "enabled".into(),
                        r.get("enabled").cloned().unwrap_or(json!(false)),
                    );
                    o.insert("default".into(), json!(r.get("id") == default.as_ref()));
                    put_if(
                        &mut o,
                        "status",
                        r.get("status")
                            .filter(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                            .cloned(),
                    );
                    put_if(
                        &mut o,
                        "latencyMs",
                        r.get("latency")
                            .filter(|v| v.as_i64().unwrap_or(0) != 0)
                            .cloned(),
                    );
                    let until = r.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0);
                    put_if(
                        &mut o,
                        "pausedUntil",
                        (until > now).then(|| json!(iso_now(until))),
                    );
                    Value::Object(o)
                })
                .collect(),
        )
    }

    fn log_rows(&self, levels: Option<&[&str]>, args: &Value) -> Value {
        let from = since_ms(args.get("minutes"), 60);
        let source = args
            .get("source")
            .and_then(Value::as_str)
            .map(|s| s.to_lowercase());
        let search = args
            .get("search")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(200).collect::<String>().to_lowercase());
        let mut rows: Vec<Value> = self
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| {
                e.get("time").and_then(Value::as_i64).unwrap_or(0) >= from
                    && levels.is_none_or(|ls| {
                        ls.contains(&e.get("level").and_then(Value::as_str).unwrap_or(""))
                    })
                    && source
                        .as_ref()
                        .is_none_or(|s| e.get("source").and_then(Value::as_str) == Some(s.as_str()))
                    && search.as_ref().is_none_or(|q| {
                        e.get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(q)
                    })
            })
            .cloned()
            .collect();
        rows.sort_by_key(|e| std::cmp::Reverse(e.get("time").and_then(Value::as_i64).unwrap_or(0)));
        rows.truncate(limit_of(args.get("limit"), 30, 100));
        Value::Array(
            rows.iter()
                .map(|e| {
                    let mut o = Map::new();
                    o.insert(
                        "time".into(),
                        json!(iso_now(e.get("time").and_then(Value::as_i64).unwrap_or(0))),
                    );
                    o.insert(
                        "level".into(),
                        e.get("level").cloned().unwrap_or(Value::Null),
                    );
                    o.insert(
                        "source".into(),
                        e.get("source").cloned().unwrap_or(Value::Null),
                    );
                    o.insert(
                        "message".into(),
                        e.get("message").cloned().unwrap_or(Value::Null),
                    );
                    put_if(&mut o, "detail", e.get("detail").cloned());
                    Value::Object(o)
                })
                .collect(),
        )
    }

    fn list_mcp_servers(&self) -> Result<Value, String> {
        let hub = self
            .hub
            .get()
            .and_then(Weak::upgrade)
            .ok_or("The MCP hub is not wired to the gateway yet")?;
        let cfg = hub.config();
        Ok(Value::Array(
            cfg.servers
                .iter()
                .map(|s| {
                    let status = hub.server_status(s);
                    let state = status
                        .pointer("/status/state")
                        .and_then(Value::as_str)
                        .unwrap_or("off")
                        .to_string();
                    let error = status
                        .pointer("/status/error")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let tools: Vec<Value> = status
                        .pointer("/status/tools")
                        .and_then(Value::as_array)
                        .map(|tools| {
                            tools
                                .iter()
                                .filter(|t| {
                                    t.get("disabled").and_then(Value::as_bool) != Some(true)
                                })
                                .map(|t| t.get("name").cloned().unwrap_or(Value::Null))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut o = Map::new();
                    o.insert("name".into(), json!(s.name));
                    o.insert(
                        "transport".into(),
                        serde_json::to_value(s.transport).unwrap_or(Value::Null),
                    );
                    o.insert("enabled".into(), json!(s.enabled));
                    o.insert("state".into(), json!(state));
                    put_if(&mut o, "error", (!error.is_empty()).then(|| json!(error)));
                    o.insert("tools".into(), Value::Array(tools));
                    Value::Object(o)
                })
                .collect(),
        ))
    }

    /// Original `testRoute` for the direct route: provider catalog
    /// reachability + one small chat check when a model is known.
    /// Non-direct routes need the exit transport (proxy/pool/WARP/
    /// Psiphon/Surfshark data planes), which is not ported — tool
    /// error, never a reroute through direct.
    async fn test_route(&self, args: &Value) -> Result<Value, String> {
        let settings = self.settings();
        let wanted = args.get("route").and_then(Value::as_str).unwrap_or("");
        let route = settings
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| {
                        r.get("id").and_then(Value::as_str) == Some(wanted)
                            || r.get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|n| n.eq_ignore_ascii_case(wanted))
                    })
                    .cloned()
            })
            .ok_or("No route with that id or name. Call list_routes to see them.")?;
        let kind = route.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind != "direct" {
            return Err(format!(
                "Testing the {} route needs the {kind} exit transport, which is not ported in backend-rs yet",
                route.get("name").and_then(Value::as_str).unwrap_or(wanted)
            ));
        }
        let upstream = self
            .upstream
            .lock()
            .unwrap()
            .clone()
            .ok_or("The provider transport is not wired to the MCP builtins yet")?;
        let provider_arg = args.get("provider").and_then(Value::as_str);
        let provider = settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|providers| {
                providers
                    .iter()
                    .filter(|p| p.get("enabled").and_then(Value::as_bool).unwrap_or(false))
                    .find(|p| {
                        provider_arg.is_none_or(|id| {
                            p.get("id").and_then(Value::as_str) == Some(id)
                                || p.get("kind").and_then(Value::as_str) == Some(id)
                        }) && unsupported_kind(p.get("kind").and_then(Value::as_str).unwrap_or(""))
                            .is_none()
                    })
                    .cloned()
            })
            .ok_or_else(|| match provider_arg {
                Some(id) => format!(
                    "Provider {id} is not enabled, or its inference is not ported in backend-rs yet"
                ),
                None => "No enabled provider with ported inference to test against".to_string(),
            })?;
        let start = Instant::now();
        let catalog = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            upstream.catalog(CatalogRequest {
                provider: provider.clone(),
                route: route.clone(),
            }),
        )
        .await;
        let (reached, code, note) = match catalog {
            Ok(Ok(_)) => (true, 200, String::new()),
            Ok(Err(e)) => (false, 502, e.to_string()),
            Err(_) => (false, 504, "catalog request timed out".to_string()),
        };
        let latency = start.elapsed().as_millis() as i64;
        let provider_name = provider
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let route_name = route
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(wanted)
            .to_string();
        if !reached {
            return Ok(json!({
                "route": route_name, "ok": false, "status": code,
                "latency": latency, "buffered": false, "chat": "unknown",
                "provider": provider_name,
                "summary": format!("{route_name}: could not reach {provider_name} ({note})."),
            }));
        }
        // Small chat check when a model for this provider is known.
        let model = self
            .models()
            .into_iter()
            .find(|m| m.get("providerId") == provider.get("id"));
        let (chat, model_id, summary) = match model {
            Some(model) => {
                let model_id = model
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let req = ChatRequest {
                    protocol: String::new(), raw_body: Value::Null, workspace_id: String::new(), client_stream: false,
                    provider: provider.clone(),
                    model: model.clone(),
                    chat: json!({
                        "model": model_id, "stream": true,
                        "messages": [{ "role": "user", "content": "ping" }],
                        "max_tokens": 16,
                    }),
                    route: route.clone(),
                    session: String::new(),
                    request_id: crate::settings::new_uuid(),
                };
                match tokio::time::timeout(std::time::Duration::from_secs(15), upstream.chat(req))
                    .await
                {
                    Ok(Ok(resp)) if (200..300).contains(&resp.status) => {
                        let mut body = resp.body;
                        while let Some(chunk) = body.next().await {
                            if chunk.is_err() {
                                break;
                            }
                        }
                        (
                            "ok",
                            model_id.clone(),
                            format!("{route_name}: connected, and {model_id} answered a small chat request."),
                        )
                    }
                    Ok(Ok(resp)) => (
                        "refused",
                        model_id.clone(),
                        format!(
                            "{route_name}: connected, but {provider_name} refused a chat request (HTTP {}).",
                            resp.status
                        ),
                    ),
                    _ => (
                        "unknown",
                        model_id.clone(),
                        format!("{route_name}: connected, but a chat request could not be checked."),
                    ),
                }
            }
            None => (
                "unknown",
                String::new(),
                format!(
                    "{route_name}: connected; {provider_name}'s model list answered. No known model to chat-check yet."
                ),
            ),
        };
        let mut out = json!({
            "route": route_name, "ok": true, "status": 200,
            "latency": latency, "buffered": false, "chat": chat,
            "provider": provider_name, "summary": summary,
        });
        if !model_id.is_empty() {
            out["model"] = json!(model_id);
        }
        Ok(out)
    }
}

#[async_trait]
impl BuiltinProvider for GatewayBuiltins {
    async fn call(&self, name: &str, args: &Value) -> Result<Value, String> {
        let args = if args.is_object() {
            args.clone()
        } else {
            json!({})
        };
        match name {
            "gateway_status" => Ok(self.gateway_status()),
            "list_models" => Ok(self.list_models(&args)),
            "list_routes" => Ok(self.list_routes()),
            "test_route" => self.test_route(&args).await,
            "recent_errors" => Ok(self.log_rows(Some(&["warn", "error"]), &args)),
            "read_logs" => {
                let level = args.get("level").and_then(Value::as_str);
                match level {
                    Some(l @ ("info" | "warn" | "error")) => Ok(self.log_rows(Some(&[l]), &args)),
                    _ => Ok(self.log_rows(None, &args)),
                }
            }
            "list_mcp_servers" => self.list_mcp_servers(),
            "list_allowed_directories"
            | "list_directory"
            | "read_file"
            | "write_file"
            | "create_directory"
            | "move_file"
            | "get_file_info"
            | "search_files" => crate::mcp_native::files_call(name, &args),
            "browser_navigate"
            | "browser_navigate_back"
            | "browser_snapshot"
            | "browser_click"
            | "browser_type"
            | "browser_press_key"
            | "browser_evaluate"
            | "browser_take_screenshot"
            | "browser_wait_for"
            | "browser_close" => crate::mcp_native::browser_call(name, &args).await,
            other => Err(format!("Unknown built-in tool {other}")),
        }
    }
}
