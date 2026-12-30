//! OpenCode Free provider (`kind: "free"`): the vendor bridge
//! (`original/vendor/bridge/server.js`, ported as `rust/server-rs`)
//! integrated in-process, replacing the original's loopback bridge
//! server + shared-secret hop (`providers.ts` `initBridge`/
//! `providerChat`). The gateway's client-key/admin gates have already
//! run before this module is reached, exactly as the original only
//! called the bridge after its own gates.
//!
//! What is real here:
//! - server-rs `Server::handle` for chat (tool fingerprinting, session
//!   affinity LRU, protocol-lane/gate/IP-abuse retries, SSE
//!   consumption/re-emission) over an egress that rides the resolved
//!   exit plan (`RouteClient`): direct/proxy/relay/pool/Surfshark
//!   carry traffic; WARP/Psiphon plans fail closed Unsupported before
//!   any identity or upstream fetch — never a silent direct dial.
//! - identity/session via identity-rs cutover (45/45): refresh,
//!   ensure-fresh (synchronous here, see below), gate-rejection
//!   self-heal, strict catalog extraction + recipe apply, CSPRNG
//!   session ids, tool list. Identity fetches ride the same exit plan
//!   as the chat/catalog request that triggered them.
//! - catalog: strict discovery (`discoverModels({strict:true})`
//!   equivalent) enriched with identity model facts for
//!   `model_from_catalog`.
//!
//! Honest gaps (no parity claim):
//! - **TLS fingerprint**: reqwest/rustls does not reproduce Bun's
//!   ClientHello. The upstream gate may refuse this client exactly as
//!   it refuses Node; unmeasured without a live test (forbidden in
//!   this port's offline work). This is the known cutover risk.
//! - server-rs core is synchronous/buffered: its `consume_*_stream`
//!   transforms (tool guard, protocol lanes, gate/IP-abuse retries,
//!   session affinity) take the whole upstream SSE body, so the
//!   bridge response head (status/content-type) and its transformed
//!   chunks only exist once the bridge returns. Emitting an
//!   optimistic `200 text/event-stream` head before that would break
//!   the recorded error/retry/fallback shaping for non-2xx bridge
//!   answers, so that part is NOT faked. What the adapter does do:
//!   (a) the egress body is consumed chunk-by-chunk as it arrives,
//!   (b) dropping the chat future (client disconnect while the
//!   gateway still awaits the head) or the downstream stream trips
//!   a cancel token that aborts the in-flight egress fetch
//!   mid-stream (connection dropped, bridge gate released), and
//!   (c) once the bridge returns, its SSE body is re-emitted
//!   event-by-event into the gateway's incremental relay, which
//!   owns truncated -> error+[DONE]+502, disconnect -> 499 and
//!   settle-exactly-once. Remainder for true upstream-incremental
//!   emission: a streaming `consume_*` in server-rs (not owned
//!   here) that can emit transformed chunks before the terminal
//!   event while preserving retry semantics. Requests are
//!   serialised through one bridge gate (session/catalog state is
//!   shared, as in the original single bridge process).
//! - `ensureFresh` is synchronous (TTL-gated inside identity-rs)
//!   instead of fire-and-forget, so its fetch cannot outlive the
//!   request's exit plan and leak onto another route.
//! - Bridge self-update/panel/proxy admin routes are not exposed:
//!   `AUTO_UPDATE` is forced off (as `providers.ts` does) and only
//!   chat + discovery are reachable through the gateway.

use crate::providers::{ChatRequest, ChatResponse, RelayDiagnostics, RouteClient, UpstreamError};
use crate::sse::CancelToken;
use bytes::Bytes;
use futures::StreamExt;
use identity_rs::port::cutover::{self, Deps, Env, FetchResponse, Fetcher};
use serde_json::{json, Map, Value};
use server_rs::adapters::{IdentityRsAdapter, PanelRsAdapter, TokenBudgetRsAdapter};
use server_rs::handler::Server;
use server_rs::{
    Config as BridgeConfig, EgressProxy, Endpoints, GateVerdict, IdentityProvider, ModuleSet,
    Request as BridgeRequest, TransportError as BridgeTransportError, UpstreamResponse,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Bridge configuration: server-rs config plus identity env overrides
/// (catalog/update endpoints, cache). Production reads process env;
/// tests point every endpoint at a local mock.
#[derive(Clone)]
pub struct FreeConfig {
    pub bridge: BridgeConfig,
    pub env_overrides: BTreeMap<String, String>,
}

impl FreeConfig {
    pub fn from_env() -> Self {
        let mut bridge = BridgeConfig::from_process_env("2.2.1");
        // providers.ts forces AUTO_UPDATE=0 for the embedded bridge.
        bridge.auto_update = false;
        // providers.ts also pins the identity cache inside the app
        // state dir (`OPENCODE_CACHE_DIR=<state>/bridge/cache`), so a
        // refreshed recipe survives restarts and is shared with the
        // original app. Without this the port fell back to
        // `~/.opencode-free-bridge/cache`, starting from the shipped
        // 2.6.3 recipe while the original presented its cached one.
        let mut env_overrides = BTreeMap::new();
        if std::env::var_os("OPENCODE_CACHE_DIR").is_none() {
            let cache = crate::vault::state_dir_from_env(|k| std::env::var(k).ok())
                .join("bridge")
                .join("cache");
            env_overrides.insert(
                "OPENCODE_CACHE_DIR".to_string(),
                cache.to_string_lossy().into_owned(),
            );
        }
        FreeConfig {
            bridge,
            env_overrides,
        }
    }

    /// All endpoints under one mock base (`{base}/chat/completions`,
    /// `{base}/models`, `{base}/responses`, `{base}/catalog.json`),
    /// identity update/catalog fetches pinned to the mock or refused,
    /// disk cache off. Offline tests only.
    pub fn for_mock(base: &str) -> Self {
        let base = base.trim_end_matches('/');
        let bridge = BridgeConfig {
            chat_url: format!("{base}/chat/completions"),
            models_url: format!("{base}/models"),
            responses_url: format!("{base}/responses"),
            auto_update: false,
            ..Default::default()
        };
        let mut env_overrides = BTreeMap::new();
        for (key, value) in [
            ("OPENCODE_CATALOG_URL", format!("{base}/catalog.json")),
            ("OPENCODE_UPDATE_API_BASE", "http://127.0.0.1:9".into()),
            (
                "OPENCODE_RELEASES_ATOM_URL",
                "http://127.0.0.1:9/atom".into(),
            ),
            ("OPENCODE_SOURCE_BASE", "http://127.0.0.1:9".into()),
            ("OPENCODE_GITHUB_API", "http://127.0.0.1:9".into()),
            ("OPENCODE_CACHE_DIR", "off".into()),
            ("AUTO_UPDATE", "0".into()),
        ] {
            env_overrides.insert(key.to_string(), value);
        }
        FreeConfig {
            bridge,
            env_overrides,
        }
    }
}

struct OverrideEnv {
    overrides: BTreeMap<String, String>,
}
impl Env for OverrideEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.overrides
            .get(key)
            .cloned()
            .or_else(|| std::env::var(key).ok())
    }
}

/// The per-request exit, installed by the bridge gate before
/// `Server::handle`/discovery and cleared afterwards. `None` outside
/// a request: fetches then fail closed instead of dialling direct.
struct CurrentExit {
    client: RouteClient,
    handle: tokio::runtime::Handle,
    /// Tripped when the downstream future/stream is dropped
    /// (client disconnect): aborts the in-flight egress fetch.
    cancel: CancelToken,
}

pub struct FreeEgress {
    current: Mutex<Option<CurrentExit>>,
}

impl FreeEgress {
    fn new() -> Self {
        FreeEgress {
            current: Mutex::new(None),
        }
    }
    fn install(&self, client: RouteClient, handle: tokio::runtime::Handle, cancel: CancelToken) {
        *self.current.lock().unwrap() = Some(CurrentExit {
            client,
            handle,
            cancel,
        });
    }
    fn clear(&self) {
        *self.current.lock().unwrap() = None;
    }
    fn fetch(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<Vec<u8>>,
        timeout_ms: i64,
    ) -> Result<UpstreamResponse, BridgeTransportError> {
        let (client, handle, cancel) = {
            let guard = self.current.lock().unwrap();
            match guard.as_ref() {
                Some(exit) => (
                    exit.client.clone(),
                    exit.handle.clone(),
                    exit.cancel.clone(),
                ),
                None => {
                    return Err(BridgeTransportError::new(
                        "free bridge egress has no resolved exit plan; refusing direct dial",
                    ))
                }
            }
        };
        let method = method.to_string();
        let url = url.to_string();
        // Netlify relays garble gzipped JSON bodies (application/json
        // is not base64-encoded into the function event); send plain.
        let (headers, body) = client.relay_safe_body(headers, body);
        // Called from spawn_blocking (bridge gate), so block_on is safe.
        // The whole fetch races the cancel token: a client disconnect
        // drops the reqwest future (and its connection) mid-stream
        // instead of letting the bridge consume the upstream to the
        // end. The body is consumed chunk-by-chunk as it arrives;
        // server-rs still receives it whole (see module docs).
        handle.block_on(async move {
            let fetch = async {
                // Relay instance rotation (original transport.ts
                // spin loop): a spent Bun-relay instance is recycled
                // and the same request retried on a fresh egress
                // address, up to relayRotations (default 4). Without
                // this the first spent instance retired the whole
                // relay as used up.
                let relay_route = client.relay_route();
                let relay_id = relay_route
                    .as_ref()
                    .and_then(|r| r.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let max_spins = 4usize;
                let mut spin = 0usize;
                loop {
                    let attempt = async {
                        // Bun fetch follows redirects (default 20); the shared
                        // RouteClient keeps Policy::none for chat/DeepAI login
                        // detection, so follow by hand here for GET/HEAD reads
                        // (identity/catalog). Authorization is dropped when a
                        // redirect crosses hosts, as browsers/fetch do.
                        let mut current_url = url.clone();
                        let mut current_headers = headers.clone();
                        if !relay_id.is_empty() {
                            if let Some(avoid) = crate::transport::relay_avoid_header(
                                &relay_id,
                                crate::gateway::now_ms(),
                            ) {
                                current_headers
                                    .retain(|(n, _)| !n.eq_ignore_ascii_case("x-relay-avoid"));
                                current_headers.push(("x-relay-avoid".into(), avoid));
                            }
                        }
                        let mut redirects = 0;
                        let resp = loop {
                            let mut builder = client.request(&method, &current_url);
                            for (name, value) in &current_headers {
                                builder = builder.header(name, value);
                            }
                            if timeout_ms > 0 {
                                builder = builder.timeout(
                                    std::time::Duration::from_millis(timeout_ms as u64),
                                );
                            }
                            if let Some(body) = &body {
                                builder = builder.body(body.clone());
                            }
                            let resp = builder.send().await.map_err(|e| {
                                if e.is_timeout() {
                                    BridgeTransportError::timeout(
                                        crate::transport::fetch_error_detail(&e, &current_url),
                                    )
                                } else {
                                    BridgeTransportError::new(
                                        crate::transport::fetch_error_detail(&e, &current_url),
                                    )
                                }
                            })?;
                            let status = resp.status().as_u16();
                            redirects += 1;
                            let follow = redirects <= 10
                                && (method == "GET" || method == "HEAD")
                                && [301, 302, 303, 307, 308].contains(&status);
                            if !follow {
                                break resp;
                            }
                            let Some(location) = resp
                                .headers()
                                .get(reqwest::header::LOCATION)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string)
                            else {
                                break resp;
                            };
                            let Ok(base) = reqwest::Url::parse(&current_url) else {
                                break resp;
                            };
                            let Ok(next) = base.join(&location) else {
                                break resp;
                            };
                            if next.host_str() != base.host_str() {
                                current_headers.retain(|(name, _)| {
                                    !name.eq_ignore_ascii_case("authorization")
                                });
                            }
                            current_url = next.to_string();
                        };
                        let status = resp.status().as_u16();
                        let headers: Vec<(String, String)> = resp
                            .headers()
                            .iter()
                            .map(|(k, v)| {
                                (k.to_string(), v.to_str().unwrap_or_default().to_string())
                            })
                            .collect();
                        let mut stream = resp.bytes_stream();
                        let mut bytes = Vec::new();
                        while let Some(chunk) = stream.next().await {
                            let chunk = chunk.map_err(|e| {
                                BridgeTransportError::new(
                                    crate::transport::fetch_error_detail(&e, &current_url),
                                )
                            })?;
                            bytes.extend_from_slice(&chunk);
                        }
                        Ok::<UpstreamResponse, BridgeTransportError>(UpstreamResponse {
                            status,
                            headers,
                            body: String::from_utf8_lossy(&bytes).into_owned(),
                        })
                    }
                    .await;
                    if relay_id.is_empty() {
                        return attempt;
                    }
                    match attempt {
                        Err(e) => {
                            // Instance unreachable: take another
                            // before giving the route up (original).
                            if spin < max_spins
                                && crate::transport::relay_is_bun(&relay_id)
                                && client.rotate_relay().await
                            {
                                spin += 1;
                                continue;
                            }
                            return Err(e);
                        }
                        Ok(resp) => {
                            let header = |name: &str| {
                                resp.headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                                    .map(|(_, v)| v.as_str())
                            };
                            let egress = header("x-relay-egress").map(str::to_string);
                            let runtime = header("x-relay-runtime").map(str::to_string);
                            crate::transport::relay_note_response(
                                &relay_id,
                                egress.as_deref(),
                                runtime.as_deref(),
                            );
                            let bun = egress.is_some()
                                && crate::transport::trusted_relay_runtime(
                                    runtime.as_deref(),
                                );
                            let retry_after = header("retry-after")
                                .and_then(|v| v.trim().parse::<i64>().ok());
                            let used_up_until = if bun {
                                crate::transport::relay_used_up_until(
                                    resp.status,
                                    &resp.body,
                                    retry_after,
                                    crate::gateway::now_ms(),
                                )
                            } else {
                                None
                            };
                            let decision = crate::transport::relay_spin_decision(
                                resp.status,
                                header("x-relay-rotate") == Some("1"),
                                runtime.is_some(),
                                bun || crate::transport::relay_is_bun(&relay_id),
                                used_up_until,
                                spin,
                                max_spins,
                            );
                            match decision {
                                crate::transport::RelaySpin::Done => return Ok(resp),
                                crate::transport::RelaySpin::UsedUp => {
                                    return Ok(UpstreamResponse {
                                        status: 429,
                                        headers: vec![
                                            (
                                                "content-type".into(),
                                                "application/json".into(),
                                            ),
                                            (
                                                "retry-after".into(),
                                                retry_after
                                                    .unwrap_or(3600)
                                                    .max(1)
                                                    .to_string(),
                                            ),
                                        ],
                                        body: json!({"error": {
                                            "type": "FreeUsageLimitError",
                                            "message": "Free usage limit reached. Every instance of this relay that was tried is used up.",
                                            "code": 429,
                                        }})
                                        .to_string(),
                                    });
                                }
                                crate::transport::RelaySpin::Rotate => {
                                    if let (Some(egress), Some(until)) =
                                        (egress.as_deref(), used_up_until)
                                    {
                                        crate::transport::relay_mark_spent_global(
                                            &relay_id, egress, until,
                                        );
                                    }
                                    if client.rotate_relay().await {
                                        spin += 1;
                                        continue;
                                    }
                                    return Ok(resp);
                                }
                            }
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(BridgeTransportError::new(
                    "free bridge egress aborted: client disconnected",
                )),
                result = fetch => result,
            }
        })
    }
}

impl EgressProxy for FreeEgress {
    fn get_proxy_url(&self) -> String {
        String::new()
    }
    fn describe(&self) -> Value {
        // The bridge panel/proxy admin surface is not exposed through
        // the gateway; describe only what the handler may log.
        json!({ "mode": "gateway-exit-plan", "proxy": null, "source": "polygate" })
    }
    fn set_proxy_url(&self, _url: &str) -> Value {
        json!({ "ok": false, "error": "proxy is managed by Polygate routes, not the free bridge" })
    }
    fn test_proxy(&self, _url: &str, _probe_url: &str) -> Value {
        json!({ "ok": false, "error": "proxy testing is managed by Polygate routes" })
    }
    fn net_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, BridgeTransportError> {
        let method = init.get("method").and_then(Value::as_str).unwrap_or("GET");
        let headers: Vec<(String, String)> = init
            .get("headers")
            .and_then(Value::as_object)
            .map(|map| {
                map.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        // String body, or the 2.6.3 gzip `{"$buffer": [...]}` body.
        let body = server_rs::upstream_body_bytes(init);
        self.fetch(method, url, &headers, body, 0)
    }
}

/// Identity fetcher riding the same exit plan as the triggering
/// request (original: `proxy.netFetch` under `routeContext`).
struct EgressFetcher {
    egress: Arc<FreeEgress>,
}
impl Fetcher for EgressFetcher {
    fn fetch(
        &self,
        url: &str,
        headers: &[(String, String)],
        timeout_ms: i64,
    ) -> Result<FetchResponse, String> {
        if timeout_ms <= 0 {
            return Err("TimeoutError: The operation timed out.".to_string());
        }
        let resp = self
            .egress
            .fetch("GET", url, headers, None, timeout_ms)
            .map_err(|e| {
                // Keep the cause chain (connect/dns/tls/…) in the
                // message; collapsing to bare "fetch failed" hid the
                // root cause in the catalog log.
                e.message.clone()
            })?;
        Ok(FetchResponse {
            status: resp.status,
            body: resp.body,
        })
    }
}

/// IdentityProvider over identity-rs cutover: the recorded-export
/// adapter for pure reads, native cutover for refresh/catalog/
/// gate-rejection/session/tool-list (the parts server-rs stubbed).
struct CutoverIdentity {
    inner: IdentityRsAdapter,
    deps: Deps,
}

impl CutoverIdentity {
    fn new(scope: Option<String>, deps: Deps) -> Self {
        CutoverIdentity {
            inner: IdentityRsAdapter::new(scope),
            deps,
        }
    }
}

impl IdentityProvider for CutoverIdentity {
    fn user_agent(&self) -> String {
        self.inner.user_agent()
    }
    fn endpoints(&self, model_id: Option<&str>) -> Endpoints {
        self.inner.endpoints(model_id)
    }
    fn tools(&self) -> Value {
        self.inner.tools()
    }
    fn tool_list(&self, flat: bool, scope: Option<&str>, model_id: Option<&str>) -> Vec<Value> {
        match cutover::get_tool_list_with(
            &self.deps,
            json!(flat),
            scope.map(|s| json!(s)).unwrap_or(Value::Null),
            model_id.map(|s| json!(s)).unwrap_or(Value::Null),
        ) {
            Ok(Value::Array(list)) => list,
            _ => self.inner.tool_list(flat, scope, model_id),
        }
    }
    fn catalog_verdict(&self, model_id: &str) -> Option<String> {
        self.inner.catalog_verdict(model_id)
    }
    fn model_facts(&self, model_id: &str) -> Option<Value> {
        self.inner.model_facts(model_id)
    }
    fn resolve_model_alias(&self, lower: &str) -> Option<String> {
        self.inner.resolve_model_alias(lower)
    }
    fn free_models(&self) -> Vec<String> {
        self.inner.free_models()
    }
    fn build_gate_headers(&self, ctx: &Value) -> Map<String, Value> {
        self.inner.build_gate_headers(ctx)
    }
    fn state(&self) -> Value {
        self.inner.state()
    }
    fn is_ip_abuse_rejection(&self, status: u16, msg: &str) -> bool {
        self.inner.is_ip_abuse_rejection(status, msg)
    }
    fn create_session_id(&self) -> String {
        cutover::create_session_id_with(&self.deps, json!(true), json!(crate::gateway::now_ms()))
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| self.inner.create_session_id())
    }
    fn ensure_fresh(&self) {
        // Synchronous + TTL-gated (see module docs): the fetch rides
        // the current request's exit plan or fails closed.
        let _ = cutover::refresh_with(&self.deps, json!({}));
    }
    fn on_gate_rejection(&self, status: u16, err_type: &str, err_msg: &str) -> GateVerdict {
        match cutover::on_gate_rejection_with(
            &self.deps,
            json!(status),
            json!(err_type),
            json!(err_msg),
            json!(false),
        ) {
            Ok(v) => GateVerdict {
                retry: v.get("retry").and_then(Value::as_bool).unwrap_or(false),
                reason: v
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("no-change")
                    .to_string(),
            },
            Err(e) => GateVerdict {
                retry: false,
                reason: e,
            },
        }
    }
    fn refresh_force(&self) {
        let _ = cutover::refresh_with(&self.deps, json!({ "force": true }));
    }
    fn extract_catalog_strict(&self) -> Result<Vec<String>, String> {
        // discoverModels({strict:true}): extract + applyRecipe
        // catalogOnly, then freeModels. Recipe apply happens here
        // because the trait's apply_catalog_recipe only receives ids.
        let catalog = cutover::extract_catalog_with(&self.deps, json!({ "strict": true }))?;
        let _ = identity_rs::port::apply_recipe(
            catalog.clone(),
            Value::Null,
            json!({ "catalogOnly": true }),
        );
        Ok(catalog
            .get("freeModels")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }
    fn apply_catalog_recipe(&self, _free_models: &[String]) {
        // Already applied in extract_catalog_strict (full catalog).
    }
}

/// The integrated bridge: one server-rs `Server` (shared session/
/// discovery state, as the original single bridge process) behind a
/// serialising gate so each request's exit plan is unambiguous.
pub struct FreeBridge {
    server: Arc<Server>,
    egress: Arc<FreeEgress>,
    deps: Deps,
    gate: Arc<Mutex<()>>,
    chat_url: String,
    models_url: String,
}

impl FreeBridge {
    pub fn new(config: FreeConfig) -> Self {
        let egress = Arc::new(FreeEgress::new());
        let deps = Deps::new(
            Arc::new(OverrideEnv {
                overrides: config.env_overrides.clone(),
            }),
            Arc::new(cutover::SystemClock),
            Arc::new(EgressFetcher {
                egress: egress.clone(),
            }),
            Arc::new(cutover::Csprng),
        );
        let chat_url = config.bridge.chat_url.clone();
        let models_url = config.bridge.models_url.clone();
        let scope = config.bridge.tool_profile_scope.clone();
        let modules = ModuleSet::Full {
            proxy: Box::new(EgressProxyShim {
                egress: egress.clone(),
            }),
            panel: Box::new(PanelRsAdapter),
        };
        let server = Server::new(
            config.bridge,
            modules,
            Box::new(CutoverIdentity::new(scope, deps.clone())),
            Box::new(TokenBudgetRsAdapter),
        );
        FreeBridge {
            server: Arc::new(server),
            egress,
            deps,
            gate: Arc::new(Mutex::new(())),
            chat_url,
            models_url,
        }
    }

    pub fn from_env() -> Self {
        Self::new(FreeConfig::from_env())
    }

    /// Run `f` on a blocking thread with the exit installed. The exit
    /// plan is resolved by the caller first (fail-closed kinds never
    /// reach here).
    async fn with_exit<T, F>(&self, client: RouteClient, f: F) -> Result<T, UpstreamError>
    where
        T: Send + 'static,
        F: FnOnce(&Server, &Deps) -> T + Send + 'static,
    {
        let server = self.server.clone();
        let egress = self.egress.clone();
        let deps = self.deps.clone();
        let gate = self.gate.clone();
        let handle = tokio::runtime::Handle::current();
        // Dropping this future (client disconnect before the bridge
        // head exists) trips the token; the egress fetch racing it
        // aborts and the bridge gate is released for the next
        // request. On normal completion the guard drops after the
        // blocking task has cleared the exit, so it is a no-op.
        let cancel = CancelToken::new();
        let _cancel_on_drop = CancelOnDrop(cancel.clone());
        tokio::task::spawn_blocking(move || {
            let _guard = gate.lock().unwrap();
            egress.install(client, handle, cancel);
            let out = f(&server, &deps);
            egress.clear();
            out
        })
        .await
        .map_err(|e| UpstreamError::Transport(format!("free bridge task failed: {e}")))
    }

    pub async fn chat(
        &self,
        client: RouteClient,
        req: ChatRequest,
    ) -> Result<ChatResponse, UpstreamError> {
        let mut body = req.chat.clone();
        if let Some(obj) = body.as_object_mut() {
            obj.insert(
                "model".into(),
                Value::String(
                    req.model
                        .get("upstreamId")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                ),
            );
            obj.insert("stream".into(), Value::Bool(true));
        }
        let bridge_req = BridgeRequest {
            method: "POST".into(),
            url: "/v1/chat/completions".into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-session-id".into(), req.session.clone()),
            ],
            body: body.to_string().into_bytes(),
        };
        let resp = self
            .with_exit(client, move |server, _deps| server.handle(&bridge_req))
            .await?;
        let content_type = resp
            .header("content-type")
            .unwrap_or("application/json")
            .to_string();
        let retry_after = resp.header("retry-after").map(str::to_string);
        // The bridge preserves the relay's diagnostic headers
        // (upstream_diagnostic_headers); surface them so the canary
        // can judge a relay by its reported runtime instead of
        // treating every relay as unverified.
        let relay = RelayDiagnostics::from_header_values(
            resp.header("x-relay-runtime"),
            resp.header("x-relay-egress"),
            resp.header("x-relay-instance"),
        );
        let body = if content_type.contains("text/event-stream") {
            strip_bridge_terminal_error(&resp.body)
        } else {
            resp.body.clone()
        };
        Ok(ChatResponse {
            account_id: None,
            relay,
            status: resp.status,
            content_type,
            retry_after,
            body: Box::pin(futures::stream::iter(
                sse_event_chunks(&body)
                    .into_iter()
                    .map(|chunk| Ok(Bytes::from(chunk))),
            )),
        })
    }

    /// Strict catalog discovery, enriched with identity model facts
    /// (providers.ts discover(): name/context/output/reasoning/images
    /// from `getModelFacts`, bridge 2.6.3 display names included).
    pub async fn catalog(&self, client: RouteClient) -> Result<Vec<Value>, UpstreamError> {
        let result = self
            .with_exit(client, |server, _deps| server.discover_models(true))
            .await?;
        let value = result.map_err(UpstreamError::Transport)?;
        let models = value
            .get("models")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(models
            .into_iter()
            .map(|mut entry| {
                let id = entry
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if let Ok(facts) = identity_rs::port::get_model_facts(json!(id)) {
                    if facts.is_object() {
                        // Display name: catalog facts name wins over
                        // the bare id (providers.ts `x.name ||
                        // facts?.name || upstreamId`).
                        if entry
                            .get("name")
                            .and_then(Value::as_str)
                            .is_none_or(|n| n.is_empty())
                        {
                            if let Some(name) = facts
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|n| !n.is_empty())
                            {
                                entry["name"] = json!(name);
                            }
                        }
                        if let Some(context) = facts.get("context") {
                            entry["context_length"] = context.clone();
                        }
                        if let Some(output) = facts.get("maxOutput") {
                            entry["maxOutput"] = output.clone();
                        }
                        if let Some(reasoning) = facts.get("reasoning") {
                            entry["reasoning"] = reasoning.clone();
                        }
                        // Image support as modalities, the shape
                        // model_from_catalog reads; absent facts stay
                        // unknown (never excludes the model).
                        if let Some(images) = facts.get("images").and_then(Value::as_bool) {
                            entry["images"] = json!(images);
                            entry["modalities"] = json!({
                                "input": if images {
                                    json!(["text", "image"])
                                } else {
                                    json!(["text"])
                                }
                            });
                        }
                        if let Some(lane) = facts.get("recommendedApi") {
                            entry["recommended_api"] = lane.clone();
                        }
                    }
                }
                entry
            })
            .collect())
    }

    /// `syncIdentity()` / `POST /admin/identity/refresh`: forced
    /// identity refresh over the free provider's exit plan.
    pub async fn refresh_identity(&self, client: RouteClient) -> Result<Value, UpstreamError> {
        self.with_exit(client, |_server, deps| {
            cutover::refresh_with(deps, json!({ "force": true }))
                .unwrap_or_else(|e| json!({ "updated": false, "error": e }))
        })
        .await
    }

    pub fn chat_url(&self) -> &str {
        &self.chat_url
    }
    pub fn models_url(&self) -> &str {
        &self.models_url
    }
}

struct CancelOnDrop(CancelToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// EgressProxy shim so the shared `FreeEgress` can live in the
/// server-rs module set while this crate keeps an `Arc` to install
/// per-request exits.
struct EgressProxyShim {
    egress: Arc<FreeEgress>,
}
impl EgressProxy for EgressProxyShim {
    fn get_proxy_url(&self) -> String {
        self.egress.get_proxy_url()
    }
    fn describe(&self) -> Value {
        self.egress.describe()
    }
    fn set_proxy_url(&self, url: &str) -> Value {
        self.egress.set_proxy_url(url)
    }
    fn test_proxy(&self, url: &str, probe_url: &str) -> Value {
        self.egress.test_proxy(url, probe_url)
    }
    fn net_fetch(&self, url: &str, init: &Value) -> Result<UpstreamResponse, BridgeTransportError> {
        self.egress.net_fetch(url, init)
    }
}

/// SSE adapter: split a buffered bridge body into downstream chunks
/// at event boundaries (`\n\n`), preserving bytes exactly. Non-SSE
/// bodies pass through as one chunk.
pub fn sse_event_chunks(body: &str) -> Vec<String> {
    if !body.contains("\n\n") {
        return if body.is_empty() {
            Vec::new()
        } else {
            vec![body.to_string()]
        };
    }
    let mut chunks = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.find("\n\n") {
        let (chunk, tail) = rest.split_at(pos + 2);
        chunks.push(chunk.to_string());
        rest = tail;
    }
    if !rest.is_empty() {
        chunks.push(rest.to_string());
    }
    chunks
}

/// The bridge terminates a truncated upstream stream with its own
/// in-band error event + `[DONE]`. Forwarded verbatim, the
/// gateway relay's observer sees `[DONE]` and settles 200, breaking
/// the truncated -> error+[DONE]+502 contract. Strip the bridge's
/// terminal error event and the trailing `[DONE]` (only when no
/// chunk carried a finish_reason) so the relay appends its own
/// error+[DONE] and settles 502 exactly once; the non-streaming
/// collector likewise sees an unterminated stream and records 502.
pub fn strip_bridge_terminal_error(body: &str) -> String {
    let chunks = sse_event_chunks(body);
    let mut has_error = false;
    let mut has_finish = false;
    for chunk in &chunks {
        for line in chunk.lines() {
            let Some(payload) = line.strip_prefix("data:") else {
                continue;
            };
            let payload = payload.trim();
            if payload == "[DONE]" {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(payload) {
                if value.get("error").is_some() {
                    has_error = true;
                }
                if value
                    .get("choices")
                    .and_then(Value::as_array)
                    .map(|choices| {
                        choices.iter().any(|c| {
                            c.get("finish_reason")
                                .map(|f| !f.is_null())
                                .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false)
                {
                    has_finish = true;
                }
            }
        }
    }
    if !has_error || has_finish {
        return body.to_string();
    }
    chunks
        .into_iter()
        .filter(|chunk| {
            let payload = chunk.trim();
            if payload == "data: [DONE]" {
                return false;
            }
            !chunk.lines().any(|line| {
                line.strip_prefix("data:")
                    .map(|p| {
                        serde_json::from_str::<Value>(p.trim())
                            .map(|v| v.get("error").is_some())
                            .unwrap_or(false)
                    })
                    .unwrap_or(false)
            })
        })
        .collect()
}

/// `identityState()` for `/admin/state`.
pub fn identity_state() -> Value {
    identity_rs::port::get_state().unwrap_or_else(|_| json!({}))
}
