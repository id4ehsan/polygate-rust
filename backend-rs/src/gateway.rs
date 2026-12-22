//! Gateway (main.ts + gateway.ts + keys.ts + queue.ts slices).
//!
//! Implemented: host pinning, dashboard-path prefix, CORS for /v1 + /mcp,
//! cross-origin refusal, /health(z), /readyz (computed readiness),
//! /metrics (Prometheus body), /admin/whoami|login|logout|session|
//! password|reset-password|signout-all, admin gate, the admin surface
//! in [`crate::admin`], client-key auth (disabled/expired/budget/rpm/
//! tpm/model grants), /v1/models, /v1/messages/count_tokens, and
//! inference for chat/completions/responses/anthropic over the
//! injectable [`crate::providers::Upstream`] (OpenAI-compatible + Kilo
//! shaping, candidate fallback, retries, output-limit retry, model
//! classification, activity recording). There is NO 405 in the original:
//! a wrong method falls through the if-chain exactly as here.
//!
//! The MCP hub, agent interface and HTTPS/ACME admin are integrated
//! from the sibling crates in [`crate::integration`] (agent execution
//! and HTTPS listener rebinding remain explicit 501/error seams there).
//! Explicit gaps (501 after gates, documented in README):
//! free/zai/deepai/opencode inference, non-direct route transport,
//! DeepAI extension endpoints. Client-streaming chat relays
//! incrementally ([`crate::streaming`]); other protocols and
//! non-streaming clients collect the upstream answer first;
//! streaming clients get incremental relay/transforms (streaming.rs).

use crate::activity::{Activity, LogRow};
use crate::config::{host_allowed, Config, VERSION};
use crate::integration::{Integration, ShutdownHook};
use crate::providers::{unsupported_kind, ChatRequest, HttpUpstream, Upstream, UpstreamError};
use crate::settings::{new_uuid, public_settings, redact_error};
use crate::vault::{
    admin_password_matches, create_session, equal, new_admin_password_hash, session_valid,
    MasterKey, Vault,
};
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Router;
use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// notifications.ts `noticeSource()`.
fn notice_source(title: &str) -> &'static str {
    let t = title.to_ascii_lowercase();
    if t.contains("warp") {
        "warp"
    } else if t.contains("https") || t.contains("certificate") {
        "https"
    } else if t.contains("prox") {
        "proxies"
    } else if t.contains("kilo") || t.contains("model") {
        "models"
    } else if t.contains("route") || t.contains("exit") {
        "routes"
    } else if t.contains("budget") || t.contains("key") {
        "keys"
    } else {
        "gateway"
    }
}

/// notifications.ts webhook failure wording: name what happened
/// instead of the runtime's own phrasing.
fn plain_webhook_error(settings: &Value, raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") || lower.contains("aborted") {
        "it did not answer within 8 seconds".into()
    } else if lower.contains("connection refused")
        || lower.contains("econnrefused")
        || lower.contains("failedtoopensocket")
    {
        "nothing answered at that address".into()
    } else if lower.contains("enotfound")
        || lower.contains("getaddrinfo")
        || lower.contains("dns")
        || lower.contains("failed to lookup")
    {
        "that host name could not be found".into()
    } else if lower.contains("connection reset")
        || lower.contains("econnreset")
        || lower.contains("closed")
    {
        "the network closed the connection (the service may be blocked on this network)".into()
    } else if lower.contains("certificate") || lower.contains("tls") || lower.contains("ssl") {
        "its HTTPS certificate was not accepted".into()
    } else {
        redact_error(settings, raw, 120)
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// ISO-8601 UTC timestamp (backup `created`, event export stamp).
pub fn iso_now(now: i64) -> String {
    let secs = now.div_euclid(1000);
    let ms = now.rem_euclid(1000);
    let (days, day_secs) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

/// FailureGate (auth.ts): sliding window; login 5/10min, keys 30/5min.
#[derive(Default)]
pub struct FailureGate {
    hits: Mutex<HashMap<String, Vec<i64>>>,
    max: usize,
    window_ms: i64,
}

impl FailureGate {
    pub fn new(max: usize, window_ms: i64) -> Self {
        FailureGate {
            hits: Mutex::new(HashMap::new()),
            max,
            window_ms,
        }
    }
    fn recent(&self, key: &str, now: i64) -> Vec<i64> {
        let mut hits = self.hits.lock().unwrap();
        let list: Vec<i64> = hits
            .get(key)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|t| *t > now - self.window_ms)
                    .collect()
            })
            .unwrap_or_default();
        if list.is_empty() {
            hits.remove(key);
        } else {
            hits.insert(key.to_string(), list.clone());
        }
        list
    }
    pub fn retry_after(&self, ip: &str, now: i64) -> i64 {
        let list = self.recent(ip, now);
        if list.len() >= self.max {
            ((list[0] + self.window_ms - now) as f64 / 1000.0)
                .ceil()
                .max(1.0) as i64
        } else {
            0
        }
    }
    pub fn fail(&self, ip: &str, now: i64) {
        let mut list = self.recent(ip, now);
        list.push(now);
        self.hits.lock().unwrap().insert(ip.to_string(), list);
    }
    pub fn clear(&self, ip: &str) {
        self.hits.lock().unwrap().remove(ip);
    }
}

/// AdmissionQueue (queue.ts): global + per-key concurrency, bounded
/// waiting room, optional bounded wait. Poll-based wakeup (5 ms); the
/// observable contract (counts, 429 shapes) matches the original.
pub struct AdmissionQueue {
    inner: Mutex<QueueInner>,
}
#[derive(Default)]
struct QueueInner {
    active: usize,
    per_key: HashMap<String, usize>,
    waiting: usize,
}
pub struct QueueGuard {
    queue: Arc<AdmissionQueue>,
    key: String,
}
impl Drop for QueueGuard {
    fn drop(&mut self) {
        let mut inner = self.queue.inner.lock().unwrap();
        inner.active = inner.active.saturating_sub(1);
        if let Some(n) = inner.per_key.get_mut(&self.key) {
            *n = n.saturating_sub(1);
        }
    }
}
impl AdmissionQueue {
    pub fn new() -> Arc<Self> {
        Arc::new(AdmissionQueue {
            inner: Mutex::new(QueueInner::default()),
        })
    }
    pub fn counts(&self) -> (usize, usize) {
        let inner = self.inner.lock().unwrap();
        (inner.active, inner.waiting)
    }
    pub async fn acquire(
        self: &Arc<Self>,
        key: &str,
        limit: i64,
        max: i64,
        capacity: i64,
        wait_ms: i64,
    ) -> Result<QueueGuard, GatewayError> {
        let deadline = if wait_ms > 0 {
            Some(now_ms() + wait_ms)
        } else {
            None
        };
        let mut registered = false;
        loop {
            {
                let mut inner = self.inner.lock().unwrap();
                let available = (max <= 0 || (inner.active as i64) < max)
                    && (limit <= 0 || (*inner.per_key.get(key).unwrap_or(&0) as i64) < limit);
                if available {
                    if registered {
                        inner.waiting = inner.waiting.saturating_sub(1);
                    }
                    inner.active += 1;
                    *inner.per_key.entry(key.to_string()).or_insert(0) += 1;
                    return Ok(QueueGuard {
                        queue: self.clone(),
                        key: key.to_string(),
                    });
                }
                if !registered {
                    if capacity >= 0 && inner.waiting as i64 >= capacity {
                        return Err(GatewayError::typed(
                            429,
                            "queue_full",
                            "Gateway queue is full. Retry shortly.",
                        )
                        .with_retry(3));
                    }
                    inner.waiting += 1;
                    registered = true;
                }
            }
            if let Some(deadline) = deadline {
                if now_ms() >= deadline {
                    let mut inner = self.inner.lock().unwrap();
                    inner.waiting = inner.waiting.saturating_sub(1);
                    return Err(GatewayError::typed(
                        429,
                        "queue_timeout",
                        "The gateway is busy; the request waited too long in the queue.",
                    )
                    .with_retry(3));
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

pub type TokenWindow = Arc<Mutex<HashMap<String, Vec<(i64, i64)>>>>;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub master: MasterKey,
    pub admin_token: String,
    pub settings: Arc<Mutex<Value>>,
    pub models: Arc<Mutex<Vec<Value>>>,
    pub activity: Arc<Mutex<Activity>>,
    pub vault: Option<Arc<Vault>>,
    pub upstream: Arc<dyn Upstream>,
    pub started: Instant,
    pub login_gate: Arc<FailureGate>,
    pub key_gate: Arc<FailureGate>,
    pub queue: Arc<AdmissionQueue>,
    /// key id -> request timestamps (rpm window)
    pub req_window: Arc<Mutex<HashMap<String, Vec<i64>>>>,
    /// key id -> (time, tokens) (tpm window)
    pub token_window: TokenWindow,
    pub notifications: Arc<Mutex<Vec<Value>>>,
    pub events: Arc<Mutex<Vec<Value>>>,
    pub spread_cursor: Arc<Mutex<HashMap<String, usize>>>,
    /// Shared with the integration deps so HTTPS settings saves persist
    /// through the same vault `with_vault` attaches.
    pub vault_slot: Arc<Mutex<Option<Arc<Vault>>>>,
    /// mcp-rs hub + agent-rs service + acme-rs HTTPS service.
    pub integration: Arc<Integration>,
    /// Serializes catalog discovery: the original dedupes a full
    /// `discover()` onto the single in-flight run (providers.ts);
    /// here every run (startup, periodic, manual `/admin/discover`)
    /// queues on this gate instead, so runs never overlap and a
    /// manual refresh still returns a fresh count.
    pub(crate) discovery_gate: Arc<tokio::sync::Mutex<()>>,
    /// The discovery scheduler is spawned at most once per state.
    pub(crate) discovery_started: Arc<AtomicBool>,
    /// The background loops (crate::background) spawn at most once.
    pub(crate) background_started: Arc<AtomicBool>,
    /// notify() quiet-period dedupe: key -> last notice time
    /// (notifications.ts `recent`).
    pub(crate) notify_recent: Arc<Mutex<HashMap<String, i64>>>,
    /// Health-notifier transition baselines (routes_up, models_up).
    pub(crate) notifier_state: Arc<Mutex<(Option<bool>, Option<bool>)>>,
    /// Z.ai maintenance bookkeeping (last refresh/balance runs,
    /// warned expiry account ids) — zai-auth.ts closure state.
    pub(crate) zai_maintenance: Arc<Mutex<crate::background::ZaiMaintenance>>,
    /// DeepAI warm-check-in cooldowns: account id -> (fails, until).
    pub(crate) deepai_warm_cooldown: Arc<Mutex<HashMap<String, (u32, i64)>>>,
    /// Claim-scheduler last attempt time (retry window).
    pub(crate) claim_scheduler_attempt: Arc<Mutex<i64>>,
}

impl AppState {
    pub fn new(config: Config, master: MasterKey, admin_token: String, settings: Value) -> Self {
        // In-memory activity until the binary wires the real database.
        let activity = Activity::open_read_only_snapshot(
            Path::new("/nonexistent-backend-rs/activity.sqlite"),
            now_ms(),
        )
        .expect("in-memory activity");
        let config = Arc::new(config);
        let settings = Arc::new(Mutex::new(settings));
        let key_gate = Arc::new(FailureGate::new(30, 5 * 60_000));
        // notifications.ts loads state/notifications.json at boot.
        let notifications = Arc::new(Mutex::new(
            std::fs::read_to_string(config.state_dir.join("notifications.json"))
                .ok()
                .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
                .unwrap_or_default(),
        ));
        let events = Arc::new(Mutex::new(Vec::new()));
        let vault_slot: Arc<Mutex<Option<Arc<Vault>>>> = Arc::new(Mutex::new(None));
        let models: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let queue = AdmissionQueue::new();
        let started = Instant::now();
        let integration = Integration::new(
            config.clone(),
            settings.clone(),
            events.clone(),
            notifications.clone(),
            key_gate.clone(),
            vault_slot.clone(),
            models.clone(),
            queue.clone(),
            started,
        );
        let upstream: Arc<dyn Upstream> = Arc::new(HttpUpstream::with_settings(settings.clone()));
        integration.builtins.set_upstream(upstream.clone());
        AppState {
            config,
            master,
            admin_token,
            settings,
            models,
            activity: Arc::new(Mutex::new(activity)),
            vault: None,
            upstream,
            started,
            login_gate: Arc::new(FailureGate::new(5, 10 * 60_000)),
            key_gate,
            queue,
            req_window: Arc::new(Mutex::new(HashMap::new())),
            token_window: Arc::new(Mutex::new(HashMap::new())),
            notifications,
            events,
            spread_cursor: Arc::new(Mutex::new(HashMap::new())),
            vault_slot,
            integration,
            discovery_gate: Arc::new(tokio::sync::Mutex::new(())),
            discovery_started: Arc::new(AtomicBool::new(false)),
            background_started: Arc::new(AtomicBool::new(false)),
            notify_recent: Arc::new(Mutex::new(HashMap::new())),
            notifier_state: Arc::new(Mutex::new((None, None))),
            zai_maintenance: Arc::new(Mutex::new(Default::default())),
            deepai_warm_cooldown: Arc::new(Mutex::new(HashMap::new())),
            claim_scheduler_attempt: Arc::new(Mutex::new(0)),
        }
    }
    pub fn with_vault(mut self, vault: Vault) -> Self {
        let vault = Arc::new(vault);
        *self.vault_slot.lock().unwrap() = Some(vault.clone());
        self.vault = Some(vault);
        self
    }
    /// Host-binary shutdown for `POST /admin/shutdown` (process
    /// lifecycle belongs to the host; without a hook it stays 501).
    pub fn with_shutdown_hook(self, hook: ShutdownHook) -> Self {
        self.integration.set_shutdown_hook(hook);
        self
    }
    /// Boot-time background work (main.ts boot list): MCP hub sync +
    /// HTTPS renewal scheduler (server installs), automatic catalog
    /// discovery, and every periodic loop in [`crate::background`]
    /// (model auto-checks, health notifier, exit recheck, proxy-pool
    /// maintenance, Z.ai/DeepAI maintenance, claim scheduler,
    /// Surfshark auto-start/monitor, boot imports/prunes/cooldown
    /// release). Discovery and the loops run in BOTH modes — the
    /// original does not skip them on desktop; only HTTPS renewal
    /// is server-only, and the agent prunes are desktop-only.
    /// Call inside a tokio runtime.
    pub fn start_background(&self) {
        self.start_background_with_intervals(crate::background::BackgroundIntervals::default());
    }
    /// [`Self::start_background`] with an injectable discovery
    /// timer-check interval (tests use milliseconds instead of the
    /// production 60 s; the refresh period itself still comes from
    /// `settings.refreshMinutes`, re-read every cycle). Other loops
    /// keep production intervals — and stay inert on the settings
    /// the discovery tests use.
    pub fn start_background_with_discovery_check_interval(&self, check_interval: Duration) {
        let intervals = crate::background::BackgroundIntervals {
            discovery_check: check_interval,
            ..Default::default()
        };
        self.start_background_with_intervals(intervals);
    }
    /// [`Self::start_background`] with every loop interval
    /// injectable (tests drive the loops in milliseconds).
    pub fn start_background_with_intervals(
        &self,
        intervals: crate::background::BackgroundIntervals,
    ) {
        let settings = self.settings_snapshot();
        self.integration
            .start_background(self.config.desktop, &settings);
        crate::background::start_background_loops(self, intervals);
    }
    pub fn with_activity(mut self, activity: Activity) -> Self {
        let models: Vec<Value> = activity
            .load_models()
            .unwrap_or_default()
            .iter()
            .filter_map(|text| serde_json::from_str(text).ok())
            .collect();
        // Mutate in place: Integration/agent service captured this
        // Arc at construction; replacing it would leave the agent
        // model list permanently empty (Bob 2026-12-20).
        *self.models.lock().unwrap() = models;
        self.activity = Arc::new(Mutex::new(activity));
        self
    }
    pub fn with_models(self, models: Vec<Value>) -> Self {
        *self.models.lock().unwrap() = models;
        self
    }
    pub fn with_upstream(mut self, upstream: Arc<dyn Upstream>) -> Self {
        self.integration.builtins.set_upstream(upstream.clone());
        self.upstream = upstream;
        self
    }

    pub fn settings_snapshot(&self) -> Value {
        self.settings.lock().unwrap().clone()
    }
    /// persist(): write the vault when one is wired (and not read-only).
    pub fn persist(&self, settings: &Value) -> Result<(), GatewayError> {
        if let Some(vault) = &self.vault {
            if !vault.read_only {
                vault
                    .write_settings(settings)
                    .map_err(|e| GatewayError::new(500, e.to_string()))?;
            }
        }
        Ok(())
    }
    /// Mutate settings in place, then persist the result.
    pub fn update_settings<T>(
        &self,
        f: impl FnOnce(&mut Value) -> Result<T, GatewayError>,
    ) -> Result<T, GatewayError> {
        let (out, snapshot) = {
            let mut guard = self.settings.lock().unwrap();
            let out = f(&mut guard)?;
            (out, guard.clone())
        };
        self.persist(&snapshot)?;
        self.integration.sync_from_settings(&snapshot);
        Ok(out)
    }
    pub fn replace_settings(&self, next: Value) -> Result<(), GatewayError> {
        // Candidate is written first (restoreBackup): a failed write
        // changes nothing in memory either.
        self.persist(&next)?;
        *self.settings.lock().unwrap() = next.clone();
        self.integration.sync_from_settings(&next);
        Ok(())
    }
    pub fn enabled(&self) -> bool {
        self.settings_snapshot()
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    }
    fn admin_epoch(&self) -> i64 {
        self.settings_snapshot()
            .pointer("/admin/epoch")
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }
    pub fn verify_password(&self, password: &str) -> bool {
        if password.is_empty() {
            return false;
        }
        if let Some(env) = &self.config.admin_password {
            return equal(password, env);
        }
        let settings = self.settings_snapshot();
        if let Some(stored) = settings.pointer("/admin/password") {
            return admin_password_matches(password, stored);
        }
        equal(password, &self.admin_token)
    }
    /// authed(): bearer admin token (manager) or valid session cookie.
    pub fn authed(&self, headers: &HeaderMap) -> (bool, bool) {
        let auth = header_str(headers, header::AUTHORIZATION);
        let bearer = strip_bearer(&auth);
        if !bearer.is_empty() && equal(bearer, &self.admin_token) {
            return (true, true);
        }
        let cookie = header_str(headers, header::COOKIE);
        let session = cookie
            .split(';')
            .map(|x| x.trim())
            .find_map(|x| x.strip_prefix("polygate_session="))
            .unwrap_or("");
        (
            session_valid(&self.master, session, self.admin_epoch(), now_ms()),
            false,
        )
    }
    pub fn can_manage_local(&self, manager: bool) -> bool {
        self.config.desktop || manager
    }
    /// requirePassword(): desktop/manager exempt; otherwise the dashboard
    /// password must be re-entered (login gate applies).
    pub fn require_password(
        &self,
        manager: bool,
        headers: &HeaderMap,
        password: Option<&Value>,
    ) -> Result<(), GatewayError> {
        if self.can_manage_local(manager) {
            return Ok(());
        }
        let ip = client_ip(self, headers);
        let wait = self.login_gate.retry_after(&ip, now_ms());
        if wait > 0 {
            return Err(GatewayError::typed(
                429,
                "rate_limit_error",
                format!(
                    "Too many attempts. Try again in {} minute(s).",
                    (wait as f64 / 60.0).ceil() as i64
                ),
            )
            .with_retry(wait));
        }
        let password = password.and_then(Value::as_str).unwrap_or("");
        if !self.verify_password(password) {
            self.login_gate.fail(&ip, now_ms());
            return Err(GatewayError::typed(
                403,
                "authentication_error",
                "Enter the dashboard password to confirm this.",
            ));
        }
        self.login_gate.clear(&ip);
        Ok(())
    }
    fn session_cookie(&self, value: &str, secure: bool, max_age: i64) -> String {
        format!(
            "polygate_session={value}; HttpOnly; SameSite=Strict; Path={}; Max-Age={max_age}{}",
            if self.config.dashboard_path.is_empty() {
                "/"
            } else {
                &self.config.dashboard_path
            },
            if secure { "; Secure" } else { "" }
        )
    }
    pub fn log_event(&self, level: &str, source: &str, message: &str) {
        let settings = self.settings_snapshot();
        let mut events = self.events.lock().unwrap();
        events.push(json!({
            "id": new_uuid(), "time": now_ms(), "level": level,
            "source": source, "message": redact_error(&settings, message, 2000),
        }));
        if events.len() > 2000 {
            let excess = events.len() - 2000;
            events.drain(..excess);
        }
    }
    /// notifications.ts `notify()`: redacted, quiet-period deduped
    /// (default key title|message, 10 min), persisted to
    /// state/notifications.json, logged, and delivered to the
    /// configured webhook in the background.
    pub fn notify(&self, title: &str, message: &str, ty: &str) {
        self.notify_keyed(
            title,
            message,
            ty,
            &format!("{title}|{message}"),
            10 * 60_000,
        );
    }
    pub fn notify_keyed(&self, title: &str, message: &str, ty: &str, key: &str, quiet_ms: i64) {
        let settings = self.settings_snapshot();
        let title = redact_error(&settings, title, 800);
        let message = redact_error(&settings, message, 800);
        {
            let mut recent = self.notify_recent.lock().unwrap();
            let now = now_ms();
            if let Some(last) = recent.get(key) {
                if now - *last < quiet_ms {
                    return;
                }
            }
            recent.insert(key.to_string(), now);
            if recent.len() > 500 {
                recent.clear();
            }
        }
        self.push_notice(&title, &message, ty);
        let level = match ty {
            "error" => "error",
            "warning" => "warn",
            _ => "info",
        };
        self.log_event(level, notice_source(&title), &format!("{title}: {message}"));
        if tokio::runtime::Handle::try_current().is_ok() {
            let state = self.clone();
            let ty = ty.to_string();
            tokio::spawn(async move {
                let _ = state.deliver_webhook(&title, &message, &ty, false).await;
            });
        }
    }
    /// Insert + persist one notice without dedupe/delivery
    /// (the webhook test button inserts its item this way).
    pub fn push_notice(&self, title: &str, message: &str, ty: &str) {
        {
            let mut items = self.notifications.lock().unwrap();
            items.insert(
                0,
                json!({
                    "id": new_uuid(), "title": title, "message": message,
                    "type": ty, "time": now_ms(), "read": false,
                }),
            );
            items.truncate(100);
        }
        self.save_notifications();
    }
    pub fn save_notifications(&self) {
        if self.config.read_only_state {
            return;
        }
        let items = self.notifications.lock().unwrap().clone();
        let dir = &self.config.state_dir;
        if std::fs::create_dir_all(dir).is_err() {
            return;
        }
        let path = dir.join("notifications.json");
        let tmp = dir.join("notifications.json.tmp");
        if std::fs::write(
            &tmp,
            serde_json::to_string(&items[..items.len().min(100)]).unwrap_or_default(),
        )
        .is_ok()
        {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
    /// notifications.ts `deliver()`: webhook POST (Discord/Slack/
    /// generic shapes), minimum level unless `force` (test button).
    /// Err carries the plain-language reason.
    pub async fn deliver_webhook(
        &self,
        title: &str,
        message: &str,
        ty: &str,
        force: bool,
    ) -> Result<(), String> {
        let settings = self.settings_snapshot();
        let url = settings
            .pointer("/notify/webhookUrl")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if url.is_empty() {
            return Err("No webhook URL is saved".into());
        }
        let levels = ["info", "success", "warning", "error"];
        let min_level = settings
            .pointer("/notify/minLevel")
            .and_then(Value::as_str)
            .unwrap_or("warning");
        if !force
            && levels.iter().position(|l| *l == ty).unwrap_or(0)
                < levels.iter().position(|l| *l == min_level).unwrap_or(2)
        {
            return Ok(());
        }
        let text = format!("[Polygate] {title}: {message}");
        let payload = if url.contains("discord.com/api/webhooks")
            || url.contains("discordapp.com/api/webhooks")
        {
            json!({ "content": text })
        } else if url.contains("hooks.slack.com") {
            json!({ "text": text })
        } else {
            json!({
                "title": title, "message": message, "type": ty,
                "time": iso_now(now_ms()), "text": text,
            })
        };
        let client = crate::transport::apply_env_proxies(
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(8)),
        )
        .build()
        .map_err(|e| e.to_string())?;
        let response = client
            .post(&url)
            .header("content-type", "application/json")
            .body(payload.to_string())
            .send()
            .await
            .map_err(|e| {
                eprintln!(
                    "[notify] webhook failed: {}",
                    redact_error(&settings, &e.to_string(), 800)
                );
                plain_webhook_error(&settings, &e.to_string())
            })?;
        if !response.status().is_success() {
            return Err(format!(
                "the webhook answered HTTP {}",
                response.status().as_u16()
            ));
        }
        Ok(())
    }
    pub fn models_snapshot(&self) -> Vec<Value> {
        self.models.lock().unwrap().clone()
    }
    pub fn save_model(&self, model: &Value) {
        {
            let mut models = self.models.lock().unwrap();
            if let Some(existing) = models.iter_mut().find(|m| m.get("id") == model.get("id")) {
                *existing = model.clone();
            } else {
                models.push(model.clone());
            }
        }
        if let Some(id) = model.get("id").and_then(Value::as_str) {
            let _ = self
                .activity
                .lock()
                .unwrap()
                .save_model(id, &model.to_string());
        }
    }
    pub fn remove_model(&self, id: &str) {
        self.models
            .lock()
            .unwrap()
            .retain(|m| m.get("id").and_then(Value::as_str) != Some(id));
        let _ = self.activity.lock().unwrap().remove_model(id);
    }
    pub fn remove_provider_models(&self, provider_id: &str) {
        let ids: Vec<String> = self
            .models_snapshot()
            .iter()
            .filter(|m| m.get("providerId").and_then(Value::as_str) == Some(provider_id))
            .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string))
            .collect();
        for id in ids {
            self.remove_model(&id);
        }
    }
    /// rankedModels(): enabled providers only; cooling-down last, then
    /// priority, score minus usage penalty, latency.
    pub fn ranked_models(&self) -> Vec<Value> {
        let settings = self.settings_snapshot();
        let penalties = self
            .activity
            .lock()
            .unwrap()
            .usage_penalties(now_ms())
            .unwrap_or_default();
        let now = now_ms();
        let mut models: Vec<Value> = self
            .models_snapshot()
            .into_iter()
            .filter(|m| {
                settings
                    .get("providers")
                    .and_then(Value::as_array)
                    .map(|providers| {
                        providers.iter().any(|p| {
                            p.get("id") == m.get("providerId")
                                && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                        })
                    })
                    .unwrap_or(false)
            })
            .collect();
        let cooling = |m: &Value| {
            if m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) > now {
                1
            } else {
                0
            }
        };
        models.sort_by(|a, b| {
            cooling(a)
                .cmp(&cooling(b))
                .then(
                    a.get("priority")
                        .and_then(Value::as_i64)
                        .unwrap_or(100)
                        .cmp(&b.get("priority").and_then(Value::as_i64).unwrap_or(100)),
                )
                .then({
                    let sa = a.get("score").and_then(Value::as_i64).unwrap_or(0)
                        - penalties
                            .get(a.get("id").and_then(Value::as_str).unwrap_or(""))
                            .copied()
                            .unwrap_or(0);
                    let sb = b.get("score").and_then(Value::as_i64).unwrap_or(0)
                        - penalties
                            .get(b.get("id").and_then(Value::as_str).unwrap_or(""))
                            .copied()
                            .unwrap_or(0);
                    sb.cmp(&sa)
                })
                .then({
                    let la = a
                        .get("latency")
                        .and_then(Value::as_i64)
                        .filter(|v| *v != 0)
                        .unwrap_or(1_000_000_000);
                    let lb = b
                        .get("latency")
                        .and_then(Value::as_i64)
                        .filter(|v| *v != 0)
                        .unwrap_or(1_000_000_000);
                    la.cmp(&lb)
                })
        });
        models
    }
    /// readiness() + checklist (simplified checklist: the blocking
    /// conditions derivable without sidecar/agent state).
    pub fn readiness(&self) -> Value {
        let settings = self.settings_snapshot();
        let now = now_ms();
        let providers: Vec<Value> = settings
            .get("providers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter(|p| p.get("enabled").and_then(Value::as_bool).unwrap_or(false))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let known: Vec<Value> = self
            .models_snapshot()
            .into_iter()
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
                        !crate::settings::is_ephemeral(r)
                            && r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                            && r.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) < now
                    })
                    .count()
            })
            .unwrap_or(0);
        let starting = self.started.elapsed().as_secs() < 30 && known.is_empty();
        let mut checklist: Vec<Value> = Vec::new();
        let mut item = |id: &str, severity: &str, title: &str, detail: String, page: &str| {
            checklist.push(json!({
                "id": id, "severity": severity, "title": title, "detail": detail, "page": page,
            }));
        };
        if providers.is_empty() {
            item(
                "no_provider",
                "blocking",
                "No provider is switched on",
                "No provider is switched on.".into(),
                "Providers",
            );
        } else if known.is_empty() && !starting {
            // checklist.ts: no-models is suppressed while starting.
            item(
                "no_models",
                "blocking",
                "No models were found",
                "No usable models are known yet. Refresh the model catalog.".into(),
                "Models",
            );
        } else if usable == 0 && !known.is_empty() {
            item(
                "models_resting",
                "blocking",
                "Every model is resting",
                "All known models are resting after errors.".into(),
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
            item(
                "no_key",
                "blocking",
                "No client key can be used",
                "No client API key is switched on.".into(),
                "Settings",
            );
        }
        if routes == 0 && usable > 0 {
            item(
                "no_route",
                "blocking",
                "No route can take requests",
                "No network route is available.".into(),
                "Routing",
            );
        }
        let ack = settings.get("checklistAck").cloned().unwrap_or(json!({}));
        let total = checklist.len();
        let items: Vec<Value> = checklist
            .into_iter()
            .filter(|i| {
                !(i.get("severity").and_then(Value::as_str) == Some("warning")
                    && ack.get(i.get("id").and_then(Value::as_str).unwrap_or(""))
                        == i.get("detail"))
            })
            .collect();
        let issues: Vec<Value> = items
            .iter()
            .filter(|i| i.get("severity").and_then(Value::as_str) == Some("blocking"))
            .map(|i| {
                json!({
                    "code": i["id"], "message": i["detail"], "page": i["page"],
                })
            })
            .collect();
        let enabled = self.enabled();
        let state = if !enabled {
            "paused"
        } else if starting && issues.is_empty() {
            "starting"
        } else if !issues.is_empty() {
            "attention"
        } else {
            "ready"
        };
        let (active, waiting) = self.queue.counts();
        json!({
            "ready": state == "ready",
            "state": state,
            "issues": issues,
            "checklist": items,
            "acknowledged": total - items.len(),
            "enabled": enabled,
            "models": usable,
            "routes": routes,
            "queue": { "active": active, "waiting": waiting },
        })
    }
}

pub fn header_str(headers: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn strip_bearer(auth: &str) -> &str {
    if auth.len() > 7 && auth[..6].eq_ignore_ascii_case("bearer") {
        let rest = &auth[6..];
        let trimmed = rest.trim_start_matches(|c: char| c.is_whitespace());
        if trimmed.len() < rest.len() {
            return trimmed;
        }
    }
    auth
}

/// tokenOf(): Bearer token, else x-api-key. A bare Authorization value
/// is NOT a key in the original.
pub fn token_of(headers: &HeaderMap) -> String {
    let auth = header_str(headers, header::AUTHORIZATION);
    let bearer = if auth.len() > 7 && auth[..6].eq_ignore_ascii_case("bearer") {
        strip_bearer(&auth).to_string()
    } else {
        String::new()
    };
    if !bearer.is_empty() {
        bearer
    } else {
        header_str(headers, "x-api-key")
    }
}

#[derive(Debug, Clone)]
pub struct GatewayError {
    pub status: u16,
    pub ty: String,
    pub message: String,
    pub retry_after: i64,
}

impl GatewayError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        GatewayError {
            status,
            ty: "gateway_error".into(),
            message: message.into(),
            retry_after: 0,
        }
    }
    pub fn typed(status: u16, ty: &str, message: impl Into<String>) -> Self {
        GatewayError {
            status,
            ty: ty.into(),
            message: message.into(),
            retry_after: 0,
        }
    }
    pub fn with_retry(mut self, seconds: i64) -> Self {
        self.retry_after = seconds;
        self
    }
    pub fn not_ported(what: &str) -> Self {
        GatewayError::new(501, format!("{what} is not ported in backend-rs yet"))
    }
}

pub type GResult = Result<Response, GatewayError>;

pub(crate) fn base_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
}

pub fn json_response(status: u16, body: Value) -> Response {
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    base_headers(&mut resp);
    resp
}

pub fn text_response(status: u16, content_type: &str, body: String) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .unwrap_or(HeaderValue::from_static("text/plain; charset=utf-8")),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    base_headers(&mut resp);
    resp
}

fn error_response(state: &AppState, e: &GatewayError) -> Response {
    let settings = state.settings_snapshot();
    let mut resp = json_response(
        e.status,
        json!({ "error": { "type": e.ty, "message": redact_error(&settings, &e.message, 4000) } }),
    );
    if e.retry_after > 0 {
        resp.headers_mut().insert(
            "retry-after",
            HeaderValue::from_str(&e.retry_after.to_string()).unwrap(),
        );
    }
    resp
}

const V1_CORS: [(&str, &str); 5] = [
    ("access-control-allow-origin", "*"),
    (
        "access-control-allow-headers",
        "authorization, content-type, x-api-key, anthropic-version, anthropic-beta, x-session-id, x-session-affinity, x-zcode-affinity-scope, x-deepai-group, x-freebuff-workspace-id",
    ),
    ("access-control-allow-methods", "GET, POST, OPTIONS"),
    (
        "access-control-expose-headers",
        "x-polygate-model, x-polygate-route, x-polygate-chain, x-polygate-skipped, retry-after",
    ),
    ("access-control-max-age", "600"),
];

// handleMcp sets no access-control-max-age (unlike /v1); the recorded
// /mcp case pins that.
pub(crate) const MCP_CORS: [(&str, &str); 4] = [
    ("access-control-allow-origin", "*"),
    (
        "access-control-allow-headers",
        "authorization, content-type, x-api-key, mcp-session-id, mcp-protocol-version, last-event-id",
    ),
    ("access-control-allow-methods", "GET, POST, DELETE, OPTIONS"),
    ("access-control-expose-headers", "mcp-session-id"),
];

pub(crate) fn add_cors(resp: &mut Response, cors: &[(&'static str, &'static str)]) {
    for (k, v) in cors {
        resp.headers_mut().insert(*k, HeaderValue::from_static(v));
    }
}

pub fn router(state: AppState) -> Router {
    Router::new().fallback(handle).with_state(state)
}

async fn handle(State(state): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let method = parts.method.clone();
    let headers = parts.headers.clone();
    let uri = parts.uri.clone();
    let path = uri.path().to_string();
    let query = uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    let body_bytes = axum::body::to_bytes(body, 16 * 1024 * 1024)
        .await
        .unwrap_or_else(|_| Bytes::new());
    match dispatch(&state, &method, &path, &query, &headers, &body_bytes).await {
        Ok(resp) => resp,
        Err(e) => {
            let mut resp = error_response(&state, &e);
            if path.starts_with("/v1/") {
                add_cors(&mut resp, &V1_CORS);
            } else if path == "/mcp" || path.starts_with("/mcp/") {
                add_cors(&mut resp, &MCP_CORS);
            }
            resp
        }
    }
}

/// readJson(): size limit, must be a JSON object (empty body = {}).
pub fn read_json(body: &Bytes, limit: usize) -> Result<Value, GatewayError> {
    if body.len() > limit {
        let message = if limit >= 1024 * 1024 {
            format!("Request exceeds {} MiB", limit / 1024 / 1024)
        } else {
            format!(
                "Request exceeds {} KiB",
                (limit as f64 / 1024.0).round() as i64
            )
        };
        return Err(GatewayError::typed(413, "request_too_large", message));
    }
    if body.is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(GatewayError::typed(
            400,
            "invalid_json",
            "Request body must be a JSON object",
        )),
    }
}

pub fn query_param(query: &str, name: &str) -> Option<String> {
    let q = query.strip_prefix('?').unwrap_or(query);
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if percent_decode(k) == name {
                return Some(percent_decode(v));
            }
        } else if percent_decode(pair) == name {
            return Some(String::new());
        }
    }
    None
}

// --- client keys (keys.ts) ---------------------------------------------------

/// modelAllowed(): grant kinds qualified vs upstream, auto always.
pub fn model_allowed(state: &AppState, key: &Value, model: &str) -> bool {
    let grants = key.get("models").and_then(Value::as_array);
    let Some(grants) = grants.filter(|g| !g.is_empty()) else {
        return true;
    };
    if model == "auto" || model.starts_with("auto:") {
        return true;
    }
    let upstream = state
        .models_snapshot()
        .iter()
        .find(|m| m.get("id").and_then(Value::as_str) == Some(model))
        .and_then(|m| {
            m.get("upstreamId")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    grants.iter().any(|grant| {
        let Some(grant) = grant.as_str() else {
            return false;
        };
        let kind = key
            .pointer(&format!("/modelGrantKinds/{}", escape_pointer(grant)))
            .and_then(Value::as_str)
            .map(|k| {
                if k == "upstream" {
                    "upstream"
                } else {
                    "qualified"
                }
            })
            .unwrap_or(if grant.contains('/') {
                "qualified"
            } else {
                "upstream"
            });
        if kind == "qualified" {
            grant == model
        } else {
            upstream.as_deref() == Some(grant)
        }
    })
}

fn escape_pointer(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// authenticate() without counting: key lookup + disabled/expired/
/// budget. Shared with the MCP hub's AccessControl (integration.rs).
pub fn authenticate_key(
    settings: &Value,
    key_gate: &FailureGate,
    ip: &str,
    value: &str,
) -> Result<Value, GatewayError> {
    let key = if value.is_empty() {
        None
    } else {
        settings
            .get("keys")
            .and_then(Value::as_array)
            .and_then(|keys| {
                keys.iter()
                    .find(|k| {
                        k.get("value")
                            .and_then(Value::as_str)
                            .map(|v| equal(value, v))
                            .unwrap_or(false)
                    })
                    .cloned()
            })
    };
    let Some(key) = key else {
        let wait = key_gate.retry_after(ip, now_ms());
        if wait > 0 {
            return Err(GatewayError::typed(
                429,
                "rate_limited",
                "Too many invalid API keys from this address. Try again later.",
            )
            .with_retry(wait));
        }
        key_gate.fail(ip, now_ms());
        return Err(GatewayError::typed(
            401,
            "authentication_error",
            "Invalid gateway API key",
        ));
    };
    key_gate.clear(ip);
    if !key.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
        return Err(GatewayError::typed(
            403,
            "permission_error",
            "This API key is disabled",
        ));
    }
    let now = now_ms();
    if let Some(expires) = key.get("expiresAt").and_then(Value::as_i64) {
        if expires != 0 && expires < now {
            return Err(GatewayError::typed(
                403,
                "key_expired",
                format!("This API key expired on {}", &iso_now(expires)[..10]),
            ));
        }
    }
    let budget = key.get("budget").and_then(Value::as_i64).unwrap_or(0);
    let used = key.get("used").and_then(Value::as_i64).unwrap_or(0);
    if budget != 0 && used >= budget {
        return Err(GatewayError::typed(
            429,
            "insufficient_quota",
            format!("Token budget of {budget} reached for this key"),
        ));
    }
    Ok(key)
}

impl AppState {
    /// authenticate(): key lookup + disabled/expired/budget, and with
    /// `count`, rpm/tpm windows + usage counters.
    pub fn authenticate(&self, headers: &HeaderMap, count: bool) -> Result<Value, GatewayError> {
        let ip = client_ip(self, headers);
        let value = token_of(headers);
        let settings = self.settings_snapshot();
        let key = authenticate_key(&settings, &self.key_gate, &ip, &value)?;
        if !count {
            return Ok(key);
        }
        let key_id = key
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let now = now_ms();
        let cutoff = now - 60_000;
        {
            let mut windows = self.req_window.lock().unwrap();
            let reqs: Vec<i64> = windows
                .get(&key_id)
                .map(|v| v.iter().copied().filter(|t| *t > cutoff).collect())
                .unwrap_or_default();
            let rpm = key.get("rpm").and_then(Value::as_i64).unwrap_or(0);
            if rpm != 0 && reqs.len() as i64 >= rpm {
                let retry = ((reqs[0] + 60_000 - now) as f64 / 1000.0).ceil().max(1.0) as i64;
                windows.insert(key_id.clone(), reqs);
                return Err(GatewayError::typed(
                    429,
                    "rate_limit_error",
                    format!("Request rate limit of {rpm}/min reached for this key"),
                )
                .with_retry(retry));
            }
            let mut reqs = reqs;
            reqs.push(now);
            windows.insert(key_id.clone(), reqs);
        }
        self.check_token_rate(&key)?;
        // requests/lastUsed counters (saveSoon in the original; persisted
        // on settle here, in-memory immediately).
        let _ = self.update_settings(|settings| {
            if let Some(keys) = settings.get_mut("keys").and_then(Value::as_array_mut) {
                if let Some(k) = keys
                    .iter_mut()
                    .find(|k| k.get("id").and_then(Value::as_str) == Some(&key_id))
                {
                    let requests = k.get("requests").and_then(Value::as_i64).unwrap_or(0) + 1;
                    k["requests"] = json!(requests);
                    k["lastUsed"] = json!(now);
                }
            }
            Ok(())
        });
        Ok(key)
    }

    pub fn check_token_rate(&self, key: &Value) -> Result<(), GatewayError> {
        let tpm = key.get("tpm").and_then(Value::as_i64).unwrap_or(0);
        if tpm == 0 {
            return Ok(());
        }
        let key_id = key.get("id").and_then(Value::as_str).unwrap_or("");
        let now = now_ms();
        let mut windows = self.token_window.lock().unwrap();
        let toks: Vec<(i64, i64)> = windows
            .get(key_id)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|(t, _)| *t > now - 60_000)
                    .collect()
            })
            .unwrap_or_default();
        let total: i64 = toks.iter().map(|(_, n)| n).sum();
        if total >= tpm {
            let first = toks.first().map(|(t, _)| *t).unwrap_or(now - 59_000);
            let retry = ((first + 60_000 - now) as f64 / 1000.0).ceil().max(1.0) as i64;
            windows.insert(key_id.to_string(), toks);
            return Err(GatewayError::typed(
                429,
                "rate_limit_error",
                format!("Token rate limit of {tpm}/min reached for this key"),
            )
            .with_retry(retry));
        }
        windows.insert(key_id.to_string(), toks);
        Ok(())
    }

    /// recordUsage(): used counter + tpm window.
    pub fn record_key_usage(&self, key_id: &str, tokens: i64) {
        if tokens > 0 {
            self.token_window
                .lock()
                .unwrap()
                .entry(key_id.to_string())
                .or_default()
                .push((now_ms(), tokens));
        }
        let key_id = key_id.to_string();
        let _ = self.update_settings(|settings| {
            if let Some(keys) = settings.get_mut("keys").and_then(Value::as_array_mut) {
                if let Some(k) = keys
                    .iter_mut()
                    .find(|k| k.get("id").and_then(Value::as_str) == Some(&key_id))
                {
                    let used = k.get("used").and_then(Value::as_i64).unwrap_or(0);
                    k["used"] = json!(used.saturating_add(tokens));
                }
            }
            Ok(())
        });
    }
}

// --- dispatch (main.ts handler) ----------------------------------------------

/// auth.ts hostAllowed's HTTPS-certificate name allowance: the
/// configured domain/IP may reach the panel by name.
fn https_host_allowed(state: &AppState, host_header: &str) -> bool {
    let settings = state.settings_snapshot();
    let https = crate::integration::parse_https_settings(&settings);
    if https.mode == acme_rs::config::HttpsMode::Off {
        return false;
    }
    let name = host_header
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map(|(h, _)| h)
        .unwrap_or(host_header)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let allowed = [https.domain.as_deref(), https.ip.as_deref()]
        .into_iter()
        .flatten()
        .any(|own| own.to_ascii_lowercase() == name);
    allowed
}

async fn dispatch(
    state: &AppState,
    method: &Method,
    raw_path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
) -> GResult {
    let cfg = &state.config;
    let host_header = header_str(headers, header::HOST);
    if !host_allowed(cfg, &host_header) && !https_host_allowed(state, &host_header) {
        return Err(GatewayError::new(
            403,
            "Unrecognized Host header. Set POLYGATE_ALLOWED_HOSTS to this hostname.",
        ));
    }
    if host_header.is_empty()
        || host_header
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '@' | '\\' | '?' | '#'))
    {
        return Err(GatewayError::typed(
            400,
            "invalid_request_error",
            "Invalid Host header or request URL",
        ));
    }
    let mut p = raw_path.to_string();
    let dashboard = &cfg.dashboard_path;
    if !dashboard.is_empty() {
        if p == *dashboard {
            return Ok(redirect(301, &format!("{dashboard}/{query}")));
        }
        if let Some(rest) = p.strip_prefix(&format!("{dashboard}/")) {
            p = format!("/{rest}");
        } else if p == "/" && *method == Method::GET {
            return Ok(redirect(302, &format!("{dashboard}/{query}")));
        } else if *method == Method::GET
            && !(p.starts_with("/v1/")
                || p.starts_with("/admin/")
                || p == "/mcp"
                || p.starts_with("/mcp/")
                || p == "/health"
                || p == "/healthz"
                || p == "/readyz"
                || p == "/metrics")
        {
            return Err(GatewayError::new(404, "Endpoint not found"));
        }
    }

    if p == "/mcp" || p.starts_with("/mcp/") {
        return crate::integration::handle_mcp(state, method, &p, query, headers, body).await;
    }

    if p.starts_with("/v1/") {
        if *method == Method::OPTIONS {
            let mut resp = empty_204();
            add_cors(&mut resp, &V1_CORS);
            return Ok(resp);
        }
    } else if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let same_origin = origin_host(origin) == host_header.to_ascii_lowercase();
        let dev_origin = cfg.dev && origin == "http://127.0.0.1:5173";
        if !same_origin && !dev_origin {
            return Err(GatewayError::new(403, "Cross-origin request refused"));
        }
    }
    let wrap_v1 = |mut resp: Response| -> Response {
        if p.starts_with("/v1/") {
            add_cors(&mut resp, &V1_CORS);
        }
        resp
    };

    if p == "/health" || p == "/healthz" {
        return Ok(json_response(
            200,
            json!({
                "ok": true, "app": "Polygate", "version": VERSION,
                "enabled": state.enabled(),
                "uptime": state.started.elapsed().as_secs(),
            }),
        ));
    }
    if p == "/readyz" {
        let readiness = state.readiness();
        let ready = readiness
            .get("ready")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut body = json!({ "status": if ready { "ready" } else { "not_ready" } });
        if let (Some(out), Some(r)) = (body.as_object_mut(), readiness.as_object()) {
            for (k, v) in r {
                out.insert(k.clone(), v.clone());
            }
        }
        return Ok(json_response(if ready { 200 } else { 503 }, body));
    }
    if p == "/metrics" && *method == Method::GET {
        if !state.authed(headers).0 {
            return Err(GatewayError::typed(
                401,
                "authentication_error",
                "Sign in required",
            ));
        }
        let settings = state.settings_snapshot();
        let readiness = state.readiness();
        let models_ready = state
            .models_snapshot()
            .iter()
            .filter(|m| {
                matches!(
                    m.get("state").and_then(Value::as_str),
                    Some("available") | Some("unchecked")
                )
            })
            .count() as i64;
        let (active, waiting) = state.queue.counts();
        let text = {
            let activity = state.activity.lock().unwrap();
            crate::metrics::prometheus(
                &activity,
                &settings,
                now_ms(),
                state.started.elapsed().as_secs() as i64,
                active as i64,
                waiting as i64,
                readiness
                    .get("ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                models_ready,
                readiness.get("routes").and_then(Value::as_i64).unwrap_or(0),
            )
            .map_err(|e| GatewayError::new(500, e.to_string()))?
        };
        return Ok(text_response(
            200,
            "text/plain; version=0.0.4; charset=utf-8",
            text,
        ));
    }
    if p == "/admin/whoami" && *method == Method::GET {
        return Ok(json_response(
            200,
            json!({
                "authenticated": state.authed(headers).0,
                "mode": cfg.mode(),
                "passwordManagedByEnv": cfg.admin_password.is_some(),
            }),
        ));
    }
    if p == "/admin/login" && *method == Method::POST {
        if !header_str(headers, header::CONTENT_TYPE).starts_with("application/json") {
            return Err(GatewayError::new(415, "JSON content type required"));
        }
        let ip = client_ip(state, headers);
        let wait = state.login_gate.retry_after(&ip, now_ms());
        if wait > 0 {
            return Err(GatewayError::typed(
                429,
                "rate_limited",
                format!(
                    "Too many sign-in attempts. Try again in {} minute(s).",
                    (wait as f64 / 60.0).ceil() as i64
                ),
            )
            .with_retry(wait));
        }
        state.login_gate.fail(&ip, now_ms());
        let parsed = read_json(body, 4096)?;
        let password = parsed.get("password").and_then(Value::as_str).unwrap_or("");
        if !state.verify_password(password) {
            return Err(GatewayError::typed(
                401,
                "authentication_error",
                "Incorrect password",
            ));
        }
        state.login_gate.clear(&ip);
        let mut resp = json_response(200, json!({ "ok": true }));
        let cookie = state.session_cookie(
            &create_session(&state.master, state.admin_epoch(), now_ms(), 7),
            is_https(state, headers),
            7 * 86400,
        );
        resp.headers_mut()
            .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
        return Ok(resp);
    }
    if p == "/admin/logout" && *method == Method::POST {
        let mut resp = json_response(200, json!({ "ok": true }));
        let cookie = state.session_cookie("", is_https(state, headers), 0);
        resp.headers_mut()
            .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
        return Ok(resp);
    }
    if p.starts_with("/admin/") {
        let (authed, manager) = state.authed(headers);
        if !authed {
            return Err(GatewayError::typed(
                401,
                "authentication_error",
                "Sign in required",
            ));
        }
        if *method == Method::POST
            && !header_str(headers, header::CONTENT_TYPE).starts_with("application/json")
        {
            return Err(GatewayError::new(415, "JSON content type required"));
        }
        if p == "/admin/session" && *method == Method::POST {
            let mut resp = json_response(200, json!({ "ok": true }));
            let cookie = state.session_cookie(
                &create_session(&state.master, state.admin_epoch(), now_ms(), 7),
                is_https(state, headers),
                7 * 86400,
            );
            resp.headers_mut()
                .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
            return Ok(resp);
        }
        if p == "/admin/password" && *method == Method::POST {
            let b = read_json(body, 4096)?;
            change_password(
                state,
                headers,
                b.get("current").and_then(Value::as_str).unwrap_or(""),
                b.get("next").and_then(Value::as_str).unwrap_or(""),
            )?;
            let mut resp = json_response(200, json!({ "ok": true }));
            let cookie = state.session_cookie(
                &create_session(&state.master, state.admin_epoch(), now_ms(), 7),
                is_https(state, headers),
                7 * 86400,
            );
            resp.headers_mut()
                .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
            return Ok(resp);
        }
        if p == "/admin/reset-password" && *method == Method::POST {
            if !manager {
                return Err(GatewayError::new(
                    403,
                    "Only the local manager can reset the password",
                ));
            }
            let b = read_json(body, 8 * 1024 * 1024)?;
            reset_password(
                state,
                b.get("password").and_then(Value::as_str).unwrap_or(""),
            )?;
            return Ok(json_response(200, json!({ "ok": true })));
        }
        if p == "/admin/signout-all" && *method == Method::POST {
            state.update_settings(|settings| {
                let epoch = settings
                    .pointer("/admin/epoch")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1;
                let mut admin = settings.get("admin").cloned().unwrap_or(json!({}));
                admin["epoch"] = json!(epoch);
                settings["admin"] = admin;
                Ok(())
            })?;
            let mut resp = json_response(200, json!({ "ok": true }));
            let cookie = state.session_cookie("", is_https(state, headers), 0);
            resp.headers_mut()
                .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
            return Ok(resp);
        }
        if p == "/admin/shutdown" && *method == Method::POST {
            return match state.integration.shutdown_hook() {
                Some(hook) => {
                    // Original: answer, then close after 100 ms. The hook
                    // owns the actual process/listener shutdown; the
                    // QwenWork signup/autogen and Freebuff runtimes stop
                    // first (main.ts close()), so their final settings
                    // writes land before the hook's flush.
                    let state = state.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        crate::background::shutdown_background(&state);
                        hook();
                    });
                    Ok(json_response(200, json!({ "ok": true })))
                }
                None => Err(GatewayError::not_ported(
                    "Gateway shutdown (no host shutdown hook is wired)",
                )),
            };
        }
        if p == "/admin/mcp" || p.starts_with("/admin/mcp/") {
            return crate::integration::admin_mcp(state, method, &p, body, manager).await;
        }
        if p.starts_with("/admin/agent/") {
            return crate::integration::admin_agent(state, method, &p, query, headers, body).await;
        }
        if p.starts_with("/admin/https") {
            return crate::integration::admin_https(state, method, &p, body).await;
        }
        return crate::admin::admin(state, method, &p, query, headers, body, manager).await;
    }
    if p == "/v1/models" && *method == Method::GET {
        let key = state.authenticate(headers, false)?;
        let settings = state.settings_snapshot();
        let mut data = vec![json!({ "id": "auto", "object": "model", "owned_by": "polygate" })];
        if let Some(chains) = settings.get("chains").and_then(Value::as_array) {
            for chain in chains
                .iter()
                .filter(|c| c.get("enabled").and_then(Value::as_bool).unwrap_or(false))
            {
                data.push(json!({
                    "id": chain.get("name"), "object": "model",
                    "owned_by": "polygate-chain",
                }));
            }
        }
        for m in state.models_snapshot() {
            let provider_enabled = settings
                .get("providers")
                .and_then(Value::as_array)
                .map(|providers| {
                    providers.iter().any(|x| {
                        x.get("id") == m.get("providerId")
                            && x.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            let id = m.get("id").and_then(Value::as_str).unwrap_or("");
            if provider_enabled
                && m.get("state").and_then(Value::as_str) != Some("unavailable")
                && model_allowed(state, &key, id)
            {
                data.push(json!({
                    "id": id, "object": "model",
                    "owned_by": m.get("providerId"),
                }));
            }
        }
        return Ok(wrap_v1(json_response(
            200,
            json!({ "object": "list", "data": data }),
        )));
    }
    if *method == Method::POST
        && [
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/responses",
            "/v1/messages",
        ]
        .contains(&p.as_str())
    {
        let protocol = if p.ends_with("/responses") {
            "responses"
        } else if p.ends_with("/messages") {
            "anthropic"
        } else if p.ends_with("/completions") && !p.contains("/chat/") {
            "completions"
        } else {
            "chat"
        };
        let resp = inference(state, headers, body, protocol).await;
        return Ok(wrap_v1(resp));
    }
    if p == "/v1/messages/count_tokens" && *method == Method::POST {
        state.authenticate(headers, false)?;
        let parsed = read_json(body, 8 * 1024 * 1024)?;
        let len = parsed.to_string().len();
        return Ok(wrap_v1(json_response(
            200,
            json!({ "input_tokens": (len as f64 / 4.0).ceil() as i64, "estimated": true }),
        )));
    }
    // DeepAI extension endpoints: client-key gate, then the real
    // handlers (admin_providers.rs); non-direct route/proof-helper
    // fail explicit 501 there.
    if (*method == Method::POST
        && [
            "/v1/audio/transcriptions",
            "/v1/deepai/web_search",
            "/v1/deepai/find_service",
        ]
        .contains(&p.as_str()))
        || (*method == Method::GET
            && ["/v1/deepai/theos", "/v1/deepai/usage"].contains(&p.as_str()))
    {
        state.authenticate(headers, false)?;
        let resp =
            crate::admin_providers::deepai_extension(state, method, &p, query, headers, body)
                .await?;
        return Ok(wrap_v1(resp));
    }
    // Freebuff workspace agent turns (main.ts): authenticate with
    // counting (rpm/tpm + usage counters), then the paused /
    // provider-disabled / workspace-disabled / model-grant gates
    // inside freebuff_agent_turn (freebuff-workspace.ts).
    if *method == Method::POST && (p == "/v1/agent/turns" || p == "/v1/freebuff/agent/turns") {
        let key = state.authenticate(headers, true)?;
        let resp = freebuff_agent_turn(state, &key, body).await?;
        return Ok(wrap_v1(resp));
    }
    // Freebuff hosted tools (main.ts freebuffTools map): clientKey
    // (no counting), then paused/disabled gates in the handler.
    if *method == Method::POST {
        let tool = match p.as_str() {
            "/v1/freebuff/tools/web-search" => Some("web-search"),
            "/v1/freebuff/tools/web-fetch" => Some("web-fetch"),
            "/v1/freebuff/tools/docs-search" => Some("docs-search"),
            "/v1/freebuff/tools/generate-image" => Some("generate-image"),
            "/v1/freebuff/title" => Some("title"),
            "/v1/freebuff/quick-status" => Some("quick-status"),
            _ => None,
        };
        if let Some(tool) = tool {
            state.authenticate(headers, false)?;
            let resp = freebuff_tool_http(state, tool, body).await?;
            return Ok(wrap_v1(resp));
        }
    }
    if *method == Method::GET && !p.starts_with("/v1/") {
        return serve_ui(state, &p);
    }
    Err(GatewayError::new(404, "Endpoint not found"))
}

fn change_password(
    state: &AppState,
    headers: &HeaderMap,
    current: &str,
    next: &str,
) -> Result<(), GatewayError> {
    if state.config.admin_password.is_some() {
        return Err(GatewayError::new(
            409,
            "The dashboard password is set by POLYGATE_ADMIN_PASSWORD; change it there.",
        ));
    }
    let ip = client_ip(state, headers);
    let wait = state.login_gate.retry_after(&ip, now_ms());
    if wait > 0 {
        return Err(GatewayError::typed(
            429,
            "rate_limit_error",
            format!(
                "Too many attempts. Try again in {} minute(s).",
                (wait as f64 / 60.0).ceil() as i64
            ),
        )
        .with_retry(wait));
    }
    if !state.verify_password(current) {
        state.login_gate.fail(&ip, now_ms());
        return Err(GatewayError::new(403, "Current password is incorrect"));
    }
    if next.encode_utf16().count() < 12 {
        return Err(GatewayError::new(
            400,
            "Use a password of at least 12 characters",
        ));
    }
    let hash = new_admin_password_hash(next);
    state.update_settings(|settings| {
        let epoch = settings
            .pointer("/admin/epoch")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + 1;
        settings["admin"] = json!({ "password": hash, "epoch": epoch });
        Ok(())
    })?;
    state.login_gate.clear(&ip);
    Ok(())
}

fn reset_password(state: &AppState, next: &str) -> Result<(), GatewayError> {
    if state.config.admin_password.is_some() {
        return Err(GatewayError::new(
            409,
            "The dashboard password is set by POLYGATE_ADMIN_PASSWORD; change it there.",
        ));
    }
    if next.encode_utf16().count() < 12 {
        return Err(GatewayError::new(
            400,
            "Use a password of at least 12 characters",
        ));
    }
    let hash = new_admin_password_hash(next);
    state.update_settings(|settings| {
        let epoch = settings
            .pointer("/admin/epoch")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + 1;
        settings["admin"] = json!({ "password": hash, "epoch": epoch });
        Ok(())
    })
}

fn empty_204() -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    base_headers(&mut resp);
    resp
}

fn redirect(status: u16, location: &str) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::from_u16(status).unwrap();
    resp.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(location).unwrap_or(HeaderValue::from_static("/")),
    );
    base_headers(&mut resp);
    resp
}

fn origin_host(origin: &str) -> String {
    let rest = origin.split("://").nth(1).unwrap_or("");
    rest.split('/').next().unwrap_or("").to_ascii_lowercase()
}

pub fn client_ip(state: &AppState, headers: &HeaderMap) -> String {
    client_ip_for(&state.config, headers)
}

pub fn client_ip_for(config: &Config, headers: &HeaderMap) -> String {
    if config.trust_proxy() {
        let xff = header_str(headers, "x-forwarded-for");
        let chain: Vec<&str> = xff
            .split(',')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
            .collect();
        let hops = config.proxy_hops as usize;
        if chain.len() >= hops && hops > 0 {
            return chain[chain.len() - hops].to_string();
        }
    }
    "unknown".to_string()
}

fn is_https(state: &AppState, headers: &HeaderMap) -> bool {
    match state.config.cookie_secure.as_str() {
        "1" => true,
        "0" => false,
        _ => {
            state.config.trust_proxy()
                && header_str(headers, "x-forwarded-proto")
                    .split(',')
                    .next()
                    .map(|s| s.trim() == "https")
                    .unwrap_or(false)
        }
    }
}

const MIME: [(&str, &str); 11] = [
    ("js", "text/javascript"),
    ("mjs", "text/javascript"),
    ("css", "text/css"),
    ("svg", "image/svg+xml"),
    ("json", "application/json"),
    ("png", "image/png"),
    ("ico", "image/x-icon"),
    ("woff", "font/woff"),
    ("woff2", "font/woff2"),
    ("map", "application/json"),
    ("txt", "text/plain"),
];

fn serve_ui(state: &AppState, p: &str) -> GResult {
    let root = &state.config.ui_dist;
    let decoded =
        percent_decode_strict(p).ok_or_else(|| GatewayError::new(400, "Invalid asset path"))?;
    let root_abs = absolute(root);
    let target = absolute(&root_abs.join(decoded.trim_start_matches('/')));
    if target != root_abs && !target.starts_with(&root_abs) {
        return Err(GatewayError::new(400, "Invalid asset path"));
    }
    // Asset-like paths must 404 when missing, never fall back to
    // index.html: serving HTML for a .js module request makes the
    // browser reject it on MIME type and leaves a silent blank page
    // (the Windows black-window failure mode). Extensionless paths
    // keep the SPA fallback.
    let asset_like = decoded
        .rsplit('/')
        .next()
        .is_some_and(|seg| seg.contains('.') && !seg.starts_with('.'));
    if p != "/" && !target.is_file() && asset_like && root_abs.join("index.html").is_file() {
        return Err(GatewayError::new(404, "Asset not found"));
    }
    let file = if p != "/" && target.is_file() {
        target
    } else {
        root_abs.join("index.html")
    };
    if !file.is_file() {
        return Ok(json_response(
            503,
            json!({ "error": { "message": "UI is not built. Run bun run build:ui." } }),
        ));
    }
    let bytes = std::fs::read(&file).map_err(|e| GatewayError::new(500, e.to_string()))?;
    let ext = file
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mime = MIME
        .iter()
        .find(|(k, _)| *k == ext)
        .map(|(_, v)| *v)
        .unwrap_or("text/html");
    let mut resp = Response::new(Body::from(bytes));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    // 'wasm-unsafe-eval' is required: the ported dashboard compiles
    // its api/agent-logic WebAssembly modules from inlined bytes at
    // import time (initSync). Chromium/WebView2 blocks
    // WebAssembly compilation under `script-src 'self'` alone, which
    // killed the whole module graph before React rendered — the
    // Windows portable build's silent black window (2026-12-17).
    // The original had no wasm, so its CSP needed no such token.
    h.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'",
        ),
    );
    base_headers(&mut resp);
    Ok(resp)
}

fn absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn percent_decode(s: &str) -> String {
    percent_decode_strict(s).unwrap_or_else(|| s.to_string())
}

fn percent_decode_strict(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// SSE response with the original's header parity (axum-sse T5).
pub fn sse_response<S, E>(status: StatusCode, content_type: Option<&str>, stream: S) -> Response
where
    S: futures::Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Into<Box<dyn std::error::Error + Send + Sync>> + 'static,
{
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type.unwrap_or("text/event-stream"))
            .unwrap_or(HeaderValue::from_static("text/event-stream")),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    base_headers(&mut resp);
    resp
}

// Keep public_settings reachable for admin without a second import path.
pub fn public_settings_of(state: &AppState) -> Value {
    public_settings(&state.settings_snapshot())
}

// --- protocol conversion (protocols.ts over adapters.mjs, basic shapes) ------
// The full adapter transforms live in rust/protocols-rs (slice ported,
// not linked here); this covers the common text/tool shapes and is
// documented as partial in the README.

pub fn to_chat(body: &Value, protocol: &str) -> Result<Value, GatewayError> {
    let invalid = |msg: &str| GatewayError::typed(400, "invalid_request_error", msg.to_string());
    if !body.is_object() {
        return Err(invalid("A JSON request object is required"));
    }
    if protocol == "responses" && body.get("previous_response_id").is_some() {
        return Err(GatewayError::typed(
            400,
            "unsupported_parameter",
            "Send the conversation in input; previous_response_id continuation is not supported by this gateway.",
        ));
    }
    if protocol == "anthropic"
        && !body
            .get("messages")
            .and_then(Value::as_array)
            .map(|m| !m.is_empty())
            .unwrap_or(false)
    {
        return Err(invalid(
            "A non-empty messages/input conversation is required",
        ));
    }
    if protocol == "responses" {
        match body.get("input") {
            None | Some(Value::Null) => {
                return Err(invalid(
                    "A non-empty messages/input conversation is required",
                ))
            }
            Some(Value::String(s)) if s.trim().is_empty() => {
                return Err(invalid(
                    "A non-empty messages/input conversation is required",
                ))
            }
            Some(Value::Array(a)) if a.is_empty() => {
                return Err(invalid(
                    "A non-empty messages/input conversation is required",
                ))
            }
            _ => {}
        }
    }
    if protocol == "completions"
        && !body
            .get("prompt")
            .and_then(Value::as_str)
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    {
        return Err(invalid("prompt must be a non-empty string"));
    }
    let mut chat = match protocol {
        "anthropic" => anthropic_to_chat(body),
        "responses" => responses_to_chat(body),
        "completions" => {
            let mut b = body.clone();
            b["messages"] = json!([{ "role": "user", "content": body["prompt"] }]);
            b
        }
        _ => body.clone(),
    };
    let messages_ok = chat
        .get("messages")
        .and_then(Value::as_array)
        .map(|messages| {
            !messages.is_empty()
                && (protocol == "chat"
                    || protocol == "completions"
                    || messages
                        .iter()
                        .any(|m| m.get("role").and_then(Value::as_str) != Some("system")))
        })
        .unwrap_or(false);
    if !messages_ok {
        return Err(invalid(
            "A non-empty messages/input conversation is required",
        ));
    }
    if !chat
        .get("model")
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        return Err(invalid(
            "model is required; use auto or a model from /v1/models",
        ));
    }
    chat["stream"] = json!(true);
    chat["stream_options"] = json!({ "include_usage": true });
    Ok(chat)
}

fn anthropic_content_to_chat(content: &Value) -> Value {
    match content {
        Value::String(_) => content.clone(),
        Value::Array(parts) => {
            let mut out: Vec<Value> = Vec::new();
            for part in parts {
                match part.get("type").and_then(Value::as_str) {
                    Some("text") => out.push(json!({
                        "type": "text", "text": part.get("text").cloned().unwrap_or(json!("")),
                    })),
                    Some("image") => {
                        let source = part.get("source").cloned().unwrap_or(json!({}));
                        let url = if source.get("type").and_then(Value::as_str) == Some("base64") {
                            format!(
                                "data:{};base64,{}",
                                source
                                    .get("media_type")
                                    .and_then(Value::as_str)
                                    .unwrap_or("image/png"),
                                source.get("data").and_then(Value::as_str).unwrap_or("")
                            )
                        } else {
                            source
                                .get("url")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string()
                        };
                        out.push(json!({ "type": "image_url", "image_url": { "url": url } }));
                    }
                    _ => {}
                }
            }
            Value::Array(out)
        }
        _ => json!(""),
    }
}

fn anthropic_to_chat(body: &Value) -> Value {
    let mut messages: Vec<Value> = Vec::new();
    if let Some(system) = body.get("system") {
        let text = match system {
            Value::String(s) => s.clone(),
            Value::Array(parts) => parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        };
        if !text.is_empty() {
            messages.push(json!({ "role": "system", "content": text }));
        }
    }
    if let Some(list) = body.get("messages").and_then(Value::as_array) {
        for m in list {
            let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
            // tool_result blocks become tool messages; tool_use becomes
            // assistant tool_calls.
            if let Some(parts) = m.get("content").and_then(Value::as_array) {
                let mut handled = false;
                for part in parts {
                    match part.get("type").and_then(Value::as_str) {
                        Some("tool_result") => {
                            handled = true;
                            let text = match part.get("content") {
                                Some(Value::String(s)) => s.clone(),
                                Some(Value::Array(inner)) => inner
                                    .iter()
                                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                                    .collect::<Vec<_>>()
                                    .join(""),
                                _ => String::new(),
                            };
                            messages.push(json!({
                                "role": "tool",
                                "tool_call_id": part.get("tool_use_id").cloned().unwrap_or(json!("")),
                                "content": text,
                            }));
                        }
                        Some("tool_use") => {
                            handled = true;
                            messages.push(json!({
                                "role": "assistant", "content": Value::Null,
                                "tool_calls": [{
                                    "id": part.get("id").cloned().unwrap_or(json!("")),
                                    "type": "function",
                                    "function": {
                                        "name": part.get("name").cloned().unwrap_or(json!("")),
                                        "arguments": part.get("input").map(|v| v.to_string()).unwrap_or_else(|| "{}".into()),
                                    },
                                }],
                            }));
                        }
                        _ => {}
                    }
                }
                if handled
                    && !parts.iter().any(|p| {
                        matches!(
                            p.get("type").and_then(Value::as_str),
                            Some("text") | Some("image")
                        )
                    })
                {
                    continue;
                }
            }
            messages.push(json!({
                "role": role,
                "content": anthropic_content_to_chat(m.get("content").unwrap_or(&Value::Null)),
            }));
        }
    }
    let mut chat = json!({
        "model": body.get("model").cloned().unwrap_or(Value::Null),
        "messages": messages,
    });
    if let Some(max) = body.get("max_tokens") {
        chat["max_tokens"] = max.clone();
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        chat["tools"] = Value::Array(
            tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.get("name").cloned().unwrap_or(json!("")),
                            "description": t.get("description").cloned().unwrap_or(json!("")),
                            "parameters": t.get("input_schema").cloned().unwrap_or(json!({ "type": "object" })),
                        },
                    })
                })
                .collect(),
        );
    }
    for field in ["temperature", "top_p", "stop_sequences"] {
        if let Some(v) = body.get(field) {
            chat[if field == "stop_sequences" {
                "stop"
            } else {
                field
            }] = v.clone();
        }
    }
    chat
}

fn responses_to_chat(body: &Value) -> Value {
    let mut messages: Vec<Value> = Vec::new();
    if let Some(instructions) = body.get("instructions").and_then(Value::as_str) {
        if !instructions.is_empty() {
            messages.push(json!({ "role": "system", "content": instructions }));
        }
    }
    match body.get("input") {
        Some(Value::String(s)) => messages.push(json!({ "role": "user", "content": s })),
        Some(Value::Array(items)) => {
            for item in items {
                match item.get("type").and_then(Value::as_str) {
                    Some("function_call") => messages.push(json!({
                        "role": "assistant", "content": Value::Null,
                        "tool_calls": [{
                            "id": item.get("call_id").cloned().unwrap_or(json!("")),
                            "type": "function",
                            "function": {
                                "name": item.get("name").cloned().unwrap_or(json!("")),
                                "arguments": item.get("arguments").cloned().unwrap_or(json!("{}")),
                            },
                        }],
                    })),
                    Some("function_call_output") => messages.push(json!({
                        "role": "tool",
                        "tool_call_id": item.get("call_id").cloned().unwrap_or(json!("")),
                        "content": item.get("output").cloned().unwrap_or(json!("")),
                    })),
                    _ => {
                        let role = item.get("role").and_then(Value::as_str).unwrap_or("user");
                        let content = match item.get("content") {
                            Some(Value::String(s)) => json!(s),
                            Some(Value::Array(parts)) => Value::Array(
                                parts
                                    .iter()
                                    .filter_map(|p| {
                                        match p.get("type").and_then(Value::as_str) {
                                            Some("input_text") | Some("output_text")
                                            | Some("text") => Some(json!({
                                                "type": "text",
                                                "text": p.get("text").cloned().unwrap_or(json!("")),
                                            })),
                                            Some("input_image") => Some(json!({
                                                "type": "image_url",
                                                "image_url": { "url": p.get("image_url").cloned().unwrap_or(json!("")) },
                                            })),
                                            _ => None,
                                        }
                                    })
                                    .collect(),
                            ),
                            _ => json!(""),
                        };
                        messages.push(json!({ "role": role, "content": content }));
                    }
                }
            }
        }
        _ => {}
    }
    let mut chat = json!({
        "model": body.get("model").cloned().unwrap_or(Value::Null),
        "messages": messages,
    });
    if let Some(max) = body.get("max_output_tokens") {
        chat["max_tokens"] = max.clone();
    }
    if let Some(tools) = body.get("tools").and_then(Value::as_array) {
        chat["tools"] = Value::Array(
            tools
                .iter()
                .filter(|t| t.get("type").and_then(Value::as_str) == Some("function"))
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.get("name").cloned().unwrap_or(json!("")),
                            "description": t.get("description").cloned().unwrap_or(json!("")),
                            "parameters": t.get("parameters").cloned().unwrap_or(json!({ "type": "object" })),
                        },
                    })
                })
                .collect(),
        );
    }
    for field in ["temperature", "top_p"] {
        if let Some(v) = body.get(field) {
            chat[field] = v.clone();
        }
    }
    chat
}

/// Collect an upstream SSE/JSON answer into a chat-completion object.
/// Returns (completion, ended_cleanly, usage).
pub fn collect_chat(chunks_text: &str, content_type: &str) -> (Value, bool) {
    if !content_type
        .to_ascii_lowercase()
        .contains("text/event-stream")
        && content_type.to_ascii_lowercase().contains("json")
    {
        if let Ok(data) = serde_json::from_str::<Value>(chunks_text) {
            let ended = data
                .get("choices")
                .and_then(Value::as_array)
                .map(|c| {
                    !c.is_empty()
                        && c.iter().all(|choice| {
                            choice
                                .get("finish_reason")
                                .map(|f| !f.is_null())
                                .unwrap_or(false)
                        })
                })
                .unwrap_or(false);
            return (data, ended);
        }
    }
    let mut id = String::new();
    let mut created = 0i64;
    let mut model = String::new();
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut finish: Option<String> = None;
    let mut usage: Option<Value> = None;
    let mut tool_calls: Vec<Value> = Vec::new();
    let mut done = false;
    for event in sse_events(chunks_text) {
        if event == "[DONE]" {
            done = true;
            continue;
        }
        let Ok(data) = serde_json::from_str::<Value>(&event) else {
            continue;
        };
        if id.is_empty() {
            id = data
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        if created == 0 {
            created = data.get("created").and_then(Value::as_i64).unwrap_or(0);
        }
        if model.is_empty() {
            model = data
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
        }
        if let Some(u) = data.get("usage") {
            if !u.is_null() {
                usage = Some(u.clone());
            }
        }
        if let Some(choices) = data.get("choices").and_then(Value::as_array) {
            for choice in choices {
                if choice.get("index").and_then(Value::as_i64).unwrap_or(0) != 0 {
                    continue;
                }
                if let Some(f) = choice.get("finish_reason").and_then(Value::as_str) {
                    finish = Some(f.to_string());
                }
                let delta = choice
                    .get("delta")
                    .or_else(|| choice.get("message"))
                    .cloned()
                    .unwrap_or(json!({}));
                if let Some(text) = delta.get("content").and_then(Value::as_str) {
                    content.push_str(text);
                }
                for field in ["reasoning_content", "reasoning"] {
                    if let Some(text) = delta.get(field).and_then(Value::as_str) {
                        reasoning.push_str(text);
                    }
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for call in calls {
                        let index = call.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                        while tool_calls.len() <= index {
                            tool_calls.push(json!({
                                "id": "", "type": "function",
                                "function": { "name": "", "arguments": "" },
                            }));
                        }
                        let slot = &mut tool_calls[index];
                        if let Some(cid) = call.get("id").and_then(Value::as_str) {
                            if !cid.is_empty() {
                                slot["id"] = json!(cid);
                            }
                        }
                        if let Some(name) = call.pointer("/function/name").and_then(Value::as_str) {
                            if !name.is_empty() {
                                slot["function"]["name"] = json!(name);
                            }
                        }
                        if let Some(args) =
                            call.pointer("/function/arguments").and_then(Value::as_str)
                        {
                            let existing = slot
                                .pointer("/function/arguments")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            slot["function"]["arguments"] = json!(format!("{existing}{args}"));
                        }
                    }
                }
            }
        }
    }
    let mut message = json!({ "role": "assistant", "content": content });
    if !reasoning.is_empty() {
        message["reasoning_content"] = json!(reasoning);
    }
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    let mut completion = json!({
        "id": if id.is_empty() { format!("chatcmpl-{}", new_uuid()) } else { id },
        "object": "chat.completion",
        "created": if created == 0 { now_ms() / 1000 } else { created },
        "model": model,
        "choices": [{
            "index": 0, "message": message,
            "finish_reason": finish.clone().unwrap_or_else(|| "stop".into()),
        }],
    });
    if let Some(usage) = usage {
        completion["usage"] = usage;
    }
    (completion, done || finish.is_some())
}

pub fn sse_events(text: &str) -> Vec<String> {
    let normalized = text.replace("\r\n", "\n");
    let mut events = Vec::new();
    for block in normalized.split("\n\n") {
        let data: Vec<&str> = block
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|line| line.strip_prefix(' ').unwrap_or(line))
            .collect();
        if !data.is_empty() {
            events.push(data.join("\n"));
        }
    }
    events
}

pub fn from_chat(chat: &Value, protocol: &str, model: &str) -> Value {
    match protocol {
        "anthropic" => {
            let choice = chat.pointer("/choices/0").cloned().unwrap_or(json!({}));
            let message = choice.get("message").cloned().unwrap_or(json!({}));
            let mut content: Vec<Value> = Vec::new();
            if let Some(text) = message.get("content").and_then(Value::as_str) {
                if !text.is_empty() {
                    content.push(json!({ "type": "text", "text": text }));
                }
            }
            if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    let args = call
                        .pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .unwrap_or("{}");
                    content.push(json!({
                        "type": "tool_use",
                        "id": call.get("id").cloned().unwrap_or(json!("")),
                        "name": call.pointer("/function/name").cloned().unwrap_or(json!("")),
                        "input": serde_json::from_str::<Value>(args).unwrap_or(json!({})),
                    }));
                }
            }
            let finish = choice
                .get("finish_reason")
                .and_then(Value::as_str)
                .unwrap_or("stop");
            json!({
                "id": format!("msg_{}", &new_uuid().replace('-', "")[..24]),
                "type": "message", "role": "assistant", "model": model,
                "content": content,
                "stop_reason": match finish {
                    "tool_calls" => "tool_use",
                    "length" => "max_tokens",
                    _ => "end_turn",
                },
                "stop_sequence": Value::Null,
                "usage": {
                    "input_tokens": chat.pointer("/usage/prompt_tokens").and_then(Value::as_i64).unwrap_or(0),
                    "output_tokens": chat.pointer("/usage/completion_tokens").and_then(Value::as_i64).unwrap_or(0),
                },
            })
        }
        "responses" => {
            let choice = chat.pointer("/choices/0").cloned().unwrap_or(json!({}));
            let message = choice.get("message").cloned().unwrap_or(json!({}));
            let mut output: Vec<Value> = Vec::new();
            if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
                for call in calls {
                    output.push(json!({
                        "type": "function_call",
                        "call_id": call.get("id").cloned().unwrap_or(json!("")),
                        "name": call.pointer("/function/name").cloned().unwrap_or(json!("")),
                        "arguments": call.pointer("/function/arguments").cloned().unwrap_or(json!("{}")),
                    }));
                }
            }
            let text = message.get("content").and_then(Value::as_str).unwrap_or("");
            if !text.is_empty() || output.is_empty() {
                output.push(json!({
                    "type": "message", "role": "assistant",
                    "content": [{ "type": "output_text", "text": text, "annotations": [] }],
                }));
            }
            json!({
                "id": format!("resp_{}", &new_uuid().replace('-', "")[..24]),
                "object": "response", "created_at": now_ms() / 1000,
                "status": "completed", "model": model, "output": output,
                "usage": {
                    "input_tokens": chat.pointer("/usage/prompt_tokens").and_then(Value::as_i64).unwrap_or(0),
                    "output_tokens": chat.pointer("/usage/completion_tokens").and_then(Value::as_i64).unwrap_or(0),
                    "total_tokens": chat.pointer("/usage/total_tokens").and_then(Value::as_i64)
                        .unwrap_or_else(|| {
                            chat.pointer("/usage/prompt_tokens").and_then(Value::as_i64).unwrap_or(0)
                                + chat.pointer("/usage/completion_tokens").and_then(Value::as_i64).unwrap_or(0)
                        }),
                },
            })
        }
        "completions" => {
            let choice = chat.pointer("/choices/0").cloned().unwrap_or(json!({}));
            let text = choice
                .pointer("/message/content")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut out = json!({
                "id": chat.get("id").and_then(Value::as_str).unwrap_or("chatcmpl-")
                    .replacen("chatcmpl-", "cmpl-", 1),
                "object": "text_completion",
                "created": chat.get("created").cloned().unwrap_or(json!(now_ms() / 1000)),
                "model": model,
                "choices": [{
                    "text": text, "index": 0, "logprobs": Value::Null,
                    "finish_reason": choice.get("finish_reason").cloned().unwrap_or(json!("stop")),
                }],
            });
            if let Some(usage) = chat.get("usage") {
                out["usage"] = usage.clone();
            }
            out
        }
        _ => {
            let mut out = chat.clone();
            out["model"] = json!(model);
            out
        }
    }
}

/// Transform a collected upstream body into the client protocol's
/// stream. Only for buffered paths (non-SSE upstream body answered to
/// a streaming client); SSE upstreams stream incrementally through
/// `streaming::transform_stream` / `relay_stream`.
fn stream_body(upstream_text: &str, protocol: &str, model: &str, ended: bool) -> String {
    let mut out = match protocol {
        "chat" => {
            let mut text = upstream_text.replace("\r\n", "\n");
            if !text.ends_with("\n\n") && !text.is_empty() {
                text.push_str("\n\n");
            }
            text
        }
        "completions" => {
            let mut text = String::new();
            for event in sse_events(upstream_text) {
                if event == "[DONE]" {
                    text.push_str("data: [DONE]\n\n");
                    continue;
                }
                let Ok(data) = serde_json::from_str::<Value>(&event) else {
                    continue;
                };
                let Some(choice) = data.pointer("/choices/0") else {
                    if let Some(usage) = data.get("usage") {
                        text.push_str(&format!(
                            "data: {}\n\n",
                            json!({
                                "id": data.get("id").and_then(Value::as_str).unwrap_or("")
                                    .replacen("chatcmpl-", "cmpl-", 1),
                                "object": "text_completion",
                                "created": data.get("created"),
                                "model": model, "choices": [], "usage": usage,
                            })
                        ));
                    }
                    continue;
                };
                text.push_str(&format!(
                    "data: {}\n\n",
                    json!({
                        "id": data.get("id").and_then(Value::as_str).unwrap_or("")
                            .replacen("chatcmpl-", "cmpl-", 1),
                        "object": "text_completion",
                        "created": data.get("created"),
                        "model": model,
                        "choices": [{
                            "text": choice.pointer("/delta/content").and_then(Value::as_str).unwrap_or(""),
                            "index": 0, "logprobs": Value::Null,
                            "finish_reason": choice.get("finish_reason").cloned().unwrap_or(Value::Null),
                        }],
                    })
                ));
            }
            text
        }
        "anthropic" => {
            let (completion, _) = collect_chat(upstream_text, "text/event-stream");
            let message = from_chat(&completion, "anthropic", model);
            let text = completion
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            format!(
                "event: message_start\ndata: {}\n\n\
                 event: content_block_start\ndata: {}\n\n\
                 event: content_block_delta\ndata: {}\n\n\
                 event: content_block_stop\ndata: {}\n\n\
                 event: message_delta\ndata: {}\n\n\
                 event: message_stop\ndata: {}\n\n",
                json!({ "type": "message_start", "message": {
                    "id": message["id"], "type": "message", "role": "assistant",
                    "model": model, "content": [], "stop_reason": Value::Null,
                    "usage": { "input_tokens": message.pointer("/usage/input_tokens"), "output_tokens": 0 },
                }}),
                json!({ "type": "content_block_start", "index": 0,
                        "content_block": { "type": "text", "text": "" } }),
                json!({ "type": "content_block_delta", "index": 0,
                        "delta": { "type": "text_delta", "text": text } }),
                json!({ "type": "content_block_stop", "index": 0 }),
                json!({ "type": "message_delta",
                        "delta": { "stop_reason": message["stop_reason"] },
                        "usage": { "output_tokens": message.pointer("/usage/output_tokens") } }),
                json!({ "type": "message_stop" }),
            )
        }
        _ => {
            // responses
            let (completion, _) = collect_chat(upstream_text, "text/event-stream");
            let response = from_chat(&completion, "responses", model);
            let text = completion
                .pointer("/choices/0/message/content")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            format!(
                "event: response.created\ndata: {}\n\n\
                 event: response.output_text.delta\ndata: {}\n\n\
                 event: response.completed\ndata: {}\n\n",
                json!({ "type": "response.created", "response": {
                    "id": response["id"], "object": "response", "status": "in_progress",
                    "model": model, "output": [],
                }}),
                json!({ "type": "response.output_text.delta", "delta": text }),
                json!({ "type": "response.completed", "response": response }),
            )
        }
    };
    if !ended {
        // Truncated stream: in-band error + [DONE] (sse.rs semantics).
        out.push_str(&format!(
            "data: {}\n\ndata: [DONE]\n\n",
            json!({ "error": { "type": "upstream_error",
                "message": "Upstream stream ended before a terminal event" } })
        ));
    } else if protocol == "chat" && !out.contains("[DONE]") {
        out.push_str("data: [DONE]\n\n");
    }
    out
}

// --- inference (gateway.ts, simplified attempt loop) -------------------------

pub struct Needs {
    pub tools: bool,
    pub images: bool,
    pub tokens: i64,
}

pub fn needs_of(chat: &Value) -> Needs {
    let messages = chat
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut tools = chat
        .get("tools")
        .and_then(Value::as_array)
        .map(|t| !t.is_empty())
        .unwrap_or(false);
    let mut images = false;
    let mut chars: usize = if tools {
        chat.get("tools").map(|t| t.to_string().len()).unwrap_or(0)
    } else {
        0
    };
    for m in &messages {
        if m.get("role").and_then(Value::as_str) == Some("tool")
            || m.get("tool_calls")
                .and_then(Value::as_array)
                .map(|t| !t.is_empty())
                .unwrap_or(false)
        {
            tools = true;
            if let Some(calls) = m.get("tool_calls") {
                chars += calls.to_string().len();
            }
        }
        match m.get("content") {
            Some(Value::String(s)) => chars += s.chars().count(),
            Some(Value::Array(parts)) => {
                for part in parts {
                    if matches!(
                        part.get("type").and_then(Value::as_str),
                        Some("image_url") | Some("image") | Some("input_image")
                    ) {
                        images = true;
                    } else if let Some(text) = part.get("text").and_then(Value::as_str) {
                        chars += text.chars().count();
                    }
                }
            }
            _ => {}
        }
    }
    Needs {
        tools,
        images,
        tokens: (chars as f64 / 4.0).ceil() as i64,
    }
}

fn lacks(model: &Value, needs: &Needs) -> Option<(&'static str, String)> {
    if needs.tools && model.get("tools").and_then(Value::as_bool) == Some(false) {
        return Some((
            "no tool support",
            "the request needs tool support and this model is listed without it".into(),
        ));
    }
    if needs.images && model.get("images").and_then(Value::as_bool) == Some(false) {
        return Some((
            "text only",
            "the request has an image and this model is listed as text only".into(),
        ));
    }
    let context = model.get("context").and_then(Value::as_i64).unwrap_or(0);
    if needs.tokens > 0 && context > 0 && needs.tokens > context {
        return Some((
            "context too small",
            format!(
                "the request is about {} tokens and this model's context is {}",
                needs.tokens, context
            ),
        ));
    }
    None
}

fn auto_order(requested: &str, ranked: Vec<Value>) -> Vec<Value> {
    match requested {
        "auto:smart" => ranked
            .into_iter()
            .filter(|m| {
                m.get("reasoning").and_then(Value::as_bool).unwrap_or(false)
                    || m.get("score").and_then(Value::as_i64).unwrap_or(0) >= 65
            })
            .collect(),
        "auto:fast" => {
            let mut ranked = ranked;
            ranked.sort_by_key(|m| {
                m.get("latency")
                    .and_then(Value::as_i64)
                    .filter(|v| *v != 0)
                    .unwrap_or(1_000_000_000)
            });
            ranked
        }
        _ => ranked,
    }
}

/// pickFrom(): capability-filtered picks with last-resort fallback.
fn pick_from(
    state: &AppState,
    list: Vec<Value>,
    limit: usize,
    key: &Value,
    needs: &Needs,
    skipped: &mut Vec<String>,
) -> Vec<Value> {
    let eligible = |m: &Value, capability: bool| -> bool {
        if !model_allowed(
            state,
            key,
            m.get("id").and_then(Value::as_str).unwrap_or(""),
        ) {
            return false;
        }
        !(capability && lacks(m, needs).is_some())
    };
    let mut picked: Vec<Value> = Vec::new();
    let mut passed: Vec<String> = Vec::new();
    for m in &list {
        if picked.len() >= limit {
            break;
        }
        if eligible(m, true) {
            picked.push(m.clone());
        } else if let Some((short, _)) = lacks(m, needs) {
            passed.push(format!(
                "{} ({short})",
                m.get("id").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    if picked.is_empty() {
        // Capability fallback: best ones anyway.
        for m in &list {
            if picked.len() >= limit {
                break;
            }
            if eligible(m, false) {
                picked.push(m.clone());
            }
        }
    }
    if picked.is_empty() {
        picked = list.into_iter().take(limit).collect();
    } else {
        skipped.extend(passed.into_iter().take(10));
    }
    picked
}

pub fn model_for(state: &AppState, id: &str) -> Option<Value> {
    let models = state.models_snapshot();
    if let Some(m) = models
        .iter()
        .find(|m| m.get("id").and_then(Value::as_str) == Some(id))
    {
        return Some(m.clone());
    }
    let settings = state.settings_snapshot();
    let enabled: Vec<String> = settings
        .get("providers")
        .and_then(Value::as_array)
        .map(|providers| {
            providers
                .iter()
                .filter(|p| p.get("enabled").and_then(Value::as_bool).unwrap_or(false))
                .filter_map(|p| p.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let list: Vec<Value> = models
        .into_iter()
        .filter(|m| m.get("upstreamId").and_then(Value::as_str) == Some(id))
        .collect();
    list.iter()
        .find(|m| {
            enabled.contains(
                &m.get("providerId")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ) && m.get("state").and_then(Value::as_str) != Some("unavailable")
        })
        .cloned()
        .or_else(|| {
            list.iter()
                .find(|m| {
                    enabled.contains(
                        &m.get("providerId")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    )
                })
                .cloned()
        })
        .or_else(|| list.into_iter().next())
}

/// `isTextContentPart()` (gateway.ts): content parts a token-limited
/// key may send without provider-specific media accounting.
pub fn is_text_content_part(part: &Value) -> bool {
    match part.get("type").and_then(Value::as_str) {
        Some("text") | Some("input_text") => {
            part.get("text").map(Value::is_string).unwrap_or(false)
        }
        Some("thinking") | Some("redacted_thinking") | Some("tool_use") => true,
        Some("tool_result") => match part.get("content") {
            None | Some(Value::Null) => true,
            Some(Value::String(_)) => true,
            Some(Value::Array(parts)) => parts.iter().all(is_text_content_part),
            _ => false,
        },
        _ => false,
    }
}

/// `outputAllowance()` (gateway.ts): the output-token bound a
/// token-limited key reserves for one dispatch. `freebuff_transport`
/// is effectiveFreebuffTransportKind() ("bearer" | "workspace" |
/// "web_cookie"); `zai_cap` is MODEL_CAPS[upstream].maxOutput or
/// DEFAULT_MAX_OUTPUT. Wired into inference as the candidate
/// validation gate for token-limited keys; NOTE: the Rust gateway
/// still has no GenerationAccounting/reservation settlement, so
/// the bound is validated but not reserved/settled per attempt
/// (remaining gap, see report).
pub fn output_allowance(
    kind: &str,
    model_id: &str,
    model_output: i64,
    chat: &Value,
    freebuff_transport: &str,
    zai_cap: i64,
) -> Result<i64, GatewayError> {
    let invalid = |message: String| GatewayError::typed(400, "invalid_request_error", message);
    if kind == "free" {
        return Err(invalid("Token-limited API keys cannot use OpenCode Free while its bridge retries are not individually accounted. Use a bounded Chat Completions or Z.ai provider, or an unrestricted key.".into()));
    }
    if kind == "opencode" {
        return Err(invalid("Token-limited API keys cannot use OpenCode server sessions: that adapter does not forward an enforceable output limit. Use a bounded Chat Completions provider instead.".into()));
    }
    if ["openai", "workbuddy", "qwenwork", "kilo", "freebuff"].contains(&kind)
        && chat
            .get("max_output_tokens")
            .map(|v| !v.is_null())
            .unwrap_or(false)
    {
        return Err(invalid("max_output_tokens is a Responses-only output field. For token-limited Chat Completions requests use max_completion_tokens or max_tokens instead.".into()));
    }
    let non_text = chat.get("audio").map(|v| !v.is_null()).unwrap_or(false)
        || chat
            .get("modalities")
            .filter(|v| !v.is_null())
            .map(|modes| {
                modes
                    .as_array()
                    .map(|modes| modes.iter().any(|m| m.as_str() != Some("text")))
                    .unwrap_or(true)
            })
            .unwrap_or(false)
        || chat
            .get("messages")
            .and_then(Value::as_array)
            .map(|messages| {
                messages.iter().any(|message| {
                    message.get("audio").map(|v| !v.is_null()).unwrap_or(false)
                        || message
                            .get("attachments")
                            .map(|v| !v.is_null())
                            .unwrap_or(false)
                        || message
                            .get("content")
                            .filter(|c| !c.is_null() && !c.is_string())
                            .map(|content| {
                                content
                                    .as_array()
                                    .map(|parts| {
                                        parts.iter().any(|part| !is_text_content_part(part))
                                    })
                                    .unwrap_or(true)
                            })
                            .unwrap_or(false)
                })
            })
            .unwrap_or(false);
    if non_text {
        return Err(invalid("Token-limited API keys currently support text-only input. Image, audio and file inputs need provider-specific token accounting; use a text request or an unrestricted key.".into()));
    }
    let fields = ["max_output_tokens", "max_completion_tokens", "max_tokens"];
    for field in fields {
        if let Some(value) = chat.get(field).filter(|v| !v.is_null()) {
            if value.as_i64().map(|n| n <= 0).unwrap_or(true) {
                return Err(invalid(format!(
                    "{field} must be a positive integer for a token-limited API key"
                )));
            }
        }
    }
    let n = chat.get("n").and_then(Value::as_i64).unwrap_or(1);
    if chat
        .get("n")
        .map(|v| v.as_i64().map(|n| n < 1).unwrap_or(true))
        .unwrap_or(false)
    {
        return Err(invalid(
            "n must be a positive integer for a token-limited API key".into(),
        ));
    }
    let best_of = chat.get("best_of").and_then(Value::as_i64);
    if chat
        .get("best_of")
        .filter(|v| !v.is_null())
        .map(|v| v.as_i64().map(|b| b < n).unwrap_or(true))
        .unwrap_or(false)
    {
        return Err(invalid(
            "best_of must be an integer at least n for a token-limited API key".into(),
        ));
    }
    let requested: Vec<i64> = fields
        .iter()
        .filter_map(|field| chat.get(field).and_then(Value::as_i64))
        .collect();
    let output = match kind {
        "zai" => {
            let asked = chat
                .get("max_tokens")
                .and_then(Value::as_i64)
                .or_else(|| chat.get("max_completion_tokens").and_then(Value::as_i64))
                .unwrap_or(zai_cap);
            asked.min(zai_cap)
        }
        "deepai" => {
            let ceil = if model_output > 0 {
                model_output
            } else {
                131_072
            };
            requested
                .iter()
                .max()
                .map(|m| (*m).min(ceil))
                .unwrap_or(ceil)
        }
        "freebuff" => {
            let ceil = if model_output > 0 {
                model_output
            } else {
                16_384
            };
            if freebuff_transport == "bearer" {
                requested
                    .iter()
                    .max()
                    .map(|m| (*m).min(ceil))
                    .unwrap_or(ceil)
            } else {
                // Workspace Agent / web_cookie do not enforce max_tokens.
                ceil
            }
        }
        _ => {
            let mut output = requested.iter().max().copied().unwrap_or(model_output);
            if ["openai", "workbuddy", "qwenwork"].contains(&kind)
                && !requested.is_empty()
                && model_output > 0
            {
                output = output.min(model_output);
            }
            output
        }
    };
    if output <= 0 {
        return Err(invalid(format!(
            "Cannot establish an output token bound for {model_id} with this token-limited API key. Set max_completion_tokens/max_tokens, or use a provider/model with a known output ceiling (OpenCode servers ignore these request fields)."
        )));
    }
    output
        .checked_mul(n.max(best_of.unwrap_or(n)))
        .ok_or_else(|| invalid("Requested output token allowance is too large".into()))
}

/// `upstreamFields()` (explain.ts): useful fields of a provider JSON
/// error, including the string-error shape ({error:"code",...}).
pub fn upstream_fields(message: &str) -> Value {
    let Ok(d) = serde_json::from_str::<Value>(message) else {
        return json!({});
    };
    if let Some(error) = d.get("error").and_then(Value::as_str) {
        let mut out = json!({ "type": error });
        if let Some(code) = d.get("code").and_then(Value::as_f64) {
            out["code"] = json!(code);
        }
        if let Some(log_id) = d.get("log_id").filter(|v| !v.is_null()) {
            out["logId"] = log_id.clone();
        }
        if let Some(text) = d.get("message").and_then(Value::as_str) {
            out["text"] = json!(text);
        }
        return out;
    }
    let e = d.get("error").cloned().unwrap_or(d);
    let mut out = json!({});
    if let Some(ty) = e.get("type").filter(|v| !v.is_null()) {
        out["type"] = ty.clone();
    }
    if let Some(code) = e.get("code").filter(|v| !v.is_null()) {
        out["code"] = code.clone();
    }
    if let Some(log_id) = e.get("log_id").filter(|v| !v.is_null()) {
        out["logId"] = log_id.clone();
    }
    if let Some(text) = e.get("message").and_then(Value::as_str) {
        out["text"] = json!(text);
    }
    out
}

/// The 0.8 explain.ts branches (Freebuff refusals): (code, message)
/// when the upstream answer is one of them. The rest of explain.ts
/// has no Rust counterpart yet (pre-existing gap).
pub fn explain_upstream(status: u16, message: &str) -> Option<(&'static str, String)> {
    let up = upstream_fields(message);
    let ty = up.get("type").and_then(Value::as_str).unwrap_or("");
    let text = up.get("text").and_then(Value::as_str);
    if ty == "free_mode_cli_required"
        || message
            .to_ascii_lowercase()
            .contains("free_mode_cli_required")
    {
        return Some((
            "free_mode_cli_required",
            match text {
                Some(text) => format!(
                    "Freebuff refused this request (HTTP {status} free_mode_cli_required): {text} Switching proxies or routes will not fix this."
                ),
                None => "Freebuff refused this request (HTTP 403 free_mode_cli_required): Free mode is only available through the official freebuff CLI. Switching proxies or routes will not fix this.".into(),
            },
        ));
    }
    if crate::transport::is_vercel_challenge(status, &[], message) {
        return Some((
            "vercel_challenge",
            format!(
                "The provider/route exit was challenged by Vercel bot management (HTTP {status}): \u{201c}This request requires a challenge to be completed.\u{201d} That is a browser check an API client cannot complete, so this request was not retried. Try another route or provider, or wait and try again."
            ),
        ));
    }
    if status == 409 && (ty == "chat_moved" || message.to_ascii_lowercase().contains("chat_moved"))
    {
        return Some((
            "chat_moved",
            match text {
                Some(text) => {
                    format!("Freebuff refused legacy web chat (HTTP 409 chat_moved): {text}")
                }
                None => "Freebuff refused legacy web chat (HTTP 409 chat_moved).".into(),
            },
        ));
    }
    None
}

fn chosen_models(
    state: &AppState,
    requested: &str,
    key: &Value,
    needs: &Needs,
    skipped: &mut Vec<String>,
) -> Result<(Vec<Value>, Option<Value>), GatewayError> {
    let settings = state.settings_snapshot();
    let now = now_ms();
    let ranked_all = state.ranked_models();
    let ranked: Vec<Value> = ranked_all
        .iter()
        .filter(|m| {
            m.get("state").and_then(Value::as_str) != Some("unavailable")
                && m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now
                && model_allowed(
                    state,
                    key,
                    m.get("id").and_then(Value::as_str).unwrap_or(""),
                )
        })
        .cloned()
        .collect();
    let chain = settings
        .get("chains")
        .and_then(Value::as_array)
        .and_then(|chains| {
            chains
                .iter()
                .find(|c| c.get("name").and_then(Value::as_str) == Some(requested))
                .cloned()
        });
    if let Some(chain) = chain {
        let name = chain.get("name").and_then(Value::as_str).unwrap_or("");
        if !chain
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(GatewayError::typed(
                404,
                "model_not_found",
                format!("The chain \"{name}\" is switched off in Polygate."),
            ));
        }
        let mut out: Vec<Value> = Vec::new();
        let steps = chain
            .get("models")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for step in &steps {
            let Some(step) = step.as_str() else { continue };
            if ["auto", "auto:smart", "auto:fast"].contains(&step) {
                for m in pick_from(
                    state,
                    auto_order(step, ranked.clone()),
                    3,
                    key,
                    needs,
                    skipped,
                ) {
                    if !out.iter().any(|x| x.get("id") == m.get("id")) {
                        out.push(m);
                    }
                }
                continue;
            }
            if let Some(m) = model_for(state, step) {
                let in_ranked = ranked.iter().any(|r| r.get("id") == m.get("id"));
                let agent_ok = !key.get("agent").and_then(Value::as_bool).unwrap_or(false)
                    || m.get("tools").and_then(Value::as_bool) == Some(true);
                if in_ranked && agent_ok && !out.iter().any(|x| x.get("id") == m.get("id")) {
                    out.push(m);
                }
            }
        }
        if !out.is_empty() {
            return Ok((out, Some(chain)));
        }
        let resting: Vec<i64> = steps
            .iter()
            .filter_map(|s| s.as_str())
            .filter_map(|s| model_for(state, s))
            .filter(|m| {
                m.get("state").and_then(Value::as_str) != Some("unavailable")
                    && m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) > now
            })
            .map(|m| m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0))
            .collect();
        if let Some(soon) = resting.iter().min() {
            return Err(GatewayError::typed(
                429,
                "model_paused",
                format!(
                    "Every model in the chain \"{name}\" is resting. The first is back at {}.",
                    &iso_now(*soon)[11..16]
                ),
            )
            .with_retry(((soon - now) as f64 / 1000.0).ceil().max(1.0) as i64));
        }
        return Err(GatewayError::typed(
            503,
            "models_unavailable",
            format!("None of the models in the chain \"{name}\" can answer: they are unavailable, switched off, or not allowed for this API key."),
        ));
    }
    if ["auto", "auto:smart", "auto:fast"].contains(&requested) {
        let eligible = auto_order(requested, ranked);
        if eligible.is_empty() {
            return Err(GatewayError::typed(
                503,
                "models_unavailable",
                "No models are ready. Refresh the catalog or wait for cooldowns.",
            ));
        }
        let limit = if settings
            .get("fallback")
            .and_then(Value::as_bool)
            .unwrap_or(true)
        {
            3
        } else {
            1
        };
        return Ok((pick_from(state, eligible, limit, key, needs, skipped), None));
    }
    let exact = model_for(state, requested)
        .or_else(|| crate::providers_qwenwork::qwen_alias(requested, &settings, &ranked_all));
    let Some(exact) = exact else {
        return Err(GatewayError::typed(
            404,
            "model_not_found",
            "Unknown model. Use a model from /v1/models.",
        ));
    };
    let provider_enabled = settings
        .get("providers")
        .and_then(Value::as_array)
        .map(|providers| {
            providers.iter().any(|p| {
                p.get("id") == exact.get("providerId")
                    && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
            })
        })
        .unwrap_or(false);
    if !provider_enabled {
        return Err(GatewayError::typed(
            404,
            "model_not_found",
            "Model belongs to a disabled or removed provider. Enable it in Providers.",
        ));
    }
    let exact_id = exact.get("id").and_then(Value::as_str).unwrap_or("");
    if !model_allowed(state, key, exact_id) {
        return Err(GatewayError::typed(
            403,
            "permission_error",
            "This API key is not allowed to use that model",
        ));
    }
    let cooldown = exact
        .get("cooldownUntil")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if cooldown > now {
        return Err(GatewayError::typed(
            429,
            "model_paused",
            format!(
                "Model {exact_id} is resting until {}.",
                &iso_now(cooldown)[11..16]
            ),
        )
        .with_retry(((cooldown - now) as f64 / 1000.0).ceil().max(1.0) as i64));
    }
    Ok((vec![exact], None))
}

/// routeForProvider() simplified: provider route list (paused/enabled/
/// cooling), else the route in use, else direct. Spread rotates.
pub fn route_for_provider(
    state: &AppState,
    settings: &Value,
    provider: &Value,
) -> Result<Value, GatewayError> {
    let routes = settings
        .get("routes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let now = now_ms();
    let usable = |r: &Value| {
        r.get("enabled").and_then(Value::as_bool).unwrap_or(false)
            && r.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now
    };
    let provider_name = provider.get("name").and_then(Value::as_str).unwrap_or("");
    if let Some(ids) = provider
        .pointer("/routes/ids")
        .and_then(Value::as_array)
        .filter(|ids| !ids.is_empty())
    {
        let paused: Vec<String> = provider
            .pointer("/routes/paused")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let candidates: Vec<Value> = ids
            .iter()
            .filter_map(Value::as_str)
            .filter(|id| !paused.iter().any(|p| p == id))
            .filter_map(|id| {
                routes
                    .iter()
                    .find(|r| r.get("id").and_then(Value::as_str) == Some(id))
                    .cloned()
            })
            .filter(|r| usable(r))
            .collect();
        if candidates.is_empty() {
            if paused.len() >= ids.len() {
                return Err(GatewayError::typed(
                    503,
                    "route_unavailable",
                    format!(
                        "Every route of {provider_name} is paused. Resume one on the Routing page."
                    ),
                ));
            }
            return Err(GatewayError::typed(
                503,
                "route_unavailable",
                format!(
                    "None of the routes chosen for {provider_name} can take this request right now. Change them on the Providers page."
                ),
            ));
        }
        let spread = provider
            .pointer("/routes/spread")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if spread && candidates.len() > 1 {
            let provider_id = provider.get("id").and_then(Value::as_str).unwrap_or("");
            let mut cursor = state.spread_cursor.lock().unwrap();
            let at = cursor.get(provider_id).copied().unwrap_or(0);
            cursor.insert(provider_id.to_string(), at + 1);
            return Ok(candidates[at % candidates.len()].clone());
        }
        return Ok(candidates[0].clone());
    }
    let current_id = settings
        .get("routeId")
        .and_then(Value::as_str)
        .unwrap_or("direct");
    if let Some(route) = routes
        .iter()
        .find(|r| r.get("id").and_then(Value::as_str) == Some(current_id) && usable(r))
    {
        return Ok(route.clone());
    }
    if let Some(route) = routes
        .iter()
        .find(|r| r.get("kind").and_then(Value::as_str) == Some("direct") && usable(r))
    {
        return Ok(route.clone());
    }
    Err(GatewayError::typed(
        503,
        "route_unavailable",
        "No network route is available right now.",
    ))
}

/// classifyModel(): health state from an attempt outcome.
pub fn classify_model(
    state: &AppState,
    model: &Value,
    status: u16,
    message: &str,
    latency: i64,
    retry_after_ms: i64,
) {
    let settings = state.settings_snapshot();
    let mut m = model.clone();
    let now = now_ms();
    m["checkedAt"] = json!(now);
    m["latency"] = json!(latency);
    m["error"] = if status < 400 {
        json!("")
    } else {
        json!(redact_error(
            &settings,
            &crate::metrics::failure_text(message),
            800
        ))
    };
    m["lastStatus"] = json!(status);
    if status < 400 {
        m["okAt"] = json!(now);
        m["state"] = json!("available");
        m["failCount"] = json!(0);
        m["cooldownUntil"] = json!(0);
    } else if settings.get("cooldowns").and_then(Value::as_bool) != Some(true)
        && (status == 429
            || status >= 500
            || status == 403
            || message.to_ascii_lowercase().contains("quota")
            || message.to_ascii_lowercase().contains("capacity")
            || message.to_ascii_lowercase().contains("rate limit")
            || message.to_ascii_lowercase().contains("rate-limit"))
    {
        m["state"] = json!("unchecked");
        m["cooldownUntil"] = json!(0);
    } else if status == 429
        || message.to_ascii_lowercase().contains("quota")
        || message.to_ascii_lowercase().contains("capacity")
    {
        let fail = m.get("failCount").and_then(Value::as_i64).unwrap_or(0) + 1;
        m["state"] = json!("cooldown");
        m["failCount"] = json!(fail);
        let base = if fail <= 1 {
            if m.get("providerId").and_then(Value::as_str) == Some(crate::settings::KILO_ID) {
                2 * 60_000
            } else {
                15 * 60_000
            }
        } else if fail <= 3 {
            3_600_000
        } else {
            21_600_000
        };
        m["cooldownUntil"] = json!(now + retry_after_ms.max(base));
    } else if status == 404 || status == 410 {
        m["state"] = json!("unavailable");
    } else if status >= 500 || status == 403 {
        m["state"] = json!("cooldown");
        m["cooldownUntil"] = json!(now + 60_000);
    }
    state.save_model(&m);
}

fn upstream_message(body_text: &str) -> String {
    crate::metrics::failure_text(body_text)
}

async fn inference(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    protocol: &str,
) -> Response {
    match inference_inner(state, headers, body, protocol).await {
        Ok(resp) => resp,
        Err(e) => {
            let settings = state.settings_snapshot();
            let message = redact_error(&settings, &e.message, 4000);
            let mut resp = if protocol == "anthropic" {
                json_response(
                    e.status,
                    json!({ "type": "error", "error": { "type": e.ty, "message": message } }),
                )
            } else {
                json_response(
                    e.status,
                    json!({ "error": { "type": e.ty, "message": message } }),
                )
            };
            if e.retry_after > 0 {
                resp.headers_mut().insert(
                    "retry-after",
                    HeaderValue::from_str(&e.retry_after.to_string()).unwrap(),
                );
            }
            resp
        }
    }
}

async fn inference_inner(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
    protocol: &str,
) -> GResult {
    let key = state.authenticate(headers, true)?;
    if !state.enabled() {
        return Err(GatewayError::typed(
            503,
            "gateway_paused",
            "Gateway is paused. Resume it in Polygate.",
        ));
    }
    let request_id = new_uuid();
    let parsed = read_json(body, 8 * 1024 * 1024)?;
    let client_stream = parsed
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let chat = to_chat(&parsed, protocol)?;
    let needs = needs_of(&chat);
    let mut skipped: Vec<String> = Vec::new();
    let requested = chat
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("auto")
        .to_string();
    let (candidates, chain) = chosen_models(state, &requested, &key, &needs, &mut skipped)?;
    let settings = state.settings_snapshot();
    let key_id = key
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut guard = Some(
        state
            .queue
            .acquire(
                &key_id,
                key.get("limit").and_then(Value::as_i64).unwrap_or(0),
                settings
                    .get("maxConcurrent")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                settings
                    .get("maxQueue")
                    .and_then(Value::as_i64)
                    .unwrap_or(32),
                settings
                    .get("queueWaitMs")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            )
            .await?,
    );
    state.check_token_rate(&key)?;
    let session = crate::providers::session_for(
        &key_id,
        chat.get("messages")
            .and_then(Value::as_array)
            .map(|a| a.as_slice())
            .unwrap_or(&[]),
        headers
            .get("x-session-id")
            .or_else(|| headers.get("x-conversation-id"))
            .or_else(|| headers.get("x-session-affinity"))
            .and_then(|v| v.to_str().ok()),
    );
    let retries = settings
        .get("retries")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .clamp(0, 2);
    let timeout_ms = settings
        .get("timeoutMs")
        .and_then(Value::as_i64)
        .unwrap_or(120_000)
        .max(1000) as u64;
    let start = Instant::now();
    let mut last_error: Option<GatewayError> = None;
    let mut used_model: Option<Value> = None;
    let mut used_account: Option<String> = None;
    let mut used_route_name = String::new();
    let mut final_status: u16 = 502;
    let mut final_message = String::new();
    let mut fault = false;

    for (candidate_index, model) in candidates.iter().enumerate() {
        let is_last = candidate_index + 1 == candidates.len();
        let model_id = model
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let provider = settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|providers| {
                providers
                    .iter()
                    .find(|p| {
                        p.get("id") == model.get("providerId")
                            && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                    })
                    .cloned()
            });
        let Some(provider) = provider else {
            continue;
        };
        let kind = provider.get("kind").and_then(Value::as_str).unwrap_or("");
        if let Some(reason) = unsupported_kind(kind) {
            last_error = Some(GatewayError::new(501, reason));
            final_status = 501;
            final_message = last_error.as_ref().unwrap().message.clone();
            used_model = Some(model.clone());
            if !is_last {
                skipped.push(format!("{model_id} (501)"));
                continue;
            }
            break;
        }
        // Token-limited keys: outputAllowance() bound validation
        // (gateway.ts) — a candidate that cannot establish an
        // enforceable output bound is skipped like upstream; the
        // last candidate's 400 is the answer. Reservation/
        // GenerationAccounting settlement is still missing (see
        // output_allowance doc), so this enforces the restrictions
        // and bound existence, not the accounting.
        let token_limited = key.get("budget").and_then(Value::as_i64).unwrap_or(0) != 0
            || key.get("tpm").and_then(Value::as_i64).unwrap_or(0) != 0;
        if token_limited {
            let model_output = model.get("output").and_then(Value::as_i64).unwrap_or(0);
            let zai_cap = if model_output > 0 {
                model_output
            } else {
                128_000
            };
            if let Err(e) = output_allowance(
                kind,
                &model_id,
                model_output,
                &chat,
                &crate::providers_freebuff::transport_kind(&settings),
                zai_cap,
            ) {
                last_error = Some(e.clone());
                final_status = e.status;
                final_message = e.message.clone();
                used_model = Some(model.clone());
                if !is_last {
                    skipped.push(format!("{model_id} ({})", e.status));
                    continue;
                }
                break;
            }
        }
        let route = match route_for_provider(state, &settings, &provider) {
            Ok(route) => route,
            Err(e) => {
                last_error = Some(e.clone());
                final_status = e.status;
                final_message = e.message.clone();
                used_model = Some(model.clone());
                if !is_last {
                    continue;
                }
                break;
            }
        };
        used_route_name = route
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        // Output-limit clamp (withOutputLimit first pass).
        let mut attempt_chat = chat.clone();
        let output_keys = ["max_tokens", "max_completion_tokens", "max_output_tokens"];
        let model_output = model.get("output").and_then(Value::as_i64).unwrap_or(0);
        if model_output > 0 {
            for k in output_keys {
                if let Some(v) = attempt_chat.get(k).and_then(Value::as_i64) {
                    if v > model_output {
                        attempt_chat[k] = json!(model_output);
                    }
                }
            }
        }
        let mut attempt = 0i64;
        loop {
            attempt += 1;
            let attempt_start = Instant::now();
            let req = ChatRequest {
                protocol: protocol.to_string(),
                raw_body: parsed.clone(),
                workspace_id: parsed
                    .get("workspace_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        headers
                            .get("x-freebuff-workspace-id")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string()
                    }),
                client_stream,
                provider: provider.clone(),
                model: model.clone(),
                chat: attempt_chat.clone(),
                route: route.clone(),
                session: session.clone(),
                request_id: request_id.clone(),
            };
            let outcome = tokio::time::timeout(
                std::time::Duration::from_millis(timeout_ms),
                state.upstream.chat(req),
            )
            .await;
            let response = match outcome {
                Err(_) => {
                    last_error = Some(GatewayError::typed(
                        504,
                        "timeout",
                        "Gateway request deadline exceeded",
                    ));
                    final_status = 504;
                    final_message = "Gateway request deadline exceeded".into();
                    used_model = Some(model.clone());
                    if attempt <= retries {
                        continue;
                    }
                    break;
                }
                Ok(Err(UpstreamError::Unsupported(reason))) => {
                    last_error = Some(GatewayError::new(501, reason));
                    final_status = 501;
                    final_message = last_error.as_ref().unwrap().message.clone();
                    used_model = Some(model.clone());
                    break;
                }
                Ok(Err(UpstreamError::Gateway(status, ty, message))) => {
                    last_error = Some(GatewayError::typed(status, ty, message));
                    final_status = status;
                    final_message = last_error.as_ref().unwrap().message.clone();
                    used_model = Some(model.clone());
                    break;
                }
                Ok(Err(UpstreamError::Transport(message))) => {
                    let message = redact_error(&settings, &message, 800);
                    last_error = Some(GatewayError::typed(502, "upstream_error", message.clone()));
                    final_status = 502;
                    final_message = message;
                    used_model = Some(model.clone());
                    fault = true;
                    if attempt <= retries {
                        continue;
                    }
                    classify_model(
                        state,
                        model,
                        502,
                        &final_message,
                        attempt_start.elapsed().as_millis() as i64,
                        0,
                    );
                    break;
                }
                Ok(Ok(response)) => response,
            };
            if response.account_id.is_some() {
                used_account = response.account_id.clone();
            }
            // Incremental streaming: client-streaming over an SSE
            // upstream is forwarded/transformed chunk by chunk
            // (streaming.rs — chat verbatim, anthropic/responses/
            // completions re-framed event by event); truncated ->
            // error+[DONE] recorded 502, disconnect -> upstream
            // dropped, recorded 499, settle exactly once.
            // Non-streaming clients and non-SSE upstream bodies need
            // the collected completion, so they stay buffered below.
            if client_stream
                && (200..300).contains(&response.status)
                && response.content_type.contains("text/event-stream")
            {
                let settle_state = state.clone();
                let settle_protocol = protocol.to_string();
                let settle_model = model.clone();
                let settle_request = request_id.clone();
                let settle_route = used_route_name.clone();
                let settle_key = key_id.clone();
                let settle_account = response.account_id.clone();
                let chat_len = chat.to_string().len();
                let settle: crate::streaming::SettleFn =
                    Arc::new(move |status: u16, text: &str, message: &str| {
                        let (completion, ended) = collect_chat(text, "text/event-stream");
                        let input_tokens = completion
                            .pointer("/usage/prompt_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or_else(|| (chat_len as f64 / 4.0).ceil() as i64);
                        let output_tokens = completion
                            .pointer("/usage/completion_tokens")
                            .and_then(Value::as_i64)
                            .unwrap_or_else(|| {
                                (completion
                                    .pointer("/choices/0/message/content")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .len() as f64
                                    / 4.0)
                                    .ceil() as i64
                            });
                        if status == 200 && ended {
                            classify_model(
                                &settle_state,
                                &settle_model,
                                200,
                                "",
                                start.elapsed().as_millis() as i64,
                                0,
                            );
                        }
                        if status != 499 {
                            settle_state
                                .record_key_usage(&settle_key, input_tokens + output_tokens);
                        }
                        record_request(
                            &settle_state,
                            &settle_request,
                            &settle_model,
                            &settle_protocol,
                            &settle_route,
                            status,
                            start.elapsed().as_millis() as i64,
                            input_tokens,
                            output_tokens,
                            message,
                            &settle_key,
                            status != 200,
                            settle_account.as_deref(),
                        );
                    });
                let opts = crate::streaming::StreamOptions {
                    idle_timeout: std::time::Duration::from_millis(timeout_ms),
                    ..Default::default()
                };
                let hold = guard.take().map(|g| Box::new(g) as Box<dyn Send>);
                // Boxed so chat relay and protocol transforms share
                // one response path.
                let stream: crate::providers::ByteStream =
                    match crate::streaming::TransformProtocol::from_name(protocol) {
                        Some(transform) => Box::pin(
                            crate::streaming::transform_stream(
                                response.body,
                                transform,
                                model_id.clone(),
                                opts,
                                hold,
                                settle,
                            )
                            .map(|frame| frame.map_err(|e| e.to_string())),
                        ),
                        None => Box::pin(
                            crate::streaming::relay_stream(response.body, opts, hold, settle)
                                .map(|frame| frame.map_err(|e| e.to_string())),
                        ),
                    };
                let mut resp = sse_response(StatusCode::OK, Some("text/event-stream"), stream);
                let h = resp.headers_mut();
                if let Ok(v) = HeaderValue::from_str(&model_id) {
                    h.insert("x-polygate-model", v);
                }
                if let Ok(v) = HeaderValue::from_str(&percent_encode(&used_route_name)) {
                    h.insert("x-polygate-route", v);
                }
                if let Some(chain) = &chain {
                    if let Some(name) = chain.get("name").and_then(Value::as_str) {
                        if let Ok(v) = HeaderValue::from_str(name) {
                            h.insert("x-polygate-chain", v);
                        }
                    }
                }
                if !skipped.is_empty() {
                    if let Ok(v) = HeaderValue::from_str(&percent_encode(&skipped.join(", "))) {
                        h.insert("x-polygate-skipped", v);
                    }
                }
                return Ok(resp);
            }
            // Collect the upstream body (buffered relay; see README).
            let status = response.status;
            let content_type = response.content_type.clone();
            let retry_after = response.retry_after.clone();
            let mut stream = response.body;
            let mut bytes = Vec::new();
            let mut stream_error: Option<String> = None;
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(chunk) => bytes.extend_from_slice(&chunk),
                    Err(e) => {
                        stream_error = Some(e);
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            used_model = Some(model.clone());
            if (200..300).contains(&status) && stream_error.is_none() {
                let (completion, ended) = collect_chat(&text, &content_type);
                if completion.get("error").is_some() && content_type.contains("json") {
                    let message = upstream_message(&text);
                    final_status = 502;
                    final_message = message.clone();
                    fault = true;
                    classify_model(
                        state,
                        model,
                        502,
                        &message,
                        attempt_start.elapsed().as_millis() as i64,
                        0,
                    );
                    last_error = Some(GatewayError::typed(502, "upstream_error", message));
                    break;
                }
                let input_tokens = completion
                    .pointer("/usage/prompt_tokens")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| (chat.to_string().len() as f64 / 4.0).ceil() as i64);
                let output_tokens = completion
                    .pointer("/usage/completion_tokens")
                    .and_then(Value::as_i64)
                    .unwrap_or_else(|| {
                        (completion
                            .pointer("/choices/0/message/content")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .len() as f64
                            / 4.0)
                            .ceil() as i64
                    });
                if ended {
                    classify_model(
                        state,
                        model,
                        status,
                        "",
                        attempt_start.elapsed().as_millis() as i64,
                        0,
                    );
                }
                state.record_key_usage(&key_id, input_tokens + output_tokens);
                record_request(
                    state,
                    &request_id,
                    model,
                    protocol,
                    &used_route_name,
                    if ended { 200 } else { 502 },
                    start.elapsed().as_millis() as i64,
                    input_tokens,
                    output_tokens,
                    if ended {
                        ""
                    } else {
                        "Upstream stream ended before a terminal event"
                    },
                    &key_id,
                    !ended,
                    used_account.as_deref(),
                );
                if !ended && !client_stream {
                    return Err(GatewayError::typed(
                        502,
                        "upstream_error",
                        "Upstream stream ended before a terminal event",
                    ));
                }
                let mut resp = if client_stream {
                    let body_text = stream_body(&text, protocol, &model_id, ended);
                    let mut resp = Response::new(Body::from(body_text));
                    let h = resp.headers_mut();
                    h.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    );
                    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                    h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
                    base_headers(&mut resp);
                    resp
                } else {
                    json_response(200, from_chat(&completion, protocol, &model_id))
                };
                let h = resp.headers_mut();
                if let Ok(v) = HeaderValue::from_str(&model_id) {
                    h.insert("x-polygate-model", v);
                }
                if let Ok(v) = HeaderValue::from_str(&percent_encode(&used_route_name)) {
                    h.insert("x-polygate-route", v);
                }
                if let Some(chain) = &chain {
                    if let Some(name) = chain.get("name").and_then(Value::as_str) {
                        if let Ok(v) = HeaderValue::from_str(name) {
                            h.insert("x-polygate-chain", v);
                        }
                    }
                }
                if !skipped.is_empty() {
                    if let Ok(v) = HeaderValue::from_str(&percent_encode(&skipped.join(", "))) {
                        h.insert("x-polygate-skipped", v);
                    }
                }
                return Ok(resp);
            }
            // Non-2xx (or stream error): shaping + retry/fallback rules.
            let mut status = status;
            let mut message = upstream_message(&text);
            if let Some(e) = &stream_error {
                status = 502;
                message = redact_error(&settings, e, 800);
            }
            if kind == "kilo"
                && status == 401
                && text
                    .to_ascii_lowercase()
                    .contains("paid_model_auth_required")
            {
                status = 404;
            }
            final_status = status;
            final_message = if message.is_empty() {
                format!("HTTP {status}")
            } else {
                message.clone()
            };
            fault = true;
            // Output-limit retry (openai) / Kilo clamp retry, once.
            let present_keys: Vec<&str> = output_keys
                .iter()
                .copied()
                .filter(|k| attempt_chat.get(k).and_then(Value::as_i64).is_some())
                .collect();
            if status == 400 && !present_keys.is_empty() && attempt == 1 {
                let requested = present_keys
                    .iter()
                    .map(|k| attempt_chat.get(k).and_then(Value::as_i64).unwrap_or(0))
                    .max()
                    .unwrap_or(0);
                let next = if kind == "kilo" && requested > 4096 {
                    Some(4096)
                } else if crate::providers::refuses_output(&text) {
                    let named = crate::providers::named_output_limit(&text);
                    let next = if named > 0 && named < requested {
                        named
                    } else {
                        8192.min(requested - 1)
                    };
                    if next >= 256 && next < requested {
                        Some(next)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(next) = next {
                    for k in &present_keys {
                        let v = attempt_chat.get(k).and_then(Value::as_i64).unwrap_or(0);
                        attempt_chat[*k] = json!(v.min(next));
                    }
                    // Learn the limit if the retry succeeds: handled by
                    // marking the model output now; classify on success
                    // keeps it (documented simplification).
                    let mut learned = model.clone();
                    learned["output"] = json!(next);
                    state.save_model(&learned);
                    continue;
                }
            }
            let retry_ms = retry_after
                .as_deref()
                .and_then(|v| v.parse::<i64>().ok())
                .map(|s| s * 1000)
                .unwrap_or(0);
            let blocked = status == 401 || status == 403;
            let retryable = status >= 500 || status == 429;
            if retryable && attempt <= retries && status >= 500 {
                continue;
            }
            classify_model(
                state,
                model,
                status,
                &final_message,
                attempt_start.elapsed().as_millis() as i64,
                retry_ms,
            );
            let mut error = match explain_upstream(status, &text) {
                Some((code, explained)) => {
                    final_message = explained.clone();
                    GatewayError::typed(status, code, explained)
                }
                None => GatewayError::typed(status, "upstream_error", final_message.clone()),
            };
            if retry_ms > 0 {
                error = error.with_retry((retry_ms as f64 / 1000.0).ceil() as i64);
            }
            last_error = Some(error);
            let _ = blocked;
            break;
        }
        // Candidate failed: fall through to the next on the statuses the
        // original moves on from; otherwise stop.
        let move_on = final_status == 429
            || final_status >= 500
            || final_status == 501
            || final_status == 503
            || ((chain.is_some() || candidates.len() > 1)
                && [401, 403, 404, 410].contains(&final_status));
        if !is_last && move_on {
            skipped.push(format!("{model_id} ({final_status})"));
            continue;
        }
        break;
    }

    let model = used_model.unwrap_or_else(|| json!({ "id": requested, "providerId": "" }));
    record_request(
        state,
        &request_id,
        &model,
        protocol,
        &used_route_name,
        final_status,
        start.elapsed().as_millis() as i64,
        0,
        0,
        &final_message,
        &key_id,
        fault,
        used_account.as_deref(),
    );
    Err(last_error.unwrap_or_else(|| {
        GatewayError::typed(502, "upstream_error", "No provider responded successfully")
    }))
}

#[allow(clippy::too_many_arguments)]
fn record_request(
    state: &AppState,
    request_id: &str,
    model: &Value,
    protocol: &str,
    route_name: &str,
    status: u16,
    ms: i64,
    input: i64,
    output: i64,
    error: &str,
    key_id: &str,
    fault: bool,
    account_id: Option<&str>,
) {
    let row = LogRow {
        id: request_id.to_string(),
        time: now_ms(),
        model: model
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        provider: model
            .get("providerId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        protocol: protocol.to_string(),
        route: route_name.to_string(),
        status: status as i64,
        ms,
        input,
        output,
        error: error.to_string(),
        key_id: key_id.to_string(),
        fault,
        account_id: account_id.map(str::to_string),
        ..Default::default()
    };
    let _ = state.activity.lock().unwrap().record(&row, now_ms());
    state.log_event(
        if status < 400 {
            "info"
        } else if status >= 500 {
            "error"
        } else {
            "warn"
        },
        "requests",
        &format!(
            "{status} {} via {route_name} · {ms} ms{}",
            row.model,
            if status >= 400 && !error.is_empty() {
                format!(" · {}", &error[..error.len().min(300)])
            } else {
                String::new()
            }
        ),
    );
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// probeResult(): one small real request through the upstream.
pub async fn probe_model(state: &AppState, model_id: &str) -> Result<(Value, u16), GatewayError> {
    let model = state
        .models_snapshot()
        .into_iter()
        .find(|m| m.get("id").and_then(Value::as_str) == Some(model_id))
        .ok_or_else(|| GatewayError::new(404, "Model not found"))?;
    if model
        .get("cooldownUntil")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        > now_ms()
    {
        return Err(GatewayError::new(
            429,
            "Model is cooling down; probing is deferred until its retry time.",
        ));
    }
    let settings = state.settings_snapshot();
    let provider = settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers
                .iter()
                .find(|p| {
                    p.get("id") == model.get("providerId")
                        && p.get("enabled").and_then(Value::as_bool).unwrap_or(false)
                })
                .cloned()
        })
        .ok_or_else(|| GatewayError::new(400, "Provider is disabled"))?;
    if let Some(reason) =
        unsupported_kind(provider.get("kind").and_then(Value::as_str).unwrap_or(""))
    {
        return Err(GatewayError::new(501, reason));
    }
    let route = route_for_provider(state, &settings, &provider)?;
    let start = Instant::now();
    let response = state
        .upstream
        .chat(ChatRequest {
            protocol: String::new(),
            raw_body: Value::Null,
            workspace_id: String::new(),
            client_stream: false,
            provider,
            model: model.clone(),
            chat: json!({
                "messages": [{ "role": "user", "content": "Reply with OK." }],
                "max_tokens": 16, "stream": true,
            }),
            route,
            session: format!("probe-{}", new_uuid()),
            request_id: format!("probe-{}", new_uuid()),
        })
        .await
        .map_err(|e| match e {
            UpstreamError::Unsupported(m) => GatewayError::new(501, m),
            UpstreamError::Transport(m) => GatewayError::typed(502, "upstream_error", m),
            UpstreamError::Gateway(s, t, m) => GatewayError::typed(s, t, m),
        })?;
    let status = response.status;
    let content_type = response.content_type.clone();
    let mut stream = response.body;
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        if let Ok(chunk) = chunk {
            bytes.extend_from_slice(&chunk);
        }
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let (status, error) = if (200..300).contains(&status) {
        let (_, ended) = collect_chat(&text, &content_type);
        if ended {
            (status, String::new())
        } else {
            (502, "The answer ended before it finished".to_string())
        }
    } else {
        (status, upstream_message(&text))
    };
    classify_model(
        state,
        &model,
        status,
        &error,
        start.elapsed().as_millis() as i64,
        0,
    );
    let updated = state
        .models_snapshot()
        .into_iter()
        .find(|m| m.get("id").and_then(Value::as_str) == Some(model_id))
        .unwrap_or(model);
    Ok((updated, status))
}

pub fn probe_summary(model: &Value, status: u16) -> String {
    let name = model.get("name").and_then(Value::as_str).unwrap_or("");
    if status < 400 {
        return format!("{name} answered.");
    }
    let what = match model.get("state").and_then(Value::as_str) {
        Some("unavailable") => "It is marked unavailable.".to_string(),
        Some("cooldown") => format!(
            "It rests until {}.",
            &iso_now(
                model
                    .get("cooldownUntil")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
            )[11..16]
        ),
        _ => "That can be temporary, so it stays in use and is not marked unavailable.".into(),
    };
    format!("{name} did not answer (HTTP {status}). {what}")
}

// --- Freebuff hosted tools + workspace agent turns (main.ts) ------------------

fn fb_str<'a>(v: &'a Value, field: &str) -> &'a str {
    v.get(field).and_then(Value::as_str).unwrap_or("")
}

fn freebuff_persist_fn(state: &AppState) -> crate::providers_freebuff::PersistFn {
    let state = state.clone();
    Arc::new(move || {
        let _ = state.update_settings(|_| Ok(()));
    })
}

/// `handleFreebuffToolHttp()` (freebuff.ts): paused/disabled gates,
/// then the hosted-tool dispatch on a bearer account over the
/// provider's exit plan. Client-key auth is the caller's
/// (`clientKey(req)` in main.ts, no counting).
async fn freebuff_tool_http(state: &AppState, tool: &str, body: &Bytes) -> GResult {
    let settings = state.settings_snapshot();
    if settings.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err(GatewayError::typed(
            503,
            "service_unavailable",
            "Polygate gateway is paused",
        ));
    }
    let provider_enabled = crate::providers_freebuff::provider_of(&settings)
        .map(|p| p.get("enabled").and_then(Value::as_bool) == Some(true))
        .unwrap_or(false);
    if !provider_enabled {
        return Err(GatewayError::typed(
            503,
            "provider_unavailable",
            "Freebuff provider is disabled in Providers",
        ));
    }
    let input = read_json(body, 8 * 1024 * 1024)?;
    let client = crate::background::freebuff_client(state, &settings)?;
    let out = crate::providers_freebuff::handle_tool_http(
        &client,
        &state.settings,
        &freebuff_persist_fn(state),
        tool,
        &input,
    )
    .await
    .map_err(|e| GatewayError::typed(e.status, &e.ty, e.message))?;
    Ok(json_response(200, out))
}

/// `handleFreebuffAgentTurn()` (freebuff-workspace.ts): gates in
/// upstream order (paused, provider disabled, workspace disabled,
/// model grant), strict body shape, then a workspace turn streamed
/// as SSE (`stream` absent/true) or collected JSON. Client-key
/// auth with counting is the caller's (`authenticate(req, true)`).
async fn freebuff_agent_turn(state: &AppState, key: &Value, body: &Bytes) -> GResult {
    let settings = state.settings_snapshot();
    if settings.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err(GatewayError::typed(
            503,
            "gateway_paused",
            "Gateway is paused. Resume it in Polygate.",
        ));
    }
    let provider_enabled = crate::providers_freebuff::provider_of(&settings)
        .map(|p| p.get("enabled").and_then(Value::as_bool) == Some(true))
        .unwrap_or(false);
    if !provider_enabled {
        return Err(GatewayError::typed(
            503,
            "provider_unavailable",
            "Freebuff provider is disabled",
        ));
    }
    let cfg = settings
        .pointer("/freebuff/workspace")
        .cloned()
        .unwrap_or(Value::Null);
    if cfg.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err(GatewayError::typed(
            503,
            "workspace_disabled",
            "experimental workspace backend is disabled",
        ));
    }
    let model_id = format!(
        "{}/{}",
        crate::providers_freebuff::FREEBUFF_ID,
        fb_str(&cfg, "model")
    );
    if !model_allowed(state, key, &model_id) {
        return Err(GatewayError::typed(
            403,
            "permission_error",
            "This API key is not allowed to use that model",
        ));
    }
    let input = read_json(body, 8 * 1024 * 1024)?;
    let shape_ok = input
        .as_object()
        .map(|obj| {
            obj.keys()
                .all(|k| ["workspace_id", "prompt", "stream"].contains(&k.as_str()))
        })
        .unwrap_or(false)
        && fb_str(&input, "workspace_id") == fb_str(&cfg, "workspaceId")
        && !fb_str(&cfg, "workspaceId").is_empty()
        && input.get("stream").map(Value::is_boolean).unwrap_or(true);
    if !shape_ok {
        return Err(GatewayError::typed(
            400,
            "invalid_request_error",
            "use the configured workspace_id, prompt and optional boolean stream only",
        ));
    }
    let prompt = crate::providers_freebuff::validate_prompt(input.get("prompt"))
        .map_err(|e| GatewayError::typed(e.status, &e.ty, e.message))?;
    let client = crate::background::freebuff_client(state, &settings)?;
    let (run_id, mut receiver) =
        crate::providers_freebuff::agent_turn(client, &settings, &state.config.state_dir, &prompt)
            .await
            .map_err(|e| GatewayError::typed(e.status, "workspace_error", e.message))?;
    if input.get("stream").and_then(Value::as_bool) != Some(false) {
        // SSE: `data: {event}\n\n` per workspace event, ending on
        // completed/error (upstream writeHead + reader loop).
        let stream =
            futures::stream::unfold((receiver, false), |(mut receiver, done)| async move {
                if done {
                    return None;
                }
                match receiver.recv().await {
                    Some(event) => {
                        let terminal = matches!(
                            event.get("type").and_then(Value::as_str),
                            Some("completed") | Some("error")
                        );
                        let chunk = format!("data: {event}\n\n");
                        Some((
                            Ok::<Bytes, std::io::Error>(Bytes::from(chunk)),
                            (receiver, terminal),
                        ))
                    }
                    None => None,
                }
            });
        let mut resp = Response::new(Body::from_stream(stream));
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        base_headers(&mut resp);
        return Ok(resp);
    }
    let mut text = String::new();
    let mut reasoning = String::new();
    let mut usage = json!({});
    while let Some(event) = receiver.recv().await {
        match event.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => text.push_str(fb_str(&event, "text")),
            "reasoning" => reasoning.push_str(fb_str(&event, "text")),
            "usage" => usage = event.get("usage").cloned().unwrap_or(json!({})),
            "error" => {
                return Err(GatewayError::typed(
                    502,
                    "workspace_error",
                    fb_str(&event, "message"),
                ));
            }
            "completed" => {
                return Ok(json_response(
                    200,
                    json!({
                        "run_id": run_id,
                        "status": "completed",
                        "text": text,
                        "reasoning": reasoning,
                        "usage": event.get("usage").cloned().unwrap_or(usage),
                    }),
                ));
            }
            _ => {}
        }
    }
    Err(GatewayError::typed(
        502,
        "workspace_error",
        "workspace stream ended without confirmed completion",
    ))
}
