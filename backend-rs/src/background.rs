//! Boot-time background loops (main.ts boot list): every periodic
//! job the original starts in `startGateway`, wired from
//! [`AppState::start_background`] so both the backend binary and
//! the desktop host run them.
//!
//! - catalog discovery (admin.rs scheduler; startup + refreshMinutes)
//! - model auto-checks (model-checks.ts `startAutoChecks`, 30 s tick)
//! - health notifier (notifications.ts `startNotifier`, +2 s then 30 s)
//! - exit recheck (transport.ts `startExitRecheck`, +60 s then 10 min)
//! - proxy-pool maintenance (pool.ts `startPoolMaintenance`:
//!   standby 45 s, keep-warm 20 s, scheduled re-test check 60 s)
//! - Z.ai maintenance (zai-auth.ts `startZaiMaintenance`, 10 s tick:
//!   token refresh ahead of expiry + expiry warnings, balance poll)
//! - QwenWork quota/balance refresh (qwenwork-auth.ts `refreshQwen`,
//!   60 s timer; per-account `options.refreshMinutes` gate inside)
//! - Freebuff maintenance (freebuff.ts `startFreebuffMaintenance`:
//!   device worker, session keepalive/catalog, thread cleanup;
//!   restarted on provider/settings/backup saves, stopped on
//!   shutdown with the QwenWork signup/autogen runtime)
//! - DeepAI maintenance (deepai-pool.ts `startDeepaiMaintenance`:
//!   warm check-ins 60 s, stale reprobe guard 5 min; skipped in
//!   test mode, as in the original)
//! - claim scheduler (zai-claims.ts `startClaimScheduler`, 30 s poll)
//! - Surfshark auto-start + monitor (surfshark.ts `startSurfshark`,
//!   monitor 30 s)
//! - smaller boot items: generated-account result import (unless
//!   POLYGATE_TEST_MODE=1), desktop old-engine prune (+5 s) and
//!   agent-backup prune (+60 s), releasing saved model cooldowns
//!   when `cooldowns` is off.
//!
//! Not here (documented decisions, as in the original audit):
//! WARP auto-start (data plane blocked) and the captcha pool
//! (backend decision). Psiphon auto-start + monitor are here
//! (bundled official sidecar, ADR-018).
//!
//! Every loop is one detached task that awaits its tick before the
//! next interval, so runs of the same loop never overlap; a tick
//! that errors or panics is logged and the loop continues — a
//! failing loop never crashes serving or the other loops. Loops
//! stay inert when their feature is not configured/enabled,
//! exactly as the original's gates do.

use crate::engines::{engines, pool_config, Candidate, PoolEntry, ProbeOutcome};
use crate::gateway::{collect_chat, now_ms, probe_model, route_for_provider, AppState};
use crate::providers::{ChatRequest, RelayDiagnostics, RouteClient, UpstreamError};
use crate::settings::{new_uuid, redact_error};
use crate::{providers_deepai as deepai, providers_zai as zai};
use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Loop intervals; production defaults match the original timers.
/// Tests inject milliseconds.
#[derive(Debug, Clone)]
pub struct BackgroundIntervals {
    pub discovery_check: Duration,
    pub auto_check: Duration,
    pub notifier_initial: Duration,
    pub notifier: Duration,
    pub exit_recheck_initial: Duration,
    pub exit_recheck: Duration,
    pub pool_standby: Duration,
    pub pool_warm: Duration,
    pub pool_recheck_check: Duration,
    pub zai_tick: Duration,
    pub qwen_refresh: Duration,
    pub deepai_warm: Duration,
    pub deepai_guard: Duration,
    pub claim_poll: Duration,
    pub surfshark_monitor: Duration,
    pub warp_monitor: Duration,
    pub engine_prune_delay: Duration,
    pub backup_prune_delay: Duration,
    /// Relay reroll pause between tries (REROLL_PAUSE_MS).
    pub reroll_pause: Duration,
}

impl Default for BackgroundIntervals {
    fn default() -> Self {
        BackgroundIntervals {
            discovery_check: Duration::from_secs(60),
            auto_check: Duration::from_secs(30),
            notifier_initial: Duration::from_secs(2),
            notifier: Duration::from_secs(30),
            exit_recheck_initial: Duration::from_secs(60),
            exit_recheck: Duration::from_secs(10 * 60),
            pool_standby: Duration::from_secs(45),
            pool_warm: Duration::from_secs(20),
            pool_recheck_check: Duration::from_secs(60),
            zai_tick: Duration::from_secs(10),
            qwen_refresh: Duration::from_secs(60),
            deepai_warm: Duration::from_secs(60),
            deepai_guard: Duration::from_secs(5 * 60),
            claim_poll: Duration::from_secs(30),
            surfshark_monitor: Duration::from_secs(30),
            // Original warp monitor: 20 s refreshStatus+probe.
            warp_monitor: Duration::from_secs(20),
            engine_prune_delay: Duration::from_secs(5),
            backup_prune_delay: Duration::from_secs(60),
            reroll_pause: Duration::from_secs(12),
        }
    }
}

fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn n(v: &Value, field: &str) -> i64 {
    v.get(field).and_then(Value::as_i64).unwrap_or(0)
}
fn enabled(v: &Value) -> bool {
    v.get("enabled").and_then(Value::as_bool).unwrap_or(false)
}

/// Spawn one loop: sleep `initial`, tick, sleep `interval`, tick…
/// Ticks are awaited (no overlap) and panic-isolated.
fn spawn_loop<F, Fut>(
    state: &AppState,
    name: &'static str,
    initial: Duration,
    interval: Duration,
    tick: F,
) where
    F: Fn(AppState) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let state = state.clone();
    tokio::spawn(async move {
        let mut delay = initial;
        loop {
            tokio::time::sleep(delay).await;
            delay = interval;
            let fut = std::panic::AssertUnwindSafe(tick(state.clone()));
            if futures::FutureExt::catch_unwind(fut).await.is_err() {
                eprintln!("[background] {name} tick panicked; loop continues");
            }
        }
    });
}

/// Start every boot loop (once per state). Call inside a runtime.
pub fn start_background_loops(state: &AppState, intervals: BackgroundIntervals) {
    if tokio::runtime::Handle::try_current().is_err() {
        eprintln!("[background] loops not started: no tokio runtime");
        return;
    }
    if state.background_started.swap(true, Ordering::SeqCst) {
        return;
    }
    // main.ts:52 — model pauses are off unless switched on: a pause
    // saved by an earlier version is released at start.
    release_saved_cooldowns(state);
    // Catalog discovery (startup unless POLYGATE_NO_DISCOVERY=1,
    // then periodic refreshMinutes).
    crate::admin::start_discovery_background(state, intervals.discovery_check);
    // Freebuff maintenance (main.ts startFreebuffMaintenance): the
    // helper itself gates on the provider being enabled.
    restart_freebuff_maintenance(state);
    // QwenWork refresh timer (main.ts 60 s interval calling
    // refreshQwen; the tick gates on provider/options itself).
    spawn_loop(
        state,
        "qwen-refresh",
        intervals.qwen_refresh,
        intervals.qwen_refresh,
        |state| async move { crate::admin_qwenwork::refresh_qwen(&state).await },
    );
    // Surfshark auto-start (connect at boot when wanted) + monitor.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let fut = std::panic::AssertUnwindSafe(surfshark_autostart(state));
            if futures::FutureExt::catch_unwind(fut).await.is_err() {
                eprintln!("[surfshark] auto-start panicked; serving continues");
            }
        });
    }
    spawn_loop(
        state,
        "surfshark-monitor",
        intervals.surfshark_monitor,
        intervals.surfshark_monitor,
        |state| async move { surfshark_monitor_tick(&state) },
    );
    // Psiphon auto-start (bundled sidecar, ADR-018) + monitor.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let fut = std::panic::AssertUnwindSafe(psiphon_autostart(state));
            if futures::FutureExt::catch_unwind(fut).await.is_err() {
                eprintln!("[psiphon] auto-start panicked; serving continues");
            }
        });
    }
    // WARP auto-start (Aether sidecar, ADR-020) + rotate monitor.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let fut = std::panic::AssertUnwindSafe(warp_autostart(state));
            if futures::FutureExt::catch_unwind(fut).await.is_err() {
                eprintln!("[warp] auto-start panicked; serving continues");
            }
        });
    }
    // Tor auto-start (opt-in prototype): only when Bob enabled
    // Tor AND autoStart, or Tor is the route in use. Default off.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let fut = std::panic::AssertUnwindSafe(tor_autostart(state));
            if futures::FutureExt::catch_unwind(fut).await.is_err() {
                eprintln!("[tor] auto-start panicked; serving continues");
            }
        });
    }
    spawn_loop(
        state,
        "warp-monitor",
        intervals.warp_monitor,
        intervals.warp_monitor,
        |state| async move { warp_monitor_tick(&state).await },
    );
    spawn_loop(
        state,
        "psiphon-monitor",
        intervals.surfshark_monitor,
        intervals.surfshark_monitor,
        |state| async move { psiphon_monitor_tick(&state) },
    );
    // Generated-account result import at boot (main.ts:179).
    if !state.config.test_mode {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::admin_zai::import_generated_at_boot(&state).await {
                state.log_event(
                    "warn",
                    "zai-generator",
                    &format!("Saved account recovery failed: {}", e.message),
                );
            }
        });
    }
    // Desktop-only prunes (main.ts:147,174).
    if state.config.desktop {
        let prune_state = state.clone();
        let delay = intervals.engine_prune_delay;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let root = agent_root(&prune_state);
            match prune_old_engines(&root) {
                removed if !removed.is_empty() => prune_state.log_event(
                    "info",
                    "agent",
                    &format!("Removed old Agent engines: {}", removed.join(", ")),
                ),
                _ => {}
            }
        });
        let prune_state = state.clone();
        let delay = intervals.backup_prune_delay;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            prune_agent_backups(&prune_state);
        });
    }
    spawn_loop(
        state,
        "auto-checks",
        intervals.auto_check,
        intervals.auto_check,
        |state| async move { auto_check_tick(&state).await },
    );
    spawn_loop(
        state,
        "notifier",
        intervals.notifier_initial,
        intervals.notifier,
        |state| async move { notifier_tick(&state) },
    );
    let reroll_pause = intervals.reroll_pause;
    spawn_loop(
        state,
        "exit-recheck",
        intervals.exit_recheck_initial,
        intervals.exit_recheck,
        move |state| async move { exit_recheck_tick(&state, reroll_pause).await },
    );
    // Pool maintenance: load the saved list now (poolEntries() at
    // boot) so failover readiness counts it before any request.
    {
        let _guard = engines().lock().unwrap();
    }
    spawn_loop(
        state,
        "pool-standby",
        intervals.pool_standby,
        intervals.pool_standby,
        |state| async move { pool_standby_tick(&state).await },
    );
    spawn_loop(
        state,
        "pool-warm",
        intervals.pool_warm,
        intervals.pool_warm,
        |state| async move { pool_warm_tick(&state).await },
    );
    spawn_loop(
        state,
        "pool-recheck",
        intervals.pool_recheck_check,
        intervals.pool_recheck_check,
        |state| async move { pool_recheck_tick(&state).await },
    );
    spawn_loop(
        state,
        "zai-maintenance",
        intervals.zai_tick,
        intervals.zai_tick,
        |state| async move { zai_maintenance_tick(&state).await },
    );
    // DeepAI maintenance is skipped in test mode (original gate).
    if !state.config.test_mode {
        spawn_loop(
            state,
            "deepai-warm",
            intervals.deepai_warm,
            intervals.deepai_warm,
            |state| async move { deepai_warm_tick(&state).await },
        );
        spawn_loop(
            state,
            "deepai-guard",
            intervals.deepai_guard,
            intervals.deepai_guard,
            |state| async move { deepai_guard_tick(&state).await },
        );
    }
    spawn_loop(
        state,
        "claim-scheduler",
        intervals.claim_poll,
        intervals.claim_poll,
        |state| async move { claim_scheduler_tick(&state).await },
    );
}

// --- smaller boot items -------------------------------------------------------

fn release_saved_cooldowns(state: &AppState) {
    let settings = state.settings_snapshot();
    if settings.get("cooldowns").and_then(Value::as_bool) == Some(true) {
        return;
    }
    for model in state.models_snapshot() {
        if n(&model, "cooldownUntil") != 0 || s(&model, "state") == "cooldown" {
            let mut released = model.clone();
            released["cooldownUntil"] = json!(0);
            released["failCount"] = json!(0);
            if s(&released, "state") == "cooldown" {
                released["state"] = json!("unchecked");
            }
            state.save_model(&released);
        }
    }
}

/// agent-engine.ts `enginePaths().root`:
/// POLYGATE_AGENT_DIR or state/agent.
fn agent_root(state: &AppState) -> PathBuf {
    std::env::var("POLYGATE_AGENT_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state.config.state_dir.join("agent"))
}

/// The engine version this build expects (mirrors opencode-rs
/// ENGINE_VERSION); older version dirs beside it are pruned.
const ENGINE_VERSION: &str = "2.6.6";

fn is_version_dir(name: &str) -> bool {
    // /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/
    let (core, suffix_ok) = match name.find(['-', '+']) {
        Some(i) => (
            &name[..i],
            name[i + 1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                && !name[i + 1..].is_empty(),
        ),
        None => (name, true),
    };
    suffix_ok
        && core.split('.').count() == 3
        && core
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// agent-engine.ts `pruneOldEngines()`: remove old version dirs and
/// `.download-*` leftovers under agent/engine (desktop, +5 s).
fn prune_old_engines(root: &Path) -> Vec<String> {
    let dir = root.join("engine");
    let mut removed = Vec::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return removed;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ENGINE_VERSION {
            continue;
        }
        if !is_version_dir(&name) && !name.starts_with(".download-") {
            continue;
        }
        let path = entry.path();
        let ok = if path.is_dir() {
            std::fs::remove_dir_all(&path).is_ok()
        } else {
            std::fs::remove_file(&path).is_ok()
        };
        if ok && !name.starts_with('.') {
            removed.push(name);
        }
    }
    removed
}

/// agent.ts `pruneAgentBackups(true)` + agent-backup.ts
/// `pruneBackups()`: drop unreferenced backup blobs older than an
/// hour and stale baselines (desktop, +60 s). Referenced copies
/// come from the saved turn records; an unreadable record aborts
/// the prune (never delete what might still be referenced).
fn prune_agent_backups(state: &AppState) {
    let root = agent_root(state);
    let Some(refs) = referenced_copies(&root) else {
        return;
    };
    let settings = state.settings_snapshot();
    let keep_baselines = settings.get("agentBackups").and_then(Value::as_bool) == Some(true);
    let keep_count = if keep_baselines { 5 } else { 0 };
    let mut keep = refs;
    let baseline_dir = root.join("baselines");
    let mut dated: Vec<(PathBuf, i64)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&baseline_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                dated.push((path, mtime));
            }
        }
    }
    dated.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
    for (path, _) in dated.iter().skip(keep_count) {
        let _ = std::fs::remove_file(path);
    }
    for (path, _) in dated.iter().take(keep_count) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            return;
        };
        if let Some(files) = value.get("files").and_then(Value::as_object) {
            for saved in files.values() {
                if let Some(hash) = saved.get("hash").and_then(Value::as_str) {
                    keep.insert(hash.to_string());
                }
            }
        }
    }
    let store = root.join("backups");
    let Ok(entries) = std::fs::read_dir(&store) else {
        return;
    };
    let now = now_ms();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() != 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || keep.contains(&name)
        {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if now - mtime < 3_600_000 {
            continue;
        }
        let _ = std::fs::remove_file(entry.path());
    }
}

/// agent.ts `referencedCopies()` over the saved turn records
/// (in-memory sessions do not exist in the Rust agent seam).
/// None = a record could not be read; prune nothing.
fn referenced_copies(root: &Path) -> Option<HashSet<String>> {
    let dir = root.join("turns");
    let mut refs = HashSet::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(refs),
        Err(_) => return None,
    };
    fn collect_hashes(value: &Value, refs: &mut HashSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, v) in map {
                    if key == "hash" {
                        if let Some(hash) = v.as_str() {
                            refs.insert(hash.to_string());
                        }
                    }
                    if key == "after" {
                        if let Some(hash) = v.as_str() {
                            if hash.len() == 64 {
                                refs.insert(hash.to_string());
                            }
                        }
                    }
                    collect_hashes(v, refs);
                }
            }
            Value::Array(list) => {
                for v in list {
                    collect_hashes(v, refs);
                }
            }
            _ => {}
        }
    }
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.ends_with(".json")
            || name.ends_with(".json.pending")
            || name.ends_with(".json.undo"))
        {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).ok()?;
        let value: Value = serde_json::from_str(&text).ok()?;
        collect_hashes(&value, &mut refs);
    }
    Some(refs)
}

// --- model auto-checks (model-checks.ts) --------------------------------------

async fn auto_check_tick(state: &AppState) {
    let settings = state.settings_snapshot();
    let models = state.models_snapshot();
    let due = {
        let mut guard = engines().lock().unwrap();
        guard.probe.auto_check_due(&settings, &models, now_ms())
    };
    // One model per provider, providers concurrently (original).
    let mut handles = Vec::new();
    for (provider_id, model_id) in due {
        let state = state.clone();
        handles.push(tokio::spawn(async move {
            let outcome = match probe_model(&state, &model_id).await {
                Ok((_, status)) => Ok(ProbeOutcome {
                    status,
                    // probe_model does not surface the model-scope
                    // allowance distinction; a 429 backs the
                    // provider off (the safe direction).
                    model_scope: false,
                }),
                Err(e) if e.ty == "route_unavailable" => {
                    Err(crate::transport::TransportError::Unavailable(e.message))
                }
                Err(e) => Err(crate::transport::TransportError::Io(e.message)),
            };
            let mut guard = engines().lock().unwrap();
            guard
                .probe
                .auto_check_result(&provider_id, &outcome, now_ms());
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
}

// --- health notifier (notifications.ts) ---------------------------------------

fn notifier_tick(state: &AppState) {
    // Transition baselines live on AppState (routes_up, models_up);
    // the first tick only sets them, as in the original.
    let settings = state.settings_snapshot();
    let now = now_ms();
    let usable = settings
        .get("routes")
        .and_then(Value::as_array)
        .map(|routes| {
            routes
                .iter()
                .filter(|r| enabled(r) && n(r, "cooldownUntil") < now)
                .count()
        })
        .unwrap_or(0);
    let ready = state
        .models_snapshot()
        .iter()
        .filter(|m| {
            s(m, "state") != "unavailable"
                && n(m, "cooldownUntil") <= now
                && settings
                    .get("providers")
                    .and_then(Value::as_array)
                    .map(|providers| {
                        providers
                            .iter()
                            .any(|p| p.get("id") == m.get("providerId") && enabled(p))
                    })
                    .unwrap_or(false)
        })
        .count();
    let mut transitions = state.notifier_state.lock().unwrap();
    let (routes_up, models_up) = &mut *transitions;
    if let Some(was) = *routes_up {
        if (usable > 0) != was {
            if usable > 0 {
                state.notify_keyed(
                    "Routes recovered",
                    &format!("{usable} network route(s) are available again."),
                    "success",
                    "routes-up",
                    10 * 60_000,
                );
            } else {
                state.notify_keyed(
                    "No network route available",
                    "Every enabled route is cooling down. Requests will fail until one recovers.",
                    "error",
                    "routes-down",
                    10 * 60_000,
                );
            }
        }
    }
    *routes_up = Some(usable > 0);
    if let Some(was) = *models_up {
        if (ready > 0) != was {
            if ready > 0 {
                state.notify_keyed(
                    "Models recovered",
                    &format!("{ready} model(s) are ready."),
                    "success",
                    "models-up",
                    10 * 60_000,
                );
            } else {
                state.notify_keyed(
                    "No model is ready",
                    "Every model is cooling down or unavailable.",
                    "error",
                    "models-down",
                    10 * 60_000,
                );
            }
        }
    }
    *models_up = Some(ready > 0);
}

// --- exit recheck (transport.ts + exhaustion.ts) ------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChatCheck {
    Ok,
    UsedUp,
    Refused,
    Unknown,
}

/// transport.ts `ChatCheck`: route-test facing canary verdict.
#[derive(Debug, Clone)]
pub struct CanaryCheck {
    pub chat: &'static str,
    pub model: Option<String>,
    pub note: Option<String>,
    pub unfinished: Option<String>,
    pub until: Option<i64>,
}

/// transport.ts `unfinished()`: why an accepted (2xx) streaming
/// answer did not run to its end; None when it completed.
pub fn unfinished_reason(text: &str) -> Option<String> {
    let mut done = false;
    let mut problem = String::new();
    let read = |d: &Value, done: &mut bool, problem: &mut String| {
        if let Some(err) = d.get("error") {
            if !err.is_null() {
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| err.to_string());
                *problem = msg
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(140)
                    .collect();
            }
        }
        if d.get("choices")
            .and_then(Value::as_array)
            .map(|cs| {
                cs.iter().any(|c| {
                    c.get("finish_reason")
                        .map(|f| !f.is_null())
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false)
        {
            *done = true;
        }
    };
    for line in text.lines() {
        let Some(raw) = line.strip_prefix("data:") else {
            continue;
        };
        let raw = raw.trim();
        if raw == "[DONE]" {
            done = true;
            continue;
        }
        if let Ok(d) = serde_json::from_str::<Value>(raw) {
            read(&d, &mut done, &mut problem);
        }
    }
    if !done && problem.is_empty() {
        if let Ok(d) = serde_json::from_str::<Value>(text) {
            read(&d, &mut done, &mut problem);
        }
    }
    if !problem.is_empty() {
        Some(format!("the provider reported: {problem}"))
    } else if done {
        None
    } else {
        Some("the answer ended before it was complete".into())
    }
}

/// exhaustion.ts `parseRetryAfter`: seconds, or an HTTP date.
fn parse_retry_after(value: &str, now: i64) -> i64 {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<f64>() {
        if seconds.is_finite() {
            return (seconds.max(0.0)) as i64;
        }
    }
    // IMF-fixdate: "Wed, 21 Oct 2015 07:28:00 GMT"
    let parts: Vec<&str> = value.split_whitespace().collect();
    if parts.len() == 6 {
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|m| *m == parts[2])
        .map(|m| m as i64 + 1);
        let day: Option<i64> = parts[1].parse().ok();
        let year: Option<i64> = parts[3].parse().ok();
        let hms: Vec<i64> = parts[4].split(':').filter_map(|p| p.parse().ok()).collect();
        if let (Some(month), Some(day), Some(year)) = (month, day, year) {
            if hms.len() == 3 {
                // Days from civil (Howard Hinnant).
                let y = if month <= 2 { year - 1 } else { year };
                let era = y.div_euclid(400);
                let yoe = y - era * 400;
                let mp = (month + 9) % 12;
                let doy = (153 * mp + 2) / 5 + day - 1;
                let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
                let days = era * 146_097 + doe - 719_468;
                let at = ((days * 24 + hms[0]) * 3600 + hms[1] * 60 + hms[2]) * 1000;
                return ((at - now) / 1000).max(0);
            }
        }
    }
    0
}

fn free_limit_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("freeusagelimit") || lower.contains("free usage limit")
}

/// exhaustion.ts `exhaustionOf`: 429 + free-limit text + a positive
/// Retry-After countdown (capped at a day).
fn exhaustion_of(status: u16, retry_after_secs: Option<i64>, text: &str, now: i64) -> Option<i64> {
    if status != 429 || !free_limit_text(text) {
        return None;
    }
    let seconds = retry_after_secs.unwrap_or(0);
    if seconds <= 0 {
        return None;
    }
    Some(now + seconds.min(86_400) * 1000)
}

/// Sanitized one-line upstream detail for a canary verdict: the
/// error type/message when the body is the usual JSON error shape
/// (e.g. `FreeUsageLimitError: Free usage limit reached…`), else
/// the whitespace-collapsed body. Secrets redacted, length capped.
fn upstream_detail(settings: &Value, text: &str) -> String {
    let mut detail = String::new();
    if let Ok(value) = serde_json::from_str::<Value>(text.trim()) {
        let error = value.get("error").unwrap_or(&value);
        let ty = error
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        detail = match (ty.is_empty(), message.is_empty()) {
            (false, false) if !message.contains(ty) => format!("{ty}: {message}"),
            (_, false) => message.to_string(),
            (false, true) => ty.to_string(),
            (true, true) => String::new(),
        };
    }
    if detail.is_empty() {
        detail = text.split_whitespace().collect::<Vec<_>>().join(" ");
    } else {
        detail = detail.split_whitespace().collect::<Vec<_>>().join(" ");
    }
    redact_error(settings, &detail, 160)
}

/// Relay runtime verdict for a canary note ("" for non-relay
/// routes): what the relay reported, whether it is a trusted
/// Bun-cipher runtime, and the egress/instance when reported.
fn relay_verdict(route: &Value, relay: &RelayDiagnostics) -> String {
    if s(route, "kind") != "relay" {
        return String::new();
    }
    let mut verdict = match &relay.runtime {
        Some(runtime) if crate::transport::trusted_relay_runtime(Some(runtime)) => {
            format!("relay runtime {runtime} (trusted Bun-cipher runtime)")
        }
        Some(runtime) => {
            format!("relay runtime {runtime} (not a trusted Bun-cipher runtime)")
        }
        None => "relay runtime not reported (unverified)".to_string(),
    };
    if let Some(egress) = &relay.egress {
        verdict.push_str(&format!("; egress {egress}"));
    }
    if let Some(instance) = &relay.instance {
        verdict.push_str(&format!("; instance {instance}"));
    }
    verdict
}

fn check_rank(id: &str) -> usize {
    let lower = id.to_ascii_lowercase();
    for (i, needle) in ["deepseek-v4.1-flash", "glm-5.3-flash", "minimax-m3.1-flash"]
        .iter()
        .enumerate()
    {
        if lower.contains(needle) {
            return i;
        }
    }
    3
}

struct CanaryAnswer {
    status: u16,
    retry_after: Option<i64>,
    text: String,
    model: String,
    relay: RelayDiagnostics,
}

/// One canary answer through `route` (transport.ts
/// `canaryResponse`): Err(note) = nothing could be sent (no free
/// provider/model, or the connection failed) — unknown, never a
/// verdict. 20 s cancellable timeout per model, up to 3 models.
async fn canary(state: &AppState, route: &Value) -> Result<CanaryAnswer, String> {
    let settings = state.settings_snapshot();
    let provider = settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers
                .iter()
                .find(|p| enabled(p) && s(p, "kind") == "free")
                .cloned()
        })
        .ok_or_else(|| "no enabled OpenCode Free provider has an available model".to_string())?;
    let now = now_ms();
    let mut usable: Vec<Value> = state
        .ranked_models()
        .into_iter()
        .filter(|m| {
            m.get("providerId") == provider.get("id")
                && ["available", "unchecked"].contains(&s(m, "state").as_str())
                && n(m, "cooldownUntil") <= now
        })
        .collect();
    usable.sort_by_key(|m| {
        (
            check_rank(&s(m, "id")),
            if s(m, "state") == "available" { 0 } else { 1 },
            if n(m, "latency") > 0 {
                n(m, "latency")
            } else {
                i64::MAX
            },
        )
    });
    if usable.is_empty() {
        return Err("no enabled OpenCode Free provider has an available model".into());
    }
    let mut last = None;
    for model in usable.iter().take(3) {
        let model_name = {
            let n = s(model, "name");
            if n.is_empty() {
                s(model, "id").to_string()
            } else {
                n.to_string()
            }
        };
        let attempt = async {
            let response = state
                .upstream
                .chat(ChatRequest {
                    protocol: String::new(),
                    raw_body: Value::Null,
                    workspace_id: String::new(),
                    client_stream: false,
                    provider: provider.clone(),
                    model: model.clone(),
                    chat: json!({
                        "messages": [{ "role": "user", "content": "Reply with OK." }],
                        "max_tokens": 8, "stream": true,
                    }),
                    route: route.clone(),
                    session: crate::providers::session_for(
                        "canary",
                        &[json!({"role": "user", "content": "canary"})],
                        None,
                    ),
                    request_id: format!("canary-{}", new_uuid()),
                })
                .await?;
            let status = response.status;
            let retry_after = response
                .retry_after
                .as_deref()
                .map(|v| parse_retry_after(v, now_ms()));
            let relay = response.relay.clone();
            let mut stream = response.body;
            let mut bytes = Vec::new();
            let mut stream_err = false;
            while let Some(chunk) = stream.next().await {
                match chunk {
                    Ok(chunk) => {
                        bytes.extend_from_slice(&chunk);
                        if bytes.len() > 64 * 1024 {
                            break;
                        }
                    }
                    Err(_) => {
                        stream_err = true;
                        break;
                    }
                }
            }
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if stream_err && (200..300).contains(&status) {
                // unfinished(): a body that stops arriving.
                text = String::new();
            }
            Ok::<_, crate::providers::UpstreamError>(CanaryAnswer {
                status,
                retry_after,
                text,
                model: model_name.clone(),
                relay,
            })
        };
        let answer = match tokio::time::timeout(Duration::from_secs(20), attempt).await {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => {
                let settings = state.settings_snapshot();
                return Err(redact_error(&settings, &e.to_string(), 160));
            }
            Err(_) => return Err("the chat request timed out after 20s".into()),
        };
        // A refusal or success says something about the exit; a
        // model-level error says nothing, so the next model is tried.
        if (200..300).contains(&answer.status)
            || answer.status == 429
            || ![400, 404, 410, 502, 503].contains(&answer.status)
        {
            return Ok(answer);
        }
        last = Some(answer);
    }
    Ok(last.expect("usable non-empty"))
}

fn update_route(state: &AppState, route_id: &str, patch: impl FnOnce(&mut Value)) {
    let route_id = route_id.to_string();
    let _ = state.update_settings(|settings| {
        if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
            if let Some(route) = routes.iter_mut().find(|r| s(r, "id") == route_id) {
                patch(route);
            }
        }
        Ok(())
    });
}

/// transport.ts `checkChat`: ask again through the exit; a passing
/// request clears the used-up mark, a refusal renews it. `complete`
/// (route tests) also reads whether an accepted answer finished.
pub async fn check_chat_detailed(state: &AppState, route: &Value, complete: bool) -> CanaryCheck {
    let answer = match canary(state, route).await {
        Ok(a) => a,
        Err(note) => {
            return CanaryCheck {
                chat: "unknown",
                model: None,
                note: Some(note),
                unfinished: None,
                until: None,
            }
        }
    };
    let (status, retry_after, text, model, relay) = (
        answer.status,
        answer.retry_after,
        answer.text,
        answer.model,
        answer.relay,
    );
    let route_id = s(route, "id");
    if (200..300).contains(&status) {
        update_route(state, &route_id, |r| {
            r["exhaustedUntil"] = json!(0);
            r["recheckedAt"] = json!(0);
            r["cooldownUntil"] = json!(0);
            r["status"] = json!("healthy");
        });
        let unfinished = if complete {
            unfinished_reason(&text)
        } else {
            None
        };
        return CanaryCheck {
            chat: "ok",
            model: Some(model),
            note: None,
            unfinished,
            until: None,
        };
    }
    let now = now_ms();
    let settings = state.settings_snapshot();
    let detail = upstream_detail(&settings, &text);
    let detail_part = if detail.is_empty() {
        String::new()
    } else {
        format!(" {detail}")
    };
    let verdict = relay_verdict(route, &relay);
    let verdict_part = if verdict.is_empty() {
        String::new()
    } else {
        format!(" ({verdict})")
    };
    let next_step = if s(route, "kind") == "relay" {
        "Next step: try another relay region/exit, or compare with Direct to tell whether this exit is the one being limited."
    } else {
        "Next step: wait for the retry time, or try another exit."
    };
    // A 429 answer proves the relay connected and forwarded the
    // request; the refusal is upstream's, for this exit address
    // (or, when the runtime is unverified, possibly the TLS shape).
    let exit_clause = if s(route, "kind") == "relay" {
        " The relay itself is working — this is an upstream limit/access refusal for this exit address, not a relay connection failure."
    } else {
        ""
    };
    let seen = exhaustion_of(status, retry_after, &text, now);
    if seen.is_none() && status == 429 && free_limit_text(&text) {
        // Refused without a retry time: recheck in 15 minutes, never
        // assume a daily reset. This holds even for a trusted relay
        // runtime, exactly as the original: without Retry-After the
        // answer does not prove a used-up allowance.
        let until = now + 15 * 60_000;
        update_route(state, &route_id, |r| {
            crate::transport::route_exhausted(r, until, true);
        });
        return CanaryCheck {
            chat: "refused",
            model: Some(model),
            note: Some(format!(
                "HTTP {status}{detail_part}. OpenCode returned a limit/access error without a retry time{verdict_part}.{exit_clause} Cause unconfirmed; rechecking in 15 minutes, not assuming a daily reset. {next_step}"
            )),
            unfinished: None,
            until: Some(until),
        };
    }
    let Some(until) = seen else {
        // A relay that connected (catalog answered) but whose chat
        // POST is rejected upstream is a different fault from a dead
        // relay: name the stage so the next step is obvious.
        let stage = if s(route, "kind") == "relay" && status == 400 {
            "; the relay connected, but upstream rejected the chat request sent through it — update the relay on the Relays page, or try another exit"
        } else {
            ""
        };
        return CanaryCheck {
            chat: "unknown",
            model: Some(model),
            note: Some(
                format!("HTTP {status}{detail_part}{stage}{verdict_part}")
                    .trim()
                    .to_string(),
            ),
            unfinished: None,
            until: None,
        };
    };
    // transport.ts checkChat: a relay is judged like a direct
    // connection only when it reports a trusted (Bun /
    // node-bun-ciphers) runtime; an untrusted or unreported runtime
    // is refused, with a 15-minute recheck instead of the
    // advertised countdown.
    let refused = s(route, "kind") == "relay"
        && !crate::transport::trusted_relay_runtime(relay.runtime.as_deref());
    let until = if refused { now + 15 * 60_000 } else { until };
    update_route(state, &route_id, |r| {
        crate::transport::route_exhausted(r, until, refused);
    });
    CanaryCheck {
        chat: if refused { "refused" } else { "used-up" },
        model: Some(model),
        note: Some(if refused {
            format!(
                "HTTP {status}{detail_part}. OpenCode returned a limit/access error, but the relay runtime could not be verified as a trusted Bun-cipher runtime{verdict_part}. The relay connected and forwarded the request, so this is not a relay connection failure; whether upstream is refusing this exit address or the TLS shape is unconfirmed, and this does not prove a relay or TLS failure; rechecking in 15 minutes. {next_step}"
            )
        } else {
            format!(
                "HTTP {status}{detail_part}. OpenCode returned a limit/access error with Retry-After{verdict_part}.{exit_clause} The advertised time is not a guaranteed quota reset. {next_step}"
            )
        }),
        unfinished: None,
        until: Some(until),
    }
}

async fn check_chat(state: &AppState, route: &Value) -> ChatCheck {
    match check_chat_detailed(state, route, false).await.chat {
        "ok" => ChatCheck::Ok,
        "used-up" => ChatCheck::UsedUp,
        "refused" => ChatCheck::Refused,
        _ => ChatCheck::Unknown,
    }
}

/// transport.ts `rerollRelay`: ask a used-up relay again once or
/// twice, a little apart, then leave it to the slow recheck.
/// (Recycling a Bun relay instance before the re-ask is not wired
/// here; the re-asks themselves still run, and their verdict now
/// reads the relay runtime from the chat answer.)
async fn reroll_relay(state: &AppState, route: &Value, pause: Duration) -> bool {
    let settings = state.settings_snapshot();
    let route_id = s(route, "id");
    {
        let mut guard = engines().lock().unwrap();
        if !guard.relay.reroll_due(&settings, route, now_ms()) {
            return false;
        }
        guard.relay.reroll_begin(&route_id, now_ms());
    }
    let mut result = false;
    for i in 0..2 {
        let current = state
            .settings_snapshot()
            .get("routes")
            .and_then(Value::as_array)
            .and_then(|routes| routes.iter().find(|r| s(r, "id") == route_id).cloned())
            .unwrap_or_else(|| route.clone());
        if !enabled(&current)
            || !crate::transport::is_exhausted(&current, now_ms())
            || s(&current, "status").starts_with("Refused")
        {
            result = !crate::transport::is_exhausted(&current, now_ms());
            break;
        }
        match check_chat(state, &current).await {
            ChatCheck::Ok => {
                state.log_event(
                    "info",
                    "routes",
                    &format!(
                        "{} found a fresh address and is usable again",
                        s(&current, "name")
                    ),
                );
                result = true;
                break;
            }
            ChatCheck::UsedUp => {
                if i == 0 {
                    tokio::time::sleep(pause).await;
                }
            }
            _ => break,
        }
        if i == 1 {
            update_route(state, &route_id, |r| {
                r["recheckedAt"] = json!(now_ms());
            });
            state.log_event(
                "info",
                "routes",
                &format!(
                    "{} is still used up after being asked again; it is left until the next check",
                    s(&current, "name")
                ),
            );
        }
    }
    engines().lock().unwrap().relay.reroll_end(&route_id);
    result
}

async fn exit_recheck_tick(state: &AppState, reroll_pause: Duration) {
    let settings = state.settings_snapshot();
    let now = now_ms();
    let routes = settings
        .get("routes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for route in routes {
        let id = s(&route, "id");
        // Exit-group routes (psiphon/surfshark) manage their own
        // exits; the pool route is pool maintenance's job.
        if crate::settings::is_ephemeral(&route)
            || !enabled(&route)
            || !crate::transport::is_exhausted(&route, now)
            || s(&route, "status").starts_with("Refused")
            || id == "proxy-pool"
            || id == "psiphon"
            || id == "surfshark"
        {
            continue;
        }
        if s(&route, "kind") == "relay"
            && settings.get("relayRecheck").and_then(Value::as_bool) != Some(false)
        {
            let _ = reroll_relay(state, &route, reroll_pause).await;
        } else {
            let _ = check_chat(state, &route).await;
        }
    }
}

// --- proxy-pool maintenance (pool.ts) -----------------------------------------

fn pool_route(settings: &Value) -> Option<Value> {
    settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| routes.iter().find(|r| s(r, "id") == "proxy-pool").cloned())
}

fn pool_gate(state: &AppState) -> Option<(Value, Value, Value)> {
    let settings = state.settings_snapshot();
    if settings.get("enabled").and_then(Value::as_bool) == Some(false) {
        return None;
    }
    let route = pool_route(&settings)?;
    if !enabled(&route) {
        return None;
    }
    let config = pool_config(&settings);
    Some((settings, route, config))
}

/// pool.ts `testOne`: quick catalog load through the proxy, then
/// (deep) a real free-model request through it. Health bookkeeping
/// matches the original, including the finally-block cooldowns.
async fn pool_test_one(state: &AppState, entry: &PoolEntry, deep: bool) {
    let settings = state.settings_snapshot();
    let config = pool_config(&settings);
    let deep_test = config.get("deepTest").and_then(Value::as_bool) != Some(false);
    let api_fresh = {
        let guard = engines().lock().unwrap();
        let h = guard.pool.health.get(&entry.url);
        h.map(|h| {
            h.api_ok == Some(true)
                && h.api_latency
                    <= config
                        .get("apiMaxLatencyMs")
                        .and_then(Value::as_i64)
                        .unwrap_or(2500)
                && now_ms() - h.api_at
                    < config
                        .get("apiRecheckMinutes")
                        .and_then(Value::as_i64)
                        .unwrap_or(60)
                        * 60_000
        })
        .unwrap_or(false)
    };
    let mut outcome: Option<(String, String, bool)> = None; // (status, error, deep)
    if !(deep && api_fresh) {
        let catalog_url = std::env::var("POLYGATE_POOL_CATALOG_URL")
            .unwrap_or_else(|_| "https://opencode.ai/inference/v1/models".into());
        let candidate = Candidate {
            url: entry.url.clone(),
            proxy: entry.proxy.clone(),
            proto: entry.proto.clone(),
            host: entry.host.clone(),
            port: entry.port,
        };
        let stop = std::sync::atomic::AtomicBool::new(false);
        let started = std::time::Instant::now();
        let found = crate::engines::verify_candidates(
            std::slice::from_ref(&candidate),
            &catalog_url,
            Duration::from_secs(12),
            1,
            &stop,
        )
        .await;
        let now = now_ms();
        match found.get(&entry.url) {
            Some(result) => {
                let mut guard = engines().lock().unwrap();
                let h = guard.pool.entry_health(&entry.url);
                h.latency = result.latency;
                h.checked_at = now;
                if !deep {
                    h.status = if deep_test { "reachable" } else { "ready" }.into();
                    h.error.clear();
                    h.deep = false;
                    outcome = Some((h.status.clone(), String::new(), false));
                }
            }
            None => {
                let mut guard = engines().lock().unwrap();
                let h = guard.pool.entry_health(&entry.url);
                h.latency = started.elapsed().as_millis() as i64;
                h.checked_at = now;
                h.status = "unreachable".into();
                h.error = "Could not load the model catalog through this proxy".into();
                h.deep = false;
                outcome = Some(("unreachable".into(), h.error.clone(), false));
            }
        }
    }
    if outcome.is_none() && deep {
        // Deep: a real model request through this proxy. Only the
        // free provider is used — testing public proxies is not
        // authorization to spend another provider's quota.
        let provider = settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|providers| {
                providers
                    .iter()
                    .find(|p| enabled(p) && s(p, "kind") == "free")
                    .cloned()
            });
        let model = provider.as_ref().and_then(|provider| {
            state.ranked_models().into_iter().find(|m| {
                m.get("providerId") == provider.get("id")
                    && s(m, "state") != "unavailable"
                    && n(m, "cooldownUntil") <= now_ms()
            })
        });
        match (provider, model) {
            (Some(provider), Some(model)) => {
                let route = json!({
                    "id": format!("pool:{}", entry.url),
                    "name": format!("{}:{}", entry.host, entry.port),
                    "kind": "proxy", "url": entry.proxy,
                    "enabled": true, "models": [],
                });
                let started = std::time::Instant::now();
                let response = state
                    .upstream
                    .chat(ChatRequest {
                        protocol: String::new(),
                        raw_body: Value::Null,
                        workspace_id: String::new(),
                        client_stream: false,
                        provider,
                        model,
                        chat: json!({
                            "messages": [{ "role": "user", "content": "Reply with OK." }],
                            "max_tokens": 8, "stream": true,
                        }),
                        route,
                        session: format!("pool-test-{}", new_uuid()),
                        request_id: format!("pool-test-{}", new_uuid()),
                    })
                    .await;
                let now = now_ms();
                match response {
                    Ok(response) => {
                        let status = response.status;
                        let retry_after = response
                            .retry_after
                            .as_deref()
                            .and_then(|v| v.trim().parse::<i64>().ok());
                        let content_type = response.content_type.clone();
                        let mut stream = response.body;
                        let mut bytes = Vec::new();
                        while let Some(chunk) = stream.next().await {
                            if let Ok(chunk) = chunk {
                                bytes.extend_from_slice(&chunk);
                                if bytes.len() > 256 * 1024 {
                                    break;
                                }
                            }
                        }
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        if (200..300).contains(&status) {
                            let (_, ended) = collect_chat(&text, &content_type);
                            let mut guard = engines().lock().unwrap();
                            let h = guard.pool.entry_health(&entry.url);
                            h.deep = true;
                            h.checked_at = now;
                            if ended {
                                h.status = "ready".into();
                                h.error.clear();
                                h.latency = started.elapsed().as_millis() as i64;
                                h.exhausted_until = 0;
                            } else {
                                h.status = "bad".into();
                                h.error = "The model answer ended before it finished".into();
                            }
                            outcome = Some((h.status.clone(), h.error.clone(), true));
                        } else if let Some(until) = exhaustion_of(status, retry_after, &text, now) {
                            let mut guard = engines().lock().unwrap();
                            guard.pool.exhausted(&entry.url, until, now);
                            outcome = Some(("exhausted".into(), String::new(), true));
                        } else {
                            let (status_name, error) =
                                crate::engines::PoolEngine::classify(status, &text);
                            let mut guard = engines().lock().unwrap();
                            let h = guard.pool.entry_health(&entry.url);
                            h.status = status_name.clone();
                            h.error = error.clone();
                            h.deep = true;
                            h.checked_at = now;
                            outcome = Some((status_name, error, true));
                        }
                    }
                    Err(e) => {
                        let message = match e {
                            UpstreamError::Transport(m)
                            | UpstreamError::Unsupported(m)
                            | UpstreamError::Gateway(_, _, m) => m,
                        };
                        let mut guard = engines().lock().unwrap();
                        let h = guard.pool.entry_health(&entry.url);
                        h.status = "unreachable".into();
                        h.error = redact_error(&settings, &message, 160);
                        h.deep = true;
                        h.checked_at = now;
                        outcome = Some(("unreachable".into(), h.error.clone(), true));
                    }
                }
            }
            _ => {
                let mut guard = engines().lock().unwrap();
                let h = guard.pool.entry_health(&entry.url);
                h.status = "reachable".into();
                h.error =
                    "No enabled OpenCode Free model is available for a deep test; other providers are not used."
                        .into();
                h.deep = false;
                outcome = Some(("reachable".into(), h.error.clone(), false));
            }
        }
    }
    // Finally-block bookkeeping (pool.ts testOne).
    let mut guard = engines().lock().unwrap();
    let h = guard.pool.entry_health(&entry.url);
    if h.status == "ready" || h.status == "reachable" {
        h.failures = 0;
        h.opened = 0;
        h.cool_until = 0;
        h.successes += 1;
    } else if h.status == "exhausted" {
        // coolUntil already runs to the reset.
    } else if h.status != "untested" {
        h.cool_until = now_ms() + 5 * 60_000;
    }
    guard.pool.save_health();
    let _ = outcome;
}

/// pool.ts `scanApi`: stage-1 check of the whole pool against the
/// OpenCode API (verify() at concurrency 200).
async fn pool_scan_api(state: &AppState, list: &[PoolEntry]) -> Option<Vec<PoolEntry>> {
    let settings = state.settings_snapshot();
    let config = pool_config(&settings);
    {
        let mut guard = engines().lock().unwrap();
        guard.pool.api_scan = json!({
            "running": true, "at": now_ms(), "checked": 0, "passed": 0,
            "message": format!("Checking {} proxies against the OpenCode API…", list.len()),
        });
    }
    let candidates: Vec<Candidate> = list
        .iter()
        .map(|e| Candidate {
            url: e.url.clone(),
            proxy: e.proxy.clone(),
            proto: e.proto.clone(),
            host: e.host.clone(),
            port: e.port,
        })
        .collect();
    let timeout = Duration::from_secs(
        config
            .get("apiTimeoutSec")
            .and_then(Value::as_u64)
            .unwrap_or(8),
    );
    let stop = std::sync::atomic::AtomicBool::new(false);
    let found = crate::engines::verify_candidates(
        &candidates,
        &crate::engines::pool_api_url(),
        timeout,
        200,
        &stop,
    )
    .await;
    let mut guard = engines().lock().unwrap();
    guard
        .pool
        .apply_api_scan(&settings, list, Some(&found), now_ms())
}

/// pool.ts `standbyTick`: keep `standbyTarget` distinct-exit
/// proxies model-tested within the freshness window.
async fn pool_standby_tick(state: &AppState) {
    let Some((settings, route, config)) = pool_gate(state) else {
        return;
    };
    if config.get("standby").and_then(Value::as_bool) == Some(false) {
        return;
    }
    {
        let mut guard = engines().lock().unwrap();
        if guard.pool.job.running || guard.pool.standby_busy {
            return;
        }
        guard.pool.standby_busy = true;
        guard.pool.stop_requested = false;
    }
    let result = pool_standby_inner(state, &settings, &route, &config).await;
    let _ = result;
    engines().lock().unwrap().pool.standby_busy = false;
}

async fn pool_standby_inner(
    state: &AppState,
    settings: &Value,
    route: &Value,
    config: &Value,
) -> Option<()> {
    let now = now_ms();
    let fresh = config
        .get("standbyFreshMinutes")
        .and_then(Value::as_i64)
        .unwrap_or(20)
        * 60_000;
    let target = config
        .get("standbyTarget")
        .and_then(Value::as_i64)
        .unwrap_or(5);
    let (all, clean_exits) = {
        let guard = engines().lock().unwrap();
        let all = guard.pool.entries();
        let clean: HashSet<String> = all
            .iter()
            .filter(|e| {
                guard.pool.is_usable(settings, &e.url, now)
                    && guard
                        .pool
                        .health
                        .get(&e.url)
                        .map(|h| h.checked_at)
                        .unwrap_or(0)
                        > now - fresh
            })
            .map(|e| e.exit_ip.clone().unwrap_or_else(|| e.host.clone()))
            .collect();
        (all, clean)
    };
    let pool_urls: Vec<String> = route
        .get("poolUrls")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut wanted: Vec<PoolEntry> = if s(config, "mode") == "selected" && !pool_urls.is_empty() {
        all.iter()
            .filter(|e| pool_urls.contains(&e.url))
            .cloned()
            .collect()
    } else {
        all.clone()
    };
    let need = target - clean_exits.len() as i64;
    if need <= 0 {
        return Some(());
    }
    // Stage 1 first when the API scan is stale.
    let api_check = config.get("apiCheck").and_then(Value::as_bool) != Some(false);
    if api_check {
        let (scan_at, scan_running) = {
            let guard = engines().lock().unwrap();
            (
                guard
                    .pool
                    .api_scan
                    .get("at")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                guard
                    .pool
                    .api_scan
                    .get("running")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            )
        };
        let recheck_ms = config
            .get("apiRecheckMinutes")
            .and_then(Value::as_i64)
            .unwrap_or(60)
            * 60_000;
        if !scan_running && now - scan_at > recheck_ms {
            let _ = pool_scan_api(state, &all).await;
        }
        let scan_at = engines()
            .lock()
            .unwrap()
            .pool
            .api_scan
            .get("at")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if scan_at != 0 {
            let guard = engines().lock().unwrap();
            wanted.retain(|e| guard.pool.api_passed(settings, &e.url));
        }
    }
    let batch: Vec<PoolEntry> = {
        let guard = engines().lock().unwrap();
        let mut taken = clean_exits.clone();
        for e in &wanted {
            if guard
                .pool
                .health
                .get(&e.url)
                .map(|h| h.exhausted_until)
                .unwrap_or(0)
                > now
            {
                taken.insert(e.exit_ip.clone().unwrap_or_else(|| e.host.clone()));
            }
        }
        let order = |e: &PoolEntry| {
            let h = guard.pool.health.get(&e.url);
            match h.map(|h| h.status.as_str()) {
                None | Some("untested") => 0,
                Some("reachable") => 1,
                _ => 2,
            }
        };
        let speed = |e: &PoolEntry| {
            let api = guard
                .pool
                .health
                .get(&e.url)
                .map(|h| h.api_latency)
                .unwrap_or(0);
            if api > 0 {
                api
            } else {
                e.latency_ms.unwrap_or(i64::MAX)
            }
        };
        let mut candidates: Vec<PoolEntry> = wanted
            .into_iter()
            .filter(|e| {
                guard
                    .pool
                    .health
                    .get(&e.url)
                    .map(|h| h.cool_until)
                    .unwrap_or(0)
                    < now
            })
            .collect();
        candidates.sort_by_key(|e| (order(e), speed(e)));
        let mut batch = Vec::new();
        for e in candidates {
            if batch.len() >= (need * 2).min(6) as usize {
                break;
            }
            let exit = e.exit_ip.clone().unwrap_or_else(|| e.host.clone());
            let clean = guard.pool.is_usable(settings, &e.url, now)
                && guard
                    .pool
                    .health
                    .get(&e.url)
                    .map(|h| h.checked_at)
                    .unwrap_or(0)
                    > now - fresh;
            if clean || taken.contains(&exit) {
                continue;
            }
            taken.insert(exit);
            batch.push(e);
        }
        batch
    };
    // Test the batch (concurrency 3, as in the original).
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(3));
    let mut handles = Vec::new();
    for entry in batch {
        let state = state.clone();
        let semaphore = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await;
            pool_test_one(&state, &entry, true).await;
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
    engines().lock().unwrap().pool.save_health();
    Some(())
}

/// pool.ts `warmTick`: keep the tunnel open on the proxies most
/// likely to be used next (catalog read, spends no allowance).
async fn pool_warm_tick(state: &AppState) {
    let Some((settings, _route, config)) = pool_gate(state) else {
        return;
    };
    if config.get("keepWarm").and_then(Value::as_bool) == Some(false) {
        return;
    }
    let candidates: Vec<PoolEntry> = {
        let mut guard = engines().lock().unwrap();
        if guard.pool.warming || guard.pool.job.running {
            return;
        }
        guard.pool.warming = true;
        let now = now_ms();
        let mut usable: Vec<PoolEntry> = guard
            .pool
            .entries()
            .into_iter()
            .filter(|e| guard.pool.is_usable(&settings, &e.url, now))
            .collect();
        usable.sort_by_key(|e| {
            guard
                .pool
                .health
                .get(&e.url)
                .map(|h| if h.latency > 0 { h.latency } else { i64::MAX })
                .unwrap_or(i64::MAX)
        });
        usable.truncate(3);
        usable
    };
    let api_url = crate::engines::pool_api_url();
    let mut handles = Vec::new();
    for entry in candidates {
        let api_url = api_url.clone();
        let settings = settings.clone();
        handles.push(tokio::spawn(async move {
            let started = std::time::Instant::now();
            let result = async {
                let plan = crate::transport::proxy_plan(&entry.proxy).map_err(|e| e.to_string())?;
                let client = crate::transport::client_for_plan(&plan).map_err(|e| e.to_string())?;
                let response =
                    tokio::time::timeout(Duration::from_secs(10), client.get(&api_url).send())
                        .await
                        .map_err(|_| "timed out".to_string())?
                        .map_err(|e| e.to_string())?;
                let status = response.status().as_u16();
                let _ = response.bytes().await;
                if status >= 400 {
                    return Err(format!("HTTP {status}"));
                }
                Ok::<(), String>(())
            }
            .await;
            let mut guard = engines().lock().unwrap();
            match result {
                Ok(()) => {
                    let h = guard.pool.entry_health(&entry.url);
                    h.warm_at = now_ms();
                    h.warm_ms = started.elapsed().as_millis() as i64;
                    h.warm_fails = 0;
                }
                Err(_) => {
                    let fails = {
                        let h = guard.pool.entry_health(&entry.url);
                        h.warm_fails += 1;
                        h.warm_ms = 0;
                        h.warm_fails
                    };
                    if fails >= 2 {
                        // Taken out before a real request finds it dead.
                        guard
                            .pool
                            .report(&settings, &entry.url, "unreachable", 0, true, now_ms());
                        guard
                            .pool
                            .report(&settings, &entry.url, "unreachable", 0, true, now_ms());
                        guard.pool.entry_health(&entry.url).warm_fails = 0;
                    }
                }
            }
            guard.pool.save_health();
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
    engines().lock().unwrap().pool.warming = false;
}

/// pool.ts scheduled re-test: every recheckMinutes, re-test the
/// pool (the testPool body: API stage, then quick/deep survivors).
async fn pool_recheck_tick(state: &AppState) {
    let Some((settings, _route, config)) = pool_gate(state) else {
        return;
    };
    let recheck_ms = config
        .get("recheckMinutes")
        .and_then(Value::as_i64)
        .unwrap_or(30)
        * 60_000;
    {
        let guard = engines().lock().unwrap();
        if guard.pool.job.running {
            return;
        }
        if now_ms() - guard.pool.job.finished_at.max(0) < recheck_ms {
            return;
        }
    }
    pool_test_all(state, &settings, &config).await;
}

/// pool.ts `testPool({deep})` body (no attach/notify-on-manual
/// variants): API stage when enabled, survivors quick-tested when
/// unstaged, deep-tested when configured. Job bookkeeping matches
/// the dashboard shape.
async fn pool_test_all(state: &AppState, settings: &Value, config: &Value) {
    let deep = config.get("deepTest").and_then(Value::as_bool) != Some(false);
    let max_tested = config
        .get("maxTested")
        .and_then(Value::as_u64)
        .unwrap_or(60) as usize;
    let concurrency = config
        .get("concurrency")
        .and_then(Value::as_u64)
        .unwrap_or(6)
        .max(1) as usize;
    let all = {
        let mut guard = engines().lock().unwrap();
        if guard.pool.job.running || guard.pool.standby_busy {
            return;
        }
        guard.pool.stop_requested = false;
        guard.pool.job = crate::engines::PoolJob {
            running: true,
            phase: "api".into(),
            started_at: now_ms(),
            deep,
            message: "Checking proxies…".into(),
            ..Default::default()
        };
        guard.pool.entries()
    };
    if all.is_empty() {
        let mut guard = engines().lock().unwrap();
        guard.pool.job.running = false;
        guard.pool.job.phase = "done".into();
        guard.pool.job.finished_at = now_ms();
        guard.pool.job.message = "The pool is empty. Scan or import proxies first.".into();
        return;
    }
    let staged = config.get("apiCheck").and_then(Value::as_bool) != Some(false);
    let mut candidates: Vec<PoolEntry>;
    let mut used_api = false;
    if staged {
        {
            let mut guard = engines().lock().unwrap();
            guard.pool.job.total = all.len();
            guard.pool.job.message =
                format!("Checking {} proxies against the OpenCode API…", all.len());
        }
        match pool_scan_api(state, &all).await {
            Some(passed) => {
                used_api = true;
                candidates = passed;
            }
            None => {
                candidates = all.clone();
                candidates.sort_by_key(|e| e.latency_ms.unwrap_or(i64::MAX));
            }
        }
    } else {
        candidates = all.clone();
        candidates.sort_by_key(|e| e.latency_ms.unwrap_or(i64::MAX));
    }
    candidates.truncate(max_tested.max(1));
    let stopped = |_state: &AppState| engines().lock().unwrap().pool.stop_requested;
    let _ = state;
    let mut survivors: Vec<PoolEntry> = Vec::new();
    if used_api {
        survivors = candidates.clone();
        let mut guard = engines().lock().unwrap();
        guard.pool.job.phase = "deep".into();
        guard.pool.job.done = 0;
        guard.pool.job.total = survivors.len();
        guard.pool.job.message = format!("Model-testing the fastest {}…", survivors.len());
    } else {
        {
            let mut guard = engines().lock().unwrap();
            guard.pool.job.phase = "quick".into();
            guard.pool.job.done = 0;
            guard.pool.job.total = candidates.len();
            guard.pool.job.message = format!(
                "Checking {} proxies against the upstream…",
                candidates.len()
            );
        }
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
        let mut handles = Vec::new();
        for entry in &candidates {
            if stopped(state) {
                break;
            }
            let state = state.clone();
            let entry = entry.clone();
            let semaphore = semaphore.clone();
            handles.push(tokio::spawn(async move {
                let _permit = semaphore.acquire().await;
                pool_test_one(&state, &entry, false).await;
                entry
            }));
        }
        for handle in handles {
            if let Ok(entry) = handle.await {
                let mut guard = engines().lock().unwrap();
                guard.pool.job.done += 1;
                let ok = guard
                    .pool
                    .health
                    .get(&entry.url)
                    .map(|h| {
                        ["reachable", "ready"].contains(&h.status.as_str())
                            && h.cool_until < now_ms()
                    })
                    .unwrap_or(false);
                if ok {
                    survivors.push(entry);
                } else {
                    guard.pool.job.failed += 1;
                }
            }
        }
        if deep && !survivors.is_empty() && !stopped(state) {
            let mut guard = engines().lock().unwrap();
            guard.pool.job.phase = "deep".into();
            guard.pool.job.done = 0;
            guard.pool.job.total = survivors.len();
            guard.pool.job.message = format!(
                "Sending a real model request through {} proxies…",
                survivors.len()
            );
        }
    }
    if deep && !survivors.is_empty() && !stopped(state) {
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new((concurrency / 2).max(1)));
        let mut handles = Vec::new();
        for entry in &survivors {
            if stopped(state) {
                break;
            }
            let state = state.clone();
            let entry = entry.clone();
            let semaphore = semaphore.clone();
            handles.push(tokio::spawn(async move {
                let _permit = semaphore.acquire().await;
                pool_test_one(&state, &entry, true).await;
                entry
            }));
        }
        for handle in handles {
            if let Ok(entry) = handle.await {
                let mut guard = engines().lock().unwrap();
                guard.pool.job.done += 1;
                if !guard.pool.is_usable(settings, &entry.url, now_ms()) {
                    guard.pool.job.failed += 1;
                }
            }
        }
    }
    let mut guard = engines().lock().unwrap();
    let ready = all
        .iter()
        .filter(|e| guard.pool.is_usable(settings, &e.url, now_ms()))
        .count();
    let was_stopped = guard.pool.stop_requested;
    guard.pool.save_health();
    guard.pool.job.running = false;
    guard.pool.job.phase = if was_stopped { "stopped" } else { "done" }.into();
    guard.pool.job.ready = ready;
    guard.pool.job.finished_at = now_ms();
    guard.pool.job.message = if was_stopped {
        "Stopped.".into()
    } else {
        format!(
            "{ready} of {} model-tested are ready.",
            survivors.len().max(candidates.len())
        )
    };
    let message = guard.pool.job.message.clone();
    drop(guard);
    if !was_stopped {
        state.notify_keyed(
            "Proxy pool tested",
            &message,
            if ready > 0 { "success" } else { "warning" },
            "pool-tested",
            0,
        );
    }
}

// --- Z.ai maintenance (zai-auth.ts) -------------------------------------------

#[derive(Default)]
pub struct ZaiMaintenance {
    last_refresh: i64,
    last_balance: i64,
    running_refresh: bool,
    running_balance: bool,
    warned_expiry: HashSet<String>,
}

fn zai_provider(settings: &Value) -> Option<Value> {
    settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| {
            providers
                .iter()
                .find(|p| s(p, "id") == "zai" || s(p, "kind") == "zai")
                .cloned()
        })
}

/// Exit-plan client for a provider's upstream calls; unsupported
/// exits fail closed (None = skip this tick, never dial direct).
fn provider_client(
    state: &AppState,
    settings: &Value,
    provider: &Value,
    kind: &str,
    target: &str,
) -> Option<RouteClient> {
    let route = route_for_provider(state, settings, provider).ok()?;
    RouteClient::planned(&route, kind, target).ok()
}

async fn zai_maintenance_tick(state: &AppState) {
    let settings = state.settings_snapshot();
    let Some(provider) = zai_provider(&settings) else {
        return;
    };
    if !enabled(&provider) || zai::accounts(&settings).is_empty() {
        return;
    }
    let now = now_ms();
    let z = zai::zai_state(&settings);
    let (do_refresh, do_balance) = {
        let mut guard = state.zai_maintenance.lock().unwrap();
        let do_refresh = !guard.running_refresh && now - guard.last_refresh >= 30_000;
        if do_refresh {
            guard.last_refresh = now;
            guard.running_refresh = true;
        }
        let poll_ms = (z
            .get("balancePollSec")
            .and_then(Value::as_i64)
            .unwrap_or(60)
            * 1000)
            .max(10_000);
        let do_balance = !guard.running_balance && now - guard.last_balance >= poll_ms;
        if do_balance {
            guard.last_balance = now;
            guard.running_balance = true;
        }
        (do_refresh, do_balance)
    };
    if do_refresh {
        zai_token_refresh_pass(state, &settings, &provider, &z).await;
        state.zai_maintenance.lock().unwrap().running_refresh = false;
    }
    if do_balance {
        zai_balance_poll(state, &provider).await;
        state.zai_maintenance.lock().unwrap().running_balance = false;
    }
}

async fn zai_token_refresh_pass(state: &AppState, settings: &Value, provider: &Value, z: &Value) {
    let lead_ms = z
        .get("refreshLeadSec")
        .and_then(Value::as_i64)
        .unwrap_or(600)
        .max(0)
        * 1000;
    let allow_refresh = z.get("allowTokenRefresh").and_then(Value::as_bool) != Some(false);
    for account in zai::accounts(settings) {
        if !enabled(&account) || n(&account, "expiresAt") == 0 {
            continue;
        }
        let remaining = n(&account, "expiresAt") - now_ms();
        if remaining <= lead_ms {
            let _ = zai_refresh_account_token(state, provider, &account, false).await;
        }
        if remaining > 0
            && remaining < 24 * 3_600_000
            && (s(&account, "refreshToken").is_empty() || !allow_refresh)
        {
            let id = s(&account, "id");
            let first = state
                .zai_maintenance
                .lock()
                .unwrap()
                .warned_expiry
                .insert(id.clone());
            if first {
                state.notify_keyed(
                    "Z.ai token expiring soon",
                    &format!(
                        "Account {} token expires in {:.1}h.",
                        zai::label(&account),
                        remaining as f64 / 3_600_000.0
                    ),
                    "warning",
                    &format!("zai-expiring-{id}"),
                    86_400_000,
                );
            }
        }
    }
}

/// zai-auth.ts `refreshAccountToken` (WorkOS grant redemption).
/// Returns true when the account holds a usable token afterwards.
async fn zai_refresh_account_token(
    state: &AppState,
    provider: &Value,
    account: &Value,
    force: bool,
) -> bool {
    let settings = state.settings_snapshot();
    let z = zai::zai_state(&settings);
    if z.get("allowTokenRefresh").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    let lead_ms = z
        .get("refreshLeadSec")
        .and_then(Value::as_i64)
        .unwrap_or(600)
        .max(0)
        * 1000;
    let expires_at = n(account, "expiresAt");
    let valid = !s(account, "token").is_empty() && (expires_at == 0 || expires_at > now_ms());
    if !force && valid && (expires_at == 0 || expires_at - now_ms() > lead_ms) {
        return true;
    }
    let refresh = s(account, "refreshToken")
        .trim()
        .trim_start_matches("workos:")
        .to_string();
    let claims = zai::jwt_claims(&s(account, "token")).unwrap_or_else(|_| json!({}));
    let client_id = {
        let stored = s(account, "clientId");
        if stored.trim().is_empty() {
            s(&claims, "client_id").trim().to_string()
        } else {
            stored.trim().to_string()
        }
    };
    if refresh.is_empty() || client_id.is_empty() {
        return false;
    }
    let account_id = s(account, "id");
    let credentials = format!("{}|{}", s(account, "token"), s(account, "refreshToken"));
    let current = |state: &AppState| {
        zai::accounts(&state.settings_snapshot()).iter().any(|a| {
            s(a, "id") == account_id
                && format!("{}|{}", s(a, "token"), s(a, "refreshToken")) == credentials
        })
    };
    let issuer = {
        let stored = s(account, "issuer");
        let raw = if stored.trim().is_empty() {
            s(&claims, "iss")
        } else {
            stored
        };
        raw.trim_end_matches('/').to_string()
    };
    let mut roots: Vec<String> = Vec::new();
    if !issuer.is_empty() {
        let stripped = issuer
            .rsplit_once("/client_")
            .map(|(head, _)| head.to_string())
            .unwrap_or_else(|| issuer.clone());
        roots.push(stripped.clone());
        if stripped != issuer {
            roots.push(issuer.clone());
        }
    }
    const DEFAULT_WORKOS_ISSUER: &str = "https://api.workos.com/user_management";
    if !roots.iter().any(|r| r == DEFAULT_WORKOS_ISSUER) {
        roots.push(DEFAULT_WORKOS_ISSUER.to_string());
    }
    let Some(client) = provider_client(
        state,
        &settings,
        provider,
        "zai",
        &format!("{DEFAULT_WORKOS_ISSUER}/authenticate"),
    ) else {
        return false;
    };
    let mut response: Option<(u16, Value)> = None;
    for root in &roots {
        let sent = client
            .post(format!("{root}/authenticate"))
            .header("content-type", "application/json")
            .timeout(Duration::from_secs(20))
            .body(
                json!({
                    "client_id": client_id,
                    "grant_type": "refresh_token",
                    "refresh_token": refresh,
                })
                .to_string(),
            )
            .send()
            .await;
        let resp = match sent {
            Ok(resp) => resp,
            Err(_) => return false,
        };
        if !current(state) {
            return false;
        }
        let status = resp.status().as_u16();
        if status == 404 && root != roots.last().unwrap() {
            continue;
        }
        let data: Value = resp.json().await.unwrap_or(Value::Null);
        response = Some((status, data));
        break;
    }
    let Some((status, data)) = response else {
        return false;
    };
    if [400, 401, 403].contains(&status) {
        // Spent or revoked grant: drop it so we stop retrying.
        let id = account_id.clone();
        let _ = state.update_settings(|settings| {
            let z = zai::ensure_zai(settings);
            if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
                if let Some(a) = list.iter_mut().find(|a| s(a, "id") == id) {
                    if let Some(obj) = a.as_object_mut() {
                        obj.remove("refreshToken");
                    }
                }
            }
            Ok(())
        });
        return false;
    }
    if !(200..300).contains(&status) {
        return false;
    }
    if !current(state) {
        return false;
    }
    let new_token = s(&data, "access_token");
    if new_token.split('.').count() != 3 {
        return false;
    }
    let fresh_claims = match zai::jwt_claims(&new_token) {
        Ok(claims) => claims,
        Err(_) => return false,
    };
    let ident = {
        let user_id = s(&fresh_claims, "user_id");
        if user_id.is_empty() {
            s(&fresh_claims, "sub")
        } else {
            user_id
        }
        .to_ascii_lowercase()
    };
    if !ident.is_empty() && ident != account_id {
        return false;
    }
    let label = zai::label(account);
    let id = account_id.clone();
    let token_value = if new_token.starts_with("workos:") {
        new_token.clone()
    } else {
        format!("workos:{new_token}")
    };
    let new_refresh = s(&data, "refresh_token");
    let new_expires = (fresh_claims
        .get("exp")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        * 1000.0) as i64;
    let updated = state.update_settings(|settings| {
        let z = zai::ensure_zai(settings);
        if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
            if let Some(a) = list.iter_mut().find(|a| s(a, "id") == id) {
                a["token"] = json!(token_value);
                if !new_refresh.is_empty() {
                    a["refreshToken"] = json!(new_refresh);
                }
                a["expiresAt"] = json!(new_expires);
                a["clientId"] = json!(client_id);
                if let Some(obj) = a.as_object_mut() {
                    obj.remove("problem");
                }
                a["authStrikes"] = json!(0);
                a["quotaStrikes"] = json!(0);
                a["cooldownUntil"] = json!(0);
            }
        }
        Ok(())
    });
    if updated.is_err() {
        return false;
    }
    state.log_event(
        "info",
        "zai",
        &format!("Refreshed Z.ai access token for {label} via WorkOS grant"),
    );
    true
}

/// zai-auth.ts `refreshAllQuotas`: balance poll for enabled
/// accounts, concurrency 4. A 401 tries one token refresh and
/// re-reads the balance (refreshQuota), as in the original.
async fn zai_balance_poll(state: &AppState, provider: &Value) {
    let settings = state.settings_snapshot();
    let accounts: Vec<Value> = zai::accounts(&settings)
        .into_iter()
        .filter(enabled)
        .collect();
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let mut handles = Vec::new();
    for account in accounts {
        let state = state.clone();
        let provider = provider.clone();
        let semaphore = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await;
            zai_refresh_quota(&state, &provider, &account).await;
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
}

async fn zai_refresh_quota(state: &AppState, provider: &Value, account: &Value) {
    let settings = state.settings_snapshot();
    let base = zai::base_url(provider);
    let Some(client) = provider_client(state, &settings, provider, "zai", &base) else {
        return;
    };
    let account_id = s(account, "id");
    let fetch = |client: RouteClient, settings: Value, token: String, device_mid: String| {
        let base = base.clone();
        async move { zai::fetch_balance(&client, &settings, &base, &token, &device_mid).await }
    };
    let result = fetch(
        client,
        settings.clone(),
        s(account, "token"),
        s(account, "deviceMid"),
    )
    .await;
    match result {
        Ok(balance) => {
            let id = account_id.clone();
            let _ = state.update_settings(|settings| {
                let z = zai::ensure_zai(settings);
                if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
                    if let Some(a) = list.iter_mut().find(|a| s(a, "id") == id) {
                        zai::commit_balance(a, &balance, now_ms());
                    }
                }
                Ok(())
            });
        }
        Err((401, _)) => {
            // Token rejected: one forced refresh, then re-read.
            if zai_refresh_account_token(state, provider, account, true).await {
                let settings = state.settings_snapshot();
                if let Some(fresh) = zai::accounts(&settings)
                    .into_iter()
                    .find(|a| s(a, "id") == account_id)
                {
                    if let Some(client) = provider_client(state, &settings, provider, "zai", &base)
                    {
                        if let Ok(balance) = fetch(
                            client,
                            settings.clone(),
                            s(&fresh, "token"),
                            s(&fresh, "deviceMid"),
                        )
                        .await
                        {
                            let id = account_id.clone();
                            let _ = state.update_settings(|settings| {
                                let z = zai::ensure_zai(settings);
                                if let Some(list) =
                                    z.get_mut("accounts").and_then(Value::as_array_mut)
                                {
                                    if let Some(a) = list.iter_mut().find(|a| s(a, "id") == id) {
                                        zai::commit_balance(a, &balance, now_ms());
                                    }
                                }
                                Ok(())
                            });
                            return;
                        }
                    }
                }
            }
            let id = account_id.clone();
            let _ = state.update_settings(|settings| {
                let z = zai::ensure_zai(settings);
                if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
                    if let Some(a) = list.iter_mut().find(|a| s(a, "id") == id) {
                        a["quotaCheckError"] = json!("Z.ai rejected its token.");
                    }
                }
                Ok(())
            });
        }
        Err((_, message)) => {
            let id = account_id.clone();
            let _ = state.update_settings(|settings| {
                let z = zai::ensure_zai(settings);
                if let Some(list) = z.get_mut("accounts").and_then(Value::as_array_mut) {
                    if let Some(a) = list.iter_mut().find(|a| s(a, "id") == id) {
                        a["quotaCheckError"] = json!(message.chars().take(200).collect::<String>());
                    }
                }
                Ok(())
            });
        }
    }
}

// --- DeepAI maintenance (deepai-pool.ts) --------------------------------------

fn deepai_active(settings: &Value) -> bool {
    deepai::provider_of(settings)
        .map(|p| enabled(&p))
        .unwrap_or(false)
        && deepai::accounts(settings).iter().any(enabled)
}

fn deepai_client_for(state: &AppState, settings: &Value) -> Option<(Value, RouteClient)> {
    let provider = deepai::provider_of(settings)?;
    let target = deepai::origin(settings, Some(&provider));
    let client = provider_client(state, settings, &provider, "deepai", &target)?;
    Some((provider, client))
}

/// deepai-pool.ts `warmCheckIns(4)`: check in due accounts
/// (limit 4, workers 2), exponential warm cooldown on failure.
async fn deepai_warm_tick(state: &AppState) {
    let settings = state.settings_snapshot();
    if !deepai_active(&settings) {
        return;
    }
    let now = now_ms();
    let mut candidates: Vec<Value> = Vec::new();
    {
        let cooldowns = state.deepai_warm_cooldown.lock().unwrap();
        for account in deepai::accounts(&settings) {
            if !enabled(&account) || s(&account, "status") == "blocked" {
                continue;
            }
            if let Some((_, until)) = cooldowns.get(&s(&account, "id")) {
                if now < *until {
                    continue;
                }
            }
            if !deepai::check_in_due(&account, now) {
                continue;
            }
            candidates.push(account);
            if candidates.len() >= 4 {
                break;
            }
        }
    }
    if candidates.is_empty() {
        return;
    }
    let Some((provider, client)) = deepai_client_for(state, &settings) else {
        return;
    };
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(2));
    let mut handles = Vec::new();
    for account in candidates {
        let state = state.clone();
        let provider = provider.clone();
        let client = client.clone();
        let semaphore = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await;
            let probe =
                deepai::probe_theos(&client, &state.settings, Some(&provider), &account, false)
                    .await;
            let ok = probe.get("ok").and_then(Value::as_bool) == Some(true);
            let id = s(&account, "id");
            let mut cooldowns = state.deepai_warm_cooldown.lock().unwrap();
            if ok {
                cooldowns.remove(&id);
            } else {
                let fails = cooldowns.get(&id).map(|(f, _)| *f).unwrap_or(0) + 1;
                let wait_ms = ((1i64 << (fails - 1).min(4)) * 2 * 60_000).min(20 * 60_000);
                cooldowns.insert(id, (fails, now_ms() + wait_ms));
            }
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
    let _ = state.update_settings(|_| Ok(()));
}

/// deepai-pool.ts `needsQuotaRefresh` (guard stale window 6 h).
fn deepai_needs_quota_refresh(account: &Value, now: i64) -> bool {
    if !enabled(account) || s(account, "status") == "blocked" {
        return false;
    }
    if n(account, "probeAfter") > now {
        return false;
    }
    let theos = account.get("theos").cloned().unwrap_or(Value::Null);
    let checked_at = theos.get("checkedAt").and_then(Value::as_i64).unwrap_or(0);
    if checked_at == 0 {
        return true;
    }
    let refresh_at = deepai::parse_refresh_at(&s(&theos, "refreshAt"));
    if refresh_at > 0 && now >= refresh_at {
        return true;
    }
    now - checked_at >= 6 * 3_600_000
}

/// deepai-pool.ts `reprobeStaleAccounts(GUARD_BATCH=24)`.
async fn deepai_guard_tick(state: &AppState) {
    let settings = state.settings_snapshot();
    if !deepai_active(&settings) {
        return;
    }
    let now = now_ms();
    let mut due: Vec<Value> = deepai::accounts(&settings)
        .into_iter()
        .filter(|a| deepai_needs_quota_refresh(a, now))
        .collect();
    // sortByDue: refresh-due first, then never-checked, then oldest.
    due.sort_by_key(|a| {
        let theos = a.get("theos").cloned().unwrap_or(Value::Null);
        let checked_at = theos.get("checkedAt").and_then(Value::as_i64).unwrap_or(0);
        let refresh_at = deepai::parse_refresh_at(&s(&theos, "refreshAt"));
        let rank = if refresh_at > 0 && now >= refresh_at {
            0
        } else if checked_at == 0 {
            1
        } else {
            2
        };
        (rank, checked_at)
    });
    due.truncate(24);
    if due.is_empty() {
        return;
    }
    let Some((provider, client)) = deepai_client_for(state, &settings) else {
        return;
    };
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let mut handles = Vec::new();
    for account in due {
        let state = state.clone();
        let provider = provider.clone();
        let client = client.clone();
        let semaphore = semaphore.clone();
        handles.push(tokio::spawn(async move {
            let _permit = semaphore.acquire().await;
            let _ = deepai::probe_theos(&client, &state.settings, Some(&provider), &account, false)
                .await;
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
    let _ = state.update_settings(|_| Ok(()));
}

// --- claim scheduler (zai-claims.ts) ------------------------------------------

async fn claim_scheduler_tick(state: &AppState) {
    let mut cfg = crate::admin_zai::claim_schedule_config(state);
    if cfg.get("enabled").and_then(Value::as_bool) != Some(true) {
        return;
    }
    if crate::admin_zai::claim_batch_running() {
        return;
    }
    let now = now_ms();
    let (hour, minute, formatted) = crate::admin_zai::parse_daily_time(&s(&cfg, "dailyTime"));
    cfg["dailyTime"] = json!(formatted);
    let offset = cfg
        .get("utcOffsetHours")
        .and_then(Value::as_f64)
        .filter(|o| o.is_finite())
        .unwrap_or(8.0);
    let (date, local_hour, local_minute) = crate::admin_zai::local_date_parts(now, offset);
    if s(&cfg, "lastRunDate") == date {
        return;
    }
    if local_hour < hour || (local_hour == hour && local_minute < minute) {
        return;
    }
    {
        let mut attempt = state.claim_scheduler_attempt.lock().unwrap();
        if *attempt > 0 && now - *attempt < 300_000 {
            return;
        }
        *attempt = now;
    }
    let force_direct = s(&cfg, "mode") != "proxy";
    match crate::admin_zai::run_claim_batch(state, json!({ "forceDirect": force_direct })).await {
        Ok(batch) => {
            let batch_error = s(&batch, "batchError");
            if !batch_error.is_empty() {
                // Only a batch-level refusal leaves the day pending.
                cfg["lastError"] = json!(batch_error);
                let _ = crate::admin_zai::save_claim_schedule(state, cfg);
                return;
            }
            cfg["lastRunDate"] = json!(date);
            cfg["lastRunAt"] = json!(now);
            cfg["lastError"] = json!(s(&batch, "lastError"));
            let _ = crate::admin_zai::save_claim_schedule(state, cfg);
        }
        Err(e) => {
            cfg["lastError"] = json!(redact_error(&state.settings_snapshot(), &e.message, 800));
            let _ = crate::admin_zai::save_claim_schedule(state, cfg);
        }
    }
}

// --- Surfshark auto-start + monitor (surfshark.ts) ----------------------------

fn surfshark_config(settings: &Value) -> Value {
    settings.get("surfshark").cloned().unwrap_or(json!({}))
}

/// surfshark.ts `pruneSpent`: drop expired spent/kilo marks from
/// settings and the live exit group.
fn surfshark_prune_spent(state: &AppState) {
    let now = now_ms();
    engines().lock().unwrap().surfshark.group.prune_spent(now);
    let settings = state.settings_snapshot();
    let spent = settings
        .pointer("/surfshark/spent")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let kept: serde_json::Map<String, Value> = spent
        .iter()
        .filter(|(_, until)| until.as_i64().unwrap_or(0) > now)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if kept.len() != spent.len() {
        let _ = state.update_settings(|settings| {
            if let Some(surfshark) = settings.get_mut("surfshark").and_then(Value::as_object_mut) {
                surfshark.insert("spent".into(), Value::Object(kept));
            }
            Ok(())
        });
    }
}

/// surfshark.ts `ensureRoute`/`reconcileSurfshark`: the route row
/// exists and is enabled exactly while instances run and Surfshark
/// is enabled; an idle restored selection stays selected.
fn surfshark_reconcile_route(state: &AppState) {
    let settings = state.settings_snapshot();
    let config = surfshark_config(&settings);
    let running = {
        let guard = engines().lock().unwrap();
        !guard.surfshark.group.instances.is_empty()
    };
    let route_enabled = running && config.get("enabled").and_then(Value::as_bool) != Some(false);
    let route = pool_route_like(&settings, "surfshark");
    match route {
        None => {
            if !route_enabled {
                return;
            }
            let _ = state.update_settings(|settings| {
                if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
                    routes.push(json!({
                        "id": "surfshark", "name": "Surfshark", "kind": "proxy",
                        "url": "surfshark://local", "enabled": true,
                        "models": [], "managed": true,
                    }));
                }
                Ok(())
            });
        }
        Some(route) => {
            if enabled(&route) != route_enabled {
                update_route(state, "surfshark", |r| {
                    r["enabled"] = json!(route_enabled);
                    if route_enabled {
                        r["cooldownUntil"] = json!(0);
                        r["failures"] = json!(0);
                        r["opened"] = json!(0);
                    }
                });
            }
            if route_enabled && s(&settings, "managedChoice") == "surfshark" {
                let _ = state.update_settings(|settings| {
                    settings["routeId"] = json!("surfshark");
                    if let Some(obj) = settings.as_object_mut() {
                        obj.remove("managedChoice");
                    }
                    Ok(())
                });
            }
        }
    }
}

fn pool_route_like(settings: &Value, id: &str) -> Option<Value> {
    settings
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| routes.iter().find(|r| s(r, "id") == id).cloned())
}

async fn surfshark_autostart(state: AppState) {
    surfshark_prune_spent(&state);
    surfshark_reconcile_route(&state);
    let settings = state.settings_snapshot();
    let config = surfshark_config(&settings);
    let wanted = config.get("enabled").and_then(Value::as_bool) != Some(false)
        && (config.get("autoStart").and_then(Value::as_bool) == Some(true)
            || s(&settings, "routeId") == "surfshark");
    if !wanted {
        return;
    }
    // surfsharkConnect(): start tunnels; failures warn, never crash.
    let result = {
        let mut guard = engines().lock().unwrap();
        guard.surfshark.connect(&settings)
    };
    match result {
        Ok(_) => surfshark_reconcile_route(&state),
        Err(e) => {
            eprintln!(
                "[surfshark] start: {}",
                redact_error(&settings, &e.to_string(), 800)
            );
        }
    }
}

fn surfshark_monitor_tick(state: &AppState) {
    surfshark_prune_spent(state);
    let settings = state.settings_snapshot();
    let (live, instances, last_notified) = {
        let mut guard = engines().lock().unwrap();
        // Refresh handshake readiness (sync_group via live_count).
        let live = guard.surfshark.live_count(&settings);
        (
            live,
            guard.surfshark.group.instances.len(),
            guard.surfshark.last_notified.clone(),
        )
    };
    let current = if live > 0 {
        "up"
    } else if instances > 0 {
        "down"
    } else {
        "off"
    };
    if current != last_notified && !last_notified.is_empty() {
        if current == "up" {
            state.notify_keyed(
                "Surfshark connected",
                &format!(
                    "{live} location{} connected.",
                    if live == 1 { "" } else { "s" }
                ),
                "success",
                "surfshark-up",
                10 * 60_000,
            );
        } else if current == "down" {
            state.notify_keyed(
                "Surfshark disconnected",
                "No Surfshark location is connected. Polygate keeps trying.",
                "warning",
                "surfshark-down",
                10 * 60_000,
            );
        }
    }
    engines().lock().unwrap().surfshark.last_notified = current.to_string();
}

// --- Psiphon auto-start + monitor (psiphon.ts, bundled sidecar ADR-018) -------

fn psiphon_engine_clone() -> crate::engines::PsiphonEngine {
    let sup = engines().lock().unwrap().psiphon.sup.clone();
    crate::engines::PsiphonEngine::with_supervisor(sup)
}

/// `startPsiphon`: prune spent marks, reconcile the managed route,
/// connect when autoStart is on or Psiphon is the route in use.
async fn psiphon_autostart(state: AppState) {
    let engine = psiphon_engine_clone();
    engine.sup.prune_spent();
    let settings = state.settings_snapshot();
    let status = engine.status(&settings);
    crate::sidecars::persist_psiphon_route(&state, &status, false);
    let config = settings.get("psiphon").cloned().unwrap_or(json!({}));
    let wanted = config.get("enabled").and_then(Value::as_bool) != Some(false)
        && (config.get("autoStart").and_then(Value::as_bool) == Some(true)
            || s(&settings, "routeId") == "psiphon");
    if !wanted {
        return;
    }
    let settings = state.settings_snapshot();
    let result = tokio::task::spawn_blocking(move || engine.connect(&settings)).await;
    match result {
        Ok(Ok(status)) => crate::sidecars::persist_psiphon_route(&state, &status, false),
        Ok(Err(e)) => {
            eprintln!(
                "[psiphon] start: {}",
                redact_error(&state.settings_snapshot(), &e.to_string(), 800)
            );
        }
        Err(e) => eprintln!("[psiphon] start: {e}"),
    }
}

/// `startMonitor` (30 s): prune spent marks, re-learn missing exit
/// addresses, persist learned regions/marks, notify up/down.
fn psiphon_monitor_tick(state: &AppState) {
    let engine = psiphon_engine_clone();
    engine.sup.prune_spent();
    let settings = state.settings_snapshot();
    let status = engine.status(&settings);
    crate::sidecars::persist_psiphon_learned(state, &engine);
    for region in engine.sup.ready_without_exit() {
        engine.sup.relearn_exit(&region);
    }
    let live = status.get("live").and_then(Value::as_u64).unwrap_or(0) as usize;
    let running = status
        .get("running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let current = if live > 0 {
        "up"
    } else if running {
        "down"
    } else {
        "off"
    };
    let last_notified = engines().lock().unwrap().psiphon.last_notified.clone();
    if current != last_notified && !last_notified.is_empty() {
        if current == "up" {
            state.notify_keyed(
                "Psiphon connected",
                &format!(
                    "{live} region{} connected.",
                    if live == 1 { "" } else { "s" }
                ),
                "success",
                "psiphon-up",
                10 * 60_000,
            );
        } else if current == "down" {
            state.notify_keyed(
                "Psiphon disconnected",
                "No Psiphon region is connected. Polygate keeps trying.",
                "warning",
                "psiphon-down",
                10 * 60_000,
            );
        }
    }
    engines().lock().unwrap().psiphon.last_notified = current.to_string();
}

// --- WARP auto-start + rotate (Aether sidecar, ADR-020) ----------------------

fn warp_manager_clone() -> crate::warp_aether::AetherManager {
    engines().lock().unwrap().warp.clone()
}

async fn warp_autostart(state: AppState) {
    // Kill a verified orphaned aether from a crashed/pre-fix run
    // even when WARP will not auto-start this time.
    warp_manager_clone().cleanup_orphans();
    let settings = state.settings_snapshot();
    let config = settings.get("warp").cloned().unwrap_or(json!({}));
    let wanted = config.get("engine").and_then(Value::as_str) != Some("disabled")
        && (config.get("autoStart").and_then(Value::as_bool) == Some(true)
            || s(&settings, "routeId") == "warp");
    if !wanted {
        return;
    }
    match warp_manager_clone().connect(&settings).await {
        // Original warpConnect(): clearExhausted() + ensureRoute().
        Ok(_) => crate::sidecars::persist_warp_route(&state, true),
        Err(e) => eprintln!("[warp] auto-start: {}", e.message),
    }
}

/// Rotate on `warp.rotateMinutes` while connected; reconnect if
/// autoStart/route wants WARP and tunnels dropped.
async fn warp_monitor_tick(state: &AppState) {
    static LAST_ROTATE: std::sync::Mutex<i64> = std::sync::Mutex::new(0);
    let settings = state.settings_snapshot();
    let config = settings.get("warp").cloned().unwrap_or(json!({}));
    if config.get("engine").and_then(Value::as_str) == Some("disabled") {
        return;
    }
    let manager = warp_manager_clone();
    let rotate_minutes = config
        .get("rotateMinutes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let now = now_ms();
    if manager.is_connected() && rotate_minutes > 0 {
        let due = {
            let mut last = LAST_ROTATE.lock().unwrap();
            if *last == 0 {
                *last = now;
                false
            } else if now - *last >= rotate_minutes * 60_000 {
                *last = now;
                true
            } else {
                false
            }
        };
        if due {
            match manager.rotate(&settings).await {
                Ok(_) => crate::sidecars::persist_warp_route(state, true),
                Err(e) => eprintln!("[warp] rotate: {}", e.message),
            }
        } else {
            manager.probe_once().await;
        }
        return;
    }
    let wanted = config.get("autoStart").and_then(Value::as_bool) == Some(true)
        || s(&settings, "routeId") == "warp";
    if manager.is_connected() {
        // Original refreshStatus(force, probe): one real trace
        // request through the least-recently-probed tunnel every
        // monitor tick — warms idle NAT/MASQUE state and retires
        // dead tunnels. Missing this left idle-blackholed
        // tunnels "connected" until a real request timed out
        // (Bob 2026-12-22).
        manager.probe_once().await;
        // Original refreshStatus(): connected => ensureRoute().
        crate::sidecars::persist_warp_route(state, false);
    } else if wanted {
        match manager.connect(&settings).await {
            Ok(_) => crate::sidecars::persist_warp_route(state, true),
            Err(e) => eprintln!("[warp] reconnect: {}", e.message),
        }
    }
}

/// Tor autostart: orphan cleanup always; connect only when
/// enabled + (autoStart or route in use). Never default-on.
async fn tor_autostart(state: AppState) {
    let manager = crate::sidecars::tor_manager();
    manager.cleanup_orphans();
    let settings = state.settings_snapshot();
    let cfg = crate::tor::tor_config(&settings);
    let wanted = cfg.enabled && (cfg.auto_start || s(&settings, "routeId") == "tor");
    if !wanted {
        return;
    }
    let settings_owned = settings.clone();
    let result = tokio::task::spawn_blocking(move || manager.connect(&settings_owned)).await;
    match result {
        Ok(Ok(status)) => crate::sidecars::persist_tor_route(&state, &status, false),
        Ok(Err(e)) => eprintln!("[tor] auto-start: {}", e.message),
        Err(e) => eprintln!("[tor] auto-start: {e}"),
    }
}

// --- Freebuff maintenance + shutdown (freebuff.ts / main.ts close) -------------

/// Exit-plan client for the Freebuff provider's resolved route
/// (`freebuffRouteId()`): provider route first, else the global
/// route, else direct. Non-direct plans fail closed in
/// `RouteClient::planned` — never a silent direct dial.
pub(crate) fn freebuff_client(
    state: &AppState,
    settings: &Value,
) -> Result<RouteClient, crate::gateway::GatewayError> {
    let fb = crate::providers_freebuff::provider_of(settings).unwrap_or_else(|| {
        json!({ "id": crate::providers_freebuff::FREEBUFF_ID, "kind": "freebuff",
                "baseUrl": crate::providers_freebuff::FREEBUFF_BASE })
    });
    let route = match route_for_provider(state, settings, &fb) {
        Ok(route) => route,
        Err(_) => {
            let route_id = s(settings, "routeId");
            settings
                .get("routes")
                .and_then(Value::as_array)
                .and_then(|routes| {
                    routes
                        .iter()
                        .find(|r| s(r, "id") == route_id && !route_id.is_empty())
                        .cloned()
                })
                .unwrap_or_else(|| json!({ "id": "direct", "kind": "direct" }))
        }
    };
    let target = match crate::providers_freebuff::effective_transport_kind(settings) {
        Some("workspace") | Some("web_cookie") => crate::providers_freebuff::web_host_of(settings),
        _ => crate::providers_freebuff::codebuff_base_of(settings),
    };
    RouteClient::planned(&route, crate::providers_freebuff::FREEBUFF_ID, &target).map_err(|e| {
        match e {
            UpstreamError::Unsupported(m) => crate::gateway::GatewayError::new(501, m),
            UpstreamError::Gateway(status, ty, m) => {
                crate::gateway::GatewayError::typed(status, ty, m)
            }
            UpstreamError::Transport(m) => {
                crate::gateway::GatewayError::typed(502, "upstream_error", m)
            }
        }
    })
}

/// `startFreebuffMaintenance()`: (re)start the device worker /
/// keepalive / thread-cleanup runtime against the current settings.
/// Called at boot and after saves that can change its inputs
/// (Freebuff provider save, Freebuff settings patch, backup
/// restore, global route change). The runtime itself gates on the
/// provider being enabled; a route that cannot be planned fails
/// closed (runtime stopped, warning logged) rather than dialing
/// direct. No-op without a tokio runtime (unit-test construction).
pub fn restart_freebuff_maintenance(state: &AppState) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let settings = state.settings_snapshot();
    match freebuff_client(state, &settings) {
        Ok(client) => {
            let persist_state = state.clone();
            let persist: crate::providers_freebuff::PersistFn = std::sync::Arc::new(move || {
                let _ = persist_state.update_settings(|_| Ok(()));
            });
            crate::providers_freebuff::start_maintenance(
                client,
                state.settings.clone(),
                state.config.state_dir.clone(),
                persist,
            );
        }
        Err(e) => {
            crate::admin_freebuff::stop_runtime();
            state.log_event(
                "warn",
                "freebuff",
                &format!("Freebuff maintenance not started: {}", e.message),
            );
        }
    }
}

/// Shutdown hooks (main.ts `close()`): stop the QwenWork signup
/// workers + autogen and the Freebuff runtime (timers, CLI login,
/// device worker). Idempotent; called from `/admin/shutdown`
/// before the host hook flushes/exits and from the backend
/// binary's signal path.
pub fn shutdown_background(state: &AppState) {
    crate::admin_qwenwork::stop_signup_on_shutdown(state);
    crate::admin_freebuff::stop_runtime();
}
