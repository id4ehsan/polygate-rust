//! Z.ai (ZCode) provider surface: account pool state shapes, catalog,
//! import/export, billing-balance parsing, chat body shaping
//! (chat -> Anthropic messages), Anthropic SSE -> chat SSE conversion,
//! and pooled/single inference over a direct route.
//!
//! Ported from original/backend/{zai,zai-pool,zai-auth,zai-reasoning}.ts.
//! Explicit gaps (never faked): non-direct route transport (transport.ts,
//! parallel slice), token refresh on 401 (refreshAccountToken OAuth
//! exchange), pacing/affinity/in-flight slot accounting, edge-block
//! breaker, native-Anthropic passthrough (gateway converts to chat
//! first), account-state persistence from the inference path (mutations
//! land in the shared in-memory settings and persist on the next
//! settings save; admin routes persist immediately).

use crate::gateway::now_ms;
use crate::providers::{ChatRequest, ChatResponse, SharedSettings, UpstreamError};
use crate::providers_zai_harness::{
    DISCUSS_BEFORE_DIVERGING, EXECUTION_PACING, ZCODE_HARNESS, ZCODE_OUTPUT_STYLE,
};
use crate::settings::{new_uuid, random_hex, ZAI_BASE};
use base64::Engine;
use bytes::Bytes;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const ZAI_MODELS: [&str; 2] = ["GLM-5.4", "GLM-5.3-Flash"];
pub const APP_VERSION: &str = "4.2.1"; // issue #16 deviation (Bob 2026-12-19)
pub const ZCODE_IDENTITY: &str = "You are ZCode, an interactive agent";
const DEFAULT_MAX_OUTPUT: i64 = 128_000;
const WINDOW_GRACE_MS: i64 = 30_000;
pub const MAX_ZAI_ACCOUNTS: usize = 2000;
static RR_CURSOR: AtomicUsize = AtomicUsize::new(0);

pub fn s(v: &Value, field: &str) -> String {
    v.get(field)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn i(v: &Value, field: &str) -> i64 {
    v.get(field).and_then(Value::as_i64).unwrap_or(0)
}
fn f(v: &Value, field: &str) -> f64 {
    v.get(field).and_then(Value::as_f64).unwrap_or(0.0)
}
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(x)) => !x.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(_) => true,
    }
}

/// zaiState(): settings.zai with pool defaults filled (read view).
pub fn zai_state(settings: &Value) -> Value {
    let mut z = settings.get("zai").cloned().unwrap_or_else(
        || json!({ "active": "", "accounts": [], "poolMode": "pool", "strategy": "round_robin" }),
    );
    if !z.is_object() {
        z = json!({ "active": "", "accounts": [] });
    }
    if z.get("accounts").and_then(Value::as_array).is_none() {
        z["accounts"] = json!([]);
    }
    if !truthy(z.get("poolMode")) {
        z["poolMode"] = json!("pool");
    }
    if !truthy(z.get("strategy")) {
        z["strategy"] = json!("round_robin");
    }
    if z.get("active").is_none() {
        z["active"] = json!("");
    }
    z
}
pub fn accounts(settings: &Value) -> Vec<Value> {
    zai_state(settings)
        .get("accounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
fn pool_mode(settings: &Value) -> &'static str {
    if s(&zai_state(settings), "poolMode") == "single" {
        "single"
    } else {
        "pool"
    }
}
pub fn label(a: &Value) -> String {
    let name = s(a, "name");
    if !name.is_empty() {
        return name;
    }
    let email = s(a, "email");
    if !email.is_empty() {
        return email;
    }
    s(a, "id").chars().take(8).collect()
}
pub fn base_url(provider: &Value) -> String {
    let base = s(provider, "baseUrl");
    let base = if base.is_empty() { ZAI_BASE } else { &base };
    base.trim_end_matches('/').to_string()
}
fn client_version(settings: &Value) -> String {
    let saved = s(&zai_state(settings), "clientVersion");
    let saved = saved.trim();
    if saved.is_empty() || semver_older(saved, APP_VERSION) {
        APP_VERSION.to_string()
    } else {
        saved.to_string()
    }
}
fn semver_older(a: &str, b: &str) -> bool {
    let pa: Vec<i64> = a.split('.').map(|n| n.parse().unwrap_or(-1)).collect();
    let pb: Vec<i64> = b.split('.').map(|n| n.parse().unwrap_or(-1)).collect();
    if pa.len() != 3 || pb.len() != 3 || pa.contains(&-1) || pb.contains(&-1) {
        return false;
    }
    pa < pb
}

/// Whether a shaped chat body (see `zai_body`) needs the
/// `mid-conversation-system-2026-04-07` anthropic-beta header (issue
/// #16): the official client adds it only when a system block appears
/// mid-conversation. `zai_body` keeps client system/developer turns as
/// system-role entries inside `messages` (leading or interleaved), so
/// any such entry counts; the top-level bootstrap `system` array does
/// not.
pub fn body_needs_mid_conversation_beta(body: &Value) -> bool {
    body.get("messages")
        .and_then(Value::as_array)
        .map(|msgs| msgs.iter().any(|m| s(m, "role") == "system"))
        .unwrap_or(false)
}

/// clientHeaders() from zai-pool.ts, aligned to the official client per
/// issue #16: no `accept-language`/`sec-fetch-mode`, `anthropic-beta`
/// only when `mid_conversation_system` (see
/// `body_needs_mid_conversation_beta`), and `x-api-key` scoped to
/// billing callers (the OAuth coding-plan chat path sends
/// `Authorization: Bearer` only; billing also gets `x-device-mid`).
/// The UA runtime segment stays `runtime/node.js/24`: the official
/// full `process.version` for 4.2.1 is unverified, so no version is
/// pinned. Locale/timezone/OS come from the host the same way the
/// original reads them (env/process), approximated where Rust has no
/// Intl: LANG/TZ env, /etc/os-release-free uname data.
pub fn client_headers(
    settings: &Value,
    token: &str,
    device_mid: &str,
    billing: bool,
    session_id: &str,
    mid_conversation_system: bool,
) -> Vec<(String, String)> {
    let ver = client_version(settings);
    let clean = token
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| token.trim().strip_prefix("bearer "))
        .unwrap_or(token.trim())
        .trim()
        .to_string();
    let locale = std::env::var("LANG")
        .ok()
        .and_then(|l| l.split('.').next().map(|x| x.replace('_', "-")))
        .filter(|l| !l.is_empty() && l != "C" && l != "POSIX")
        .unwrap_or_else(|| "en-US".into());
    let tz = std::env::var("TZ")
        .ok()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "UTC".into());
    let os_category = match std::env::consts::OS {
        "windows" => "windows",
        "macos" => "macos",
        _ => "linux",
    };
    let platform = match std::env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    let mut h: Vec<(String, String)> = vec![
        ("accept".into(), "*/*".into()),
        ("content-type".into(), "application/json".into()),
        ("http-referer".into(), "https://zcode.z.ai".into()),
        ("anthropic-version".into(), "2023-06-01".into()),
    ];
    if mid_conversation_system {
        h.push((
            "anthropic-beta".into(),
            "mid-conversation-system-2026-04-07".into(),
        ));
    }
    h.push(("authorization".into(), format!("Bearer {clean}")));
    if billing {
        h.push(("x-api-key".into(), clean));
    }
    h.extend([
        (
            "user-agent".into(),
            format!("ZCode/{ver} ai-sdk/anthropic/3.0.81 ai-sdk/provider-utils/4.0.27 runtime/node.js/24") // issue #16,
        ),
        ("x-client-language".into(), locale),
        ("x-client-timezone".into(), tz),
        ("x-os-category".into(), os_category.into()),
        ("x-os-version".into(), os_release()),
        ("x-platform".into(), format!("{platform}-{arch}")),
        ("x-release-channel".into(), "production".into()),
        ("x-title".into(), "Z Code@electron".into()),
        ("x-zcode-agent".into(), "glm".into()),
        ("x-zcode-query-source".into(), "main_turn".into()),
        ("x-zcode-app-version".into(), ver),
        ("x-zcode-session-type".into(), "main".into()),
        ("x-query-id".into(), new_uuid()),
        ("x-request-id".into(), new_uuid()),
        ("x-zcode-trace-id".into(), new_uuid()),
        (
            "x-session-id".into(),
            if session_id.is_empty() {
                new_uuid()
            } else {
                session_id.to_string()
            },
        ),
    ]);
    if billing {
        h.push(("x-device-mid".into(), device_mid.to_string()));
    }
    h
}
fn os_release() -> String {
    // os.release() in Node is the kernel release on Linux.
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|x| x.trim().to_string())
        .unwrap_or_default()
}

// --- pool state predicates (zai-pool.ts) ------------------------------------

pub fn suspended_account(message: &str) -> bool {
    let text = message.to_ascii_lowercase();
    text.contains("start plan has been disabled for misuse")
        || text.contains("account has been suspended for misusing the start plan")
}
fn is_suspended(a: &Value) -> bool {
    suspended_account(&s(a, "problem"))
        || a.get("errorHistory")
            .and_then(Value::as_array)
            .map(|list| list.iter().any(|e| suspended_account(&s(e, "message"))))
            .unwrap_or(false)
}
fn plan_active(a: &Value, now: i64) -> bool {
    let Some(plans) = a.get("plans").and_then(Value::as_array) else {
        return true;
    };
    if plans.is_empty() {
        return true;
    }
    plans.iter().any(|p| {
        s(p, "status") == "active"
            && (i(p, "startsAt") == 0 || i(p, "startsAt") <= now)
            && (i(p, "endsAt") == 0 || i(p, "endsAt") > now)
    })
}
fn model_eligible(a: &Value, model: &str, now: i64) -> bool {
    if !plan_active(a, now) {
        return false;
    }
    let Some(quotas) = a.get("quotas").and_then(Value::as_object) else {
        return true;
    };
    if quotas.is_empty() {
        return true;
    }
    let Some(q) = quotas.get(model) else {
        return false;
    };
    if i(q, "startsAt") > now + WINDOW_GRACE_MS {
        return false;
    }
    let pending_start = i(q, "pendingStartsAt");
    f(q, "remaining") > 0.0
        || (i(q, "resetsAt") != 0 && i(q, "resetsAt") <= now)
        || (pending_start > 0 && pending_start <= now && f(q, "pendingRemaining") > 0.0)
}
fn model_capped(a: &Value, model: &str, now: i64) -> bool {
    if a.pointer(&format!("/blocked/{model}")).is_some() {
        return true;
    }
    if a.pointer(&format!("/exhausted/{model}"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        > now
    {
        return true;
    }
    a.pointer(&format!("/modelCaps/{model}/releaseAt"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        > now
}
fn is_quota_cap(code: &str) -> bool {
    matches!(
        code,
        "WINDOW_CLOSED" | "MODEL_CAPPED" | "11113" | "1005" | "http_402" | "402"
    )
}
fn is_quota_cap_entry(cap: Option<&Value>) -> bool {
    let Some(cap) = cap else { return false };
    if is_quota_cap(&s(cap, "code")) {
        return true;
    }
    let msg = s(cap, "message").to_ascii_lowercase();
    msg.contains("quota") && (msg.contains("exhausted") || msg.contains("exceeded"))
}
fn plan_lost(a: &Value) -> bool {
    s(a, "deathReason") == "plan_lost"
        || (i(a, "checkedAt") > 0
            && !truthy(a.get("quotaCheckError"))
            && a.get("plans")
                .and_then(Value::as_array)
                .map(|p| p.is_empty())
                .unwrap_or(true)
            && a.get("quotas")
                .and_then(Value::as_object)
                .map(|q| q.is_empty())
                .unwrap_or(true))
}
fn truly_dead(a: &Value, now: i64) -> bool {
    is_suspended(a)
        || (truthy(a.get("problem"))
            && !s(a, "problem")
                .to_ascii_lowercase()
                .starts_with("exhausted:"))
        || (i(a, "expiresAt") != 0 && i(a, "expiresAt") <= now)
        || (a
            .get("plans")
            .and_then(Value::as_array)
            .map(|p| !p.is_empty())
            .unwrap_or(false)
            && !plan_active(a, now))
        || plan_lost(a)
}
/// accountPoolState(): ready | cooling | exhausted | dead.
pub fn pool_state(a: &Value, now: i64) -> &'static str {
    if is_suspended(a) {
        return "dead";
    }
    if a.get("enabled").and_then(Value::as_bool) != Some(true) {
        return "dead";
    }
    let problem = s(a, "problem");
    if problem.to_ascii_lowercase().starts_with("exhausted:") {
        return "exhausted";
    }
    if !problem.is_empty() {
        return "dead";
    }
    if i(a, "expiresAt") != 0 && i(a, "expiresAt") <= now {
        return "dead";
    }
    if a.get("plans")
        .and_then(Value::as_array)
        .map(|p| !p.is_empty())
        .unwrap_or(false)
        && !plan_active(a, now)
    {
        return "dead";
    }
    if plan_lost(a) {
        return "dead";
    }
    if let Some(quotas) = a.get("quotas").and_then(Value::as_object) {
        if !quotas.is_empty() {
            let any_usable = quotas.iter().any(|(model, q)| {
                model_eligible(a, model, now)
                    || i(q, "resetsAt") > now
                    || i(q, "startsAt") > now
                    || (i(q, "pendingStartsAt") > now && f(q, "pendingRemaining") > 0.0)
            });
            if !any_usable {
                return "exhausted";
            }
        }
    }
    if i(a, "cooldownUntil") > now || i(a, "suspendedUntil") > now {
        return "cooling";
    }
    "ready"
}
fn account_ready(a: &Value, now: i64) -> bool {
    !s(a, "token").is_empty() && pool_state(a, now) == "ready"
}
pub fn usable_password(v: Option<&Value>) -> bool {
    let Some(p) = v.and_then(Value::as_str) else {
        return false;
    };
    !p.is_empty()
        && !p
            .chars()
            .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c as u32 == 0x7f)
        && !matches!(
            p.to_ascii_lowercase().as_str(),
            "manual-invite"
                | "manual_invite"
                | "unknown"
                | "none"
                | "null"
                | "n/a"
                | "na"
                | "unavailable"
                | "placeholder"
                | "<password>"
                | "-"
        )
}

/// publicAccount() — token/refresh/password never leave the vault.
pub fn public_account(settings: &Value, a: &Value, now: i64) -> Value {
    let enabled = a.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let exhausted: Map<String, Value> = a
        .get("exhausted")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter(|(_, t)| t.as_i64().unwrap_or(0) > now)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    let caps: Map<String, Value> = a
        .get("modelCaps")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter(|(_, c)| i(c, "releaseAt") > now)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    let history: Vec<Value> = a
        .get("errorHistory")
        .and_then(Value::as_array)
        .map(|list| list.iter().rev().take(10).rev().cloned().collect())
        .unwrap_or_default();
    let has_plan = if a
        .get("plans")
        .and_then(Value::as_array)
        .map(|p| !p.is_empty())
        .unwrap_or(false)
    {
        json!(plan_active(a, now))
    } else if i(a, "checkedAt") != 0 {
        json!(false)
    } else {
        Value::Null
    };
    json!({
        "id": a.get("id"), "email": a.get("email").cloned().unwrap_or(json!("")),
        "name": a.get("name").cloned().unwrap_or(json!("")),
        "enabled": enabled, "addedAt": a.get("addedAt").cloned().unwrap_or(json!(0)),
        "checkedAt": i(a, "checkedAt"), "expiresAt": a.get("expiresAt").cloned().unwrap_or(json!(0)),
        "source": if truthy(a.get("source")) { a["source"].clone() } else { json!("import") },
        "hasRefresh": truthy(a.get("refreshToken")),
        "hasPassword": usable_password(a.get("password")),
        "lastUsed": i(a, "lastUsed"), "errorCount": i(a, "errorCount"),
        // In-flight slots are not tracked across the buffered gateway yet.
        "inFlight": 0,
        "state": if !enabled { "paused" } else { pool_state(a, now) },
        "suspended": is_suspended(a),
        "deathReason": s(a, "deathReason"),
        "hasPlan": has_plan,
        "quotaCheckError": s(a, "quotaCheckError"),
        "cooldownUntil": if i(a, "cooldownUntil") > now { i(a, "cooldownUntil") } else { 0 },
        "suspendedUntil": if i(a, "suspendedUntil") > now { i(a, "suspendedUntil") } else { 0 },
        "errorHistory": history,
        "plans": a.get("plans").cloned().unwrap_or(json!([])),
        "quotas": a.get("quotas").cloned().unwrap_or(json!({})),
        "problem": s(a, "problem"),
        "exhausted": exhausted,
        "blocked": a.get("blocked").cloned().unwrap_or(json!({})),
        "modelCaps": caps,
        "active": s(a, "id") == s(&zai_state(settings), "active"),
    })
}
pub fn public_accounts(settings: &Value, now: i64) -> Value {
    let z = zai_state(settings);
    json!({
        "active": z.get("active").cloned().unwrap_or(json!("")),
        "poolMode": if truthy(z.get("poolMode")) { z["poolMode"].clone() } else { json!("pool") },
        "strategy": if truthy(z.get("strategy")) { z["strategy"].clone() } else { json!("round_robin") },
        "accounts": accounts(settings).iter().map(|a| public_account(settings, a, now)).collect::<Vec<_>>(),
    })
}

/// zaiSettingsPublic() (admin.ts).
pub fn settings_public(settings: &Value) -> Value {
    let z = zai_state(settings);
    let get = |field: &str, default: Value| {
        z.get(field)
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or(default)
    };
    let mut glm = json!({
        "enabled": false, "maxEffort": "high", "thinkingHistory": "follow_client",
        "discussBeforeDiverging": false, "executionPacing": false,
    });
    if let Some(saved) = z.get("glm54Reasoning").and_then(Value::as_object) {
        for (k, v) in saved {
            glm[k] = v.clone();
        }
    }
    json!({
        "poolMode": get("poolMode", json!("pool")),
        "strategy": get("strategy", json!("round_robin")),
        "maxInFlightPerAccount": get("maxInFlightPerAccount", json!(4)),
        "maxAttempts": get("maxAttempts", json!(3)),
        "acquireWaitMs": get("acquireWaitMs", json!(5000)),
        "cooldownSec": get("cooldownSec", json!(30)),
        "blockedModelCooldownSec": get("blockedModelCooldownSec", json!(900)),
        "balancePollSec": get("balancePollSec", json!(60)),
        "refreshLeadSec": get("refreshLeadSec", json!(600)),
        "allowTokenRefresh": get("allowTokenRefresh", json!(true)),
        "bootstrapHarness": get("bootstrapHarness", json!(true)),
        "clientVersion": if truthy(z.get("clientVersion")) { z["clientVersion"].clone() } else { json!(APP_VERSION) },
        "affinityTtlMs": get("affinityTtlMs", json!(600000)),
        "pacing": get("pacing", json!({ "enabled": true, "minGapMs": 150, "maxGapMs": 400 })),
        "upstreamReadTimeoutMs": get("upstreamReadTimeoutMs", json!(120000)),
        "glm54Reasoning": glm,
    })
}

/// availabilityMatrix() (zai-pool.ts). Breaker status is the idle shape:
/// the edge-block breaker itself is not ported (see module docs).
pub fn availability(settings: &Value, now: i64) -> Value {
    let accts = accounts(settings);
    let mut by_model = Map::new();
    for model in ZAI_MODELS {
        let mut entry = json!({
            "model": model, "totalAccounts": accts.len(), "knownAccounts": 0,
            "availableOn": 0, "cooling": 0, "capped": 0, "noEntitlement": 0,
            "noCredit": 0, "unavailable": 0, "knownRemaining": 0, "knownTotal": 0,
            "quotaEligibleEstimate": 0, "nextReleaseAt": 0, "perAccount": [],
        });
        let bump = |entry: &mut Value, field: &str| {
            entry[field] = json!(entry[field].as_i64().unwrap_or(0) + 1);
        };
        for a in &accts {
            let q = a.pointer(&format!("/quotas/{model}")).cloned();
            let pool_st = pool_state(a, now);
            let enabled = a.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let mut status = "available";
            let mut cap_reason = String::new();
            let mut release_at = 0i64;
            if !enabled || pool_st == "dead" {
                status = "unavailable";
                bump(&mut entry, "unavailable");
                cap_reason = {
                    let p = s(a, "problem");
                    if !p.is_empty() {
                        p
                    } else if enabled {
                        "Plan inactive or token expired".into()
                    } else {
                        "Disabled".into()
                    }
                };
            } else if pool_st == "exhausted" {
                status = "no_credit";
                bump(&mut entry, "noCredit");
                cap_reason = "All quotas exhausted".into();
            } else if pool_st == "cooling" {
                status = "cooling";
                bump(&mut entry, "cooling");
                release_at = i(a, "cooldownUntil").max(i(a, "suspendedUntil"));
            } else if let Some(blocked) = a.pointer(&format!("/blocked/{model}")) {
                status = "capped";
                bump(&mut entry, "capped");
                cap_reason = {
                    let m = s(blocked, "message");
                    if m.is_empty() {
                        "Blocked by Z.ai".into()
                    } else {
                        m
                    }
                };
            } else if a
                .pointer(&format!("/exhausted/{model}"))
                .and_then(Value::as_i64)
                .unwrap_or(0)
                > now
            {
                status = "no_credit";
                bump(&mut entry, "noCredit");
                release_at = a
                    .pointer(&format!("/exhausted/{model}"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                cap_reason = "Daily quota exhausted".into();
            } else if a
                .pointer(&format!("/modelCaps/{model}"))
                .map(|c| i(c, "releaseAt") > now)
                .unwrap_or(false)
            {
                let cap = a.pointer(&format!("/modelCaps/{model}")).unwrap().clone();
                if is_quota_cap_entry(Some(&cap)) {
                    status = "no_credit";
                    bump(&mut entry, "noCredit");
                } else {
                    status = "capped";
                    bump(&mut entry, "capped");
                }
                release_at = i(&cap, "releaseAt");
                cap_reason = {
                    let m = s(&cap, "message");
                    if m.is_empty() {
                        s(&cap, "code")
                    } else {
                        m
                    }
                };
            } else if a
                .get("quotas")
                .and_then(Value::as_object)
                .map(|m| !m.is_empty())
                .unwrap_or(false)
                && q.is_none()
            {
                status = "no_entitlement";
                bump(&mut entry, "noEntitlement");
                cap_reason = "Not in active plan".into();
            } else if q
                .as_ref()
                .map(|q| i(q, "startsAt") > now + WINDOW_GRACE_MS)
                .unwrap_or(false)
            {
                status = "capped";
                bump(&mut entry, "capped");
                release_at = q.as_ref().map(|q| i(q, "startsAt")).unwrap_or(0);
                cap_reason = "Grant window not open yet".into();
            } else if q.is_some() && !model_eligible(a, model, now) {
                status = "no_credit";
                bump(&mut entry, "noCredit");
                release_at = q.as_ref().map(|q| i(q, "resetsAt")).unwrap_or(0);
                cap_reason = "Daily quota exhausted".into();
            } else {
                bump(&mut entry, "availableOn");
            }
            if let Some(q) = &q {
                bump(&mut entry, "knownAccounts");
                entry["knownRemaining"] = json!(
                    entry["knownRemaining"].as_f64().unwrap_or(0.0) + f(q, "remaining").max(0.0)
                );
                entry["knownTotal"] =
                    json!(entry["knownTotal"].as_f64().unwrap_or(0.0) + f(q, "total").max(0.0));
                if status == "available" && f(q, "remaining") > 0.0 {
                    entry["quotaEligibleEstimate"] = json!(
                        entry["quotaEligibleEstimate"].as_f64().unwrap_or(0.0) + f(q, "remaining")
                    );
                }
            }
            if release_at > now
                && (entry["nextReleaseAt"].as_i64().unwrap_or(0) == 0
                    || release_at < entry["nextReleaseAt"].as_i64().unwrap_or(0))
            {
                entry["nextReleaseAt"] = json!(release_at);
            }
            let mut per = json!({ "id": a.get("id"), "label": label(a), "status": status });
            if let Some(q) = &q {
                per["remaining"] = q.get("remaining").cloned().unwrap_or(json!(0));
                per["total"] = q.get("total").cloned().unwrap_or(json!(0));
                per["resetsAt"] = q.get("resetsAt").cloned().unwrap_or(json!(0));
            }
            if !cap_reason.is_empty() {
                per["capReason"] = json!(cap_reason);
            }
            if release_at != 0 {
                per["releaseAt"] = json!(release_at);
            }
            entry["perAccount"].as_array_mut().unwrap().push(per);
        }
        by_model.insert(model.to_string(), entry);
    }
    let count_state = |want: &str| accts.iter().filter(|a| pool_state(a, now) == want).count();
    let (ready, cooling, exhausted, dead) = (
        count_state("ready"),
        count_state("cooling"),
        count_state("exhausted"),
        count_state("dead"),
    );
    let paused = accts
        .iter()
        .filter(|a| a.get("enabled").and_then(Value::as_bool) != Some(true))
        .count();
    let with_plan = accts
        .iter()
        .filter(|a| {
            a.get("plans")
                .and_then(Value::as_array)
                .map(|p| !p.is_empty())
                .unwrap_or(false)
                && plan_active(a, now)
        })
        .count();
    let blocked = accts
        .iter()
        .filter(|a| {
            a.get("blocked")
                .and_then(Value::as_object)
                .map(|m| !m.is_empty())
                .unwrap_or(false)
                || a.get("modelCaps")
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.values()
                            .any(|c| i(c, "releaseAt") > now && !is_quota_cap_entry(Some(c)))
                    })
                    .unwrap_or(false)
        })
        .count();
    let quota_limited = accts
        .iter()
        .filter(|a| {
            let st = pool_state(a, now);
            if st == "exhausted" || st == "dead" {
                return false;
            }
            let has_exhausted = a
                .get("exhausted")
                .and_then(Value::as_object)
                .map(|m| m.values().any(|t| t.as_i64().unwrap_or(0) > now))
                .unwrap_or(false);
            let has_quota_cap = a
                .get("modelCaps")
                .and_then(Value::as_object)
                .map(|m| {
                    m.values()
                        .any(|c| i(c, "releaseAt") > now && is_quota_cap_entry(Some(c)))
                })
                .unwrap_or(false);
            let has_zero = a
                .get("quotas")
                .and_then(Value::as_object)
                .map(|m| {
                    m.iter()
                        .any(|(model, q)| f(q, "total") > 0.0 && !model_eligible(a, model, now))
                })
                .unwrap_or(false);
            has_exhausted || has_quota_cap || has_zero
        })
        .count();
    json!({
        "poolMode": pool_mode(settings),
        "strategy": s(&zai_state(settings), "strategy"),
        "total": accts.len(), "ready": ready, "cooling": cooling,
        "exhausted": exhausted, "dead": dead, "paused": paused,
        "withPlan": with_plan, "blocked": blocked, "quotaLimited": quota_limited,
        "inFlightTotal": 0,
        "counts": { "total": accts.len(), "ready": ready, "cooling": cooling,
                    "exhausted": exhausted, "dead": dead },
        "breaker": breaker_status(now),
        "models": by_model,
    })
}

/// zaiCatalog(): static model list, empty when no account is enabled.
pub fn catalog(settings: &Value) -> Vec<Value> {
    if !accounts(settings)
        .iter()
        .any(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
    {
        return Vec::new();
    }
    ZAI_MODELS
        .iter()
        .map(|id| {
            let (context, max_output) = match *id {
                "GLM-5.4" => (1_048_576, 131_072),
                _ => (1_048_576, 128_000),
            };
            json!({
                "id": id, "name": id, "context_length": context,
                "maxOutput": max_output, "reasoning": true, "tool_call": true,
                "modalities": { "input": ["text", "image"] },
            })
        })
        .collect()
}

// --- edge-block breaker (zai-pool.ts EdgeBlockBreaker, no probe timer) -----

static BREAKER: std::sync::Mutex<(i64, i64)> = std::sync::Mutex::new((0, 0));
pub fn breaker_reset() {
    *BREAKER.lock().unwrap() = (0, 0);
}
pub fn breaker_status(now: i64) -> Value {
    let (blocked_at, consecutive) = *BREAKER.lock().unwrap();
    let blocked = blocked_at != 0 && now - blocked_at <= 900_000;
    if blocked_at != 0 && !blocked {
        breaker_reset();
    }
    json!({
        "blocked": blocked,
        "state": if blocked { "open" } else { "closed" },
        "consecutiveBlocks": if blocked { consecutive } else { 0 },
        "retryIn": if blocked {
            (35 - ((now - blocked_at) / 1000 % 35)).max(1)
        } else { 0 },
        "lastProbeAt": 0, "nextProbeAt": 0,
    })
}
fn breaker_check(now: i64) -> Option<(i64, String)> {
    let (blocked_at, _) = *BREAKER.lock().unwrap();
    if blocked_at == 0 || now - blocked_at > 900_000 {
        if blocked_at != 0 {
            breaker_reset();
        }
        return None;
    }
    let retry = (35 - ((now - blocked_at) / 1000 % 35)).max(1);
    Some((
        retry,
        "Upstream edge block (IP-wide): requests would be rejected for every Z.ai account; retry shortly."
            .into(),
    ))
}
fn looks_like_edge_block(body: &str, status: u16) -> bool {
    // looksLikeEdgeBlock() simplified to its HTML/CDN markers.
    if status != 403 && status != 405 && status != 429 && status != 503 {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    (lower.contains("<!doctype html") || lower.contains("<html"))
        && (lower.contains("cloudflare")
            || lower.contains("cf-error")
            || lower.contains("attention required")
            || lower.contains("403 forbidden"))
}
fn breaker_note(body: &str, status: u16, now: i64) -> bool {
    if !looks_like_edge_block(body, status) {
        return false;
    }
    let mut guard = BREAKER.lock().unwrap();
    guard.0 = now;
    guard.1 += 1;
    true
}

// --- import / export (zai-auth.ts) -------------------------------------------

pub fn jwt_claims(token: &str) -> Result<Value, String> {
    let clean = token
        .strip_prefix("workos:")
        .or_else(|| token.strip_prefix("WorkOS:"))
        .unwrap_or(token);
    let part = clean
        .split('.')
        .nth(1)
        .ok_or("That is not a Z.ai account copy or a JWT token.")?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part.trim_end_matches('='))
        .map_err(|_| "The token's payload is not readable.")?;
    let claims: Value =
        serde_json::from_slice(&bytes).map_err(|_| "The token's payload is not readable.")?;
    if !claims.is_object() {
        return Err("The token's payload is not readable.".into());
    }
    Ok(claims)
}
fn safe_field(v: &str, max: usize) -> bool {
    v.chars().count() <= max && !v.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
}
fn is_uuid(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, p)| p.len() == *len && p.chars().all(|c| c.is_ascii_hexdigit()))
}
fn snapshot_fields(text: &str) -> Result<Map<String, Value>, String> {
    if text.len() > 24576 {
        return Err("That account copy is too large.".into());
    }
    let mut fields = Map::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                && k.chars()
                    .next()
                    .map(|c| c.is_ascii_lowercase())
                    .unwrap_or(false)
            {
                fields.insert(k, json!(v.trim()));
            }
        }
    }
    let access = fields
        .get("access_token")
        .or_else(|| fields.get("token"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if access.is_empty() {
        return Err("That account snapshot has no access_token.".into());
    }
    let mut bundle = Map::new();
    bundle.insert("access_token".into(), json!(access));
    let account_id = fields
        .get("account_id")
        .or_else(|| fields.get("zcode_user_id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !account_id.is_empty() {
        bundle.insert("account_id".into(), json!(account_id));
    }
    for key in [
        "email",
        "name",
        "device_mid",
        "refresh_token",
        "refresh_cookie",
        "password",
        "client_id",
        "issuer",
    ] {
        if let Some(v) = fields.get(key) {
            bundle.insert(key.into(), v.clone());
        }
    }
    Ok(bundle)
}
fn looks_like_snapshot(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        let lower = line.to_ascii_lowercase();
        lower.starts_with("# zcode account snapshot")
            || [
                "access_token",
                "account_id",
                "zcode_user_id",
                "refresh_token",
                "device_mid",
            ]
            .iter()
            .any(|k| {
                lower
                    .strip_prefix(k)
                    .map(|rest| rest.trim_start().starts_with(':'))
                    .unwrap_or(false)
            })
    })
}
pub fn split_snapshot_blocks(text: &str) -> Vec<String> {
    fn key_of(trimmed: &str) -> Option<String> {
        trimmed.split_once(':').and_then(|(k, _)| {
            let k = k.trim().to_ascii_lowercase();
            if !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            {
                Some(k)
            } else {
                None
            }
        })
    }
    fn flush(
        cur: &mut Vec<&str>,
        seen: &mut HashSet<String>,
        has_token: &mut bool,
        token_line: &mut i64,
        possible_start: &mut i64,
        blocks: &mut Vec<String>,
    ) {
        if cur
            .iter()
            .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
        {
            blocks.push(cur.join("\n").trim().to_string());
        }
        cur.clear();
        seen.clear();
        *has_token = false;
        *possible_start = -1;
        *token_line = -1;
    }
    let mut blocks = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut has_token = false;
    let mut token_line: i64 = -1;
    let mut possible_start: i64 = -1;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.len() >= 3 && trimmed.chars().all(|c| c == '-' || c == '=') {
            flush(
                &mut cur,
                &mut seen,
                &mut has_token,
                &mut token_line,
                &mut possible_start,
                &mut blocks,
            );
            continue;
        }
        if trimmed
            .to_ascii_lowercase()
            .starts_with("# zcode account snapshot")
        {
            if cur
                .iter()
                .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
            {
                flush(
                    &mut cur,
                    &mut seen,
                    &mut has_token,
                    &mut token_line,
                    &mut possible_start,
                    &mut blocks,
                );
            }
            cur.push(raw_line);
            continue;
        }
        if let Some(k) = key_of(trimmed) {
            // Defer a possible boundary until another token confirms a
            // new record: an optional leading field may be absent from
            // the previous snapshot (zai-auth.ts 0.8).
            let token = k == "access_token" || k == "token";
            if k == "captured_at" && !seen.is_empty() {
                flush(
                    &mut cur,
                    &mut seen,
                    &mut has_token,
                    &mut token_line,
                    &mut possible_start,
                    &mut blocks,
                );
            }
            if has_token {
                if possible_start < 0
                    && (seen.contains(&k)
                        || ["account_id", "zcode_user_id", "email", "name", "device_mid"]
                            .contains(&k.as_str()))
                {
                    possible_start = cur.len() as i64;
                }
                if token {
                    let start = if possible_start > token_line {
                        possible_start as usize
                    } else {
                        cur.len()
                    };
                    let leading: Vec<&str> = cur.drain(start..).collect();
                    flush(
                        &mut cur,
                        &mut seen,
                        &mut has_token,
                        &mut token_line,
                        &mut possible_start,
                        &mut blocks,
                    );
                    cur = leading;
                    for line in &cur {
                        if let Some(field) = key_of(line.trim()) {
                            seen.insert(field);
                        }
                    }
                }
            }
            cur.push(raw_line);
            seen.insert(k);
            if token {
                has_token = true;
                token_line = cur.len() as i64 - 1;
            }
            continue;
        }
        cur.push(raw_line);
    }
    flush(
        &mut cur,
        &mut seen,
        &mut has_token,
        &mut token_line,
        &mut possible_start,
        &mut blocks,
    );
    blocks
}

/// parseImport(): account copy (bundle JSON / snapshot text / bare JWT)
/// -> normalized import record. No network here; import checks balance.
pub fn parse_import(raw: &Value, now: i64) -> Result<Value, String> {
    let Some(raw_text) = raw.as_str() else {
        return Err("Paste an account copy or a JWT token.".into());
    };
    let mut text = raw_text.trim().to_string();
    let mut bundle: Option<Map<String, Value>> = None;
    if text.starts_with('{') {
        if text.len() > 24576 {
            return Err("That account copy is too large.".into());
        }
        let parsed: Value =
            serde_json::from_str(&text).map_err(|_| "That account copy is not valid JSON.")?;
        if s(&parsed, "format") != "autozcoder-account"
            || parsed.get("version").and_then(Value::as_i64) != Some(1)
        {
            return Err(
                "That is not an AutoZCoder account copy (format autozcoder-account, version 1)."
                    .into(),
            );
        }
        let Some(token) = parsed.get("access_token").and_then(Value::as_str) else {
            return Err("That account copy has no token.".into());
        };
        text = token.trim().to_string();
        bundle = parsed.as_object().cloned();
    } else if looks_like_snapshot(&text) {
        let fields = snapshot_fields(&text)?;
        text = s(&Value::Object(fields.clone()), "access_token")
            .trim()
            .to_string();
        bundle = Some(fields);
    }
    if text.to_ascii_lowercase().starts_with("bearer ") {
        text = text[7..].trim().to_string();
    }
    if text.is_empty() || text.len() > 16384 || text.chars().any(char::is_whitespace) {
        return Err("Paste one JWT token (not the whole snapshot).".into());
    }
    let claims = jwt_claims(&text)?;
    if truthy(claims.get("user_id"))
        && truthy(claims.get("sub"))
        && claims.get("user_id") != claims.get("sub")
    {
        return Err("The token names two different accounts.".into());
    }
    let id = ["user_id", "sub", "id"]
        .iter()
        .map(|k| s(&claims, k))
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    if !is_uuid(&id) {
        return Err("The token has no Z.ai account ID.".into());
    }
    let exp = claims.get("exp").and_then(Value::as_f64).unwrap_or(0.0);
    if !exp.is_finite() || exp < 0.0 || exp > 253_402_300_799.0 {
        return Err("The token's expiry is not valid.".into());
    }
    if exp != 0.0 && exp * 1000.0 <= now as f64 {
        return Err(
            "This token has expired. Copy the account again from where it is signed in.".into(),
        );
    }
    let bundle = bundle.unwrap_or_default();
    if let Some(account_id) = bundle.get("account_id") {
        let account_id = match account_id {
            Value::String(x) => x.clone(),
            other => other.to_string(),
        };
        if !account_id.eq_ignore_ascii_case(&id) {
            return Err("The account copy's ID does not match its token.".into());
        }
    }
    let get = |k: &str| {
        bundle
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let (email, name, device_mid) = (get("email"), get("name"), get("device_mid"));
    let refresh_token = get("refresh_token").trim().to_string();
    let refresh_cookie = {
        let raw = if bundle.contains_key("refresh_cookie") {
            get("refresh_cookie")
        } else {
            get("refreshCookie")
        };
        raw.trim().to_string()
    };
    if !refresh_cookie.is_empty()
        && (refresh_cookie.len() > 4096
            || refresh_cookie
                .chars()
                .any(|c| c == '\r' || c == '\n' || (c as u32) < 0x20 || c as u32 == 0x7f))
    {
        return Err("The account copy has an invalid refresh cookie.".into());
    }
    let raw_pass = get("password").trim().to_string();
    let password = if raw_pass.len() <= 256 && usable_password(Some(&json!(raw_pass))) {
        raw_pass
    } else {
        String::new()
    };
    let client_id = {
        let from_bundle = get("client_id").trim().to_string();
        if !from_bundle.is_empty() {
            from_bundle
        } else {
            s(&claims, "client_id")
        }
    };
    let issuer = {
        let from_bundle = get("issuer").trim().to_string();
        if !from_bundle.is_empty() {
            from_bundle
        } else {
            s(&claims, "iss")
        }
    };
    if ![&email, &name, &device_mid]
        .iter()
        .all(|v| safe_field(v, 254))
    {
        return Err("The account copy has invalid details.".into());
    }
    if !email.is_empty()
        && (email.split('@').count() != 2 || email.chars().any(char::is_whitespace))
    {
        return Err("The account copy has an invalid email.".into());
    }
    let has_bundle = !bundle.is_empty();
    let mut out = json!({
        "id": id.to_ascii_lowercase(), "token": text,
        "expiresAt": (exp * 1000.0) as i64,
        "email": email.trim(), "name": name.trim(), "deviceMid": device_mid.trim(),
    });
    if !refresh_token.is_empty() {
        out["refreshToken"] = json!(refresh_token);
    }
    if !refresh_cookie.is_empty() {
        out["refreshCookie"] = json!(refresh_cookie);
    }
    if !password.is_empty() {
        out["password"] = json!(password);
    }
    // Original: clientId/issuer from claims only ride along with a bundle.
    if has_bundle && !client_id.is_empty() {
        out["clientId"] = json!(client_id);
    }
    if has_bundle && !issuer.is_empty() {
        out["issuer"] = json!(issuer);
    }
    Ok(out)
}

pub fn ensure_zai(settings: &mut Value) -> &mut Map<String, Value> {
    if !settings.is_object() {
        *settings = json!({});
    }
    let root = settings.as_object_mut().unwrap();
    let z = root.entry("zai".to_string()).or_insert_with(
        || json!({ "active": "", "accounts": [], "poolMode": "pool", "strategy": "round_robin" }),
    );
    if !z.is_object() {
        *z = json!({ "active": "", "accounts": [] });
    }
    let z = z.as_object_mut().unwrap();
    if z.get("accounts").and_then(Value::as_array).is_none() {
        z.insert("accounts".into(), json!([]));
    }
    z
}
fn account_mut<'a>(settings: &'a mut Value, id: &str) -> Option<&'a mut Value> {
    ensure_zai(settings)
        .get_mut("accounts")
        .and_then(Value::as_array_mut)?
        .iter_mut()
        .find(|a| s(a, "id") == id)
}

/// saveImportedAccount() over the settings value.
pub fn save_imported(
    settings: &mut Value,
    imported: &Value,
    source: &str,
    balance: Option<&Value>,
    now: i64,
) -> Result<Value, (u16, String)> {
    let id = s(imported, "id");
    let old = accounts(settings).into_iter().find(|a| s(a, "id") == id);
    if old.is_none() && accounts(settings).len() >= MAX_ZAI_ACCOUNTS {
        return Err((
            409,
            format!("Keep at most {MAX_ZAI_ACCOUNTS} Z.ai accounts. Purge drained accounts first."),
        ));
    }
    let claims = jwt_claims(&s(imported, "token")).unwrap_or(json!({}));
    let pick = |field: &str| -> Value {
        let from_import = imported.get(field).cloned().unwrap_or(Value::Null);
        if truthy(Some(&from_import)) {
            return from_import;
        }
        old.as_ref()
            .and_then(|o| o.get(field).cloned())
            .unwrap_or(Value::Null)
    };
    let suspended = old.as_ref().map(is_suspended).unwrap_or(false);
    let mut account = old
        .clone()
        .unwrap_or_else(|| json!({ "enabled": true, "addedAt": now }));
    let set = |account: &mut Value, field: &str, value: Value| {
        if value.is_null() {
            if let Some(obj) = account.as_object_mut() {
                obj.remove(field);
            }
        } else {
            account[field] = value;
        }
    };
    account["id"] = json!(id);
    account["token"] = imported.get("token").cloned().unwrap_or(json!(""));
    account["expiresAt"] = imported.get("expiresAt").cloned().unwrap_or(json!(0));
    account["email"] = {
        let v = pick("email");
        if v.is_null() {
            json!("")
        } else {
            v
        }
    };
    account["name"] = {
        let v = pick("name");
        if v.is_null() {
            json!("")
        } else {
            v
        }
    };
    account["deviceMid"] = imported.get("deviceMid").cloned().unwrap_or(json!(""));
    set(&mut account, "refreshToken", pick("refreshToken"));
    set(&mut account, "refreshCookie", pick("refreshCookie"));
    set(&mut account, "password", pick("password"));
    let client_id = {
        let v = pick("clientId");
        if truthy(Some(&v)) {
            v
        } else if truthy(claims.get("client_id")) {
            claims["client_id"].clone()
        } else {
            Value::Null
        }
    };
    set(&mut account, "clientId", client_id);
    let issuer = {
        let v = pick("issuer");
        if truthy(Some(&v)) {
            v
        } else if truthy(claims.get("iss")) {
            claims["iss"].clone()
        } else {
            Value::Null
        }
    };
    set(&mut account, "issuer", issuer);
    account["source"] = old
        .as_ref()
        .and_then(|o| o.get("source").cloned())
        .filter(|v| truthy(Some(v)))
        .unwrap_or_else(|| json!(source));
    account["plans"] = balance
        .and_then(|b| b.get("plans").cloned())
        .or_else(|| old.as_ref().and_then(|o| o.get("plans").cloned()))
        .unwrap_or(json!([]));
    account["quotas"] = balance
        .and_then(|b| b.get("quotas").cloned())
        .or_else(|| old.as_ref().and_then(|o| o.get("quotas").cloned()))
        .unwrap_or(json!({}));
    account["checkedAt"] = json!(if balance.is_some() { now } else { 0 });
    if balance.is_none() {
        set(
            &mut account,
            "quotaCheckError",
            old.as_ref()
                .and_then(|o| o.get("quotaCheckError").cloned())
                .unwrap_or(Value::Null),
        );
    }
    if suspended {
        account["problem"] = old.as_ref().unwrap()["problem"].clone();
        set(
            &mut account,
            "deathReason",
            old.as_ref()
                .and_then(|o| o.get("deathReason").cloned())
                .unwrap_or(Value::Null),
        );
    } else {
        set(&mut account, "problem", Value::Null);
        set(&mut account, "deathReason", Value::Null);
    }
    account["authStrikes"] = json!(0);
    account["quotaStrikes"] = json!(0);
    account["cooldownUntil"] = json!(0);
    account["suspendedUntil"] = json!(0);
    if let Some(balance) = balance {
        commit_balance(&mut account, balance, now);
    }
    let updated = old.is_some();
    {
        let z = ensure_zai(settings);
        let active_id = z
            .get("active")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let list = z.get_mut("accounts").unwrap().as_array_mut().unwrap();
        if let Some(existing) = list.iter_mut().find(|a| s(a, "id") == id) {
            *existing = account.clone();
        } else {
            list.push(account.clone());
        }
        let active_ok = list.iter().any(|a| {
            s(a, "id") == active_id && a.get("enabled").and_then(Value::as_bool) == Some(true)
        });
        if !active_ok {
            z.insert("active".into(), json!(id));
        }
    }
    Ok(json!({
        "account": public_account(settings, &account, now),
        "updated": updated,
    }))
}

pub fn export_account(settings: &Value, id: &str, include_password: bool) -> Option<Value> {
    let a = accounts(settings).into_iter().find(|a| s(a, "id") == id)?;
    let mut out = json!({
        "format": "autozcoder-account", "version": 1, "account_id": a.get("id"),
        "email": a.get("email").cloned().unwrap_or(json!("")),
        "name": a.get("name").cloned().unwrap_or(json!("")),
        "device_mid": a.get("deviceMid").cloned().unwrap_or(json!("")),
        "access_token": a.get("token").cloned().unwrap_or(json!("")),
        "expires_at_ms": a.get("expiresAt").cloned().unwrap_or(json!(0)),
    });
    if truthy(a.get("refreshToken")) {
        out["refresh_token"] = a["refreshToken"].clone();
    }
    if truthy(a.get("refreshCookie")) {
        out["refresh_cookie"] = a["refreshCookie"].clone();
    }
    if include_password && usable_password(a.get("password")) {
        out["password"] = a["password"].clone();
    }
    if truthy(a.get("clientId")) {
        out["client_id"] = a["clientId"].clone();
    }
    if truthy(a.get("issuer")) {
        out["issuer"] = a["issuer"].clone();
    }
    Some(out)
}
pub fn export_all(settings: &Value, include_password: bool, now: i64) -> Value {
    json!({
        "format": "autozcoder-accounts", "version": 1,
        "exported_at": crate::gateway::iso_now(now),
        "accounts": accounts(settings).iter()
            .filter_map(|a| export_account(settings, &s(a, "id"), include_password))
            .collect::<Vec<_>>(),
    })
}

/// updateAccount() over settings. Err message mirrors the original.
pub fn update_account(settings: &mut Value, id: &str, change: &Value) -> Result<(), String> {
    if let Some(name) = change.get("name") {
        let name = name.as_str().unwrap_or("\u{0}");
        if !safe_field(name, 80) {
            return Err("Names are up to 80 characters.".into());
        }
    }
    let active_true = change.get("active").and_then(Value::as_bool) == Some(true);
    {
        let Some(a) = account_mut(settings, id) else {
            return Ok(());
        };
        if let Some(name) = change.get("name").and_then(Value::as_str) {
            a["name"] = json!(name.trim());
        }
        if change.get("enabled").is_some() {
            a["enabled"] = json!(change["enabled"].as_bool() == Some(true));
        }
        if active_true && a.get("enabled").and_then(Value::as_bool) != Some(true) {
            return Err("Switch the account on before making it active.".into());
        }
        if let Some(clear) = change.get("clearBlock") {
            if let Some(model) = clear.as_str() {
                if let Some(m) = a.get_mut("blocked").and_then(Value::as_object_mut) {
                    m.remove(model);
                }
                if let Some(m) = a.get_mut("modelCaps").and_then(Value::as_object_mut) {
                    m.remove(model);
                }
            } else {
                a["blocked"] = json!({});
                a["modelCaps"] = json!({});
            }
        }
        if change.get("clearProblem").and_then(Value::as_bool) == Some(true) {
            if let Some(obj) = a.as_object_mut() {
                obj.remove("problem");
                obj.remove("deathReason");
                obj.remove("quotaCheckError");
            }
            a["cooldownUntil"] = json!(0);
            a["suspendedUntil"] = json!(0);
            a["authStrikes"] = json!(0);
            a["quotaStrikes"] = json!(0);
        }
    }
    let z = ensure_zai(settings);
    let disabled_active = z
        .get("accounts")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter().any(|a| {
                s(a, "id") == id
                    && a.get("enabled").and_then(Value::as_bool) != Some(true)
                    && z.get("active").and_then(Value::as_str) == Some(id)
            })
        })
        .unwrap_or(false);
    if disabled_active {
        z.insert("active".into(), json!(""));
    }
    if active_true {
        z.insert("active".into(), json!(id));
    }
    Ok(())
}
pub fn remove_account(settings: &mut Value, id: &str) -> bool {
    let z = ensure_zai(settings);
    let list = z.get_mut("accounts").unwrap().as_array_mut().unwrap();
    let before = list.len();
    list.retain(|a| s(a, "id") != id);
    let removed = list.len() < before;
    if z.get("active").and_then(Value::as_str) == Some(id) {
        z.insert("active".into(), json!(""));
    }
    removed
}
pub fn purge_drained(settings: &mut Value, include_dead: bool, now: i64) -> Value {
    purge_drained_reviewed(settings, include_dead, None, now)
}

/// `purgeDrainedAccounts(includeDead, reviewed)`: when a reviewed set
/// is given, only accounts the user reviewed may be removed.
pub fn purge_drained_reviewed(
    settings: &mut Value,
    include_dead: bool,
    reviewed: Option<&std::collections::HashSet<String>>,
    now: i64,
) -> Value {
    let mut removed_ids: Vec<String> = Vec::new();
    let mut unknown_kept = 0usize;
    {
        let z = ensure_zai(settings);
        let list = z.get_mut("accounts").unwrap().as_array_mut().unwrap();
        list.retain(|a| {
            let st = pool_state(a, now);
            let drop = reviewed
                .map(|set| set.contains(&s(a, "id")))
                .unwrap_or(true)
                && (is_suspended(a) || st == "exhausted" || (include_dead && truly_dead(a, now)));
            if drop {
                removed_ids.push(s(a, "id"));
                false
            } else {
                if i(a, "checkedAt") == 0
                    && a.get("quotas")
                        .and_then(Value::as_object)
                        .map(|q| q.is_empty())
                        .unwrap_or(true)
                    && a.get("plans")
                        .and_then(Value::as_array)
                        .map(|p| p.is_empty())
                        .unwrap_or(true)
                {
                    unknown_kept += 1;
                }
                true
            }
        });
        let active = z
            .get("active")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if removed_ids.contains(&active) {
            z.insert("active".into(), json!(""));
        }
        let active_now = z
            .get("active")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if active_now.is_empty() {
            let first_enabled = z
                .get("accounts")
                .and_then(Value::as_array)
                .and_then(|list| {
                    list.iter()
                        .find(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
                        .map(|a| s(a, "id"))
                })
                .unwrap_or_default();
            z.insert("active".into(), json!(first_enabled));
        }
    }
    json!({
        "removed": removed_ids.len(), "count": removed_ids.len(),
        "ids": removed_ids, "unknownStateKept": unknown_kept,
    })
}

// --- billing balance (parseBalance / commitBalance / balance) ---------------

fn known_model(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("glm-5.3") {
        return None;
    }
    ZAI_MODELS
        .iter()
        .find(|m| m.eq_ignore_ascii_case(trimmed))
        .copied()
}
fn bucket_model(record: &Value) -> Option<&'static str> {
    if let Some(caps) = record.get("capabilities").and_then(Value::as_array) {
        for cap in caps {
            if let Some(name) = cap.as_str().and_then(|c| c.strip_prefix("model:")) {
                if name.trim().eq_ignore_ascii_case("glm-5.3") {
                    return None;
                }
                if let Some(found) = known_model(name) {
                    return Some(found);
                }
            }
        }
    }
    if let Some(show) = record.get("show_name").and_then(Value::as_str) {
        if show.trim().eq_ignore_ascii_case("glm-5.3") {
            return None;
        }
        if let Some(found) = known_model(show) {
            return Some(found);
        }
    }
    let ident = s(record, "entitlement_id").to_ascii_lowercase();
    for (token, model) in [
        ("glm_5p4f", "GLM-5.4-Flash"),
        ("glm_5p3f", "GLM-5.3-Flash"),
        ("glm_5p4", "GLM-5.4"),
    ] {
        if ident.contains(token) {
            return known_model(model);
        }
    }
    None
}
fn num(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(x)) => x.trim().parse().unwrap_or(0.0),
        _ => 0.0,
    }
}
pub fn parse_balance(data: &Value, now_ms_value: i64) -> Value {
    let now = now_ms_value as f64 / 1000.0;
    let raw_plans = data
        .get("plans")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let plans: Vec<Value> = raw_plans
        .iter()
        .map(|x| {
            json!({
                "id": x.get("user_plan_id").cloned().unwrap_or(Value::Null),
                "name": ({
                    let n = s(x, "name");
                    if n.is_empty() { s(x, "plan_id") } else { n }
                }),
                "status": s(x, "status"),
                "starts": num(x.get("starts_at")),
                "ends": num(x.get("ends_at")),
                "entitlements": x.get("entitlements").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    let active: HashSet<String> = plans
        .iter()
        .filter(|x| {
            s(x, "status") == "active"
                && (f(x, "starts") == 0.0 || f(x, "starts") <= now)
                && (f(x, "ends") == 0.0 || f(x, "ends") > now)
        })
        .map(|x| x["id"].to_string())
        .collect();
    let mut quotas = Map::new();
    let mut seen: HashSet<String> = HashSet::new();
    let add = |quotas: &mut Map<String, Value>,
               model: &str,
               remaining: f64,
               total: f64,
               used: f64,
               starts: f64,
               end: f64| {
        let q = quotas
            .entry(model.to_string())
            .or_insert_with(|| json!({ "remaining": 0, "total": 0, "used": 0, "resetsAt": 0 }));
        if starts > now {
            q["pendingRemaining"] = json!(f(q, "pendingRemaining") + remaining);
            q["pendingTotal"] = json!(f(q, "pendingTotal") + total);
            let starts_ms = (starts * 1000.0) as i64;
            q["pendingStartsAt"] = json!(if i(q, "pendingStartsAt") != 0 {
                i(q, "pendingStartsAt").min(starts_ms)
            } else {
                starts_ms
            });
            return;
        }
        q["remaining"] = json!(f(q, "remaining") + remaining);
        q["total"] = json!(f(q, "total") + total);
        q["used"] = json!(f(q, "used") + used);
        if end > now {
            let end_ms = (end * 1000.0) as i64;
            q["resetsAt"] = json!(if i(q, "resetsAt") != 0 {
                i(q, "resetsAt").min(end_ms)
            } else {
                end_ms
            });
        }
    };
    if let Some(balances) = data.get("balances").and_then(Value::as_array) {
        for b in balances {
            if !active.contains(&b["user_plan_id"].to_string()) {
                continue;
            }
            if truthy(b.get("entitlement_id")) {
                seen.insert(s(b, "entitlement_id"));
            }
            let expires = num(b.get("expires_at"));
            let period_end = num(b.get("period_end"));
            if (expires != 0.0 && expires <= now) || (period_end != 0.0 && period_end <= now) {
                continue;
            }
            let Some(model) = bucket_model(b) else {
                continue;
            };
            let remaining = num(b
                .get("available_units")
                .filter(|v| !v.is_null())
                .or_else(|| b.get("remaining_units")))
            .max(0.0);
            add(
                &mut quotas,
                model,
                remaining,
                num(b.get("total_units")),
                num(b.get("used_units")),
                num(b.get("starts_at"))
                    .max(num(b.get("effective_at")))
                    .max(num(b.get("period_start"))),
                period_end,
            );
        }
    }
    for x in &plans {
        if !active.contains(&x["id"].to_string()) {
            continue;
        }
        if let Some(ents) = x.get("entitlements").and_then(Value::as_array) {
            for ent in ents {
                if !ent.is_object() {
                    continue;
                }
                if truthy(ent.get("entitlement_id")) && seen.contains(&s(ent, "entitlement_id")) {
                    continue;
                }
                let grant = num(ent.get("grant_units"));
                let Some(model) = bucket_model(ent) else {
                    continue;
                };
                if grant <= 0.0 {
                    continue;
                }
                add(
                    &mut quotas,
                    model,
                    grant,
                    grant,
                    0.0,
                    num(ent.get("effective_at")),
                    0.0,
                );
            }
        }
    }
    for q in quotas.values_mut() {
        if f(q, "total") == 0.0
            && f(q, "remaining") == 0.0
            && f(q, "used") == 0.0
            && i(q, "pendingStartsAt") != 0
        {
            q["startsAt"] = q["pendingStartsAt"].clone();
        }
    }
    let out_plans: Vec<Value> = plans
        .iter()
        .enumerate()
        .map(|(idx, x)| {
            json!({
                "name": x["name"],
                "planId": raw_plans.get(idx).map(|p| s(p, "plan_id")).unwrap_or_default(),
                "status": x["status"],
                "startsAt": (f(x, "starts") * 1000.0) as i64,
                "endsAt": (f(x, "ends") * 1000.0) as i64,
            })
        })
        .collect();
    json!({ "plans": out_plans, "quotas": quotas })
}

fn cap_model(
    a: &mut Value,
    model: &str,
    duration_ms: i64,
    code: &str,
    message: &str,
    quota_only: bool,
    now: i64,
) {
    let release_at = now + duration_ms.max(1000);
    let existing = a.pointer(&format!("/modelCaps/{model}")).cloned();
    if quota_only {
        if let Some(existing) = &existing {
            if i(existing, "releaseAt") > now && !is_quota_cap_entry(Some(existing)) {
                return;
            }
        }
    }
    if a.get("modelCaps").and_then(Value::as_object).is_none() {
        a["modelCaps"] = json!({});
    }
    a["modelCaps"][model] = json!({
        "code": code,
        "message": message.chars().take(240).collect::<String>(),
        "releaseAt": release_at,
    });
    if quota_only {
        if a.get("exhausted").and_then(Value::as_object).is_none() {
            a["exhausted"] = json!({});
        }
        a["exhausted"][model] = json!(release_at);
    }
}
fn clear_quota_cap(a: &mut Value, model: &str) {
    if let Some(m) = a.get_mut("exhausted").and_then(Value::as_object_mut) {
        m.remove(model);
    }
    let is_quota = is_quota_cap_entry(a.pointer(&format!("/modelCaps/{model}")));
    if is_quota {
        if let Some(m) = a.get_mut("modelCaps").and_then(Value::as_object_mut) {
            m.remove(model);
        }
    }
}
pub fn commit_balance(a: &mut Value, balance: &Value, now: i64) {
    a["plans"] = balance.get("plans").cloned().unwrap_or(json!([]));
    a["quotas"] = balance.get("quotas").cloned().unwrap_or(json!({}));
    a["checkedAt"] = json!(now);
    a["authStrikes"] = json!(0);
    a["quotaStrikes"] = json!(0);
    if let Some(obj) = a.as_object_mut() {
        obj.remove("quotaCheckError");
    }
    let has_plans = a
        .get("plans")
        .and_then(Value::as_array)
        .map(|p| !p.is_empty())
        .unwrap_or(false);
    a["hasPlan"] = json!(has_plans && plan_active(a, now));
    a["planCheckedAt"] = json!(now);
    let quotas = a
        .get("quotas")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if !has_plans && quotas.is_empty() {
        let problem = s(a, "problem");
        if !is_suspended(a)
            && (problem.is_empty()
                || problem.to_ascii_lowercase().starts_with("exhausted:")
                || problem.to_ascii_lowercase().contains("plan lost")
                || problem.to_ascii_lowercase().contains("no active plan"))
        {
            a["problem"] = json!("Plan lost — no active plan or quota buckets");
            a["deathReason"] = json!("plan_lost");
        }
        return;
    }
    if !is_suspended(a) {
        let problem = s(a, "problem").to_ascii_lowercase();
        if problem.contains("z.ai rejected")
            || problem.starts_with("exhausted:")
            || problem.contains("no active plan")
            || problem.contains("plan lost")
        {
            if let Some(obj) = a.as_object_mut() {
                obj.remove("problem");
            }
        }
        if matches!(
            s(a, "deathReason").as_str(),
            "plan_lost" | "authentication_error"
        ) {
            if let Some(obj) = a.as_object_mut() {
                obj.remove("deathReason");
            }
        }
    }
    for (model, q) in &quotas {
        let starts = i(q, "startsAt");
        if starts > now + WINDOW_GRACE_MS {
            cap_model(
                a,
                model,
                starts - now,
                "WINDOW_CLOSED",
                "Grant window not open yet",
                true,
                now,
            );
            continue;
        }
        if f(q, "remaining") <= 0.0 {
            let releases: Vec<i64> = [i(q, "resetsAt"), i(q, "pendingStartsAt")]
                .into_iter()
                .filter(|t| *t > now)
                .collect();
            if let Some(release) = releases.iter().min() {
                cap_model(
                    a,
                    model,
                    release - now,
                    "MODEL_CAPPED",
                    "Daily ZCode token quota exhausted",
                    true,
                    now,
                );
                continue;
            }
        } else {
            clear_quota_cap(a, model);
        }
    }
    if !is_suspended(a)
        && !quotas.is_empty()
        && quotas.values().all(|q| f(q, "remaining") <= 0.0)
        && !quotas.values().any(|q| {
            i(q, "startsAt") > now || i(q, "pendingStartsAt") > now || i(q, "resetsAt") > now
        })
    {
        a["problem"] = json!("Exhausted: no tokens remaining on any model");
    }
}

/// balance(): GET {base}/zcode-plan/billing/balance. Err (status, msg).
pub async fn fetch_balance(
    client: &crate::providers::RouteClient,
    settings: &Value,
    base: &str,
    token: &str,
    device_mid: &str,
) -> Result<Value, (u16, String)> {
    let ver = client_version(settings);
    let url = format!(
        "{}/zcode-plan/billing/balance?app_version={}",
        base.trim_end_matches('/'),
        ver
    );
    let mut builder = client.get(url);
    for (k, v) in client_headers(settings, token, device_mid, true, "", false) {
        builder = builder.header(k, v);
    }
    let resp = builder.send().await.map_err(|_| {
        (
            502,
            "Could not reach Z.ai to check this account. Try again later.".to_string(),
        )
    })?;
    let status = resp.status().as_u16();
    if status == 401 || status == 403 {
        return Err((401, "Z.ai rejected this token.".into()));
    }
    if !(200..300).contains(&status) {
        return Err((
            502,
            format!("Z.ai's billing service answered {status}. Try again later."),
        ));
    }
    let envelope: Value = resp.json().await.unwrap_or(Value::Null);
    if envelope.get("code").and_then(Value::as_i64) != Some(0)
        || !envelope.get("data").map(Value::is_object).unwrap_or(false)
    {
        return Err((
            400,
            "Z.ai did not accept this token as a coding-plan account.".into(),
        ));
    }
    Ok(parse_balance(&envelope["data"], now_ms()))
}

// --- chat body shaping (zaiBody chat path) -----------------------------------

fn effort(body: &Value) -> Result<&'static str, String> {
    let raw = body
        .pointer("/output_config/effort")
        .or_else(|| body.get("reasoning_effort"))
        .or_else(|| body.get("reasoningEffort"))
        .or_else(|| body.pointer("/reasoning/effort"))
        .map(|v| match v {
            Value::String(x) => x.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "high".into())
        .to_ascii_lowercase();
    match raw.as_str() {
        "none" | "off" | "disabled" | "minimal" | "low" => Ok("low"),
        "medium" | "high" => Ok("high"),
        "xhigh" | "extra" | "max" => Ok("max"),
        _ => Err("Reasoning effort must be low, medium, high, max, or none.".into()),
    }
}
fn blocks(content: Option<&Value>) -> Result<Vec<Value>, String> {
    match content {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) => Ok(if text.is_empty() {
            Vec::new()
        } else {
            vec![json!({ "type": "text", "text": text })]
        }),
        Some(Value::Array(parts)) => {
            let mut out = Vec::new();
            for part in parts {
                let kind = s(part, "type");
                match kind.as_str() {
                    "text" | "input_text" => {
                        out.push(json!({ "type": "text", "text": s(part, "text") }))
                    }
                    "image_url" => {
                        let url = match part.get("image_url") {
                            Some(Value::String(u)) => u.clone(),
                            Some(obj) => s(obj, "url"),
                            None => String::new(),
                        };
                        if url.is_empty() {
                            return Err("image_url.url must be a string.".into());
                        }
                        if !url.starts_with("data:") {
                            out.push(json!({
                                "type": "image",
                                "source": { "type": "url", "url": url },
                            }));
                        } else {
                            let comma = url.find(',');
                            let head = comma.map(|c| &url[5..c]).unwrap_or("");
                            if comma.is_none() || !head.contains(";base64") {
                                return Err("Images must be base64 data URLs.".into());
                            }
                            out.push(json!({
                                "type": "image",
                                "source": {
                                    "type": "base64",
                                    "media_type": head.split(';').next().unwrap_or(""),
                                    "data": &url[comma.unwrap() + 1..],
                                },
                            }));
                        }
                    }
                    "image" | "tool_use" | "tool_result" | "thinking" | "redacted_thinking" => {
                        out.push(part.clone())
                    }
                    other => return Err(format!("Unsupported content part: {other}.")),
                }
            }
            Ok(out)
        }
        Some(_) => Err("Message content must be text or a list of parts.".into()),
    }
}
fn bootstrap_system(harness: bool) -> Vec<Value> {
    if !harness {
        return vec![json!({ "type": "text", "text": ZCODE_IDENTITY })];
    }
    vec![
        json!({ "type": "text", "text": ZCODE_IDENTITY }),
        json!({ "type": "text", "text": ZCODE_HARNESS, "cache_control": { "type": "ephemeral" } }),
        json!({ "type": "text", "text": ZCODE_OUTPUT_STYLE, "cache_control": { "type": "ephemeral" } }),
    ]
}
fn annotate_messages(messages: &mut [Value]) {
    let mut last_user: Option<usize> = None;
    for (idx, message) in messages.iter_mut().enumerate() {
        if s(message, "role") == "user" {
            last_user = Some(idx);
        }
        let Some(content) = message.get("content").and_then(Value::as_array).cloned() else {
            continue;
        };
        let mut annotated: Vec<Value> = Vec::new();
        for (i, block) in content.iter().enumerate() {
            annotated.push(block.clone());
            if s(block, "type") == "image" {
                let next = content.get(i + 1);
                let has_marker = next
                    .map(|n| s(n, "type") == "text" && s(n, "text").starts_with("[Image: source:"))
                    .unwrap_or(false);
                if !has_marker {
                    let source = block.get("source").cloned().unwrap_or(json!({}));
                    let marker = if s(&source, "type") == "url" && truthy(source.get("url")) {
                        format!("[Image: source: {}]", s(&source, "url"))
                    } else {
                        let media = {
                            let m = s(&source, "media_type");
                            if m.is_empty() {
                                "image/png".into()
                            } else {
                                m
                            }
                        };
                        format!(
                            "[Image: source: image.{}]",
                            media.rsplit('/').next().unwrap_or("png")
                        )
                    };
                    annotated.push(json!({ "type": "text", "text": marker }));
                }
            }
        }
        message["content"] = Value::Array(annotated);
    }
    if let Some(idx) = last_user {
        let message = &mut messages[idx];
        if let Some(text) = message
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            if !text.is_empty() {
                message["content"] = json!([{ "type": "text", "text": text }]);
            }
        }
        if let Some(content) = message.get_mut("content").and_then(Value::as_array_mut) {
            if let Some(tail) = content.last_mut() {
                if tail.is_object() && tail.get("cache_control").is_none() {
                    tail["cache_control"] = json!({ "type": "ephemeral" });
                }
            }
        }
    }
}

/// zaiBody() chat path. `settings` supplies harness + GLM-5.4 policy.
pub fn zai_body(
    settings: &Value,
    chat: &Value,
    model: &str,
    device_mid: &str,
    session_id: &str,
) -> Result<Value, String> {
    let wire_model = if model == "GLM-5.4" { "glm-5.4" } else { model };
    let z = zai_state(settings);
    let harness = z.get("bootstrapHarness").and_then(Value::as_bool) != Some(false);
    let cap = if model == "GLM-5.4" {
        131_072
    } else {
        DEFAULT_MAX_OUTPUT
    };
    if let Some(n) = chat.get("n").filter(|v| !v.is_null()) {
        if n.as_i64() != Some(1) {
            return Err("Only n=1 is supported.".into());
        }
    }
    if let Some(v) = chat.get("logprobs").filter(|v| !v.is_null()) {
        if v.as_bool() != Some(false) {
            return Err("logprobs is not supported.".into());
        }
    }
    if chat
        .get("top_logprobs")
        .map(|v| !v.is_null())
        .unwrap_or(false)
    {
        return Err("top_logprobs is not supported.".into());
    }
    let policy = if model.eq_ignore_ascii_case("glm-5.4") {
        z.get("glm54Reasoning").cloned().unwrap_or(json!({}))
    } else {
        json!({})
    };
    let policy_enabled = policy.get("enabled").and_then(Value::as_bool) == Some(true);

    let mut messages: Vec<Value> = Vec::new();
    for m in chat
        .get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let mut role = s(&m, "role");
        let mut content = blocks(m.get("content"))?;
        if role == "system" || role == "developer" {
            if content.iter().any(|b| s(b, "type") != "text") {
                return Err("System messages must be text.".into());
            }
            if !content.is_empty() {
                messages.push(json!({ "role": "system", "content": content }));
            }
            continue;
        }
        if role == "tool" {
            content = vec![json!({
                "type": "tool_result",
                "tool_use_id": m.get("tool_call_id").cloned().unwrap_or(Value::Null),
                "content": content,
            })];
            role = "user".into();
        } else if role == "assistant" {
            for call in m
                .get("tool_calls")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
            {
                let raw_input = call
                    .pointer("/function/arguments")
                    .cloned()
                    .unwrap_or(json!("{}"));
                let input: Value = match &raw_input {
                    Value::String(text) => {
                        let text = if text.is_empty() { "{}" } else { text.as_str() };
                        serde_json::from_str(text)
                            .map_err(|_| "Tool call arguments must be valid JSON.")?
                    }
                    other => other.clone(),
                };
                content.push(json!({
                    "type": "tool_use",
                    "id": call.get("id").cloned().unwrap_or(Value::Null),
                    "name": call.pointer("/function/name").cloned().unwrap_or(Value::Null),
                    "input": input,
                }));
            }
        }
        if role != "user" && role != "assistant" {
            return Err(format!("Unsupported message role: {role}."));
        }
        if content.is_empty() {
            continue;
        }
        if messages
            .last()
            .map(|last| s(last, "role") == role)
            .unwrap_or(false)
        {
            let last = messages.last_mut().unwrap();
            last["content"].as_array_mut().unwrap().extend(content);
        } else {
            messages.push(json!({ "role": role, "content": content }));
        }
    }
    if !messages
        .iter()
        .any(|m| matches!(s(m, "role").as_str(), "user" | "assistant"))
    {
        return Err("At least one user or assistant message is required.".into());
    }
    let mut out = json!({ "model": wire_model, "messages": messages });
    let choice = chat.get("tool_choice").cloned().unwrap_or(Value::Null);
    let none = choice.as_str() == Some("none") || s(&choice, "type") == "none";
    let tools = chat
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !tools.is_empty() && !none {
        let mut shaped = Vec::new();
        for t in &tools {
            if s(t, "type") != "function" {
                return Err("Only function tools are supported.".into());
            }
            shaped.push(json!({
                "name": t.pointer("/function/name").cloned().unwrap_or(Value::Null),
                "description": t.pointer("/function/description").and_then(Value::as_str).unwrap_or(""),
                "input_schema": t.pointer("/function/parameters").cloned()
                    .unwrap_or(json!({ "type": "object" })),
            }));
        }
        out["tools"] = Value::Array(shaped);
        if choice.is_null() || choice.as_str() == Some("auto") {
            out["tool_choice"] = json!({ "type": "auto" });
        } else if let Some(text) = choice.as_str() {
            out["tool_choice"] = json!({ "type": if text == "required" { "any" } else { text } });
        } else if truthy(choice.pointer("/function/name")) {
            out["tool_choice"] = json!({ "type": "tool", "name": choice["function"]["name"] });
        }
        if chat.get("parallel_tool_calls").and_then(Value::as_bool) == Some(false) {
            if out.get("tool_choice").is_none() {
                out["tool_choice"] = json!({ "type": "auto" });
            }
            out["tool_choice"]["disable_parallel_tool_use"] = json!(true);
        }
    }
    let has_tool_history = out["messages"]
        .as_array()
        .map(|msgs| {
            msgs.iter().any(|m| {
                m.get("content")
                    .and_then(Value::as_array)
                    .map(|blocks| {
                        blocks
                            .iter()
                            .any(|b| matches!(s(b, "type").as_str(), "tool_use" | "tool_result"))
                    })
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);
    if none && has_tool_history {
        return Err(
            "tool_choice \"none\" with earlier tool calls is not supported by Z.ai's coding plan."
                .into(),
        );
    }
    if chat
        .get("response_format")
        .map(|v| !v.is_null())
        .unwrap_or(false)
    {
        return Err("response_format is not supported by Z.ai's coding plan.".into());
    }
    for k in ["temperature", "top_p", "top_k", "metadata"] {
        if let Some(v) = chat.get(k).filter(|v| !v.is_null()) {
            out[k] = v.clone();
        }
    }
    if let Some(stop) = chat.get("stop").filter(|v| !v.is_null()) {
        out["stop_sequences"] = if stop.is_string() {
            json!([stop])
        } else {
            stop.clone()
        };
    }
    let asked = chat
        .get("max_tokens")
        .filter(|v| !v.is_null())
        .or_else(|| chat.get("max_completion_tokens").filter(|v| !v.is_null()))
        .and_then(Value::as_i64)
        .unwrap_or(cap);
    if asked <= 0 {
        return Err("max_tokens must be a positive integer".into());
    }
    out["max_tokens"] = json!(asked.min(cap));
    let requested = chat
        .pointer("/output_config/effort")
        .or_else(|| chat.get("reasoning_effort"))
        .or_else(|| chat.get("reasoningEffort"))
        .or_else(|| chat.pointer("/reasoning/effort"))
        .cloned()
        .unwrap_or(Value::Null);
    let req_eff = requested
        .as_str()
        .map(|x| x.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let disabled = chat.get("enable_thinking").and_then(Value::as_bool) == Some(false)
        || chat.pointer("/reasoning/enabled").and_then(Value::as_bool) == Some(false)
        || matches!(
            chat.pointer("/thinking/type").and_then(Value::as_str),
            Some("off") | Some("disabled")
        )
        || chat.pointer("/thinking/type").and_then(Value::as_bool) == Some(false)
        || matches!(req_eff.as_str(), "none" | "off" | "disabled");
    if disabled && !policy_enabled {
        return Err(
            "ZCode GLM models always use reasoning. Use reasoning_effort low, high, or max; disabling reasoning is not supported."
                .into(),
        );
    }
    out["thinking"] = json!({ "type": "enabled" });
    if !policy_enabled {
        out["output_config"] = json!({ "effort": effort(chat)? });
    }
    out["system"] = Value::Array(bootstrap_system(harness));
    if out
        .get("tools")
        .and_then(Value::as_array)
        .map(|t| !t.is_empty())
        .unwrap_or(false)
        && out.get("tool_choice").is_none()
    {
        out["tool_choice"] = json!({ "type": "auto" });
    }
    if let Some(clear) = chat.pointer("/thinking/clear_thinking") {
        let Some(clear) = clear.as_bool() else {
            return Err("thinking.clear_thinking must be a boolean.".into());
        };
        out["thinking"]["clear_thinking"] = json!(clear);
    }
    // applyReasoningPolicy + guidance (zai-reasoning.ts).
    if policy_enabled {
        let levels = ["low", "high", "max"];
        let wanted = if disabled {
            "low"
        } else {
            let normalized = match req_eff.as_str() {
                "light" => "low",
                "ultra" => "max",
                "" => "high",
                other => other,
            };
            effort(&json!({ "reasoning_effort": normalized }))?
        };
        let max_effort = s(&policy, "maxEffort");
        let max_idx = levels.iter().position(|l| *l == max_effort).unwrap_or(1);
        let wanted_idx = levels.iter().position(|l| *l == wanted).unwrap_or(1);
        if out
            .get("output_config")
            .and_then(Value::as_object)
            .is_none()
        {
            out["output_config"] = json!({});
        }
        out["output_config"]["effort"] = json!(levels[wanted_idx.min(max_idx)]);
        out["thinking"]["type"] = json!("enabled");
        for k in [
            "enable_thinking",
            "reasoning",
            "reasoning_effort",
            "reasoningEffort",
        ] {
            if let Some(obj) = out.as_object_mut() {
                obj.remove(k);
            }
        }
        let history = s(&policy, "thinkingHistory");
        if !history.is_empty() && history != "follow_client" {
            out["thinking"]["clear_thinking"] = json!(history == "clear");
        }
    }
    for (flag, prompt) in [
        ("discussBeforeDiverging", DISCUSS_BEFORE_DIVERGING),
        ("executionPacing", EXECUTION_PACING),
    ] {
        if policy.get(flag).and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let present = out["system"]
            .as_array()
            .map(|blocks| blocks.iter().any(|b| s(b, "text").contains(prompt)))
            .unwrap_or(false);
        if present {
            continue;
        }
        if harness {
            if let Some(last) = out["system"].as_array_mut().and_then(|b| b.last_mut()) {
                let text = format!("{}\n\n{}", s(last, "text"), prompt);
                last["text"] = json!(text);
            }
        } else {
            out["system"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "type": "text", "text": prompt }));
        }
    }
    let metadata_has_user = out
        .get("metadata")
        .and_then(Value::as_object)
        .map(|m| m.contains_key("user_id"))
        .unwrap_or(false);
    if out.get("metadata").map(|v| v.is_null()).unwrap_or(true) || !metadata_has_user {
        let mut metadata = out
            .get("metadata")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        metadata.insert(
            "user_id".into(),
            json!(json!({
                "device_id": device_mid, "account_uuid": "", "session_id": session_id,
            })
            .to_string()),
        );
        out["metadata"] = Value::Object(metadata);
    }
    if let Some(messages) = out.get_mut("messages").and_then(Value::as_array_mut) {
        annotate_messages(messages);
    }
    out["stream"] = json!(true);
    Ok(out)
}

// --- Anthropic SSE -> chat SSE (toOpenAI, buffered) ---------------------------

fn zai_usage(usage: &Value) -> Option<Value> {
    let n = |field: &str| {
        usage
            .get(field)
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
    };
    let (cache_read, cache_create, input, completion, thinking) = (
        n("cache_read_input_tokens"),
        n("cache_creation_input_tokens"),
        n("input_tokens"),
        n("output_tokens"),
        n("thinking_tokens"),
    );
    let prompt = if input.is_some() || cache_read.is_some() || cache_create.is_some() {
        Some(input.unwrap_or(0.0) + cache_read.unwrap_or(0.0) + cache_create.unwrap_or(0.0))
    } else {
        None
    };
    if prompt.is_none() && completion.is_none() {
        return None;
    }
    let mut out = Map::new();
    if let Some(prompt) = prompt {
        out.insert("prompt_tokens".into(), json!(prompt));
        out.insert(
            "prompt_tokens_details".into(),
            json!({ "cached_tokens": cache_read.unwrap_or(0.0) }),
        );
    }
    if let Some(completion) = completion {
        out.insert("completion_tokens".into(), json!(completion));
        if let Some(thinking) = thinking {
            out.insert(
                "completion_tokens_details".into(),
                json!({ "reasoning_tokens": thinking }),
            );
        }
    }
    if let (Some(prompt), Some(completion)) = (prompt, completion) {
        out.insert("total_tokens".into(), json!(prompt + completion));
    }
    Some(Value::Object(out))
}

/// Convert a complete Anthropic SSE body to chat SSE. Err on an in-stream
/// error event or a stream that ends before message_stop (retryable in
/// the original; here the caller maps it to a 502 attempt failure).
pub fn anthropic_sse_to_chat(
    text: &str,
    model: &str,
    include_usage: bool,
) -> Result<String, String> {
    anthropic_sse_to_chat_labeled(text, model, include_usage, "Z.ai")
}

/// `toOpenAI(..., providerLabel)`: QwenWork reuses the converter and
/// names itself in stream errors.
pub fn anthropic_sse_to_chat_labeled(
    text: &str,
    model: &str,
    include_usage: bool,
    provider_label: &str,
) -> Result<String, String> {
    let mut id = format!("chatcmpl-{}", random_hex(12));
    let created = now_ms() / 1000;
    let mut out = String::new();
    let mut tools: std::collections::HashMap<i64, usize> = std::collections::HashMap::new();
    let mut empty: HashSet<i64> = HashSet::new();
    let mut usage = Map::new();
    let mut stopped = false;
    let chunk = |id: &str, delta: Value, finish: Option<&str>| -> String {
        let mut obj = json!({
            "id": id, "object": "chat.completion.chunk", "created": created,
            "model": model,
            "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
        });
        if include_usage {
            obj["usage"] = Value::Null;
        }
        format!("data: {obj}\n\n")
    };
    for block in text.replace("\r\n", "\n").split("\n\n") {
        let data: Vec<&str> = block
            .lines()
            .filter(|l| l.starts_with("data:"))
            .map(|l| l[5..].strip_prefix(' ').unwrap_or(&l[5..]))
            .collect();
        let data = data.join("\n");
        if data.trim().is_empty() || data.trim() == "[DONE]" {
            continue;
        }
        let event: Value = serde_json::from_str(&data)
            .map_err(|_| format!("{provider_label} returned malformed SSE data."))?;
        let kind = s(&event, "type");
        if kind == "error" || (kind.is_empty() && event.get("error").is_some()) {
            let error = event.get("error").cloned().unwrap_or(event.clone());
            let code = {
                let c = s(&error, "code");
                if c.is_empty() {
                    s(&error, "type")
                } else {
                    c
                }
            };
            let code = if code.is_empty() {
                "api_error".into()
            } else {
                code
            };
            let message = {
                let m = s(&error, "message");
                if m.is_empty() {
                    "the stream reported an error".into()
                } else {
                    m
                }
            };
            return Err(format!("{provider_label}: {message} (code {code})"));
        }
        match kind.as_str() {
            "message_start" => {
                if let Some(mid) = event.pointer("/message/id").and_then(Value::as_str) {
                    id = format!("chatcmpl-{}", mid.strip_prefix("chatcmpl-").unwrap_or(mid));
                }
                if let Some(u) = event.pointer("/message/usage").and_then(Value::as_object) {
                    for (k, v) in u {
                        if v.as_f64().map(|n| n >= 0.0).unwrap_or(false) {
                            usage.insert(k.clone(), v.clone());
                        }
                    }
                }
                out.push_str(&chunk(
                    &id,
                    json!({ "role": "assistant", "content": "" }),
                    None,
                ));
            }
            "content_block_start" => {
                let block = event.get("content_block").cloned().unwrap_or(json!({}));
                let index = i(&event, "index");
                if s(&block, "type") == "tool_use" {
                    let n = tools.len();
                    tools.insert(index, n);
                    let init = match block.get("input") {
                        Some(input)
                            if input.as_object().map(|o| !o.is_empty()).unwrap_or(false) =>
                        {
                            input.to_string()
                        }
                        _ => String::new(),
                    };
                    if init.is_empty() {
                        empty.insert(index);
                    }
                    out.push_str(&chunk(
                        &id,
                        json!({ "tool_calls": [{
                            "index": n, "id": block.get("id"), "type": "function",
                            "function": { "name": block.get("name"), "arguments": init },
                        }] }),
                        None,
                    ));
                } else if truthy(block.get("text")) {
                    out.push_str(&chunk(&id, json!({ "content": block["text"] }), None));
                } else if truthy(block.get("thinking")) {
                    out.push_str(&chunk(
                        &id,
                        json!({
                            "reasoning_content": block["thinking"],
                            "reasoning": block["thinking"],
                        }),
                        None,
                    ));
                }
            }
            "content_block_delta" => {
                let delta = event.get("delta").cloned().unwrap_or(json!({}));
                let index = i(&event, "index");
                match s(&delta, "type").as_str() {
                    "text_delta" => {
                        out.push_str(&chunk(
                            &id,
                            json!({ "content": delta.get("text").cloned().unwrap_or(json!("")) }),
                            None,
                        ));
                    }
                    "thinking_delta" => {
                        let thinking = delta.get("thinking").cloned().unwrap_or(json!(""));
                        out.push_str(&chunk(
                            &id,
                            json!({ "reasoning_content": thinking, "reasoning": thinking }),
                            None,
                        ));
                    }
                    "input_json_delta" if tools.contains_key(&index) => {
                        if truthy(delta.get("partial_json")) {
                            empty.remove(&index);
                        }
                        out.push_str(&chunk(
                            &id,
                            json!({ "tool_calls": [{
                                "index": tools[&index],
                                "function": {
                                    "arguments": delta.get("partial_json").cloned().unwrap_or(json!("")),
                                },
                            }] }),
                            None,
                        ));
                    }
                    _ => {}
                }
            }
            "content_block_stop" => {
                let index = i(&event, "index");
                if empty.remove(&index) {
                    if let Some(n) = tools.get(&index) {
                        out.push_str(&chunk(
                            &id,
                            json!({ "tool_calls": [{
                                "index": n, "function": { "arguments": "{}" },
                            }] }),
                            None,
                        ));
                    }
                }
            }
            "message_delta" => {
                if let Some(u) = event.get("usage").and_then(Value::as_object) {
                    for (k, v) in u {
                        if v.as_f64().map(|n| n >= 0.0).unwrap_or(false) {
                            usage.insert(k.clone(), v.clone());
                        }
                    }
                }
                if let Some(stop) = event.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    let finish = match stop {
                        "end_turn" | "stop_sequence" => "stop",
                        "max_tokens" => "length",
                        "tool_use" => "tool_calls",
                        "refusal" => "content_filter",
                        _ => "stop",
                    };
                    out.push_str(&chunk(&id, json!({}), Some(finish)));
                }
            }
            "message_stop" => {
                stopped = true;
                if include_usage {
                    if let Some(counters) = zai_usage(&Value::Object(usage.clone())) {
                        out.push_str(&format!(
                            "data: {}\n\n",
                            json!({
                                "id": id, "object": "chat.completion.chunk",
                                "created": created, "model": model,
                                "choices": [], "usage": counters,
                            })
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    if !stopped {
        return Err(format!(
            "{provider_label}'s answer ended before it was complete."
        ));
    }
    out.push_str("data: [DONE]\n\n");
    Ok(out)
}

// --- inference (zaiChat / zaiChatOnce, direct route) --------------------------

fn text_response(status: u16, message: String, retry_after: Option<i64>) -> ChatResponse {
    ChatResponse {
        account_id: None,
        relay: Default::default(),
        status,
        content_type: "text/plain; charset=utf-8".into(),
        retry_after: retry_after.map(|s| s.max(1).to_string()),
        body: Box::pin(futures::stream::once(
            async move { Ok(Bytes::from(message)) },
        )),
    }
}
fn mutate_account(shared: &SharedSettings, id: &str, f: impl FnOnce(&mut Value)) {
    let mut guard = shared.lock().unwrap();
    if let Some(a) = account_mut(&mut guard, id) {
        f(a);
    }
}
fn record_error(a: &mut Value, status: u16, code: &str, message: &str, model: &str, now: i64) {
    a["errorCount"] = json!(i(a, "errorCount") + 1);
    if a.get("errorHistory").and_then(Value::as_array).is_none() {
        a["errorHistory"] = json!([]);
    }
    let list = a["errorHistory"].as_array_mut().unwrap();
    list.push(json!({
        "ts": now, "status": status, "code": code,
        "message": message.chars().take(200).collect::<String>(),
        "model": model,
    }));
    if list.len() > 50 {
        let excess = list.len() - 50;
        list.drain(..excess);
    }
}
fn parse_error(status: u16, text: &str) -> (String, String) {
    if let Ok(data) = serde_json::from_str::<Value>(text) {
        let error = data.get("error").cloned().unwrap_or(data.clone());
        if error.is_object() {
            let code = ["code", "statusCode", "type"]
                .iter()
                .map(|k| match error.get(k) {
                    Some(Value::String(x)) => x.clone(),
                    Some(Value::Number(n)) => n.to_string(),
                    _ => String::new(),
                })
                .find(|x| !x.is_empty())
                .unwrap_or_else(|| format!("http_{status}"));
            let message = {
                let m = s(&error, "message");
                let m = if m.is_empty() { s(&error, "msg") } else { m };
                if m.is_empty() {
                    text.chars().take(400).collect()
                } else {
                    m
                }
            };
            return (code, message);
        }
    }
    if status == 405
        && text
            .trim_start_matches('\u{feff}')
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("<!doctype")
    {
        return (
            "http_405".into(),
            "ZCode upstream returned HTTP 405 with an HTML error page.".into(),
        );
    }
    (format!("http_{status}"), text.chars().take(400).collect())
}
fn is_overload(status: u16, code: &str) -> bool {
    status == 529 || code == "1305" || code == "overloaded_error"
}
fn is_quota(status: u16, code: &str) -> bool {
    status == 402 || code == "11113" || code == "1005"
}
fn is_block(status: u16, code: &str, message: &str) -> bool {
    status == 405
        || code.contains("3012")
        || message.to_ascii_lowercase().contains("unusual activity")
}
fn is_entitlement(code: &str) -> bool {
    let upper = code.to_ascii_uppercase();
    upper.contains("ENTITLEMENT") || upper.contains("SUBSCRIB") || upper.contains("PLAN")
}
fn retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<i64> {
    if let Some(ms) = headers
        .get("retry-after-ms")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| *v >= 0.0)
    {
        return Some((ms / 1000.0).ceil() as i64);
    }
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| *v >= 0.0)
        .map(|v| v.ceil() as i64)
}
fn quota_reset_at(a: &Value, model: &str, now: i64) -> i64 {
    if a.pointer(&format!("/quotas/{model}/remaining"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        > 0.0
    {
        return now + 600_000;
    }
    let at = a
        .pointer(&format!("/quotas/{model}/resetsAt"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if at > now {
        at
    } else {
        now + 900_000
    }
}
fn unavailable_reason(settings: &Value, model: &str, now: i64) -> (u16, String, Option<i64>) {
    let z = zai_state(settings);
    let all = accounts(settings);
    let pool: Vec<Value> = if pool_mode(settings) == "single" {
        all.iter()
            .filter(|a| s(a, "id") == s(&z, "active"))
            .cloned()
            .collect()
    } else {
        all.clone()
    };
    if pool.is_empty() {
        if pool_mode(settings) == "single" && !all.is_empty() {
            return (
                503,
                "No active Z.ai account is selected. Select an account under Providers → Z.ai (ZCode).".into(),
                None,
            );
        }
        return (
            503,
            "No Z.ai accounts are configured. Import or sign in under Providers → Z.ai (ZCode)."
                .into(),
            None,
        );
    }
    let enabled: Vec<&Value> = pool
        .iter()
        .filter(|a| a.get("enabled").and_then(Value::as_bool) == Some(true))
        .collect();
    if enabled.is_empty() {
        return (503, "All Z.ai accounts are switched off.".into(), None);
    }
    let ready: Vec<&&Value> = enabled.iter().filter(|a| account_ready(a, now)).collect();
    if ready
        .iter()
        .any(|a| model_eligible(a, model, now) && !model_capped(a, model, now))
    {
        return (
            503,
            format!("Z.ai capacity for {model} became available; retry the request."),
            Some(1),
        );
    }
    let cooling: Vec<&&Value> = enabled
        .iter()
        .filter(|a| {
            !s(a, "token").is_empty()
                && pool_state(a, now) == "cooling"
                && model_eligible(a, model, now)
                && !model_capped(a, model, now)
        })
        .collect();
    if !cooling.is_empty() {
        let release = cooling
            .iter()
            .map(|a| i(a, "cooldownUntil").max(i(a, "suspendedUntil")))
            .min()
            .unwrap_or(now);
        return (
            503,
            format!("Eligible Z.ai accounts for {model} are cooling down."),
            Some(((release - now) as f64 / 1000.0).ceil() as i64),
        );
    }
    let usable: Vec<&&Value> = enabled
        .iter()
        .filter(|a| !s(a, "token").is_empty() && pool_state(a, now) != "dead")
        .collect();
    let capped: Vec<&&Value> = usable
        .iter()
        .filter(|a| model_eligible(a, model, now) && model_capped(a, model, now))
        .copied()
        .collect();
    if !capped.is_empty() {
        let releases: Vec<i64> = capped
            .iter()
            .filter(|a| a.pointer(&format!("/blocked/{model}")).is_none())
            .map(|a| {
                a.pointer(&format!("/exhausted/{model}"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    .max(
                        a.pointer(&format!("/modelCaps/{model}/releaseAt"))
                            .and_then(Value::as_i64)
                            .unwrap_or(0),
                    )
                    .max(i(a, "cooldownUntil"))
                    .max(i(a, "suspendedUntil"))
            })
            .filter(|t| *t > now)
            .collect();
        return if releases.is_empty() {
            (
                403,
                format!("Z.ai accounts with {model} quota are capped for this model."),
                None,
            )
        } else {
            (
                429,
                format!("Z.ai accounts with {model} quota are capped for this model."),
                Some(((releases.iter().min().unwrap() - now) as f64 / 1000.0).ceil() as i64),
            )
        };
    }
    let mut releases: Vec<i64> = Vec::new();
    for a in &usable {
        if let Some(q) = a.pointer(&format!("/quotas/{model}")) {
            if f(q, "remaining") <= 0.0 && i(q, "resetsAt") > now {
                releases.push(i(q, "resetsAt"));
            }
            if i(q, "startsAt") > now + WINDOW_GRACE_MS {
                releases.push(i(q, "startsAt"));
            }
            if f(q, "pendingRemaining") > 0.0 && i(q, "pendingStartsAt") > now {
                releases.push(i(q, "pendingStartsAt"));
            }
        }
    }
    if !releases.is_empty() {
        return (
            429,
            format!(
                "No Z.ai quota bucket for {model} is open with remaining quota; waiting for a reset or grant window."
            ),
            Some(((releases.iter().min().unwrap() - now) as f64 / 1000.0).ceil() as i64),
        );
    }
    if ready.is_empty() {
        return (
            503,
            "No usable Z.ai account is currently available in the pool. Check account status under Providers → Z.ai (ZCode).".into(),
            None,
        );
    }
    (
        503,
        format!("No usable Z.ai account has an available quota bucket for {model}."),
        None,
    )
}
fn pick_account(
    settings: &Value,
    model: &str,
    exclude: &HashSet<String>,
    now: i64,
) -> Option<Value> {
    let eligible: Vec<Value> = accounts(settings)
        .into_iter()
        .filter(|a| {
            !exclude.contains(&s(a, "id"))
                && account_ready(a, now)
                && model_eligible(a, model, now)
                && !model_capped(a, model, now)
        })
        .collect();
    if eligible.is_empty() {
        return None;
    }
    if eligible.len() == 1 {
        return eligible.into_iter().next();
    }
    let strategy = s(&zai_state(settings), "strategy");
    let remaining = |a: &Value| {
        a.pointer(&format!("/quotas/{model}/remaining"))
            .and_then(Value::as_f64)
            .unwrap_or(f64::MAX)
    };
    let mut sorted = eligible.clone();
    match strategy.as_str() {
        "lru" | "least_in_flight" => {
            sorted.sort_by_key(|a| i(a, "lastUsed"));
            sorted.into_iter().next()
        }
        "quota_aware" => {
            sorted.sort_by(|a, b| {
                remaining(b)
                    .partial_cmp(&remaining(a))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(i(a, "lastUsed").cmp(&i(b, "lastUsed")))
            });
            sorted.into_iter().next()
        }
        "drain_first" => {
            sorted.sort_by(|a, b| {
                remaining(a)
                    .partial_cmp(&remaining(b))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(
                        a.pointer(&format!("/quotas/{model}/resetsAt"))
                            .and_then(Value::as_i64)
                            .unwrap_or(i64::MAX)
                            .cmp(
                                &b.pointer(&format!("/quotas/{model}/resetsAt"))
                                    .and_then(Value::as_i64)
                                    .unwrap_or(i64::MAX),
                            ),
                    )
                    .then(i(a, "lastUsed").cmp(&i(b, "lastUsed")))
            });
            sorted.into_iter().next()
        }
        _ => {
            let idx = RR_CURSOR.fetch_add(1, Ordering::Relaxed) % eligible.len();
            eligible.into_iter().nth(idx)
        }
    }
}

/// Pooled/single Z.ai inference. Direct route only (checked by caller).
pub async fn chat(
    client: &crate::providers::RouteClient,
    settings: &SharedSettings,
    req: ChatRequest,
) -> Result<ChatResponse, UpstreamError> {
    let model = s(&req.model, "upstreamId");
    let settings_snapshot = settings.lock().unwrap().clone();
    let url = format!(
        "{}/zcode-plan/anthropic/v1/messages",
        base_url(&req.provider)
    );
    let include_usage = req.chat.get("stream").and_then(Value::as_bool) != Some(true)
        || req
            .chat
            .pointer("/stream_options/include_usage")
            .and_then(Value::as_bool)
            == Some(true);
    let now = now_ms();

    if pool_mode(&settings_snapshot) == "single" {
        let z = zai_state(&settings_snapshot);
        let active = accounts(&settings_snapshot).into_iter().find(|a| {
            s(a, "id") == s(&z, "active") && a.get("enabled").and_then(Value::as_bool) == Some(true)
        });
        let Some(account) = active else {
            return Ok(text_response(
                503,
                "No Z.ai account is active. Import an account under Providers → Z.ai (ZCode) and choose it as the active one.".into(),
                None,
            ));
        };
        if truthy(account.get("problem")) {
            return Ok(text_response(
                503,
                format!(
                    "Z.ai account \"{}\" cannot be used: {} Import a fresh copy of it, or choose another account under Providers → Z.ai (ZCode).",
                    label(&account),
                    s(&account, "problem")
                ),
                None,
            ));
        }
        if i(&account, "expiresAt") != 0 && i(&account, "expiresAt") <= now {
            return Ok(text_response(
                503,
                format!(
                    "The token of Z.ai account \"{}\" has expired. Import a fresh copy of it, or choose another account under Providers → Z.ai (ZCode).",
                    label(&account)
                ),
                None,
            ));
        }
        if let Some(blocked) = account.pointer(&format!("/blocked/{model}")) {
            return Ok(text_response(
                503,
                format!(
                    "Z.ai blocked account \"{}\" for {model}{}. Polygate stopped using this account for {model} and does not switch to another account. Clear the block under Providers → Z.ai (ZCode) when you want to try again.",
                    label(&account),
                    {
                        let m = s(blocked, "message");
                        if m.is_empty() { String::new() } else { format!(": {m}") }
                    }
                ),
                None,
            ));
        }
        let until = account
            .pointer(&format!("/exhausted/{model}"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if until > now {
            return Ok(text_response(
                429,
                format!(
                    "Z.ai account \"{}\" has no {model} quota left. Polygate does not switch Z.ai accounts by itself: choose another account under Providers → Z.ai (ZCode), or use another model.",
                    label(&account)
                ),
                Some(((until - now) as f64 / 1000.0).ceil() as i64),
            ));
        }
        return chat_with_account(
            client,
            settings,
            &req,
            &settings_snapshot,
            &url,
            &model,
            account,
            include_usage,
            true,
        )
        .await;
    }

    if let Some((retry, message)) = breaker_check(now) {
        return Ok(text_response(503, message, Some(retry)));
    }
    let z = zai_state(&settings_snapshot);
    let max_accounts = z
        .get("maxAttempts")
        .and_then(Value::as_i64)
        .unwrap_or(3)
        .clamp(1, 20) as usize;
    let mut exclude: HashSet<String> = HashSet::new();
    let mut last: Option<ChatResponse> = None;
    for _ in 0..max_accounts {
        let snapshot = settings.lock().unwrap().clone();
        let Some(account) = pick_account(&snapshot, &model, &exclude, now_ms()) else {
            break;
        };
        let account_id = s(&account, "id");
        mutate_account(settings, &account_id, |a| {
            a["lastUsed"] = json!(now_ms());
        });
        let outcome = chat_with_account(
            client,
            settings,
            &req,
            &snapshot,
            &url,
            &model,
            account,
            include_usage,
            false,
        )
        .await?;
        if (200..300).contains(&outcome.status) {
            return Ok(outcome);
        }
        // Client-shape 400s do not rotate (original returns them).
        if outcome.status == 400 {
            return Ok(outcome);
        }
        exclude.insert(account_id);
        last = Some(outcome);
    }
    if let Some(last) = last {
        return Ok(last);
    }
    let snapshot = settings.lock().unwrap().clone();
    let (status, message, retry) = unavailable_reason(&snapshot, &model, now_ms());
    Ok(text_response(status, message, retry))
}

#[allow(clippy::too_many_arguments)]
async fn chat_with_account(
    client: &crate::providers::RouteClient,
    shared: &SharedSettings,
    req: &ChatRequest,
    settings: &Value,
    url: &str,
    model: &str,
    account: Value,
    include_usage: bool,
    single: bool,
) -> Result<ChatResponse, UpstreamError> {
    let session_id = new_uuid();
    let body = match zai_body(
        settings,
        &req.chat,
        model,
        &s(&account, "deviceMid"),
        &session_id,
    ) {
        Ok(body) => body,
        Err(message) => return Ok(text_response(400, message, None)),
    };
    let mid_conversation_system = body_needs_mid_conversation_beta(&body);
    let z = zai_state(settings);
    let cooldown_ms = z
        .get("cooldownSec")
        .and_then(Value::as_i64)
        .unwrap_or(30)
        .max(1)
        * 1000;
    let blocked_cooldown_ms = z
        .get("blockedModelCooldownSec")
        .and_then(Value::as_i64)
        .unwrap_or(900)
        .max(5)
        * 1000;
    // Overload: original tries up to 11 with 2s..60s backoff. The gateway
    // deadline bounds this in practice; delays are capped at 2s here so a
    // buffered request cannot park for minutes (documented divergence).
    for attempt in 1..=11usize {
        let mut builder = client.post(url).body(body.to_string());
        for (k, v) in client_headers(
            settings,
            &s(&account, "token"),
            &s(&account, "deviceMid"),
            false,
            &session_id,
            mid_conversation_system,
        ) {
            builder = builder.header(k, v);
        }
        let resp = match builder.send().await {
            Ok(resp) => resp,
            Err(e) => {
                let now = now_ms();
                mutate_account(shared, &s(&account, "id"), |a| {
                    a["cooldownUntil"] = json!(now + cooldown_ms);
                    record_error(a, 502, "transport_error", &e.to_string(), model, now);
                });
                return Ok(text_response(
                    502,
                    format!("Z.ai transport failed via {}: {e}", s(&req.route, "name")),
                    None,
                ));
            }
        };
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let retry_after = retry_after_secs(resp.headers());
        let text = resp.text().await.unwrap_or_default();
        let now = now_ms();
        if (200..300).contains(&status) && !content_type.contains("application/json") {
            // First-event inspection: an error event before message_start
            // is classified like the same HTTP error (inspectStreamStart).
            match anthropic_sse_to_chat(&text, model, include_usage) {
                Ok(converted) => {
                    breaker_reset();
                    mutate_account(shared, &s(&account, "id"), |a| {
                        a["authStrikes"] = json!(0);
                        a["quotaStrikes"] = json!(0);
                    });
                    return Ok(ChatResponse {
                        account_id: None,
                        relay: Default::default(),
                        status: 200,
                        content_type: "text/event-stream".into(),
                        retry_after: None,
                        body: Box::pin(futures::stream::once(
                            async move { Ok(Bytes::from(converted)) },
                        )),
                    });
                }
                Err(message) => {
                    // In-stream error: classify by its code when present.
                    let code = message
                        .rsplit("(code ")
                        .next()
                        .and_then(|rest| rest.strip_suffix(')'))
                        .unwrap_or("")
                        .to_string();
                    let mapped = if is_block(0, &code, &message) {
                        403
                    } else if is_quota(0, &code) {
                        402
                    } else if is_overload(0, &code) {
                        529
                    } else if code == "authentication_error" {
                        401
                    } else if code == "permission_error" || is_entitlement(&code) {
                        403
                    } else if code == "rate_limit_error" {
                        429
                    } else if matches!(code.as_str(), "invalid_request_error" | "validation_error")
                    {
                        400
                    } else {
                        502
                    };
                    return Ok(classify_failure(
                        shared,
                        req,
                        &account,
                        model,
                        mapped,
                        &code,
                        &message,
                        retry_after,
                        single,
                        cooldown_ms,
                        blocked_cooldown_ms,
                        now,
                    ));
                }
            }
        }
        if !single && breaker_note(&text, status, now) {
            return Ok(text_response(
                503,
                "Upstream edge block (IP-wide): requests would be rejected for every Z.ai account; retry shortly.".into(),
                Some(35),
            ));
        }
        let (code, message) = parse_error(status, &text);
        let effective = if (200..300).contains(&status) {
            if is_quota(0, &code) {
                402
            } else {
                502
            }
        } else {
            status
        };
        if is_overload(effective, &code) && attempt < 11 {
            let delay = retry_after
                .map(|s| (s * 1000).min(60_000))
                .unwrap_or_else(|| (2000i64 << (attempt - 1).min(5)).min(60_000));
            tokio::time::sleep(std::time::Duration::from_millis(delay.min(2000) as u64)).await;
            continue;
        }
        if is_overload(effective, &code) {
            return Ok(text_response(
                503,
                format!(
                    "Z.ai's {model} is overloaded and did not answer after 11 tries. Try again in a minute."
                ),
                None,
            ));
        }
        return Ok(classify_failure(
            shared,
            req,
            &account,
            model,
            effective,
            &code,
            &message,
            retry_after,
            single,
            cooldown_ms,
            blocked_cooldown_ms,
            now,
        ));
    }
    unreachable!("overload loop returns")
}

#[allow(clippy::too_many_arguments)]
fn classify_failure(
    shared: &SharedSettings,
    _req: &ChatRequest,
    account: &Value,
    model: &str,
    status: u16,
    code: &str,
    message: &str,
    retry_after: Option<i64>,
    single: bool,
    cooldown_ms: i64,
    blocked_cooldown_ms: i64,
    now: i64,
) -> ChatResponse {
    let account_id = s(account, "id");
    if !single {
        mutate_account(shared, &account_id, |a| {
            record_error(a, status, code, message, model, now);
        });
    }
    if status == 401 {
        // Token refresh (OAuth exchange) is not ported; the account is
        // parked exactly as after a failed refresh in single mode, and
        // cooled/struck in pool mode.
        if single {
            mutate_account(shared, &account_id, |a| {
                a["problem"] = json!("Z.ai rejected its token (HTTP 401).");
            });
            return text_response(
                503,
                format!(
                    "Z.ai rejected the token of account \"{}\". Import a fresh copy of it, or choose another account under Providers → Z.ai (ZCode).",
                    label(account)
                ),
                None,
            );
        }
        mutate_account(shared, &account_id, |a| {
            let strikes = i(a, "authStrikes") + 1;
            a["authStrikes"] = json!(strikes);
            if strikes >= 3 {
                a["problem"] = json!("Z.ai rejected its token (HTTP 401).");
                a["deathReason"] = json!("authentication_error");
            } else {
                a["cooldownUntil"] = json!(now + cooldown_ms);
            }
        });
        return text_response(
            503,
            format!("Z.ai rejected the token of account \"{}\".", label(account)),
            None,
        );
    }
    if is_quota(status, code) {
        let at = quota_reset_at(account, model, now);
        if single {
            mutate_account(shared, &account_id, |a| {
                if a.get("exhausted").and_then(Value::as_object).is_none() {
                    a["exhausted"] = json!({});
                }
                a["exhausted"][model] = json!(at);
            });
            return text_response(
                429,
                format!(
                    "Z.ai account \"{}\" has no {model} quota left. Polygate does not switch Z.ai accounts by itself: choose another account under Providers → Z.ai (ZCode), or use another model.",
                    label(account)
                ),
                Some(((at - now) as f64 / 1000.0).ceil() as i64),
            );
        }
        mutate_account(shared, &account_id, |a| {
            cap_model(
                a,
                model,
                at - now,
                if is_quota(0, code) {
                    code
                } else {
                    "MODEL_CAPPED"
                },
                message,
                true,
                now,
            );
            let quota = a
                .pointer(&format!("/quotas/{model}"))
                .cloned()
                .unwrap_or(json!({}));
            if f(&quota, "remaining") <= 0.0 && i(&quota, "resetsAt") <= now + 1000 {
                let strikes = i(a, "quotaStrikes") + 1;
                a["quotaStrikes"] = json!(strikes);
                let other_usable = a
                    .get("quotas")
                    .and_then(Value::as_object)
                    .map(|quotas| {
                        quotas.iter().any(|(k, q)| {
                            k != model
                                && (f(q, "remaining") > 0.0
                                    || i(q, "resetsAt") > now + 1000
                                    || f(q, "pendingRemaining") > 0.0)
                        })
                    })
                    .unwrap_or(false);
                if strikes >= 3 && !other_usable {
                    a["problem"] = json!(format!("Exhausted: {model} quota exceeded"));
                }
            }
        });
        return text_response(
            429,
            format!(
                "Z.ai account \"{}\" exhausted {model} quota.",
                label(account)
            ),
            Some(((at - now) as f64 / 1000.0).ceil() as i64),
        );
    }
    if is_block(status, code, message) {
        if message
            .to_ascii_lowercase()
            .contains("official zcode client")
            || message
                .to_ascii_lowercase()
                .contains("client is not supported")
        {
            if !single {
                mutate_account(shared, &account_id, |a| {
                    cap_model(
                        a,
                        model,
                        120_000,
                        "CLIENT_NOT_SUPPORTED",
                        message,
                        false,
                        now,
                    );
                });
            }
            return text_response(
                503,
                format!("Z.ai rejected the ZCode client version or request shape: {message}"),
                None,
            );
        }
        if suspended_account(message) {
            mutate_account(shared, &account_id, |a| {
                a["problem"] = json!(message.chars().take(300).collect::<String>());
                a["deathReason"] = json!("account_suspended");
            });
            return text_response(
                503,
                format!("Z.ai suspended account \"{}\": {message}", label(account)),
                None,
            );
        }
        if single {
            mutate_account(shared, &account_id, |a| {
                if a.get("blocked").and_then(Value::as_object).is_none() {
                    a["blocked"] = json!({});
                }
                a["blocked"][model] = json!({
                    "at": now,
                    "message": message.chars().take(300).collect::<String>(),
                });
            });
            return text_response(
                503,
                format!(
                    "Z.ai blocked account \"{}\" for {model}: {message}. Polygate stopped using this account for {model} and does not switch to another account. Clear the block under Providers → Z.ai (ZCode) when you want to try again.",
                    label(account)
                ),
                None,
            );
        }
        mutate_account(shared, &account_id, |a| {
            cap_model(a, model, blocked_cooldown_ms, "3012", message, false, now);
        });
        return text_response(
            503,
            format!(
                "Z.ai flagged account \"{}\" for {model} (405/3012); rotating pool.",
                label(account)
            ),
            Some(blocked_cooldown_ms / 1000),
        );
    }
    if status == 403 && is_entitlement(code) || (!single && (status == 403 || status == 451)) {
        if !single {
            mutate_account(shared, &account_id, |a| {
                cap_model(
                    a,
                    model,
                    if status == 451 { 600_000 } else { 300_000 },
                    if status == 451 {
                        "GEO_BLOCKED"
                    } else {
                        "ENTITLEMENT_ERROR"
                    },
                    message,
                    false,
                    now,
                );
            });
        }
        return text_response(
            503,
            format!(
                "The plan of Z.ai account \"{}\" does not include {model}.",
                label(account)
            ),
            None,
        );
    }
    if status == 429 || code == "rate_limit_error" {
        let wait_ms = (retry_after.map(|s| s * 1000).unwrap_or(cooldown_ms)).clamp(1000, 3_600_000);
        if !single {
            mutate_account(shared, &account_id, |a| {
                cap_model(a, model, wait_ms, "RATE_LIMITED", message, false, now);
            });
        }
        return text_response(
            429,
            format!(
                "Z.ai is rate limiting {model} for account \"{}\": {message}",
                label(account)
            ),
            Some((wait_ms as f64 / 1000.0).ceil() as i64),
        );
    }
    if (400..500).contains(&status) {
        return text_response(status, format!("Z.ai answered {status}: {message}"), None);
    }
    if !single {
        mutate_account(shared, &account_id, |a| {
            a["cooldownUntil"] = json!(now + cooldown_ms);
        });
    }
    text_response(
        if status >= 400 { status } else { 502 },
        format!(
            "Z.ai answered {status}{}: {message}",
            if !code.is_empty() && !code.starts_with("http_") {
                format!(" (code {code})")
            } else {
                String::new()
            }
        ),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
        h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn chat_headers_drop_aligned_headers_and_x_api_key() {
        // Issue #16: official OAuth coding-plan chat sends Authorization
        // only — no x-api-key, accept-language, or sec-fetch-mode, and
        // no anthropic-beta without a mid-conversation system block.
        let h = client_headers(&json!({}), "Bearer tok123", "mid-1", false, "sess-1", false);
        assert_eq!(header(&h, "authorization"), Some("Bearer tok123"));
        assert_eq!(header(&h, "x-api-key"), None);
        assert_eq!(header(&h, "accept-language"), None);
        assert_eq!(header(&h, "sec-fetch-mode"), None);
        assert_eq!(header(&h, "anthropic-beta"), None);
        assert_eq!(header(&h, "x-device-mid"), None);
        assert_eq!(header(&h, "anthropic-version"), Some("2023-06-01"));
        assert_eq!(header(&h, "x-zcode-app-version"), Some(APP_VERSION));
        let ua = header(&h, "user-agent").unwrap();
        assert!(ua.contains("ai-sdk/anthropic/3.0.81"), "{ua}");
        // Runtime segment stays unpinned (official version unverified).
        assert!(ua.ends_with("runtime/node.js/24"), "{ua}");
    }

    #[test]
    fn chat_headers_add_beta_only_for_mid_conversation_system() {
        let h = client_headers(&json!({}), "tok123", "mid-1", false, "sess-1", true);
        assert_eq!(
            header(&h, "anthropic-beta"),
            Some("mid-conversation-system-2026-04-07")
        );
        assert_eq!(header(&h, "x-api-key"), None);
    }

    #[test]
    fn billing_headers_keep_x_api_key_and_device_mid() {
        let h = client_headers(&json!({}), "Bearer tok123", "mid-1", true, "", false);
        assert_eq!(header(&h, "authorization"), Some("Bearer tok123"));
        assert_eq!(header(&h, "x-api-key"), Some("tok123"));
        assert_eq!(header(&h, "x-device-mid"), Some("mid-1"));
        assert_eq!(header(&h, "accept-language"), None);
        assert_eq!(header(&h, "sec-fetch-mode"), None);
        assert_eq!(header(&h, "anthropic-beta"), None);
    }

    #[test]
    fn beta_detection_uses_shaped_body_messages() {
        let plain = zai_body(
            &json!({}),
            &json!({ "messages": [{ "role": "user", "content": "hi" }] }),
            "GLM-5.3-Flash",
            "mid-1",
            "sess-1",
        )
        .unwrap();
        // Top-level bootstrap system alone does not trigger the beta.
        assert!(plain.get("system").is_some());
        assert!(!body_needs_mid_conversation_beta(&plain));

        let mid = zai_body(
            &json!({}),
            &json!({ "messages": [
                { "role": "user", "content": "hi" },
                { "role": "system", "content": "reminder" },
                { "role": "user", "content": "again" },
            ] }),
            "GLM-5.3-Flash",
            "mid-1",
            "sess-1",
        )
        .unwrap();
        assert!(body_needs_mid_conversation_beta(&mid));

        // Developer turns shape to system-role messages too.
        let dev = zai_body(
            &json!({}),
            &json!({ "messages": [
                { "role": "developer", "content": "be terse" },
                { "role": "user", "content": "hi" },
            ] }),
            "GLM-5.3-Flash",
            "mid-1",
            "sess-1",
        )
        .unwrap();
        assert!(body_needs_mid_conversation_beta(&dev));

        assert!(!body_needs_mid_conversation_beta(&json!({})));
    }
}
