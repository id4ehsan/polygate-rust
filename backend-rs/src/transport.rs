//! Non-direct transport (original `backend/transport.ts` +
//! `backend/exit-group.ts` + `backend/socks-bridge.ts`): route
//! selection/health, relay request shaping, proxy/SOCKS exit plans and
//! the local CONNECT bridge that lets reqwest speak through a SOCKS or
//! netstack dialer.
//!
//! Fail-closed rule (the point of this module): a route whose data
//! plane is not ported — WARP via usque-rs (MASQUE transport
//! Unsupported) — produces an explicit
//! [`TransportError::Unsupported`], never a
//! direct dial. The only direct fallbacks are the original's own:
//! loopback targets, a relay that cannot reach a private/plain-http
//! target while Direct is on, and `allowDirect` last-resort selection.
//!
//! Selection functions are pure over the settings `Value` plus a
//! [`RouterState`] (cursors, Kilo limits, relay egress bookkeeping)
//! and a [`Readiness`] snapshot supplied by `crate::engines`, so they
//! are offline-testable with an injected clock. Exhaustion *judging*
//! (canary checks, `judgeExhaustion`) needs the free provider and is
//! not ported here; the marks it sets (`exhaustedUntil`, spent exits)
//! are honoured by selection.

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use wireproxy_rs::socks5::{Dialer, Stream, Target};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Data plane not ported / not connected. Surfaces as 501.
    Unsupported(String),
    /// Route cannot take this request right now. 503 route_unavailable.
    Unavailable(String),
    /// Bad route configuration. 400/503 as in the original.
    Invalid(String),
    /// Network failure talking to the exit itself.
    Io(String),
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Unsupported(m)
            | TransportError::Unavailable(m)
            | TransportError::Invalid(m)
            | TransportError::Io(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for TransportError {}

pub type TResult<T> = Result<T, TransportError>;

// --- exit scopes (exit-group.ts) --------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExitScope {
    OpenCode,
    Kilo,
    Zai,
    Other,
}

impl ExitScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExitScope::OpenCode => "opencode",
            ExitScope::Kilo => "kilo",
            ExitScope::Zai => "zai",
            ExitScope::Other => "other",
        }
    }
}

pub fn scope_of_url(url: &str) -> ExitScope {
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
    if host == "opencode.ai" || host.ends_with(".opencode.ai") {
        ExitScope::OpenCode
    } else if host == "kilo.ai" || host.ends_with(".kilo.ai") {
        ExitScope::Kilo
    } else if host == "zcode.z.ai" || host.ends_with(".z.ai") {
        ExitScope::Zai
    } else {
        ExitScope::Other
    }
}

pub fn scope_of_kind(kind: Option<&str>) -> ExitScope {
    match kind {
        Some("free") => ExitScope::OpenCode,
        Some("kilo") => ExitScope::Kilo,
        Some("zai") => ExitScope::Zai,
        _ => ExitScope::Other,
    }
}

/// `checkRank()`: the order free models are asked in by exit checks.
pub fn check_rank(id: &str) -> usize {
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

// --- settings accessors ------------------------------------------------------

pub fn routes_of(settings: &Value) -> Vec<Value> {
    settings
        .get("routes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
fn s<'a>(v: &'a Value, field: &str) -> &'a str {
    v.get(field).and_then(Value::as_str).unwrap_or("")
}
fn b(v: &Value, field: &str) -> bool {
    v.get(field).and_then(Value::as_bool).unwrap_or(false)
}
fn n(v: &Value, field: &str) -> i64 {
    v.get(field).and_then(Value::as_i64).unwrap_or(0)
}
fn flag(settings: &Value, field: &str) -> Option<bool> {
    settings.get(field).and_then(Value::as_bool)
}
pub fn direct_on(settings: &Value) -> bool {
    routes_of(settings)
        .iter()
        .any(|r| s(r, "kind") == "direct" && b(r, "enabled"))
}

/// What the exit engines report as usable right now. Defaults are the
/// honest Rust state: WARP/Psiphon have no data plane, so nothing is
/// ready until an engine says otherwise (Surfshark netstack, pool).
#[derive(Debug, Clone, Default)]
pub struct Readiness {
    pub warp_ready: bool,
    pub warp_free_ready: bool,
    /// exit-group route id -> exits ready for the scope being asked.
    pub group_ready: HashMap<String, usize>,
    pub group_live: HashMap<String, usize>,
    pub pool_clean_standby: bool,
}

impl Readiness {
    fn group_can(&self, route: &Value) -> bool {
        let id = s(route, "id");
        if id == "psiphon" || id == "surfshark" || id == "tor" {
            return self.group_ready.get(id).copied().unwrap_or(0) > 0;
        }
        if s(route, "kind") == "warp" {
            return self.warp_ready;
        }
        true
    }
}

/// Mutable routing state the original keeps in module globals.
#[derive(Debug, Default)]
pub struct RouterState {
    pub cursor: usize,
    pub spread_at: HashMap<String, usize>,
    pub kilo_limits: HashMap<String, i64>,
    pub relay_spent: HashMap<String, HashMap<String, i64>>,
    pub relay_live_egress: HashMap<String, String>,
    pub relay_bun: HashSet<String>,
    pub exit_regions: HashMap<String, String>,
}

impl RouterState {
    pub fn kilo_limit_route(&mut self, route_id: &str, until: i64) {
        self.kilo_limits.insert(route_id.to_string(), until);
    }
    pub fn kilo_limited(&self, route_id: &str, now: i64) -> bool {
        self.kilo_limits.get(route_id).copied().unwrap_or(0) > now
    }
    pub fn take_exit_region(&mut self, request_id: &str) -> Option<String> {
        self.exit_regions.remove(request_id)
    }
    pub fn note_exit_region(&mut self, request_id: &str, region: &str) {
        if self.exit_regions.len() > 300 {
            if let Some(first) = self.exit_regions.keys().next().cloned() {
                self.exit_regions.remove(&first);
            }
        }
        self.exit_regions
            .insert(request_id.to_string(), region.to_string());
    }
    pub fn relay_info(&self, id: &str, now: i64) -> Value {
        let spent = self
            .relay_spent
            .get(id)
            .map(|m| m.values().filter(|until| **until > now).count())
            .unwrap_or(0);
        json!({
            "egress": self.relay_live_egress.get(id).cloned().unwrap_or_default(),
            "spent": spent,
            "bun": self.relay_bun.contains(id),
        })
    }
    pub fn relay_mark_spent(&mut self, id: &str, ip: &str, until: i64) {
        if !ip.is_empty() {
            self.relay_spent
                .entry(id.to_string())
                .or_default()
                .insert(ip.to_string(), until);
        }
    }
    pub fn relay_spent_list(&mut self, id: &str, now: i64) -> Vec<String> {
        match self.relay_spent.get_mut(id) {
            None => Vec::new(),
            Some(m) => {
                m.retain(|_, until| *until > now);
                m.keys().cloned().collect()
            }
        }
    }
}

// --- relay instance rotation (transport.ts networkFetch) -------------------
//
// A Bun relay on a serverless platform sends from whichever
// instance serves the request; a new instance has a new egress
// address. Original: when OpenCode confirms that address is used
// up, recycle the instance and retry on the new one, retiring the
// whole relay only after several instances in a row are used up
// (settings.relayRotations, default 4). The port never ported this
// loop: the first spent instance marked the whole relay used up,
// so every Vercel relay "used up very fast" (Bob, 2026-12-21)
// while the original kept rotating to fresh addresses.

fn relay_rotation_state() -> &'static std::sync::Mutex<RouterState> {
    static STATE: std::sync::OnceLock<std::sync::Mutex<RouterState>> = std::sync::OnceLock::new();
    STATE.get_or_init(|| std::sync::Mutex::new(RouterState::default()))
}

/// Note a relay answer's egress/runtime (original liveEgress/bunRelays).
pub fn relay_note_response(route_id: &str, egress: Option<&str>, runtime: Option<&str>) {
    let mut st = relay_rotation_state().lock().unwrap();
    if let Some(egress) = egress.filter(|e| !e.is_empty()) {
        st.relay_live_egress
            .insert(route_id.to_string(), egress.to_string());
        if trusted_relay_runtime(runtime) {
            st.relay_bun.insert(route_id.to_string());
        }
    }
}

pub fn relay_is_bun(route_id: &str) -> bool {
    relay_rotation_state()
        .lock()
        .unwrap()
        .relay_bun
        .contains(route_id)
}

/// `x-relay-avoid` value: spent egress addresses for this relay.
pub fn relay_avoid_header(route_id: &str, now: i64) -> Option<String> {
    let mut st = relay_rotation_state().lock().unwrap();
    if !st.relay_bun.contains(route_id) {
        return None;
    }
    let spent = st.relay_spent_list(route_id, now);
    if spent.is_empty() {
        None
    } else {
        Some(spent.join(","))
    }
}

pub fn relay_mark_spent_global(route_id: &str, egress: &str, until: i64) {
    relay_rotation_state()
        .lock()
        .unwrap()
        .relay_mark_spent(route_id, egress, until);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaySpin {
    /// Answer stands; no rotation.
    Done,
    /// Recycle the instance and retry the same request.
    Rotate,
    /// Every tried instance is used up: synthetic 429 answer.
    UsedUp,
}

/// Pure rotation decision for one relay answer (original spin loop).
/// `used_up_until`: Some(until) only for an unambiguous confirmed
/// used-up (429 FreeUsageLimit with Retry-After on a trusted Bun
/// runtime); ambiguous 429s are judged by the canary elsewhere and
/// never rotate here.
pub fn relay_spin_decision(
    status: u16,
    rotate_header: bool,
    has_runtime: bool,
    bun_known: bool,
    used_up_until: Option<i64>,
    spin: usize,
    max_spins: usize,
) -> RelaySpin {
    if !bun_known && !rotate_header {
        return RelaySpin::Done;
    }
    if rotate_header {
        // Instance knew its address was used up and refused before
        // calling upstream: take another instance.
        return if spin < max_spins {
            RelaySpin::Rotate
        } else {
            RelaySpin::UsedUp
        };
    }
    if !has_runtime && [500, 502, 503, 504].contains(&status) && spin < max_spins {
        return RelaySpin::Rotate;
    }
    if status == 429 && used_up_until.is_some() && spin < max_spins {
        return RelaySpin::Rotate;
    }
    RelaySpin::Done
}

/// Unambiguous used-up verdict for rotation: 429 + FreeUsageLimit
/// text + Retry-After (original judgeExhaustion `ex && !refused`
/// for trusted Bun relays). Returns the until timestamp.
pub fn relay_used_up_until(
    status: u16,
    body: &str,
    retry_after_secs: Option<i64>,
    now: i64,
) -> Option<i64> {
    if status != 429 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    if !(lower.contains("freeusagelimit") || lower.contains("free usage limit")) {
        return None;
    }
    let secs = retry_after_secs.filter(|s| *s > 0)?;
    Some(now + secs.saturating_mul(1000))
}

// --- route predicates (transport.ts) ----------------------------------------

pub fn is_exhausted(route: &Value, now: i64) -> bool {
    s(route, "kind") != "warp" && n(route, "exhaustedUntil") > now
}
fn exhaustion_applies(kind: Option<&str>) -> bool {
    kind.is_none() || kind == Some("free")
}
fn public_pool(route: &Value, kind: Option<&str>) -> bool {
    s(route, "id") == "proxy-pool"
        && matches!(kind, Some(k) if !matches!(k, "free" | "kilo" | "zai" | "deepai" | "freebuff"))
}
/// A relay marked `only` carries one provider family (Cloudflare
/// Worker relays refuse OpenCode Free, so they carry Kilo/openai/zai/
/// deepai only).
pub fn carries(route: &Value, kind: Option<&str>) -> bool {
    match route.get("only").and_then(Value::as_str) {
        None | Some("") => true,
        Some(only) => {
            Some(only) == kind
                || (only == "kilo"
                    && matches!(
                        kind,
                        Some("openai" | "workbuddy" | "qwenwork" | "zai" | "deepai" | "freebuff")
                    ))
        }
    }
}
fn cooling_down_for(state: &RouterState, route: &Value, kind: Option<&str>, now: i64) -> bool {
    if exhaustion_applies(kind) {
        (n(route, "cooldownUntil") > now) || is_exhausted(route, now)
    } else {
        (n(route, "cooldownUntil") > now)
            || (kind == Some("kilo") && state.kilo_limited(s(route, "id"), now))
    }
}
fn spent_for(
    state: &RouterState,
    route: &Value,
    kind: Option<&str>,
    now: i64,
    ready: &Readiness,
) -> bool {
    (exhaustion_applies(kind)
        && (is_exhausted(route, now)
            || (s(route, "kind") == "warp" && ready.warp_ready && !ready.warp_free_ready)))
        || (kind == Some("kilo") && state.kilo_limited(s(route, "id"), now))
}
pub fn spread_routes(settings: &Value) -> Vec<Value> {
    routes_of(settings)
        .into_iter()
        .filter(|r| {
            !crate::settings::is_ephemeral(r)
                && b(r, "enabled")
                // Tor is opt-in manual only (Bob 2026-12-22): never
                // in the auto-rotation spread, even when connected.
                && s(r, "id") != "tor"
                && (s(r, "kind") != "direct" || flag(settings, "spreadDirect") == Some(true))
        })
        .collect()
}
pub fn steady_exit(route: &Value) -> bool {
    s(route, "kind") == "direct"
        || (s(route, "kind") == "proxy"
            && s(route, "id") != "proxy-pool"
            && s(route, "id") != "deepai-proxy-pool"
            && s(route, "id") != "psiphon"
            && s(route, "id") != "surfshark"
            && route
                .get("poolUrls")
                .and_then(Value::as_array)
                .map(|a| a.is_empty())
                .unwrap_or(true))
}

fn find_route(settings: &Value, id: &str) -> Option<Value> {
    routes_of(settings)
        .into_iter()
        .find(|r| s(r, "id") == id && b(r, "enabled"))
}

fn why_not(
    state: &RouterState,
    settings: &Value,
    id: &str,
    kind: Option<&str>,
    now: i64,
    ready: &Readiness,
) -> String {
    let routes = routes_of(settings);
    let Some(r) = routes.iter().find(|r| s(r, "id") == id) else {
        return format!("{id} was deleted");
    };
    let name = s(r, "name");
    if !b(r, "enabled") {
        return format!("{name} is switched off");
    }
    if !carries(r, kind) {
        return format!("{name} cannot carry this provider");
    }
    if exhaustion_applies(kind) && is_exhausted(r, now) {
        return format!("{name} is used up until {}", n(r, "exhaustedUntil"));
    }
    if kind == Some("kilo") && state.kilo_limited(id, now) {
        return format!("{name} has reached Kilo's free limit for its address");
    }
    if s(r, "kind") == "warp" && !ready.warp_ready {
        return format!(
            "{name} is not connected (the usque MASQUE data plane is not ported in backend-rs)"
        );
    }
    if !ready.group_can(r) {
        return format!("{name} has no exit available for this provider");
    }
    format!("{name} is resting after errors")
}

fn route_usable(
    state: &RouterState,
    route: &Value,
    kind: Option<&str>,
    now: i64,
    ready: &Readiness,
) -> bool {
    b(route, "enabled")
        && carries(route, kind)
        && !cooling_down_for(state, route, kind, now)
        && ready.group_can(route)
}

/// Deterministic failover order: WARP first, then other routes in the
/// order added, direct only when allowed.
pub fn failover_routes(
    state: &RouterState,
    settings: &Value,
    current_id: &str,
    kind: Option<&str>,
    now: i64,
    ready: &Readiness,
) -> Vec<Value> {
    let usable: Vec<Value> = routes_of(settings)
        .into_iter()
        .filter(|r| {
            !crate::settings::is_ephemeral(r)
                && b(r, "enabled")
                // Tor never becomes the automatic fallback either:
                // manual selection only (Bob 2026-12-22).
                && s(r, "id") != "tor"
                && s(r, "id") != current_id
                && carries(r, kind)
                && !public_pool(r, kind)
                && !cooling_down_for(state, r, kind, now)
                && (s(r, "kind") != "direct" || flag(settings, "allowDirect") == Some(true))
                && ready.group_can(r)
        })
        .collect();
    let mut out: Vec<Value> = usable
        .iter()
        .filter(|r| s(r, "kind") == "warp")
        .cloned()
        .collect();
    out.extend(
        usable
            .iter()
            .filter(|r| s(r, "kind") != "warp" && s(r, "kind") != "direct")
            .cloned(),
    );
    out.extend(usable.iter().filter(|r| s(r, "kind") == "direct").cloned());
    out
}

/// Where a request goes when its route's exit is used up.
pub fn exhausted_alternative(
    state: &RouterState,
    settings: &Value,
    current: &Value,
    excluded: &[String],
    kind: Option<&str>,
    now: i64,
    ready: &Readiness,
) -> Option<Value> {
    if flag(settings, "exhaustedFailover") == Some(false) {
        return None;
    }
    if kind == Some("kilo") {
        return failover_routes(state, settings, s(current, "id"), kind, now, ready)
            .into_iter()
            .find(|r| !excluded.iter().any(|e| e == s(r, "id")));
    }
    let pool = routes_of(settings).into_iter().find(|r| {
        s(r, "id") == "proxy-pool"
            && b(r, "enabled")
            && s(r, "id") != s(current, "id")
            && !excluded.iter().any(|e| e == s(r, "id"))
            && !cooling_down_for(state, r, kind, now)
    });
    if let Some(pool) = pool {
        if ready.pool_clean_standby {
            return Some(pool);
        }
    }
    failover_routes(state, settings, s(current, "id"), kind, now, ready)
        .into_iter()
        .find(|r| s(r, "id") != "proxy-pool" && !excluded.iter().any(|e| e == s(r, "id")))
}

/// `routeFor()`: the route in use, or one turn of the spread.
/// `rand` is injected for the random strategy (0.0..1.0).
#[allow(clippy::too_many_arguments)]
pub fn route_for(
    state: &mut RouterState,
    settings: &Value,
    model: &str,
    explicit: &str,
    kind: Option<&str>,
    peek: bool,
    now: i64,
    ready: &Readiness,
    rand: f64,
) -> TResult<Value> {
    let selected = if explicit.is_empty() {
        s(settings, "routeId").to_string()
    } else {
        explicit.to_string()
    };
    let current = find_route(settings, &selected);
    let rotating = flag(settings, "rotate") == Some(true) && explicit.is_empty();
    if !rotating {
        let Some(current) = current else {
            return Err(TransportError::Unavailable(
                "Selected network route is disabled or missing".into(),
            ));
        };
        if !carries(&current, kind) {
            return Err(TransportError::Unavailable(
                "Selected network route cannot carry this provider".into(),
            ));
        }
        if n(&current, "cooldownUntil") > now || !ready.group_can(&current) {
            if explicit.is_empty() && flag(settings, "failover") != Some(false) {
                if let Some(alt) = failover_routes(state, settings, &selected, kind, now, ready)
                    .into_iter()
                    .next()
                {
                    return Ok(alt);
                }
            }
            return Err(TransportError::Unavailable(why_not(
                state, settings, &selected, kind, now, ready,
            )));
        }
        if explicit.is_empty() && spent_for(state, &current, kind, now, ready) {
            if let Some(alt) =
                exhausted_alternative(state, settings, &current, &[], kind, now, ready)
            {
                if carries(&alt, kind) {
                    return Ok(alt);
                }
            }
        }
        return Ok(current);
    }
    let pool: Vec<Value> = spread_routes(settings)
        .into_iter()
        .filter(|r| {
            carries(r, kind)
                && !public_pool(r, kind)
                && {
                    let models = r.get("models").and_then(Value::as_array);
                    match models {
                        None => true,
                        Some(models) => {
                            models.is_empty()
                                || models
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .any(|x| model == x || model.ends_with(&format!("/{x}")))
                        }
                    }
                }
                && !cooling_down_for(state, r, kind, now)
                && ready.group_can(r)
        })
        .collect();
    if pool.is_empty() {
        if let Some(current) = &current {
            if spent_for(state, current, kind, now, ready) {
                if let Some(last) =
                    exhausted_alternative(state, settings, current, &[], kind, now, ready)
                {
                    return Ok(last);
                }
            }
        }
        let direct = routes_of(settings)
            .into_iter()
            .find(|r| s(r, "kind") == "direct" && b(r, "enabled"));
        if let Some(direct) = &direct {
            if flag(settings, "allowDirect") == Some(true)
                && carries(direct, kind)
                && !cooling_down_for(state, direct, kind, now)
            {
                return Ok(direct.clone());
            }
        }
        let why = if direct.is_none() {
            " Direct is switched off."
        } else if flag(settings, "allowDirect") == Some(true) {
            " Direct, the last resort, is resting too."
        } else {
            " Direct fallback is disabled: choose \"As the last resort\" or \"In the spread\" under \"Your own address\" on the Routing page, or turn spreading off."
        };
        return Err(TransportError::Unavailable(format!(
            "All configured routes are unavailable or cooling down.{why}"
        )));
    }
    match s(settings, "strategy") {
        "random" => {
            let idx = ((rand.clamp(0.0, 0.999_999)) * pool.len() as f64) as usize;
            Ok(pool[idx.min(pool.len() - 1)].clone())
        }
        "round_robin" | "single" => {
            let at = if peek {
                state.cursor
            } else {
                let at = state.cursor;
                state.cursor += 1;
                at
            };
            Ok(pool[at % pool.len()].clone())
        }
        "fastest" => Ok(pool
            .iter()
            .find(|r| r.get("latency").map(Value::is_null).unwrap_or(true))
            .cloned()
            .unwrap_or_else(|| {
                pool.iter()
                    .min_by_key(|r| n(r, "latency"))
                    .expect("non-empty pool")
                    .clone()
            })),
        _ => Ok(pool
            .iter()
            .find(|r| s(r, "id") == selected)
            .cloned()
            .unwrap_or_else(|| pool[0].clone())),
    }
}

/// `providerRoutes()`: a provider's own list (paused removed), the old
/// single pin as a list of one, or None = follow the route in use.
pub fn provider_routes(provider: &Value) -> Option<Value> {
    let ids = provider.pointer("/routes/ids").and_then(Value::as_array);
    if let Some(ids) = ids.filter(|ids| !ids.is_empty()) {
        let paused: Vec<&str> = provider
            .pointer("/routes/paused")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if paused.is_empty() {
            return provider.get("routes").cloned();
        }
        let mut out = provider.get("routes").cloned().unwrap_or(json!({}));
        out["ids"] = json!(ids
            .iter()
            .filter_map(Value::as_str)
            .filter(|id| !paused.contains(id))
            .collect::<Vec<_>>());
        return Some(out);
    }
    let route_id = s(provider, "routeId");
    if !route_id.is_empty() {
        return Some(json!({
            "ids": [route_id],
            "backups": s(provider, "kind") == "free",
        }));
    }
    None
}

/// `routeForProvider()` including the Z.ai steady-exit rule. Unlike
/// the simplified gateway version this never silently falls back to
/// Direct: outside the provider's list / the global rules, it errors.
#[allow(clippy::too_many_arguments)]
pub fn route_for_provider(
    state: &mut RouterState,
    settings: &Value,
    provider: &Value,
    model: &str,
    peek: bool,
    now: i64,
    ready: &Readiness,
    rand: f64,
) -> TResult<Value> {
    let kind = s(provider, "kind");
    let name = s(provider, "name");
    if kind == "zai" && settings.pointer("/zai/poolMode").and_then(Value::as_str) == Some("single")
    {
        let id = provider
            .pointer("/routes/ids/0")
            .and_then(Value::as_str)
            .unwrap_or("direct")
            .to_string();
        let paused = provider
            .pointer("/routes/paused")
            .and_then(Value::as_array)
            .map(|a| a.iter().any(|x| x.as_str() == Some(id.as_str())))
            .unwrap_or(false);
        if paused {
            return Err(TransportError::Unavailable(format!(
                "The route of {name} is paused. Resume it on the Routing page."
            )));
        }
        let route = routes_of(settings).into_iter().find(|r| s(r, "id") == id);
        let Some(route) = route.filter(|r| b(r, "enabled")) else {
            return Err(TransportError::Unavailable(format!(
                "The route chosen for {name} is switched off. Choose another on the Routing page."
            )));
        };
        let has_list = provider
            .pointer("/routes/ids")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(false);
        if !steady_exit(&route) || (!has_list && s(&route, "kind") != "direct") {
            return Err(TransportError::Unavailable(
                "Z.ai requires Direct or one steady proxy".into(),
            ));
        }
        return Ok(route);
    }
    let Some(set) = provider_routes(provider) else {
        return route_for(
            state,
            settings,
            model,
            "",
            Some(kind),
            peek,
            now,
            ready,
            rand,
        );
    };
    let ids: Vec<String> = set
        .get("ids")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if ids.is_empty() {
        return Err(TransportError::Unavailable(format!(
            "Every route of {name} is paused. Resume one on the Routing page."
        )));
    }
    let usable: Vec<Value> = ids
        .iter()
        .filter_map(|id| find_route(settings, id))
        .filter(|r| route_usable(state, r, Some(kind), now, ready))
        .collect();
    if !usable.is_empty() {
        if b(&set, "spread") && usable.len() > 1 {
            let at = state.spread_at.get(s(provider, "id")).copied().unwrap_or(0);
            if !peek {
                state
                    .spread_at
                    .insert(s(provider, "id").to_string(), at + 1);
            }
            return Ok(usable[at % usable.len()].clone());
        }
        return Ok(usable[0].clone());
    }
    if b(&set, "backups") {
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
        let from = routes_of(settings)
            .into_iter()
            .find(|r| s(r, "id") == ids[0])
            .or_else(|| {
                routes_of(settings)
                    .into_iter()
                    .find(|r| s(r, "id") == "direct")
            });
        if let Some(from) = from {
            if let Some(alt) =
                exhausted_alternative(state, settings, &from, &paused, Some(kind), now, ready)
            {
                return Ok(alt);
            }
        }
    }
    let whys: Vec<String> = ids
        .iter()
        .map(|id| why_not(state, settings, id, Some(kind), now, ready))
        .collect();
    Err(TransportError::Unavailable(format!(
        "None of the routes chosen for {name} can take this request right now: {}.",
        whys.join("; ")
    )))
}

/// `routeAfter()`: next route after a connection failure.
pub fn route_after(
    state: &RouterState,
    settings: &Value,
    provider: &Value,
    current: &Value,
    tried: &[String],
    now: i64,
    ready: &Readiness,
) -> Option<Value> {
    let kind = s(provider, "kind");
    if kind == "zai" && settings.pointer("/zai/poolMode").and_then(Value::as_str) == Some("single")
    {
        return None;
    }
    let next: Vec<Value> = match provider_routes(provider) {
        Some(set) => set
            .get("ids")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(|id| find_route(settings, id))
                    .filter(|r| {
                        route_usable(state, r, Some(kind), now, ready)
                            && s(r, "id") != s(current, "id")
                    })
                    .collect()
            })
            .unwrap_or_default(),
        None => failover_routes(state, settings, s(current, "id"), Some(kind), now, ready),
    };
    next.iter()
        .find(|r| !tried.iter().any(|t| t == s(r, "id")))
        .cloned()
        .or_else(|| {
            if tried.is_empty() {
                next.into_iter().next()
            } else {
                None
            }
        })
}

/// `exhaustedRouteAfter()`.
pub fn exhausted_route_after(
    state: &RouterState,
    settings: &Value,
    provider: &Value,
    current: &Value,
    tried: &[String],
    now: i64,
    ready: &Readiness,
) -> Option<Value> {
    let kind = s(provider, "kind");
    if kind == "zai" && settings.pointer("/zai/poolMode").and_then(Value::as_str) == Some("single")
    {
        return None;
    }
    let Some(set) = provider_routes(provider) else {
        return exhausted_alternative(state, settings, current, tried, Some(kind), now, ready);
    };
    let ids: Vec<String> = set
        .get("ids")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if ids.is_empty() {
        return None;
    }
    let next = ids
        .iter()
        .filter_map(|id| find_route(settings, id))
        .find(|r| {
            route_usable(state, r, Some(kind), now, ready)
                && s(r, "id") != s(current, "id")
                && !tried.iter().any(|t| t == s(r, "id"))
        });
    next.or_else(|| {
        if b(&set, "backups") {
            let mut excluded: Vec<String> = provider
                .pointer("/routes/paused")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            excluded.extend(tried.iter().cloned());
            exhausted_alternative(state, settings, current, &excluded, Some(kind), now, ready)
        } else {
            None
        }
    })
}

pub fn provider_picks_again(settings: &Value, provider: &Value) -> bool {
    match provider_routes(provider) {
        Some(set) => b(&set, "spread"),
        None => flag(settings, "rotate") == Some(true),
    }
}

// --- route health: circuit breaker (transport.ts) ----------------------------

/// `plainRouteError()`: the dashboard wording for a route failure.
pub fn plain_route_error(raw: &str, kind: Option<&str>) -> String {
    let t = raw;
    let lower = t.to_ascii_lowercase();
    if lower.contains("redirected (http ") {
        return format!(
            "The site sent the request to another address instead of answering it{}",
            if kind == Some("relay") {
                ". This exit address may be blocked; another exit or region may work"
            } else {
                ""
            }
        );
    }
    if [
        "econnreset",
        "socket connection was closed",
        "connection reset",
        "connection was reset",
        "forcibly closed",
        "closed unexpectedly",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return if kind == Some("relay") {
            "Connection reset: the network or the relay host closed it (a network that blocks the site looks like this)".into()
        } else {
            "Connection reset: the network closed it".into()
        };
    }
    if ["etimedout", "timed out", "timeout", "deadline"]
        .iter()
        .any(|p| lower.contains(p))
    {
        return "No answer in time".into();
    }
    if [
        "enotfound",
        "eai_again",
        "getaddrinfo",
        "no such host",
        "could not resolve",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return "Name not found: check the address and this computer's DNS".into();
    }
    if ["econnrefused", "connection refused", "unable to connect"]
        .iter()
        .any(|p| lower.contains(p))
    {
        return "Connection refused: nothing is listening at that address".into();
    }
    if [
        "certificate",
        "cert_",
        "self.signed",
        "self-signed",
        "ssl",
        "tls handshake",
        "unable to verify",
    ]
    .iter()
    .any(|p| lower.contains(p))
    {
        return "Secure connection failed: the certificate or handshake was rejected".into();
    }
    let stripped = t
        .strip_prefix("TypeError: ")
        .or_else(|| t.strip_prefix("SyntaxError: "))
        .or_else(|| t.strip_prefix("Error: "))
        .unwrap_or(t);
    stripped.chars().take(160).collect()
}

fn can_stand_in(settings: &Value, route: &Value, now: i64, ready: &Readiness) -> bool {
    flag(settings, "failover") != Some(false)
        && routes_of(settings).iter().any(|r| {
            !crate::settings::is_ephemeral(r)
                && s(r, "id") != s(route, "id")
                && b(r, "enabled")
                && n(r, "cooldownUntil") <= now
                && !is_exhausted(r, now)
                && (s(r, "kind") != "direct"
                    || flag(settings, "allowDirect") == Some(true)
                    || flag(settings, "spreadDirect") == Some(true))
                && ready.group_can(r)
                && (s(r, "id") != "proxy-pool" || ready.pool_clean_standby)
        })
}

/// `routeFailed()`: 3 consecutive failures open the breaker for 30 s,
/// doubling per re-open to 5 min; resting only when another exit can
/// stand in. Mutates the route inside `settings`; returns true when
/// the breaker opened.
pub fn route_failed(
    settings: &mut Value,
    route_id: &str,
    reason: &str,
    immediate: bool,
    now: i64,
    ready: &Readiness,
) -> bool {
    let snapshot = settings.clone();
    let Some(route) = settings
        .get_mut("routes")
        .and_then(Value::as_array_mut)
        .and_then(|routes| routes.iter_mut().find(|r| s(r, "id") == route_id))
    else {
        return false;
    };
    let kind = s(route, "kind").to_string();
    route["status"] = json!(plain_route_error(reason, Some(&kind)));
    let failures = n(route, "failures") + 1;
    route["failures"] = json!(failures);
    if !can_stand_in(&snapshot, &route.clone(), now, ready) {
        if failures >= 3 {
            route["failures"] = json!(0);
        }
        return false;
    }
    if immediate || failures >= 3 {
        let opened = n(route, "opened") + 1;
        route["opened"] = json!(opened);
        let pause = (30_000i64 << (opened - 1).min(4)).min(300_000);
        route["cooldownUntil"] = json!(now + pause);
        route["failures"] = json!(0);
        return true;
    }
    false
}

pub fn route_succeeded(route: &mut Value, ms: i64) {
    route["latency"] = json!(ms);
    route["status"] = json!("healthy");
    route["failures"] = json!(0);
    route["opened"] = json!(0);
    route["cooldownUntil"] = json!(0);
}

/// `routeExhausted()` mark (warp tunnels keep their own spent marks in
/// the engine, keyed by `send_id` — the exit actually sent through,
/// which may differ from the route record for pooled exits; relay
/// tallying is the caller's activity hook).
pub fn route_exhausted(route: &mut Value, until: i64, refused: bool) {
    route_exhausted_via(route, until, refused, None)
}

pub fn route_exhausted_via(route: &mut Value, until: i64, refused: bool, _send_id: Option<&str>) {
    if s(route, "kind") == "warp" {
        return;
    }
    route["exhaustedUntil"] = json!(until);
    route["status"] = json!(if refused {
        "Refused by OpenCode Free; cause unconfirmed"
    } else {
        "OpenCode Free allowance used up"
    });
}

// --- relay shaping -------------------------------------------------------------

/// `relayReaches()`: relays carry public HTTPS hosts only.
pub fn relay_reaches(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    url.scheme() == "https"
        && !(host.chars().all(|c| c.is_ascii_digit() || c == '.')
            || host.contains(':')
            || host == "localhost"
            || [".localhost", ".local", ".internal", ".lan"]
                .iter()
                .any(|suffix| host.ends_with(suffix)))
}

/// `privateHost()`: loopback / private / link-local / local names.
pub fn private_host(raw: &str) -> bool {
    let h = raw
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();
    if h == "localhost"
        || [".localhost", ".local", ".internal", ".lan", ".home.arpa"]
            .iter()
            .any(|suffix| h.ends_with(suffix))
        || (!h.contains('.') && !h.contains(':'))
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                a == 10
                    || a == 127
                    || a == 0
                    || (a == 172 && (16..=31).contains(&b))
                    || (a == 192 && b == 168)
                    || (a == 169 && b == 254)
                    || (a == 100 && (64..=127).contains(&b))
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return private_host(&v4.to_string());
                }
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// `relayRequest()`: target origin/path move into headers, the access
/// token rides along, host/content-length are dropped, redirects are
/// never followed by the caller (manual).
pub fn relay_request(
    target_url: &str,
    headers: &[(String, String)],
    route: &Value,
) -> TResult<RelayRequest> {
    let target = reqwest::Url::parse(target_url)
        .map_err(|e| TransportError::Invalid(format!("Bad target URL: {e}")))?;
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length")
        })
        .cloned()
        .collect();
    let set = |out: &mut Vec<(String, String)>, key: &str, value: String| {
        out.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
        out.push((key.to_string(), value));
    };
    set(
        &mut out,
        "x-relay-target",
        target.origin().ascii_serialization(),
    );
    let mut path = target.path().to_string();
    if let Some(query) = target.query() {
        path.push('?');
        path.push_str(query);
    }
    set(&mut out, "x-relay-path", path);
    let token = s(route, "token");
    if !token.is_empty() {
        set(&mut out, "x-relay-key", token.to_string());
    }
    Ok(RelayRequest {
        url: s(route, "url").to_string(),
        headers: out,
    })
}

/// `relayRedirect()`: a 3xx through a relay is an error, not a follow.
pub fn relay_redirect(status: u16, location: Option<&str>) -> Option<String> {
    let location = location.filter(|l| !l.is_empty())?;
    if !(300..400).contains(&status) {
        return None;
    }
    let where_ = match reqwest::Url::parse(location) {
        Ok(u) => format!(
            "{}{}",
            u.host_str().unwrap_or("another address"),
            u.path().chars().take(40).collect::<String>()
        ),
        Err(_) => "a path on the same address".to_string(),
    };
    Some(format!("redirected (HTTP {status}) to {where_}"))
}

/// Is this relay route a Netlify Functions relay? From the stored
/// deployment record, the deployed-name pattern older versions left
/// in the route name, or the relay URL itself.
pub fn is_netlify_relay(route: &Value) -> bool {
    if s(route, "kind") != "relay" {
        return false;
    }
    if route
        .pointer("/deployed/platform")
        .and_then(Value::as_str)
        .is_some_and(|p| p.eq_ignore_ascii_case("netlify"))
    {
        return true;
    }
    if s(route, "name").starts_with("Netlify relay") {
        return true;
    }
    reqwest::Url::parse(s(route, "url"))
        .map(|u| {
            u.host_str()
                .is_some_and(|h| h.to_ascii_lowercase().ends_with(".netlify.app"))
                || u.path().contains("/.netlify/functions/")
        })
        .unwrap_or(false)
}

/// Make a request body safe to send through this exit plan.
///
/// Netlify Functions decide base64-encoding of the request body by
/// content type, and `application/json` is explicitly NOT encoded:
/// a gzipped JSON body (free bridge 2.6.3, Freebuff) arrives at the
/// relay function as a lossy UTF-8 string, the template re-encodes
/// that string, and upstream gets a corrupt gzip stream labelled
/// `content-encoding: gzip` — HTTP 400 with an empty/non-JSON body.
/// The relay itself connected fine (catalog GETs work); only chat
/// POSTs break. Sending the same JSON uncompressed through a
/// Netlify relay forwards byte-identical with the already-deployed
/// template, no relay redeploy needed. Other relays stream binary
/// bodies untouched, so they keep the compressed form.
pub fn relay_safe_body(
    plan: &ExitPlan,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
) -> (Vec<(String, String)>, Option<Vec<u8>>) {
    let ExitPlan::Relay { route } = plan else {
        return (headers.to_vec(), body);
    };
    if !is_netlify_relay(route) {
        return (headers.to_vec(), body);
    }
    let gzipped = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-encoding") && v.to_ascii_lowercase().contains("gzip")
    });
    if !gzipped {
        return (headers.to_vec(), body);
    }
    let Some(bytes) = body else {
        return (headers.to_vec(), None);
    };
    let mut plain = Vec::new();
    if flate2::read::GzDecoder::new(bytes.as_slice())
        .read_to_end(&mut plain)
        .is_err()
    {
        // Not actually gzip despite the label: send as-is rather
        // than inventing a body.
        return (headers.to_vec(), Some(bytes));
    }
    let headers = headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-encoding"))
        .cloned()
        .collect();
    (headers, Some(plain))
}

pub fn relay_refused_host(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("target host not allowed")
        || lower.contains("is not in the https host allowlist")
}
pub fn relay_rejected_key(body: &str) -> bool {
    body.to_ascii_lowercase()
        .contains("unauthorized relay request")
}
pub fn trusted_relay_runtime(value: Option<&str>) -> bool {
    let v = value.unwrap_or("").to_ascii_lowercase();
    v.starts_with("bun") || v.starts_with("node-bun-ciphers")
}

/// Vercel bot-management / Attack Challenge Mode answer (HTTP 429,
/// `x-vercel-mitigated: challenge`): a browser challenge no API
/// client can complete. Original has no solver for this either; it
/// must fail fast and clearly, never hang or retry-loop.
pub fn is_vercel_challenge(status: u16, headers: &[(String, String)], body: &str) -> bool {
    if status < 400 {
        return false;
    }
    let mitigated = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("x-vercel-mitigated") && v.to_ascii_lowercase().contains("challenge")
    });
    mitigated
        || body
            .to_ascii_lowercase()
            .contains("this request requires a challenge to be completed")
}

/// `relayPlatformOff()`: the hosting platform answered instead of the
/// relay. Returns (message, rest-until-ms).
pub fn relay_platform_off(
    status: u16,
    headers: &[(String, String)],
    body: &str,
    name: &str,
    now: i64,
) -> Option<(String, i64)> {
    let header = |key: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    };
    if status < 400 || header("x-relay-runtime").is_some() {
        return None;
    }
    let text: String = body.chars().take(2000).collect();
    let vercel_header = header("x-vercel-error").unwrap_or("");
    for code in ["DISABLED", "PAUSED", "BLOCKED", "NOT_FOUND", "DELETED"] {
        let needle = format!("DEPLOYMENT_{code}");
        if vercel_header == needle || text.contains(&needle) {
            let gone = code == "NOT_FOUND" || code == "DELETED";
            let message = if gone {
                format!("Vercel no longer has this relay's deployment ({name}, {needle}): the project was deleted or renamed. Deploy the relay again on the Relays page, or remove it. Requests use the other routes meanwhile.")
            } else {
                format!("Vercel has switched off this relay's deployment ({name}, {needle}). This usually means the Vercel account went over its free usage this month, or the project was paused or blocked; see the project on vercel.com. Deploy the relay on another account or platform, or wait for the usage to reset. Requests use the other routes meanwhile.")
            };
            return Some((message, now + 6 * 3_600_000));
        }
    }
    if is_vercel_challenge(status, headers, &text) {
        return Some((
            format!("Vercel is challenging requests to this relay ({name}) with a browser bot check that an API client cannot complete. Requests use the other routes meanwhile; deploy the relay on another platform/account, or wait and try again."),
            now + 30 * 60_000,
        ));
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("error code: 1027") || lower.contains("error code 1027") {
        // Next UTC midnight.
        let until = (now.div_euclid(86_400_000) + 1) * 86_400_000;
        return Some((
            format!("Cloudflare has stopped this relay Worker for today ({name}, error 1027): the free plan's daily request limit is used up. It works again after 00:00 UTC. Requests use the other routes meanwhile."),
            until,
        ));
    }
    let netlify = lower.contains("netlify")
        || header("server")
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("netlify");
    if netlify
        && (lower.contains("paused") || lower.contains("suspended"))
        && lower.contains("usage limit")
    {
        return Some((
            format!("Netlify has paused this relay site ({name}): the account reached its usage limits. See the site on netlify.com, or deploy the relay on another platform. Requests use the other routes meanwhile."),
            now + 6 * 3_600_000,
        ));
    }
    None
}

// --- exit plans ----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitPlan {
    Direct,
    /// HTTP(S) proxy URL handed to reqwest as-is.
    Proxy {
        url: String,
    },
    /// Local CONNECT bridge (SOCKS / netstack dialer behind it).
    Bridge {
        proxy_url: String,
        exit: String,
    },
    Relay {
        route: Value,
    },
}

impl ExitPlan {
    pub fn describe(&self) -> String {
        match self {
            ExitPlan::Direct => "direct".into(),
            ExitPlan::Proxy { url } => format!("proxy {}", redact_proxy_url(url)),
            ExitPlan::Bridge { exit, .. } => format!("bridge {exit}"),
            ExitPlan::Relay { route } => format!("relay {}", s(route, "name")),
        }
    }
}

pub fn redact_proxy_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut u) => {
            if !u.username().is_empty() {
                let _ = u.set_username("•••");
                let _ = u.set_password(None);
            }
            u.to_string()
        }
        Err(_) => "<proxy>".into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksUpstream {
    pub version: u8, // 4 or 5
    pub remote_dns: bool,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// `parseSocksUrl()`.
pub fn parse_socks_url(raw: &str) -> Option<SocksUpstream> {
    let u = reqwest::Url::parse(raw).ok()?;
    let (version, remote_dns) = match u.scheme() {
        "socks4" => (4, false),
        "socks4a" => (4, true),
        "socks5" | "socks5h" => (5, true),
        _ => return None,
    };
    let host = u
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return None;
    }
    let username = if u.username().is_empty() {
        None
    } else {
        Some(percent_decode(u.username()))
    };
    let password = u.password().map(percent_decode);
    Some(SocksUpstream {
        version,
        remote_dns,
        host,
        port: u.port().unwrap_or(1080),
        username,
        password,
    })
}

pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("0");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Pure plan for direct/proxy/relay routes. Managed exits (pool,
/// warp, psiphon, surfshark) are resolved by `crate::engines`, which
/// owns their state; here they fail closed with the reason named.
pub fn plan_for_route(route: &Value, target_url: &str, direct_is_on: bool) -> TResult<ExitPlan> {
    let id = s(route, "id");
    let kind = s(route, "kind");
    let target = reqwest::Url::parse(target_url)
        .map_err(|e| TransportError::Invalid(format!("Bad target URL: {e}")))?;
    // Loopback targets never leave the machine (networkFetch).
    if matches!(target.host_str(), Some("127.0.0.1" | "localhost" | "::1")) {
        return Ok(ExitPlan::Direct);
    }
    match (id, kind) {
        ("warp", _) | (_, "warp") => Err(TransportError::Unsupported(
            "Cloudflare WARP is not connected (Aether sidecar, ADR-020, has no trace-verified tunnel). Connect it first; the request was not sent directly.".into(),
        )),
        ("psiphon", _) => Err(TransportError::Unsupported(
            "Psiphon is not connected in backend-rs (the bundled official sidecar, ADR-018, has no ready tunnel). Connect it first; the request was not sent directly.".into(),
        )),
        ("surfshark", _) => Err(TransportError::Unsupported(
            "Surfshark is not connected in backend-rs (no netstack tunnel is up). Connect it first; the request was not sent directly.".into(),
        )),
        ("proxy-pool", _) => Err(TransportError::Unavailable(
            "No model-ready proxy is available in the pool. Test the pool with models on the Proxies page, or add proxies.".into(),
        )),
        (_, "direct") | (_, "") => Ok(ExitPlan::Direct),
        (_, "relay") => {
            if s(route, "url").is_empty() {
                return Err(TransportError::Unavailable(format!(
                    "Relay route \"{}\" has no relay URL configured.",
                    s(route, "name")
                )));
            }
            if !relay_reaches(&target) {
                if !direct_is_on && !private_host(target.host_str().unwrap_or("")) {
                    return Err(TransportError::Unavailable(format!(
                        "{} ({}) cannot go through a relay, and Direct is switched off, so it was not sent. Use an HTTPS host name, or another exit.",
                        if target.scheme() == "http" { "This plain-http address" } else { "This address" },
                        target.host_str().unwrap_or("")
                    )));
                }
                return Ok(ExitPlan::Direct);
            }
            Ok(ExitPlan::Relay { route: route.clone() })
        }
        (_, "proxy") => {
            let url = s(route, "url").trim();
            if url.is_empty() {
                return Err(TransportError::Unavailable(format!(
                    "Proxy route \"{}\" has no proxy URL configured.",
                    s(route, "name")
                )));
            }
            proxy_plan(url)
        }
        _ => Err(TransportError::Unsupported(format!(
            "Route kind {kind} is not supported by backend-rs transport; the request was not sent directly."
        ))),
    }
}

/// Plan for one proxy URL (a pool pick, a virtual route, a user proxy).
pub fn proxy_plan(proxy_url: &str) -> TResult<ExitPlan> {
    if let Some(socks) = parse_socks_url(proxy_url) {
        if socks.version == 5 {
            // SOCKS5 goes through reqwest's own socks5h support —
            // the exact path the WARP trace readiness probe uses
            // (`warp_aether::trace_via`), so a tunnel that passed
            // trace is dialled the same way for real traffic.
            // The CONNECT bridge existed because Bun fetch cannot
            // speak SOCKS; in Rust it only added a hop whose
            // failure surfaced as a bare reqwest "error sending
            // request" (Bob 2026-12-22: WARP connected, trace
            // warp=on, route test to api.kilo.ai failed ~10 s).
            // socks5h = domain targets resolve at the proxy
            // (inside the tunnel), never locally.
            let mut url = reqwest::Url::parse(proxy_url)
                .map_err(|e| TransportError::Invalid(format!("Bad proxy URL: {e}")))?;
            let _ = url.set_scheme("socks5h");
            return Ok(ExitPlan::Proxy {
                url: url.to_string(),
            });
        }
        // SOCKS4/4a: reqwest has no support; keep the bridge.
        let dialer = Arc::new(SocksDialer { upstream: socks });
        let bridge = start_connect_bridge(dialer)
            .map_err(|e| TransportError::Io(format!("SOCKS bridge: {e}")))?;
        return Ok(ExitPlan::Bridge {
            proxy_url: bridge,
            exit: redact_proxy_url(proxy_url),
        });
    }
    let parsed = reqwest::Url::parse(proxy_url)
        .map_err(|e| TransportError::Invalid(format!("Bad proxy URL: {e}")))?;
    match parsed.scheme() {
        "http" | "https" => Ok(ExitPlan::Proxy {
            url: proxy_url.to_string(),
        }),
        other => Err(TransportError::Unsupported(format!(
            "Proxy scheme {other} is not supported; the request was not sent directly."
        ))),
    }
}

/// Environment proxy specs, Bun `fetch` semantics: without an explicit
/// `proxy` option Bun reads HTTP_PROXY/HTTPS_PROXY (scheme-specific,
/// upper or lower case) and ALL_PROXY (both schemes when the specific
/// variable is unset) on every fetch, with NO_PROXY bypasses; values
/// naming a non-http(s) proxy (e.g. socks5://) are ignored. The port
/// previously called reqwest `no_proxy()` everywhere, so on a machine
/// whose only egress is an env-configured proxy (the original works
/// there) every direct catalog/provider fetch failed at transport
/// level. Returns (scheme, proxy_url, no_proxy) triples; pure over
/// the injected getter for tests.
pub fn env_proxy_specs(
    get: impl Fn(&str) -> Option<String>,
) -> Vec<(&'static str, String, Option<String>)> {
    let pick = |keys: &[&str]| -> Option<String> {
        keys.iter()
            .filter_map(|k| get(k))
            .map(|v| v.trim().to_string())
            .find(|v| !v.is_empty())
    };
    let no_proxy = pick(&["no_proxy", "NO_PROXY"]);
    let all = pick(&["all_proxy", "ALL_PROXY"]);
    let mut specs = Vec::new();
    for (scheme, keys) in [
        ("http", ["http_proxy", "HTTP_PROXY"].as_slice()),
        ("https", ["https_proxy", "HTTPS_PROXY"].as_slice()),
    ] {
        let Some(url) = pick(keys).or_else(|| all.clone()) else {
            continue;
        };
        // Bun ignores env values naming another proxy kind (socks5://…);
        // a bare host:port is treated as an http proxy, as curl does.
        let lower = url.to_ascii_lowercase();
        let url = if lower.starts_with("http://") || lower.starts_with("https://") {
            url
        } else if url.contains("://") {
            continue;
        } else {
            format!("http://{url}")
        };
        specs.push((scheme, url, no_proxy.clone()));
    }
    specs
}

/// Apply Bun-style environment proxies to a client builder. Used for
/// Direct/Relay plans (original: plain `fetch(url, init)`, env proxy
/// applies); explicit Proxy/Bridge exits override the environment in
/// the original, so those plans must NOT call this.
pub fn apply_env_proxies(mut builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    for (scheme, url, no_proxy) in env_proxy_specs(|k| std::env::var(k).ok()) {
        let proxy = match scheme {
            "https" => reqwest::Proxy::https(url.as_str()),
            _ => reqwest::Proxy::http(url.as_str()),
        };
        if let Ok(mut proxy) = proxy {
            if let Some(np) = no_proxy.as_deref() {
                proxy = proxy.no_proxy(reqwest::NoProxy::from_string(np));
            }
            builder = builder.proxy(proxy);
        }
    }
    builder
}

/// One-line transport error with the underlying cause chain, keeping
/// the recorded `TypeError: fetch failed` prefix for compatibility:
/// e.g. `TypeError: fetch failed (connect to models.opencode.ai:443:
/// dns error: failed to lookup address information)`. The collapsed
/// form alone made DNS/proxy/TLS/reset indistinguishable in Bob's log.
pub fn fetch_error_detail(e: &reqwest::Error, url: &str) -> String {
    let kind = if e.is_timeout() {
        "timeout"
    } else if e.is_connect() {
        "connect"
    } else if e.is_redirect() {
        "redirect"
    } else if e.is_body() {
        "body"
    } else if e.is_decode() {
        "decode"
    } else if e.is_request() {
        "request"
    } else {
        "transport"
    };
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            })
        })
        .unwrap_or_default();
    let mut causes: Vec<String> = Vec::new();
    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(err) = source {
        let text = err.to_string();
        if !text.is_empty() && causes.last() != Some(&text) {
            causes.push(text);
        }
        source = err.source();
        if causes.len() >= 4 {
            break;
        }
    }
    let detail = if causes.is_empty() {
        e.to_string()
    } else {
        causes.join(": ")
    };
    if host.is_empty() {
        format!("TypeError: fetch failed ({kind}: {detail})")
    } else {
        format!("TypeError: fetch failed ({kind} to {host}: {detail})")
    }
}

/// reqwest client for a plan. Direct/Relay plans honour environment
/// proxies exactly as Bun `fetch` does in the original; explicit
/// Proxy/Bridge exits use exactly the exit they name (env ignored,
/// as an explicit Bun `proxy` option overrides the environment).
/// Bun 1.4.4 fetch defaults (captured on the wire 2026-12-20):
/// `User-Agent: Bun/1.4.4`, `Accept: */*`, HTTP/1.1,
/// `Accept-Encoding: gzip, deflate, br, zstd`. Reqwest sends no
/// User-Agent by default — bot-management (Vercel challenge,
/// Bob 2026-12-20) treats no-UA API clients as bots. Per-request
/// headers still override these defaults. Header order/casing and
/// the TLS ClientHello (rustls vs Bun/BoringSSL) remain residual
/// fingerprint differences hyper/rustls cannot reproduce.
pub fn bun_fetch_defaults(builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::ACCEPT,
        reqwest::header::HeaderValue::from_static("*/*"),
    );
    // Bun fetch speaks HTTP/1.1; reqwest would negotiate h2 by
    // ALPN, a wire difference the original never makes (and one
    // more stall surface through tunnel exits).
    builder
        .user_agent("Bun/1.4.4")
        .default_headers(headers)
        .http1_only()
}

pub fn client_for_plan(plan: &ExitPlan) -> TResult<reqwest::Client> {
    let mut builder = bun_fetch_defaults(
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy(),
    );
    match plan {
        ExitPlan::Direct | ExitPlan::Relay { .. } => {
            builder = apply_env_proxies(builder);
        }
        ExitPlan::Proxy { url } => {
            // Explicit exit: NO_PROXY is not applied here. Bun would
            // apply it, but candidate/pool probing must really dial
            // through the named proxy (incl. loopback test targets),
            // and loopback targets never take a route in the original.
            let proxy = reqwest::Proxy::all(url.as_str()).map_err(|e| {
                TransportError::Invalid(format!("Bad proxy URL {}: {e}", redact_proxy_url(url)))
            })?;
            builder = builder.proxy(proxy);
        }
        ExitPlan::Bridge { proxy_url, .. } => {
            let proxy = reqwest::Proxy::all(proxy_url.as_str())
                .map_err(|e| TransportError::Io(format!("bridge proxy: {e}")))?;
            builder = builder.proxy(proxy);
        }
    }
    builder
        .build()
        .map_err(|e| TransportError::Io(format!("HTTP client: {e}")))
}

/// Rewrite (url, headers) for a plan: only relays rewrite.
pub fn rewrite_for_plan(
    plan: &ExitPlan,
    target_url: &str,
    headers: &[(String, String)],
) -> TResult<(String, Vec<(String, String)>)> {
    match plan {
        ExitPlan::Relay { route } => {
            let relay = relay_request(target_url, headers, route)?;
            Ok((relay.url, relay.headers))
        }
        _ => Ok((target_url.to_string(), headers.to_vec())),
    }
}

// --- SOCKS client dialer + CONNECT bridge (socks-bridge.ts) -------------------

pub struct SocksDialer {
    pub upstream: SocksUpstream,
}

impl Dialer for SocksDialer {
    fn dial(&self, target: &Target) -> io::Result<Box<dyn Stream>> {
        let up = &self.upstream;
        // SOCKS4 cannot carry a host name: refuse before dialling
        // anything, rather than resolving it locally (DNS leak).
        if up.version == 4 && !up.remote_dns {
            if let Target::Domain(name, _) = target {
                if name.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "SOCKS4 cannot carry a host name (use socks4a for remote DNS); refusing to resolve it locally",
                    ));
                }
            }
        }
        let mut stream = TcpStream::connect((up.host.as_str(), up.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let (host, port) = match target {
            Target::Ipv4(ip, port) => (ip.to_string(), *port),
            Target::Ipv6(ip, port) => (ip.to_string(), *port),
            Target::Domain(name, port) => (name.clone(), *port),
        };
        if up.version == 5 {
            socks5_connect(&mut stream, up, &host, port)?;
        } else {
            socks4_connect(&mut stream, up, &host, port)?;
        }
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    stream.read_exact(buf)
}

fn socks5_connect(
    stream: &mut TcpStream,
    up: &SocksUpstream,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let methods: &[u8] = if up.username.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = vec![0x05, methods.len() as u8];
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting)?;
    let mut reply = [0u8; 2];
    read_exact(stream, &mut reply)?;
    if reply[0] != 0x05 || reply[1] == 0xff {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 proxy refused the greeting",
        ));
    }
    if reply[1] == 0x02 {
        let user = up.username.as_deref().unwrap_or("");
        let pass = up.password.as_deref().unwrap_or("");
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth)?;
        let mut auth_reply = [0u8; 2];
        read_exact(stream, &mut auth_reply)?;
        if auth_reply[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 proxy rejected the login",
            ));
        }
    }
    let mut request = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        request.push(0x01);
        request.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        request.push(0x04);
        request.extend_from_slice(&ip.octets());
    } else {
        // Domain target: the proxy resolves it (no DNS leak).
        if host.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target host too long",
            ));
        }
        request.push(0x03);
        request.push(host.len() as u8);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut head = [0u8; 4];
    read_exact(stream, &mut head)?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT refused (reply {})", head[1]),
        ));
    }
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len)?;
            len[0] as usize + 2
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 reply has a bad address type",
            ))
        }
    };
    let mut rest = vec![0u8; skip];
    read_exact(stream, &mut rest)?;
    Ok(())
}

fn socks4_connect(
    stream: &mut TcpStream,
    up: &SocksUpstream,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let ip = host.parse::<std::net::Ipv4Addr>().ok();
    if ip.is_none() && !up.remote_dns {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SOCKS4 cannot carry a host name (use socks4a for remote DNS); refusing to resolve it locally",
        ));
    }
    let mut request = vec![0x04, 0x01];
    request.extend_from_slice(&port.to_be_bytes());
    match ip {
        Some(ip) => request.extend_from_slice(&ip.octets()),
        None => request.extend_from_slice(&[0, 0, 0, 1]), // 0.0.0.x = SOCKS4a
    }
    request.extend_from_slice(up.username.as_deref().unwrap_or("").as_bytes());
    request.push(0);
    if ip.is_none() {
        request.extend_from_slice(host.as_bytes());
        request.push(0);
    }
    stream.write_all(&request)?;
    let mut reply = [0u8; 8];
    read_exact(stream, &mut reply)?;
    if reply[1] != 90 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS4 CONNECT refused (reply {})", reply[1]),
        ));
    }
    Ok(())
}

/// Start a loopback HTTP CONNECT bridge over any dialer (SOCKS
/// upstream, Surfshark netstack). Returns the `http://127.0.0.1:<port>`
/// proxy URL reqwest should use. The listener thread lives for the
/// process; bridges are cheap and loopback-only.
pub fn start_connect_bridge(dialer: Arc<dyn Dialer>) -> io::Result<String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    std::thread::Builder::new()
        .name("polygate-connect-bridge".into())
        .spawn(move || {
            for client in listener.incoming() {
                let Ok(client) = client else { continue };
                let dialer = Arc::clone(&dialer);
                std::thread::spawn(move || {
                    let _ = handle_bridge_client(client, dialer.as_ref());
                });
            }
        })?;
    Ok(format!("http://127.0.0.1:{port}"))
}

fn handle_bridge_client(mut client: TcpStream, dialer: &dyn Dialer) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(15)))?;
    // Read the request head (CONNECT or absolute-form), cap 16 KiB.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16_384 {
            let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
            return Ok(());
        }
        if client.read(&mut byte)? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut parts = text.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let authority = parts.next().unwrap_or("").to_string();
    let (host, port, forward_head): (String, u16, Option<Vec<u8>>) =
        if method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = split_authority(&authority, 443);
            (host, port, None)
        } else if authority.starts_with("http://") || authority.starts_with("https://") {
            // Absolute-form plain-http proxying: dial the origin, forward as-is.
            let url = reqwest::Url::parse(&authority)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let host = url.host_str().unwrap_or("").to_string();
            let port = url.port_or_known_default().unwrap_or(80);
            (host, port, Some(head.clone()))
        } else {
            let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
            return Ok(());
        };
    if host.is_empty() {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    }
    let target = if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        Target::Ipv4(ip, port)
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        Target::Ipv6(ip, port)
    } else {
        Target::Domain(host, port)
    };
    let mut upstream = match dialer.dial(&target) {
        Ok(stream) => stream,
        Err(e) => {
            // Fail closed with the dialer's reason; never dial directly.
            let _ = client.write_all(
                format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\n\r\n{e} (target {target:?})")
                    .as_bytes(),
            );
            return Ok(());
        }
    };
    client.set_read_timeout(None)?;
    if let Some(head) = forward_head {
        upstream.write_all(&head)?;
    } else {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    }
    relay_both(client, upstream)
}

fn split_authority(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse().unwrap_or(default_port)),
        None => (authority.to_string(), default_port),
    }
}

fn relay_both(client: TcpStream, mut upstream: Box<dyn Stream>) -> io::Result<()> {
    let mut client_read = client.try_clone()?;
    let mut upstream_clone = upstream.try_clone_box()?;
    let to_upstream = std::thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream_clone);
        upstream_clone.shutdown_both();
    });
    let mut client_write = client;
    let _ = io::copy(&mut upstream, &mut client_write);
    let _ = client_write.shutdown(std::net::Shutdown::Both);
    let _ = to_upstream.join();
    Ok(())
}

#[cfg(test)]
mod env_proxy_tests {
    use super::env_proxy_specs;
    use std::collections::HashMap;

    fn specs(pairs: &[(&str, &str)]) -> Vec<(&'static str, String, Option<String>)> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        env_proxy_specs(|k| map.get(k).cloned())
    }

    #[test]
    fn https_proxy_only_applies_to_https() {
        let s = specs(&[("HTTPS_PROXY", "http://127.0.0.1:10809")]);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, "https");
        assert_eq!(s[0].1, "http://127.0.0.1:10809");
    }

    #[test]
    fn all_proxy_covers_both_and_specific_wins() {
        let s = specs(&[
            ("ALL_PROXY", "http://127.0.0.1:10809"),
            ("http_proxy", "http://127.0.0.1:8080"),
        ]);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0], ("http", "http://127.0.0.1:8080".into(), None));
        assert_eq!(s[1], ("https", "http://127.0.0.1:10809".into(), None));
    }

    #[test]
    fn socks_env_ignored_and_bare_host_prefixed() {
        assert!(specs(&[("ALL_PROXY", "socks5://127.0.0.1:1080")]).is_empty());
        let s = specs(&[("HTTPS_PROXY", "127.0.0.1:10809")]);
        assert_eq!(s[0].1, "http://127.0.0.1:10809");
    }

    #[test]
    fn no_proxy_carried_and_empty_ignored() {
        let s = specs(&[
            ("HTTPS_PROXY", "http://127.0.0.1:10809"),
            ("NO_PROXY", "localhost,127.0.0.1"),
            ("HTTP_PROXY", "  "),
        ]);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].2.as_deref(), Some("localhost,127.0.0.1"));
        assert!(specs(&[]).is_empty());
    }
}
