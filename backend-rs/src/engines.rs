//! Exit engines (original `backend/warp.ts`, `psiphon.ts`,
//! `surfshark.ts`, `pool.ts`, `proxy-engine.ts`, `model-checks.ts`,
//! relay reroll/deploy seams): the state machines behind the
//! non-direct routes, over the sibling crates.
//!
//! Honest data-plane state:
//! - **WARP**: usque-rs interface/settings/policy only; MASQUE
//!   transport is Unsupported, so connect/rotate/install fail closed
//!   and no tunnel is ever reported ready.
//! - **Psiphon**: bundled official `psiphon-tunnel-core` sidecar
//!   (ADR-018, Bob-approved 2026-12-19) supervised by psiphon-rs:
//!   connect/renew/update spawn the client per region, readiness is
//!   its `Tunnels` notice, traffic dials its local SOCKS port.
//!   Missing binary / unsupported platform (Linux arm64) fail closed.
//! - **Surfshark**: wireproxy-rs netstack dialers (boringtun +
//!   smoltcp, gotatun NOT adopted) behind a local CONNECT bridge;
//!   connect starts real tunnels, readiness = WireGuard handshake.
//!   Not live-tested against Surfshark (offline tests only).
//! - **Proxy pool / proxy engine**: candidate parsing, stored pool,
//!   health, picking, API/alive verification through each proxy.
//! - **Probe**: provider model-check runs over an injected probe.
//! - **Relay**: reroll bookkeeping here; deployment/inspect/update/
//!   remove platform APIs are in [`crate::relays`] (admin.rs).
//!
//! Engine state lives in one process-global [`Engines`] (the original
//! keeps it in module globals too); every piece is also usable as a
//! plain struct in tests with an injected clock / mock dialers.

use crate::transport::{
    client_for_plan, plan_for_route, proxy_plan, start_connect_bridge, ExitPlan, ExitScope,
    Readiness, RouterState, TResult, TransportError,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use wireproxy_rs::socks5::Dialer;

fn s<'a>(v: &'a Value, field: &str) -> &'a str {
    v.get(field).and_then(Value::as_str).unwrap_or("")
}
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// --- generic exit group (psiphon/surfshark shape) ------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitState {
    Starting,
    Ready,
    Reconnecting,
    Failed,
    Stopped,
}

impl ExitState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExitState::Starting => "starting",
            ExitState::Ready => "ready",
            ExitState::Reconnecting => "reconnecting",
            ExitState::Failed => "failed",
            ExitState::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExitInstance {
    pub region: String,
    pub port: u16,
    pub state: ExitState,
    pub exit_ip: String,
    pub location: String,
    pub ready_at: i64,
    pub failures: u32,
    pub restarts: u32,
    pub error: String,
    pub renewed_at: Vec<i64>,
}

impl ExitInstance {
    pub fn new(region: &str, port: u16) -> Self {
        ExitInstance {
            region: region.to_string(),
            port,
            state: ExitState::Starting,
            exit_ip: String::new(),
            location: String::new(),
            ready_at: 0,
            failures: 0,
            restarts: 0,
            error: String::new(),
            renewed_at: Vec::new(),
        }
    }
}

/// Selection/health shared by exit groups: spread round-robin or
/// single pinned, per-scope used-up marks keyed by exit IP (an exit
/// used up for OpenCode still serves Kilo and vice versa), 3 failures
/// ask for a renew, auto-renew at most 3/hour/exit.
#[derive(Debug, Default)]
pub struct ExitGroup {
    pub id: String,
    pub label: String,
    pub unit: String,
    pub mode_single: bool,
    pub pinned: String,
    pub skip: bool,
    pub renew: bool,
    pub instances: HashMap<String, ExitInstance>,
    pub order: Vec<String>,
    pub spent: HashMap<String, i64>, // exit IP -> until (opencode)
    pub kilo_limits: HashMap<String, i64>, // exit IP -> until (kilo)
    pub recheck: HashMap<String, ExitScope>,
    cursor: usize,
}

impl ExitGroup {
    pub fn new(id: &str, label: &str, unit: &str) -> Self {
        ExitGroup {
            id: id.into(),
            label: label.into(),
            unit: unit.into(),
            skip: true,
            renew: true,
            ..Default::default()
        }
    }
    fn spent_until(&self, ip: &str, now: i64) -> i64 {
        let until = self.spent.get(ip).copied().unwrap_or(0);
        if until > now {
            until
        } else {
            0
        }
    }
    fn kilo_until(&self, ip: &str, now: i64) -> i64 {
        let until = self.kilo_limits.get(ip).copied().unwrap_or(0);
        if until > now {
            until
        } else {
            0
        }
    }
    fn usable(&self, inst: &ExitInstance, scope: ExitScope, now: i64) -> bool {
        if inst.state != ExitState::Ready {
            return false;
        }
        if !self.skip {
            return true;
        }
        match scope {
            ExitScope::OpenCode => self.spent_until(&inst.exit_ip, now) == 0,
            ExitScope::Kilo => self.kilo_until(&inst.exit_ip, now) == 0,
            _ => true,
        }
    }
    pub fn live(&self) -> usize {
        self.instances
            .values()
            .filter(|i| i.state == ExitState::Ready)
            .count()
    }
    pub fn ready(&self, scope: ExitScope, now: i64) -> usize {
        self.instances
            .values()
            .filter(|i| self.usable(i, scope, now))
            .count()
    }
    pub fn regions_ready(&self) -> Vec<(String, String)> {
        self.order
            .iter()
            .filter_map(|region| self.instances.get(region))
            .filter(|i| i.state == ExitState::Ready)
            .map(|i| (i.region.clone(), i.exit_ip.clone()))
            .collect()
    }
    /// One exit per request. Returns (region, port).
    pub fn pick(
        &mut self,
        tried: &HashSet<String>,
        scope: ExitScope,
        now: i64,
    ) -> Option<(String, u16)> {
        let candidates: Vec<&ExitInstance> = self
            .order
            .iter()
            .filter_map(|region| self.instances.get(region))
            .filter(|i| !tried.contains(&i.region) && self.usable(i, scope, now))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let chosen = if self.mode_single {
            candidates
                .iter()
                .find(|i| i.region == self.pinned)
                .copied()
                .unwrap_or(candidates[0])
        } else {
            let chosen = candidates[self.cursor % candidates.len()];
            self.cursor += 1;
            chosen
        };
        Some((chosen.region.clone(), chosen.port))
    }
    pub fn unavailable(&self, scope: ExitScope, now: i64) -> String {
        if self.live() == 0 {
            return format!("{} is not connected", self.label);
        }
        if self.ready(scope, now) == 0 {
            return format!(
                "Every {} {} is used up for this provider right now",
                self.label, self.unit
            );
        }
        format!("{} has no {} available", self.label, self.unit)
    }
    pub fn mark_spent(&mut self, region: &str, until: i64) {
        if let Some(inst) = self.instances.get(region) {
            if !inst.exit_ip.is_empty() {
                self.spent.insert(inst.exit_ip.clone(), until);
            }
        }
    }
    pub fn mark_kilo_limited(&mut self, region: &str, until: i64) {
        if let Some(inst) = self.instances.get(region) {
            if !inst.exit_ip.is_empty() {
                self.kilo_limits.insert(inst.exit_ip.clone(), until);
            }
        }
    }
    pub fn mark_clean(&mut self, region: &str) {
        if let Some(inst) = self.instances.get(region) {
            self.spent.remove(&inst.exit_ip);
            self.kilo_limits.remove(&inst.exit_ip);
        }
        self.recheck.remove(region);
    }
    /// True when failures reached the renew threshold (3).
    pub fn note_failure(&mut self, region: &str) -> bool {
        match self.instances.get_mut(region) {
            Some(inst) => {
                inst.failures += 1;
                inst.failures >= 3
            }
            None => false,
        }
    }
    pub fn note_ok(&mut self, region: &str) {
        if let Some(inst) = self.instances.get_mut(region) {
            inst.failures = 0;
        }
    }
    /// Auto-renew budget: at most 3 new addresses/hour/exit.
    pub fn note_renew_attempt(&mut self, region: &str, scope: ExitScope, now: i64) -> bool {
        let Some(inst) = self.instances.get_mut(region) else {
            return false;
        };
        inst.renewed_at.retain(|at| *at > now - 3_600_000);
        if inst.renewed_at.len() >= 3 {
            return false;
        }
        inst.renewed_at.push(now);
        self.recheck.insert(region.to_string(), scope);
        true
    }
    pub fn prune_spent(&mut self, now: i64) {
        self.spent.retain(|_, until| *until > now);
        self.kilo_limits.retain(|_, until| *until > now);
    }
    pub fn virtual_route(&self, region: &str) -> Option<Value> {
        self.instances.get(region).map(|inst| {
            json!({
                "id": format!("{}:{}", self.id, region),
                "name": format!("{} {}", self.label, region),
                "kind": "proxy",
                "url": format!("socks5://127.0.0.1:{}", inst.port),
                "enabled": true,
                "models": [],
            })
        })
    }
}

// --- WARP (Aether sidecar, ADR-020) ------------------------------------------

pub fn warp_settings_of(settings: &Value) -> usque_rs::settings::WarpSettings {
    usque_rs::settings::normalize(settings.get("warp"))
}

/// WARP engine: Aether sidecar supervisor (ADR-020, replaces
/// usque; `usque-rs` kept in tree as rollback seam, unwired).
pub type WarpEngine = crate::warp_aether::AetherManager;

/// Validate + apply a WARP settings patch; returns the settings object
/// to persist under `warp` (and the new warpProxyPort when given).
pub fn warp_settings_patch(
    settings: &Value,
    patch: &Value,
    port: Option<i64>,
) -> TResult<(Value, Option<i64>)> {
    let current = warp_settings_of(settings);
    let next = usque_rs::settings::validate_patch(&current, patch, port)
        .map_err(|e| TransportError::Invalid(e.to_string()))?;
    Ok((
        json!({
            "engine": if next.engine == usque_rs::settings::Engine::Disabled { "disabled" } else { "embedded" },
            "autoStart": next.auto_start,
            "pool": next.pool,
            "rotateMinutes": next.rotate_minutes,
            "helperPath": next.helper_path,
            "endpoint": next.endpoint,
            "split": next.split.as_str(),
        }),
        port,
    ))
}

// --- Psiphon (bundled official sidecar, ADR-018) ------------------------------

pub fn psiphon_settings_of(settings: &Value) -> psiphon_rs::PsiphonSettings {
    let stored = settings.get("psiphon").cloned().unwrap_or(json!({}));
    // Mode is loose in the original (anything but "single" = spread).
    let mut value = stored;
    if let Some(obj) = value.as_object_mut() {
        let mode = obj
            .get("mode")
            .and_then(Value::as_str)
            .map(psiphon_rs::Mode::from_loose);
        obj.insert(
            "mode".into(),
            json!(match mode {
                Some(psiphon_rs::Mode::Single) => "single",
                _ => "spread",
            }),
        );
    }
    serde_json::from_value(value).unwrap_or_default()
}

fn psiphon_route_status(settings: &Value) -> psiphon_rs::RouteStatus {
    let route = crate::transport::routes_of(settings)
        .into_iter()
        .find(|r| s(r, "id") == "psiphon");
    psiphon_rs::RouteStatus {
        exists: route.is_some(),
        enabled: route
            .as_ref()
            .and_then(|r| r.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        in_use: s(settings, "routeId") == "psiphon",
    }
}

fn psiphon_scope(scope: ExitScope) -> psiphon_rs::Scope {
    match scope {
        ExitScope::OpenCode => psiphon_rs::Scope::OpenCode,
        ExitScope::Kilo => psiphon_rs::Scope::Kilo,
        _ => psiphon_rs::Scope::Other,
    }
}

/// Psiphon engine: the psiphon-rs supervisor over the bundled
/// official sidecar. Settings/route sync from the vault on every
/// call that carries them; learned regions/spent marks merge back
/// (see `Supervisor::sync_settings`) and the caller persists
/// [`PsiphonEngine::settings_value`] after admin operations.
pub struct PsiphonEngine {
    pub sup: Arc<psiphon_rs::Supervisor>,
    pub last_notified: String,
}

impl PsiphonEngine {
    pub fn new(state_dir: &Path) -> Self {
        let sup = Arc::new(psiphon_rs::Supervisor::new(
            psiphon_rs::SupervisorConfig::from_env(state_dir.to_path_buf()),
            psiphon_rs::PsiphonSettings::default(),
            psiphon_rs::RouteStatus::default(),
        ));
        sup.set_learner(Arc::new(|_region, port| {
            psiphon_rs::sidecar::learn_exit_via_socks(port)
        }));
        PsiphonEngine {
            sup,
            last_notified: String::new(),
        }
    }

    /// Test seam: supervisor over explicit folders/state.
    pub fn with_supervisor(sup: Arc<psiphon_rs::Supervisor>) -> Self {
        PsiphonEngine {
            sup,
            last_notified: String::new(),
        }
    }

    fn sync(&self, settings: &Value) {
        // `resolve_plan_global` builds settings without a psiphon
        // section; only sync when the caller actually carries one.
        if settings.get("psiphon").is_some() {
            self.sup.sync_settings(
                psiphon_settings_of(settings),
                psiphon_route_status(settings),
            );
        }
    }

    pub fn status(&self, settings: &Value) -> Value {
        self.sync(settings);
        serde_json::to_value(self.sup.status()).unwrap_or(json!({}))
    }

    /// The settings object to persist under `psiphon` (learned
    /// regions, update stamp and spent marks included).
    pub fn settings_value(&self) -> Value {
        serde_json::to_value(self.sup.settings()).unwrap_or(json!({}))
    }

    pub fn connect(&self, settings: &Value) -> Result<Value, psiphon_rs::PsiphonError> {
        self.sync(settings);
        self.sup
            .connect()
            .map(|status| serde_json::to_value(status).unwrap_or(json!({})))
    }

    pub fn disconnect(&self, settings: &Value) -> Result<Value, psiphon_rs::PsiphonError> {
        self.sync(settings);
        self.sup
            .disconnect()
            .map(|status| serde_json::to_value(status).unwrap_or(json!({})))
    }

    pub fn renew(&self, settings: &Value, region: &str) -> Result<Value, psiphon_rs::PsiphonError> {
        self.sync(settings);
        self.sup
            .renew(region)
            .map(|status| serde_json::to_value(status).unwrap_or(json!({})))
    }

    pub fn update(&self, settings: &Value) -> Result<Value, psiphon_rs::PsiphonError> {
        self.sync(settings);
        self.sup
            .update_nodes()
            .map(|status| serde_json::to_value(status).unwrap_or(json!({})))
    }

    pub fn set_settings(
        &self,
        settings: &Value,
        patch: &Value,
    ) -> Result<Value, psiphon_rs::PsiphonError> {
        self.sync(settings);
        let parsed: psiphon_rs::SettingsPatch = serde_json::from_value(patch.clone())
            .map_err(|e| psiphon_rs::PsiphonError::Invalid(e.to_string()))?;
        self.sup
            .set_settings(&parsed)
            .map(|status| serde_json::to_value(status).unwrap_or(json!({})))
    }

    pub fn ready_count(&self, settings: &Value, scope: ExitScope) -> usize {
        self.sync(settings);
        self.sup.ready(psiphon_scope(scope))
    }

    pub fn live_count(&self, settings: &Value) -> usize {
        self.sync(settings);
        self.sup.live()
    }

    /// Exit plan for the managed `psiphon` route: pick a ready
    /// region and dial through its local SOCKS port (CONNECT bridge,
    /// as for any socks5 proxy URL). Nothing ready fails closed with
    /// the original's unavailable wording — never direct.
    pub fn plan(
        &self,
        settings: &Value,
        tried: &HashSet<String>,
        scope: ExitScope,
    ) -> TResult<(ExitPlan, String)> {
        self.sync(settings);
        let scope = psiphon_scope(scope);
        let Some(pick) = self.sup.pick(tried, scope) else {
            return Err(TransportError::Unavailable(self.sup.unavailable(scope)));
        };
        let plan = proxy_plan(&format!("socks5://127.0.0.1:{}", pick.port))?;
        Ok((plan, pick.region))
    }

    /// Plan for a virtual `psiphon:<REGION>` route (exit checks go
    /// through exactly that region).
    pub fn plan_region(&self, settings: &Value, region: &str) -> TResult<ExitPlan> {
        self.sync(settings);
        let region = region.to_ascii_uppercase();
        let ready = self
            .sup
            .regions_ready()
            .into_iter()
            .any(|(r, _)| r == region);
        let Some(route) = self.sup.virtual_route(&region).filter(|_| ready) else {
            return Err(TransportError::Unavailable(format!(
                "Psiphon {region} is not connected; the request was not sent directly"
            )));
        };
        proxy_plan(&route.url)
    }
}

// --- Surfshark (wireproxy-rs netstack) -----------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfsharkServer {
    pub id: String,
    pub host: String,
    pub country: String,
    pub country_code: String,
    pub location: String,
    pub pub_key: String,
    pub load: Option<i64>,
}

/// `parseServers()`: only `*.prod.surfshark.com` hosts with a valid
/// WireGuard pubkey, deduped by id (first label), sorted by
/// country/location.
pub fn parse_surfshark_servers(list: &Value) -> Vec<SurfsharkServer> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in list.as_array().cloned().unwrap_or_default() {
        let host = s(&entry, "connectionName").to_string();
        let host = if host.is_empty() {
            s(&entry, "host").to_string()
        } else {
            host
        };
        let Some(id) = host.strip_suffix(".prod.surfshark.com") else {
            continue;
        };
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            continue;
        }
        let pub_key = entry
            .pointer("/pubKey")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !wireproxy_rs::keys::is_valid_key(&pub_key) {
            continue;
        }
        if !seen.insert(id.to_string()) {
            continue;
        }
        out.push(SurfsharkServer {
            id: id.to_string(),
            host,
            country: s(&entry, "country").to_string(),
            country_code: s(&entry, "countryCode").to_string(),
            location: s(&entry, "location").to_string(),
            pub_key,
            load: entry.get("load").and_then(Value::as_i64),
        });
    }
    out.sort_by(|a, b| {
        a.country
            .cmp(&b.country)
            .then_with(|| a.location.cmp(&b.location))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

pub fn surfshark_servers_of(settings: &Value) -> Vec<SurfsharkServer> {
    settings
        .pointer("/surfshark/servers")
        .map(|servers| {
            // Stored shape already carries id/host/pubKey.
            let list: Vec<Value> = servers
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|mut server| {
                    if s(&server, "host").is_empty() && !s(&server, "id").is_empty() {
                        server["host"] = json!(format!("{}.prod.surfshark.com", s(&server, "id")));
                    }
                    server
                })
                .collect();
            parse_surfshark_servers(&Value::Array(list))
        })
        .unwrap_or_default()
}

/// `setSurfsharkKeys()` validation; returns (private, public) to store.
/// The private key itself is never returned by status/public settings.
pub fn surfshark_keys_patch(
    private_key: Option<&str>,
    public_key: Option<&str>,
) -> TResult<(String, String)> {
    let private = private_key.unwrap_or("").trim();
    if private.is_empty() {
        return Err(TransportError::Invalid(
            "Paste the WireGuard private key from Surfshark's manual setup".into(),
        ));
    }
    let public = wireproxy_rs::keys::check_key_pair(
        private,
        public_key.map(str::trim).filter(|k| !k.is_empty()),
    )
    .map_err(|e| TransportError::Invalid(e.0))?;
    Ok((private.to_string(), public))
}

struct SurfsharkTunnel {
    dialer: Arc<wireproxy_rs::NetstackDialer>,
    bridge_url: String,
    started_at: i64,
}

#[derive(Default)]
pub struct SurfsharkEngine {
    pub group: ExitGroup,
    tunnels: HashMap<String, SurfsharkTunnel>,
    pub busy: String,
    pub last_error: String,
    pub last_notified: String,
    next_index: u32,
}

impl SurfsharkEngine {
    pub fn new() -> Self {
        SurfsharkEngine {
            group: ExitGroup::new("surfshark", "Surfshark", "location"),
            ..Default::default()
        }
    }

    fn sync_group(&mut self, settings: &Value) {
        let c = settings.get("surfshark").cloned().unwrap_or(json!({}));
        self.group.mode_single = s(&c, "mode") == "single";
        self.group.pinned = s(&c, "pinned").to_string();
        self.group.skip = c.get("skip").and_then(Value::as_bool).unwrap_or(true);
        self.group.renew = c.get("renew").and_then(Value::as_bool).unwrap_or(true);
        self.group.order = c
            .get("regions")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|r| r.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        // Refresh readiness from the tunnels' handshakes.
        for (region, tunnel) in &self.tunnels {
            if let Some(inst) = self.group.instances.get_mut(region) {
                if tunnel.dialer.handshake_complete() && inst.state != ExitState::Ready {
                    inst.state = ExitState::Ready;
                    inst.ready_at = now_ms();
                    inst.error.clear();
                }
            }
        }
    }

    pub fn status(&mut self, settings: &Value) -> Value {
        self.sync_group(settings);
        let c = settings.get("surfshark").cloned().unwrap_or(json!({}));
        let servers = surfshark_servers_of(settings);
        let now = now_ms();
        let route = crate::transport::routes_of(settings)
            .into_iter()
            .find(|r| s(r, "id") == "surfshark");
        let regions: Vec<Value> = self
            .group
            .order
            .iter()
            .map(|region| {
                let inst = self.group.instances.get(region);
                let server = servers.iter().find(|srv| &srv.id == region);
                json!({
                    "region": region,
                    "country": server.map(|srv| srv.country.clone()).unwrap_or_else(|| region.clone()),
                    "location": server.map(|srv| srv.location.clone()).unwrap_or_default(),
                    "state": inst.map(|i| i.state.as_str()).unwrap_or("stopped"),
                    "port": inst.map(|i| i.port).unwrap_or(0),
                    "exitIp": inst.map(|i| i.exit_ip.clone()).unwrap_or_default(),
                    "since": inst.map(|i| i.ready_at).filter(|at| *at > 0).or_else(|| self.tunnels.get(region).map(|t| t.started_at)).unwrap_or(0),
                    "usedUpUntil": inst.map(|i| self.group.spent_until(&i.exit_ip, now)).unwrap_or(0),
                    "kiloUntil": inst.map(|i| self.group.kilo_until(&i.exit_ip, now)).unwrap_or(0),
                    "checking": self.group.recheck.get(region).map(|scope| scope.as_str()).unwrap_or(""),
                    "error": inst.filter(|i| i.state == ExitState::Failed).map(|i| i.error.clone()).unwrap_or_default(),
                })
            })
            .collect();
        json!({
            "installed": true,
            "problem": "",
            "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            "busy": self.busy,
            "lastError": self.last_error,
            "running": !self.tunnels.is_empty(),
            "live": self.group.live(),
            "keys": {
                "saved": !s(&c, "privateKey").is_empty(),
                "publicKey": s(&c, "publicKey"),
            },
            "config": {
                "enabled": c.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                "autoStart": c.get("autoStart").and_then(Value::as_bool).unwrap_or(false),
                "regions": self.group.order,
                "mode": if self.group.mode_single { "single" } else { "spread" },
                "pinned": self.group.pinned,
                "skip": self.group.skip,
                "renew": self.group.renew,
            },
            "servers": servers.iter().map(|srv| json!({
                "id": srv.id, "country": srv.country, "countryCode": srv.country_code,
                "location": srv.location, "load": srv.load,
            })).collect::<Vec<_>>(),
            "updatedAt": c.get("updatedAt").and_then(Value::as_i64).unwrap_or(0),
            "regions": regions,
            "spent": self.group.spent.values().filter(|until| **until > now).count(),
            "route": {
                "exists": route.is_some(),
                "enabled": route.as_ref().and_then(|r| r.get("enabled")).and_then(Value::as_bool).unwrap_or(false),
                "inUse": s(settings, "routeId") == "surfshark",
            },
        })
    }

    /// Start one netstack tunnel per chosen location. Handshakes
    /// complete asynchronously; `status`/`pick` only treat a tunnel
    /// as ready once its handshake is in (the original's two-stage
    /// readiness, minus exit-IP learning which needs a live trace).
    pub fn connect(&mut self, settings: &Value) -> TResult<Value> {
        self.sync_group(settings);
        let c = settings.get("surfshark").cloned().unwrap_or(json!({}));
        if c.get("enabled").and_then(Value::as_bool) == Some(false) {
            return Err(TransportError::Invalid(
                "Surfshark is turned off. Turn it on first.".into(),
            ));
        }
        let private_key = s(&c, "privateKey").to_string();
        if private_key.is_empty() {
            return Err(TransportError::Invalid(
                "Save your Surfshark WireGuard keys first".into(),
            ));
        }
        if self.group.order.is_empty() {
            return Err(TransportError::Invalid(
                "Choose at least one location.".into(),
            ));
        }
        let servers = surfshark_servers_of(settings);
        let address = {
            let stored = s(&c, "address");
            if stored.is_empty() {
                None
            } else {
                Some(stored.to_string())
            }
        };
        let mut started = 0;
        for region in self.group.order.clone() {
            if self.tunnels.contains_key(&region) {
                continue;
            }
            let Some(server) = servers.iter().find(|srv| srv.id == region) else {
                self.last_error =
                    format!("{region} is not in the Surfshark server list; update the list first");
                continue;
            };
            let config = wireproxy_rs::config::polygate_config(
                &server.host,
                &server.pub_key,
                &private_key,
                address.as_deref(),
                47400,
            );
            self.next_index += 1;
            match wireproxy_rs::NetstackDialer::start(config, self.next_index) {
                Ok(dialer) => {
                    let dialer = Arc::new(dialer);
                    let bridge = start_connect_bridge(Arc::clone(&dialer) as Arc<dyn Dialer>)
                        .map_err(|e| TransportError::Io(format!("Surfshark bridge: {e}")))?;
                    let port = bridge
                        .rsplit(':')
                        .next()
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(0);
                    self.group
                        .instances
                        .insert(region.clone(), ExitInstance::new(&region, port));
                    self.tunnels.insert(
                        region,
                        SurfsharkTunnel {
                            dialer,
                            bridge_url: bridge,
                            started_at: now_ms(),
                        },
                    );
                    started += 1;
                }
                Err(e) => {
                    self.last_error = format!("Surfshark {region} could not start its tunnel: {e}");
                }
            }
        }
        if started == 0 && self.tunnels.is_empty() {
            return Err(TransportError::Unavailable(if self.last_error.is_empty() {
                "Surfshark could not start any tunnel".into()
            } else {
                self.last_error.clone()
            }));
        }
        Ok(self.status(settings))
    }

    pub fn disconnect(&mut self, settings: &Value) -> Value {
        self.tunnels.clear();
        self.group.instances.clear();
        self.status(settings)
    }

    /// Renew = drop + start again (re-resolves the endpoint hostname,
    /// so it can land on a different server/exit IP).
    pub fn renew(&mut self, settings: &Value, region: &str) -> TResult<Value> {
        let region = region.to_ascii_lowercase();
        if !self.group.order.contains(&region) {
            return Err(TransportError::Invalid(format!(
                "{region} is not one of the chosen locations"
            )));
        }
        self.tunnels.remove(&region);
        self.group.instances.remove(&region);
        self.connect(settings)
    }

    /// Pick a ready exit and return its bridge plan. Fail closed when
    /// no tunnel is handshake-ready — never a direct dial.
    pub fn plan(
        &mut self,
        settings: &Value,
        tried: &HashSet<String>,
        scope: ExitScope,
    ) -> TResult<(ExitPlan, String)> {
        self.sync_group(settings);
        let now = now_ms();
        let Some((region, _port)) = self.group.pick(tried, scope, now) else {
            return Err(TransportError::Unavailable(
                self.group.unavailable(scope, now),
            ));
        };
        let tunnel = self.tunnels.get(&region).ok_or_else(|| {
            TransportError::Unavailable(format!(
                "Surfshark {region} tunnel is not running; the request was not sent directly"
            ))
        })?;
        Ok((
            ExitPlan::Bridge {
                proxy_url: tunnel.bridge_url.clone(),
                exit: format!("surfshark:{region}"),
            },
            region,
        ))
    }

    pub fn ready_count(&mut self, settings: &Value, scope: ExitScope) -> usize {
        self.sync_group(settings);
        self.group.ready(scope, now_ms())
    }
    pub fn live_count(&mut self, settings: &Value) -> usize {
        self.sync_group(settings);
        self.group.live()
    }
}

/// Fetch the public Surfshark server list (v4, fallback v3) exactly
/// as `surfsharkUpdateServers` does. Network call; tests use
/// [`parse_surfshark_servers`] offline instead.
pub async fn surfshark_fetch_servers() -> TResult<Vec<SurfsharkServer>> {
    let client = crate::transport::apply_env_proxies(
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30)),
    )
    .build()
    .map_err(|e| TransportError::Io(e.to_string()))?;
    let mut last_error = String::new();
    for url in [
        "https://api.surfshark.com/v4/server/clusters/generic",
        "https://api.surfshark.com/v3/server/clusters",
    ] {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let data: Value = resp
                    .json()
                    .await
                    .map_err(|e| TransportError::Io(format!("Surfshark server list: {e}")))?;
                let servers = parse_surfshark_servers(&data);
                if !servers.is_empty() {
                    return Ok(servers);
                }
                last_error = "Surfshark returned no usable servers".into();
            }
            Ok(resp) => last_error = format!("Surfshark server list HTTP {}", resp.status()),
            Err(e) => last_error = format!("Surfshark server list: {e}"),
        }
    }
    Err(TransportError::Io(last_error))
}

pub fn surfshark_servers_json(servers: &[SurfsharkServer]) -> Value {
    json!(servers
        .iter()
        .map(|srv| json!({
            "id": srv.id, "host": srv.host, "country": srv.country,
            "countryCode": srv.country_code, "location": srv.location,
            "pubKey": srv.pub_key, "load": srv.load,
        }))
        .collect::<Vec<_>>())
}

/// Validate a Surfshark settings patch; returns the object to merge
/// into `settings.surfshark` (keys/servers/spent are preserved by the
/// caller).
pub fn surfshark_settings_patch(settings: &Value, patch: &Value) -> TResult<Value> {
    let current = settings.get("surfshark").cloned().unwrap_or(json!({}));
    let mut next = current.clone();
    if let Some(v) = patch.get("enabled") {
        next["enabled"] = json!(v.as_bool().unwrap_or(true));
    }
    if let Some(v) = patch.get("autoStart") {
        next["autoStart"] = json!(v.as_bool().unwrap_or(false));
    }
    if let Some(v) = patch.get("regions") {
        let known: HashSet<String> = surfshark_servers_of(settings)
            .into_iter()
            .map(|srv| srv.id)
            .collect();
        let mut seen = HashSet::new();
        let regions: Vec<String> = v
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|r| r.to_ascii_lowercase())
                    .filter(|r| (known.is_empty() || known.contains(r)) && seen.insert(r.clone()))
                    .collect()
            })
            .unwrap_or_default();
        next["regions"] = json!(regions);
    }
    if let Some(v) = patch.get("mode") {
        next["mode"] = json!(if v.as_str() == Some("single") {
            "single"
        } else {
            "spread"
        });
    }
    if let Some(v) = patch.get("pinned") {
        next["pinned"] = json!(v.as_str().unwrap_or("").to_ascii_lowercase());
    }
    if let Some(v) = patch.get("skip") {
        next["skip"] = json!(v.as_bool().unwrap_or(true));
    }
    if let Some(v) = patch.get("renew") {
        next["renew"] = json!(v.as_bool().unwrap_or(true));
    }
    Ok(next)
}

// --- proxy engine: candidates, parsing, verification ---------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub url: String,
    pub proxy: String,
    pub proto: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredProxy {
    pub candidate: Candidate,
    pub latency_ms: Option<i64>,
    pub exit_ip: Option<String>,
    pub added_at: i64,
}

pub const PROXY_SOURCES: &[(&str, &str)] = &[
    ("socks5", "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/socks5_proxies.txt"),
    ("socks5", "https://raw.githubusercontent.com/zloi-user/hideip.me/master/socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5.txt"),
    ("socks5", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"),
    ("socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt"),
    ("socks4", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt"),
    ("http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    ("https", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt"),
    ("all", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt"),
    ("socks5", "https://raw.githubusercontent.com/Anonym0usWork1221/Free-Proxies/main/proxy_files/socks5_proxies.txt"),
    ("socks5", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt"),
    ("socks4", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks4.txt"),
    ("http", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("socks4", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt"),
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("socks5", "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&proxy_format=ipport&format=text"),
    ("socks4", "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks4&proxy_format=ipport&format=text"),
    ("http", "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text"),
    ("socks5", "https://api.openproxylist.xyz/socks5.txt"),
    ("socks4", "https://api.openproxylist.xyz/socks4.txt"),
    ("http", "https://api.openproxylist.xyz/http.txt"),
    ("socks5", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all&ssl=all&anonymity=all"),
    ("socks4", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=5000&country=all&ssl=all&anonymity=all"),
    ("http", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all"),
    ("http", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/http.txt"),
    ("https", "https://raw.githubusercontent.com/ErcinDedeoglu/proxies/main/proxies/https.txt"),
    ("https", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt"),
    ("socks5", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt"),
    ("http", "https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/generated/http_proxies.txt"),
    ("http", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt"),
    ("https", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt"),
    ("socks5", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt"),
];

pub fn alive_url() -> String {
    std::env::var("POLYGATE_POOL_ALIVE_URL")
        .unwrap_or_else(|_| "https://cloudflare.com/cdn-cgi/trace".into())
}
pub fn pool_api_url() -> String {
    std::env::var("POLYGATE_POOL_API_URL")
        .unwrap_or_else(|_| "https://opencode.ai/inference/v1/models".into())
}

/// `isPublicHost()`: a list from the internet must not make this
/// machine knock on its own network.
pub fn is_public_host(raw: &str) -> bool {
    let host = raw.to_ascii_lowercase();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".localhost")
    {
        return false;
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        // Dotted-numeric but not a valid IPv4 address is refused.
        return match host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => public_ipv4(ip),
            Err(_) => false,
        };
    }
    if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return false;
        }
        let seg = ip.segments();
        if (seg[0] & 0xfe00) == 0xfc00 || (seg[0] & 0xffc0) == 0xfe80 {
            return false;
        }
        if let Some(v4) = ip.to_ipv4_mapped() {
            return public_ipv4(v4);
        }
        // ::a.b.c.d compat and 64:ff9b::a.b.c.d NAT64 judge the v4.
        let octets = ip.octets();
        let compat = octets[..12].iter().all(|b| *b == 0);
        let nat64 = octets[0] == 0
            && octets[1] == 0x64
            && octets[2] == 0xff
            && octets[3] == 0x9b
            && octets[4..12].iter().all(|b| *b == 0);
        if compat || nat64 {
            return public_ipv4(std::net::Ipv4Addr::new(
                octets[12], octets[13], octets[14], octets[15],
            ));
        }
        return true;
    }
    true
}

fn public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b)))
}

const MAX_CANDIDATES: usize = 12_000;
const MAX_STORED: usize = 5_000;
const TLS_PROXY_UNSUPPORTED: &str = "Skipped explicit https:// proxies: TLS-to-proxy is not supported by the pool checker; no plaintext fallback was attempted.";

fn scheme_proto(scheme: &str) -> Option<&'static str> {
    match scheme.to_ascii_lowercase().as_str() {
        "http" => Some("http"),
        "socks4" => Some("socks4"),
        "socks4a" => Some("socks4a"),
        "socks5" | "socks5h" => Some("socks5"),
        _ => None,
    }
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `parseProxyText()` (text/HTML/JSON lists). Returns candidates and
/// an optional warning (explicit https proxies skipped). `ip_only`
/// drops host names from downloaded lists.
pub fn parse_proxy_text(text: &str, hint: &str, ip_only: bool) -> (Vec<Candidate>, Option<String>) {
    let mut seen: Vec<Candidate> = Vec::new();
    let mut warning: Option<String> = None;
    let fallback: Vec<&str> = match hint {
        "all" => vec!["http", "socks5", "socks4"],
        "https" => vec!["http"],
        other => vec![match other {
            "socks4" => "socks4",
            "socks4a" => "socks4a",
            "socks5" => "socks5",
            _ => "http",
        }],
    };
    let mut add = |seen: &mut Vec<Candidate>,
                   protos: &[&str],
                   host: &str,
                   port: u32,
                   login: Option<(String, String)>| {
        if port == 0 || port >= 65536 || !is_public_host(host) {
            return;
        }
        for proto in protos {
            if seen.len() >= MAX_CANDIDATES {
                return;
            }
            let url = format!("{proto}://{host}:{port}");
            let auth = match &login {
                Some((user, pass)) => {
                    format!("{}:{}@", percent_encode(user), percent_encode(pass))
                }
                None => String::new(),
            };
            let proxy = format!("{proto}://{auth}{host}:{port}");
            match seen.iter_mut().find(|c| c.url == url) {
                Some(existing) => {
                    if login.is_some() && !existing.proxy.contains('@') {
                        existing.proxy = proxy;
                    }
                }
                None => seen.push(Candidate {
                    url,
                    proxy,
                    proto: proto.to_string(),
                    host: host
                        .trim_matches(|c| c == '[' || c == ']')
                        .to_ascii_lowercase(),
                    port: port as u16,
                }),
            }
        }
    };

    let original: String = text.chars().take(8_000_000).collect();
    // Structured JSON first.
    if let Ok(structured) = serde_json::from_str::<Value>(&original) {
        fn walk(
            value: &Value,
            depth: usize,
            hint: &str,
            ip_only: bool,
            seen: &mut Vec<Candidate>,
            warning: &mut Option<String>,
        ) {
            if depth > 12 || seen.len() >= MAX_CANDIDATES {
                return;
            }
            match value {
                Value::String(text) => {
                    let (found, warn) = parse_proxy_text(text, hint, ip_only);
                    if warn.is_some() {
                        *warning = warn;
                    }
                    for candidate in found {
                        if !seen.iter().any(|c| c.url == candidate.url) {
                            seen.push(candidate);
                        }
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        walk(item, depth + 1, hint, ip_only, seen, warning);
                    }
                }
                Value::Object(obj) => {
                    let credential = |key: &str| {
                        matches!(
                            key.to_ascii_lowercase().replace(['_', '-'], "").as_str(),
                            "username"
                                | "user"
                                | "login"
                                | "password"
                                | "pass"
                                | "pwd"
                                | "auth"
                                | "authorization"
                                | "token"
                                | "secret"
                                | "credentials"
                                | "apikey"
                        )
                    };
                    let fields: Vec<(&String, &Value)> =
                        obj.iter().filter(|(k, _)| !credential(k)).collect();
                    let is_tls = fields.iter().any(|(_, v)| {
                        v.as_str()
                            .map(|text| text.to_ascii_lowercase().contains("https://"))
                            .unwrap_or(false)
                    });
                    if is_tls {
                        *warning = Some(TLS_PROXY_UNSUPPORTED.into());
                        return;
                    }
                    let host = [
                        "ip",
                        "host",
                        "address",
                        "ip_address",
                        "ipAddress",
                        "proxy_ip",
                        "server",
                    ]
                    .iter()
                    .find_map(|k| obj.get(*k).and_then(Value::as_str));
                    let port = ["port", "proxy_port", "portNumber"]
                        .iter()
                        .find_map(|k| obj.get(*k))
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|t| t.parse().ok()))
                        });
                    if let (Some(host), Some(port)) = (host, port) {
                        let host = host.trim();
                        if host.parse::<std::net::Ipv4Addr>().is_ok()
                            && is_public_host(host)
                            && port > 0
                            && port < 65536
                        {
                            let mut protos: Vec<&str> = Vec::new();
                            for key in ["protocols", "protocol", "type", "types", "scheme"] {
                                if let Some(v) = obj.get(key) {
                                    let values: Vec<&Value> = match v {
                                        Value::Array(a) => a.iter().collect(),
                                        other => vec![other],
                                    };
                                    for value in values {
                                        if let Some(text) = value.as_str() {
                                            let proto = if text.eq_ignore_ascii_case("https") {
                                                Some("http")
                                            } else {
                                                scheme_proto(text)
                                            };
                                            if let Some(proto) = proto {
                                                if !protos.contains(&proto) {
                                                    protos.push(proto);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let user = ["username", "user", "login"]
                                .iter()
                                .find_map(|k| obj.get(*k).and_then(Value::as_str))
                                .filter(|u| !u.is_empty());
                            let pass = ["password", "pass", "pwd"]
                                .iter()
                                .find_map(|k| obj.get(*k).and_then(Value::as_str))
                                .unwrap_or("");
                            let fallback: Vec<&str> = match hint {
                                "all" => vec!["http", "socks5", "socks4"],
                                "https" => vec!["http"],
                                "socks4" => vec!["socks4"],
                                "socks5" => vec!["socks5"],
                                _ => vec!["http"],
                            };
                            let use_protos = if protos.is_empty() {
                                &fallback
                            } else {
                                &protos
                            };
                            for proto in use_protos {
                                if seen.len() >= MAX_CANDIDATES {
                                    break;
                                }
                                let url = format!("{proto}://{host}:{port}");
                                if seen.iter().any(|c| c.url == url) {
                                    continue;
                                }
                                let auth = match user {
                                    Some(user) => format!(
                                        "{}:{}@",
                                        percent_encode(user),
                                        percent_encode(pass)
                                    ),
                                    None => String::new(),
                                };
                                seen.push(Candidate {
                                    proxy: format!("{proto}://{auth}{host}:{port}"),
                                    url,
                                    proto: proto.to_string(),
                                    host: host.to_string(),
                                    port: port as u16,
                                });
                            }
                        }
                    }
                    for (_, value) in fields {
                        walk(value, depth + 1, hint, ip_only, seen, warning);
                    }
                }
                _ => {}
            }
        }
        walk(&structured, 0, hint, ip_only, &mut seen, &mut warning);
        return (seen, warning);
    }

    // Text scan: explicit https proxies are skipped with a warning,
    // never silently downgraded to plaintext.
    let mut body = String::with_capacity(original.len());
    for token in original.split_whitespace() {
        if token.to_ascii_lowercase().starts_with("https://")
            || token.to_ascii_lowercase().contains("https://")
        {
            // Keep any non-https proxy after a separator, as the
            // original's withoutTls does for unambiguous tokens.
            let mut kept = false;
            for sep in [',', ';', '|'] {
                if let Some((_, rest)) = token.split_once(sep) {
                    let lower = rest.to_ascii_lowercase();
                    if [
                        "http://",
                        "socks4://",
                        "socks4a://",
                        "socks5://",
                        "socks5h://",
                    ]
                    .iter()
                    .any(|p| lower.starts_with(p))
                        && !rest.contains('@')
                    {
                        body.push_str(rest);
                        body.push('\n');
                        kept = true;
                        break;
                    }
                }
            }
            warning = Some(TLS_PROXY_UNSUPPORTED.into());
            if !kept {
                body.push('\n');
            }
        } else {
            body.push_str(token);
            body.push('\n');
        }
    }
    // HTML table cells become host:port.
    let body = body.replace("</td><td>", ":").replace("</th><th>", ":");
    scan_proxy_tokens(&body, &fallback, ip_only, &mut seen, &mut add);
    (seen, warning)
}

fn scan_proxy_tokens(
    body: &str,
    fallback: &[&str],
    ip_only: bool,
    seen: &mut Vec<Candidate>,
    add: &mut impl FnMut(&mut Vec<Candidate>, &[&str], &str, u32, Option<(String, String)>),
) {
    const NOT_A_LOGIN: &[&str] = &[
        "http",
        "https",
        "socks4",
        "socks5",
        "elite",
        "anonymous",
        "transparent",
        "high",
        "anon",
        "none",
        "yes",
        "no",
        "true",
        "false",
        "unknown",
    ];
    for raw_token in body.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '|') {
        if seen.len() >= MAX_CANDIDATES {
            return;
        }
        let token = raw_token.trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')'));
        if token.is_empty() {
            continue;
        }
        // [scheme://][user:pass@]host[/range]:port[:user:pass]
        let (scheme, rest) = match token.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_string()), rest.to_string()),
            None => (None, token.to_string()),
        };
        let proto = match &scheme {
            Some(scheme) => match scheme_proto(scheme) {
                Some(proto) => Some(proto),
                None => continue,
            },
            None => None,
        };
        let (login, hostport) = match rest.rsplit_once('@') {
            Some((auth, hostport)) if !auth.contains('/') => {
                let (user, pass) = auth.split_once(':').unwrap_or((auth, ""));
                (
                    Some((
                        crate::transport::percent_decode(user),
                        crate::transport::percent_decode(pass),
                    )),
                    hostport.to_string(),
                )
            }
            _ => (None, rest.clone()),
        };
        // Split host[:port[:user:pass]] respecting [ipv6].
        let (host, tail) = if let Some(stripped) = hostport.strip_prefix('[') {
            match stripped.split_once(']') {
                Some((host, tail)) => (
                    format!("[{host}]"),
                    tail.trim_start_matches(':').to_string(),
                ),
                None => continue,
            }
        } else {
            match hostport.split_once(':') {
                Some((host, tail)) => (host.to_string(), tail.to_string()),
                None => continue,
            }
        };
        let mut tail_parts = tail.split(':');
        let Some(port_text) = tail_parts.next() else {
            continue;
        };
        let (port_text, range) = match host.rsplit_once('/') {
            Some((h, range)) if h.parse::<std::net::Ipv4Addr>().is_ok() => (
                port_text.to_string(),
                Some((h.to_string(), range.parse::<u32>().unwrap_or(0))),
            ),
            _ => (port_text.to_string(), None),
        };
        let Ok(port) = port_text.parse::<u32>() else {
            continue;
        };
        if port == 0 || port >= 65536 {
            continue;
        }
        let trailing: Vec<&str> = tail_parts.collect();
        let login = login.or_else(|| {
            if trailing.len() >= 2 {
                let (u2, p2) = (trailing[0], trailing[1]);
                let country_like = u2.len() == 2 && u2.chars().all(|c| c.is_ascii_alphabetic());
                if scheme.is_some()
                    || !(country_like
                        || NOT_A_LOGIN.contains(&u2.to_ascii_lowercase().as_str())
                        || NOT_A_LOGIN.contains(&p2.to_ascii_lowercase().as_str()))
                {
                    return Some((u2.to_string(), p2.to_string()));
                }
            }
            None
        });
        let protos: Vec<&str> = match proto {
            Some(proto) => vec![proto],
            None => fallback.to_vec(),
        };
        if let Some((base, prefix)) = range {
            for host in range_hosts(&base, prefix) {
                add(seen, &protos, &host, port, login.clone());
            }
            continue;
        }
        let bare = host.trim_matches(|c| c == '[' || c == ']');
        let is_ip = bare.parse::<std::net::IpAddr>().is_ok();
        if ip_only && !is_ip {
            continue;
        }
        if !is_ip
            && !(bare
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                && bare.contains('.'))
        {
            continue;
        }
        add(seen, &protos, &host, port, login);
    }
}

fn range_hosts(host: &str, prefix: u32) -> Vec<String> {
    if !(24..=32).contains(&prefix) {
        return Vec::new();
    }
    let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
        return Vec::new();
    };
    let n = u32::from(ip);
    let size = 1u32 << (32 - prefix);
    let start = n - (n % size);
    let (first, last) = if prefix >= 31 {
        (start, start + size - 1)
    } else {
        (start + 1, start + size - 2)
    };
    (first..=last)
        .map(|value| std::net::Ipv4Addr::from(value).to_string())
        .collect()
}

/// `splitLinks()`: pasted text may mix proxies with list links.
pub fn split_links(text: &str) -> (Vec<String>, String) {
    let mut links = Vec::new();
    let mut rest = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        let is_link = (lower.starts_with("http://") || lower.starts_with("https://"))
            && !line.contains(char::is_whitespace)
            && !lower.contains('@')
            && reqwest::Url::parse(line)
                .map(|u| u.port().is_none())
                .unwrap_or(false);
        if is_link {
            if !links.contains(&line.to_string()) {
                links.push(line.to_string());
            }
        } else {
            rest.push(raw.to_string());
        }
    }
    (links, rest.join("\n"))
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiResult {
    pub latency: i64,
    pub status: u16,
    pub exit_ip: Option<String>,
}

/// `checkApi()`: load the API/alive URL through one proxy. Reaching
/// it proves the proxy can tunnel; latency is measured end to end.
pub async fn check_api(candidate: &Candidate, timeout: Duration, api: &str) -> Option<ApiResult> {
    let started = std::time::Instant::now();
    let plan = proxy_plan(&candidate.proxy).ok()?;
    let client = client_for_plan(&plan).ok()?;
    let response = tokio::time::timeout(
        timeout,
        client
            .get(api)
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "application/json")
            .header("authorization", "Bearer public")
            .send(),
    )
    .await
    .ok()?
    .ok()?;
    let status = response.status().as_u16();
    let text = tokio::time::timeout(timeout, response.text())
        .await
        .ok()?
        .ok()?;
    let latency = started.elapsed().as_millis() as i64;
    if api.contains("/cdn-cgi/trace") {
        let ip = text
            .lines()
            .find_map(|line| line.strip_prefix("ip="))
            .map(|ip| ip.trim().to_string());
        let ts = text.lines().any(|line| line.starts_with("ts="));
        return match (status, ip, ts) {
            (200, Some(ip), true) => Some(ApiResult {
                latency,
                status,
                exit_ip: Some(ip),
            }),
            _ => None,
        };
    }
    if api.ends_with("/generate_204") {
        return (status == 204).then_some(ApiResult {
            latency,
            status,
            exit_ip: None,
        });
    }
    (status == 200 && text.contains("\"id\"")).then_some(ApiResult {
        latency,
        status,
        exit_ip: None,
    })
}

/// `verify()`: check candidates concurrently (bounded), reporting
/// progress. Cancellation is cooperative between candidates.
pub async fn verify_candidates(
    list: &[Candidate],
    api: &str,
    timeout: Duration,
    concurrency: usize,
    cancelled: &std::sync::atomic::AtomicBool,
) -> HashMap<String, ApiResult> {
    use std::sync::atomic::Ordering;
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency.max(1)));
    let found = Arc::new(Mutex::new(HashMap::new()));
    let mut handles = Vec::new();
    for candidate in list {
        if cancelled.load(Ordering::SeqCst) {
            break;
        }
        let permit = Arc::clone(&semaphore);
        let found = Arc::clone(&found);
        let candidate = candidate.clone();
        let api = api.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = permit.acquire().await.ok()?;
            if let Some(result) = check_api(&candidate, timeout, &api).await {
                found.lock().unwrap().insert(candidate.url.clone(), result);
            }
            Some(())
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }
    Arc::try_unwrap(found)
        .map(|m| m.into_inner().unwrap())
        .unwrap_or_default()
}

// --- proxy pool (pool.ts) -------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct PoolEntry {
    pub url: String,
    pub proxy: String,
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub latency_ms: Option<i64>,
    pub exit_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PoolHealth {
    pub url: String,
    pub status: String,
    pub latency: i64,
    pub checked_at: i64,
    pub deep: bool,
    pub error: String,
    pub failures: u32,
    pub successes: u32,
    pub cool_until: i64,
    pub opened: u32,
    pub exhausted_until: i64,
    pub api_ok: Option<bool>,
    pub api_latency: i64,
    pub api_at: i64,
    pub warm_at: i64,
    pub warm_ms: i64,
    pub warm_fails: u32,
}

impl PoolHealth {
    fn blank(url: &str) -> Self {
        PoolHealth {
            url: url.into(),
            status: "untested".into(),
            latency: 0,
            checked_at: 0,
            deep: false,
            error: String::new(),
            failures: 0,
            successes: 0,
            cool_until: 0,
            opened: 0,
            exhausted_until: 0,
            api_ok: None,
            api_latency: 0,
            api_at: 0,
            warm_at: 0,
            warm_ms: 0,
            warm_fails: 0,
        }
    }
    pub fn to_json(&self) -> Value {
        json!({
            "url": self.url, "status": self.status, "latency": self.latency,
            "checkedAt": self.checked_at, "deep": self.deep, "error": self.error,
            "failures": self.failures, "successes": self.successes,
            "coolUntil": self.cool_until, "opened": self.opened,
            "exhaustedUntil": self.exhausted_until,
            "api": self.api_ok.map(|ok| json!({ "ok": ok, "latency": self.api_latency, "at": self.api_at })),
            "warm": if self.warm_at > 0 || self.warm_fails > 0 {
                json!({ "at": self.warm_at, "ms": self.warm_ms, "fails": self.warm_fails })
            } else {
                Value::Null
            },
        })
    }
    fn from_json(value: &Value) -> Option<Self> {
        Some(PoolHealth {
            url: s(value, "url").to_string(),
            status: {
                let status = s(value, "status");
                if status.is_empty() {
                    "untested".into()
                } else {
                    status.into()
                }
            },
            latency: value.get("latency").and_then(Value::as_i64).unwrap_or(0),
            checked_at: value.get("checkedAt").and_then(Value::as_i64).unwrap_or(0),
            deep: value.get("deep").and_then(Value::as_bool).unwrap_or(false),
            error: s(value, "error").to_string(),
            failures: value.get("failures").and_then(Value::as_u64).unwrap_or(0) as u32,
            successes: value.get("successes").and_then(Value::as_u64).unwrap_or(0) as u32,
            cool_until: value.get("coolUntil").and_then(Value::as_i64).unwrap_or(0),
            opened: value.get("opened").and_then(Value::as_u64).unwrap_or(0) as u32,
            exhausted_until: value
                .get("exhaustedUntil")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            api_ok: value.pointer("/api/ok").and_then(Value::as_bool),
            api_latency: value
                .pointer("/api/latency")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            api_at: value
                .pointer("/api/at")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            warm_at: value
                .pointer("/warm/at")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            warm_ms: value
                .pointer("/warm/ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            warm_fails: value
                .pointer("/warm/fails")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32,
        })
        .filter(|h| !h.url.is_empty())
    }
}

/// `poolConfig()` defaults merged with settings.pool.
pub fn pool_config(settings: &Value) -> Value {
    let mut config = json!({
        "mode": "ready", "deepTest": true, "recheckMinutes": 30, "maxTested": 60,
        "concurrency": 6, "retries": 3, "standby": true, "standbyTarget": 5,
        "standbyFreshMinutes": 20, "apiCheck": true, "apiMaxLatencyMs": 2500,
        "apiTimeoutSec": 8, "apiRecheckMinutes": 60, "keepWarm": true,
    });
    if let Some(stored) = settings.get("pool").and_then(Value::as_object) {
        for (key, value) in stored {
            config[key] = value.clone();
        }
    }
    config
}

#[derive(Debug, Clone, PartialEq)]
pub struct PoolJob {
    pub running: bool,
    pub phase: String,
    pub total: usize,
    pub done: usize,
    pub ready: usize,
    pub failed: usize,
    pub started_at: i64,
    pub finished_at: i64,
    pub deep: bool,
    pub message: String,
}

impl Default for PoolJob {
    fn default() -> Self {
        PoolJob {
            running: false,
            phase: "idle".into(),
            total: 0,
            done: 0,
            ready: 0,
            failed: 0,
            started_at: 0,
            finished_at: 0,
            deep: false,
            message: String::new(),
        }
    }
}

impl PoolJob {
    pub fn to_json(&self) -> Value {
        json!({
            "running": self.running, "phase": self.phase, "total": self.total,
            "done": self.done, "ready": self.ready, "failed": self.failed,
            "startedAt": self.started_at, "finishedAt": self.finished_at,
            "deep": self.deep, "message": self.message,
        })
    }
}

#[derive(Default)]
pub struct PoolEngine {
    pub stored: Vec<StoredProxy>,
    pub health: HashMap<String, PoolHealth>,
    pub job: PoolJob,
    pub api_scan: Value,
    pub stop_requested: bool,
    pub standby_busy: bool,
    pub warming: bool,
    cursor: usize,
    last_pick: String,
    state_dir: Option<PathBuf>,
}

impl PoolEngine {
    pub fn load(state_dir: &Path) -> Self {
        let mut engine = PoolEngine {
            state_dir: Some(state_dir.to_path_buf()),
            api_scan: json!({ "running": false, "at": 0, "checked": 0, "passed": 0, "message": "" }),
            ..Default::default()
        };
        let pool_file = state_dir.join("proxies").join("polygate-pool.json");
        if let Ok(text) = std::fs::read_to_string(&pool_file) {
            if let Ok(list) = serde_json::from_str::<Vec<Value>>(&text) {
                engine.stored = list
                    .iter()
                    .filter_map(|entry| {
                        let proto = s(entry, "proto");
                        if !matches!(proto, "http" | "socks4" | "socks4a" | "socks5")
                            || s(entry, "url").is_empty()
                            || s(entry, "proxy").is_empty()
                        {
                            return None;
                        }
                        Some(StoredProxy {
                            candidate: Candidate {
                                url: s(entry, "url").into(),
                                proxy: s(entry, "proxy").into(),
                                proto: proto.into(),
                                host: s(entry, "host").into(),
                                port: entry.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
                            },
                            latency_ms: entry.get("latencyMs").and_then(Value::as_i64),
                            exit_ip: entry
                                .get("exitIp")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            added_at: entry.get("addedAt").and_then(Value::as_i64).unwrap_or(0),
                        })
                    })
                    .collect();
            }
        }
        let health_file = state_dir.join("pool-health.json");
        if let Ok(text) = std::fs::read_to_string(&health_file) {
            if let Ok(list) = serde_json::from_str::<Vec<Value>>(&text) {
                for entry in &list {
                    if let Some(health) = PoolHealth::from_json(entry) {
                        engine.health.insert(health.url.clone(), health);
                    }
                }
            }
        }
        engine
    }

    fn save_stored(&self) {
        let Some(dir) = &self.state_dir else { return };
        let dir = dir.join("proxies");
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let list: Vec<Value> = self
            .stored
            .iter()
            .map(|stored| {
                json!({
                    "url": stored.candidate.url, "proxy": stored.candidate.proxy,
                    "proto": stored.candidate.proto, "host": stored.candidate.host,
                    "port": stored.candidate.port, "latencyMs": stored.latency_ms,
                    "exitIp": stored.exit_ip, "addedAt": stored.added_at,
                })
            })
            .collect();
        let _ = std::fs::write(
            dir.join("polygate-pool.json"),
            serde_json::to_string(&list).unwrap_or_default(),
        );
    }
    pub fn save_health(&self) {
        let Some(dir) = &self.state_dir else { return };
        let list: Vec<Value> = self.health.values().map(|h| h.to_json()).collect();
        let _ = std::fs::write(
            dir.join("pool-health.json"),
            serde_json::to_string(&list).unwrap_or_default(),
        );
    }

    pub fn state_dir(&self) -> Option<&Path> {
        self.state_dir.as_deref()
    }

    pub fn entries(&self) -> Vec<PoolEntry> {
        self.stored
            .iter()
            .map(|stored| PoolEntry {
                url: stored.candidate.url.clone(),
                proxy: stored.candidate.proxy.clone(),
                proto: stored.candidate.proto.clone(),
                host: stored.candidate.host.clone(),
                port: stored.candidate.port,
                latency_ms: stored.latency_ms,
                exit_ip: stored.exit_ip.clone(),
            })
            .collect()
    }

    pub fn add_verified(
        &mut self,
        list: &[Candidate],
        found: &HashMap<String, ApiResult>,
        now: i64,
    ) {
        for candidate in list {
            let Some(result) = found.get(&candidate.url) else {
                continue;
            };
            match self
                .stored
                .iter_mut()
                .find(|s| s.candidate.url == candidate.url)
            {
                Some(existing) => {
                    existing.candidate = candidate.clone();
                    existing.latency_ms = Some(result.latency);
                    if result.exit_ip.is_some() {
                        existing.exit_ip = result.exit_ip.clone();
                    }
                }
                None => self.stored.push(StoredProxy {
                    candidate: candidate.clone(),
                    latency_ms: Some(result.latency),
                    exit_ip: result.exit_ip.clone(),
                    added_at: now,
                }),
            }
        }
        self.stored
            .sort_by_key(|s| s.latency_ms.unwrap_or(i64::MAX));
        self.stored.truncate(MAX_STORED);
        self.save_stored();
    }

    pub fn remove_proxies(&mut self, urls: Option<&[String]>) {
        match urls {
            Some(urls) => self.stored.retain(|s| !urls.contains(&s.candidate.url)),
            None => self.stored.clear(),
        }
        self.save_stored();
    }

    pub fn entry_health(&mut self, url: &str) -> &mut PoolHealth {
        self.health
            .entry(url.to_string())
            .or_insert_with(|| PoolHealth::blank(url))
    }

    pub fn is_usable(&self, settings: &Value, url: &str, now: i64) -> bool {
        let config = pool_config(settings);
        match self.health.get(url) {
            Some(h) => {
                h.status == "ready"
                    && (config.get("deepTest").and_then(Value::as_bool) != Some(true) || h.deep)
                    && h.cool_until < now
                    && h.exhausted_until < now
            }
            None => false,
        }
    }

    pub fn has_clean_standby(&self, settings: &Value, now: i64) -> bool {
        self.entries()
            .iter()
            .any(|e| self.is_usable(settings, &e.url, now))
    }

    pub fn summary(&self, settings: &Value, now: i64) -> Value {
        let config = pool_config(settings);
        let fresh = config
            .get("standbyFreshMinutes")
            .and_then(Value::as_i64)
            .unwrap_or(20)
            * 60_000;
        let entries = self.entries();
        let clean: HashSet<String> = entries
            .iter()
            .filter(|e| {
                self.is_usable(settings, &e.url, now)
                    && self.health.get(&e.url).map(|h| h.checked_at).unwrap_or(0) > now - fresh
            })
            .map(|e| e.exit_ip.clone().unwrap_or_else(|| e.host.clone()))
            .collect();
        json!({
            "clean": clean.len(),
            "ready": entries.iter().filter(|e| self.is_usable(settings, &e.url, now)).count(),
            "exhausted": entries.iter().filter(|e| {
                self.health.get(&e.url).map(|h| h.exhausted_until).unwrap_or(0) > now
            }).count(),
            "target": config.get("standbyTarget").and_then(Value::as_i64).unwrap_or(5),
            "enabled": config.get("standby").and_then(Value::as_bool).unwrap_or(true),
            "testing": self.standby_busy,
            "total": entries.len(),
            "warm": entries.iter().filter(|e| {
                self.health.get(&e.url).map(|h| h.warm_ms > 0 && now - h.warm_at < 60_000).unwrap_or(false)
            }).count(),
        })
    }

    /// `poolReport()`: two bad outcomes cool a proxy down (2 min,
    /// doubling to 30 min); one success clears it.
    pub fn report(
        &mut self,
        settings: &Value,
        url: &str,
        outcome: &str,
        ms: i64,
        deep: bool,
        now: i64,
    ) {
        let deep_test = pool_config(settings)
            .get("deepTest")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let h = self.entry_health(url);
        h.checked_at = now;
        if outcome == "ok" {
            h.successes += 1;
            h.failures = 0;
            h.opened = 0;
            h.cool_until = 0;
            h.deep = h.deep || deep;
            h.status = if h.deep || !deep_test {
                "ready"
            } else {
                "reachable"
            }
            .into();
            h.error.clear();
            if ms > 0 {
                h.latency = if h.latency > 0 {
                    (h.latency as f64 * 0.7 + ms as f64 * 0.3).round() as i64
                } else {
                    ms
                };
            }
        } else {
            h.failures += if outcome == "blocked" { 2 } else { 1 };
            h.error = match outcome {
                "blocked" => "The upstream refused this IP (403)".into(),
                "bad" => "The upstream answered with a server error".into(),
                _ => "Connection failed".into(),
            };
            if outcome == "blocked" {
                h.status = "blocked".into();
            } else if h.failures >= 2 {
                h.status = if outcome == "bad" {
                    "bad"
                } else {
                    "unreachable"
                }
                .into();
            }
            if h.failures >= 2 {
                h.opened += 1;
                h.cool_until = now + (120_000i64 << (h.opened - 1).min(4)).min(30 * 60_000);
                h.failures = 0;
            }
        }
        self.save_health();
    }

    /// A used-up exit address takes every proxy leaving through it out.
    pub fn exhausted(&mut self, url: &str, until: i64, now: i64) {
        let entries = self.entries();
        let exit_of = |e: &PoolEntry| e.exit_ip.clone().unwrap_or_else(|| e.host.clone());
        let target_exit = entries.iter().find(|e| e.url == url).map(exit_of);
        let mark = |engine: &mut PoolEngine, target: &str| {
            let h = engine.entry_health(target);
            h.status = "exhausted".into();
            h.exhausted_until = until;
            h.cool_until = until;
            h.checked_at = now;
            h.failures = 0;
            h.error =
                "The daily Free allowance of this exit address is used up (resets at 00:00 UTC)"
                    .into();
        };
        mark(self, url);
        if let Some(target_exit) = target_exit {
            for entry in entries {
                if entry.url != url && exit_of(&entry) == target_exit {
                    mark(self, &entry.url.clone());
                }
            }
        }
        self.save_health();
    }

    /// `pickPoolProxy()`.
    pub fn pick(
        &mut self,
        settings: &Value,
        route: &Value,
        skip: &HashSet<String>,
        now: i64,
        rand: f64,
    ) -> Option<PoolEntry> {
        let config = pool_config(settings);
        let selected_mode = s(&config, "mode") == "selected";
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
        let all = self.entries();
        let wanted: Vec<PoolEntry> = if selected_mode && !pool_urls.is_empty() {
            all.into_iter()
                .filter(|e| pool_urls.contains(&e.url))
                .collect()
        } else {
            all
        };
        let usable: Vec<PoolEntry> = wanted
            .iter()
            .filter(|e| self.is_usable(settings, &e.url, now))
            .cloned()
            .collect();
        let ready_all: Vec<PoolEntry> = if !usable.is_empty() {
            usable
        } else if selected_mode {
            wanted
                .into_iter()
                .filter(|e| self.health.get(&e.url).map(|h| h.cool_until).unwrap_or(0) < now)
                .collect()
        } else {
            Vec::new()
        };
        let ready: Vec<PoolEntry> = ready_all
            .into_iter()
            .filter(|e| !skip.contains(&e.url))
            .collect();
        if ready.is_empty() {
            return None;
        }
        let speed = |engine: &PoolEngine, e: &PoolEntry| {
            let health_latency = engine.health.get(&e.url).map(|h| h.latency).unwrap_or(0);
            if health_latency > 0 {
                health_latency
            } else {
                e.latency_ms.unwrap_or(i64::MAX)
            }
        };
        let strategy = s(settings, "strategy");
        let pick = match strategy {
            "random" => {
                let idx = ((rand.clamp(0.0, 0.999_999)) * ready.len() as f64) as usize;
                ready[idx.min(ready.len() - 1)].clone()
            }
            "fastest" => ready
                .iter()
                .min_by_key(|e| speed(self, e))
                .expect("non-empty")
                .clone(),
            "round_robin" => {
                let pick = ready[self.cursor % ready.len()].clone();
                self.cursor += 1;
                pick
            }
            _ => ready
                .iter()
                .find(|e| e.url == self.last_pick)
                .cloned()
                .unwrap_or_else(|| {
                    ready
                        .iter()
                        .min_by_key(|e| speed(self, e))
                        .expect("non-empty")
                        .clone()
                }),
        };
        self.last_pick = pick.url.clone();
        Some(pick)
    }

    pub fn virtual_route(&self, url: &str) -> Option<Value> {
        self.entries().into_iter().find(|e| e.url == url).map(|e| {
            json!({
                "id": format!("pool:{}", e.url),
                "name": format!("{}:{}", e.host, e.port),
                "kind": "proxy",
                "url": e.proxy,
                "enabled": true,
                "models": [],
            })
        })
    }

    /// `classify()` for pool test answers.
    pub fn classify(status: u16, text: &str) -> (String, String) {
        let lower = text.to_ascii_lowercase();
        if status < 400 {
            ("ready".into(), String::new())
        } else if status == 429
            && (lower.contains("freeusagelimit") || lower.contains("free usage limit"))
        {
            (
                "exhausted".into(),
                "The daily Free allowance of this exit address is used up".into(),
            )
        } else if status == 429 {
            (
                "limited".into(),
                "Reachable, but the upstream is rate limiting this IP".into(),
            )
        } else if status == 403
            || [
                "abuse",
                "unusual activity",
                "ip block",
                "freeusage",
                "freetier",
            ]
            .iter()
            .any(|p| lower.contains(p))
        {
            ("blocked".into(), "The upstream refused this IP".into())
        } else {
            (
                if status >= 500 { "bad" } else { "unreachable" }.into(),
                format!("HTTP {status}"),
            )
        }
    }

    /// Stage-1 API scan bookkeeping (`scanApi` result application).
    pub fn apply_api_scan(
        &mut self,
        settings: &Value,
        list: &[PoolEntry],
        found: Option<&HashMap<String, ApiResult>>,
        now: i64,
    ) -> Option<Vec<PoolEntry>> {
        let config = pool_config(settings);
        let gate = config
            .get("apiMaxLatencyMs")
            .and_then(Value::as_i64)
            .unwrap_or(2500);
        let Some(found) = found else {
            self.api_scan = json!({
                "running": false, "at": now, "checked": list.len(), "passed": 0,
                "message": "The proxy check could not run.",
            });
            return None;
        };
        let mut passed = Vec::new();
        for entry in list {
            let result = found.get(&entry.url);
            if result.is_none() && self.stop_requested {
                continue;
            }
            let h = self.entry_health(&entry.url);
            match result {
                Some(result) => {
                    h.api_ok = Some(true);
                    h.api_latency = result.latency;
                    h.api_at = now;
                    if h.status == "unreachable" && h.error.starts_with("No usable reply") {
                        h.status = "untested".into();
                        h.error.clear();
                    }
                    if result.latency <= gate {
                        passed.push(entry.clone());
                    }
                }
                None => {
                    h.api_ok = Some(false);
                    h.api_latency = 0;
                    h.api_at = now;
                    if ["untested", "reachable", "ready"].contains(&h.status.as_str()) {
                        h.status = "unreachable".into();
                        h.error =
                            "No usable reply from the OpenCode API (refused, hijacked or too slow)"
                                .into();
                        h.deep = false;
                    }
                }
            }
        }
        passed.sort_by_key(|e| {
            self.health
                .get(&e.url)
                .map(|h| h.api_latency)
                .unwrap_or(i64::MAX)
        });
        self.api_scan = json!({
            "running": false, "at": now, "checked": list.len(),
            "passed": passed.len(),
            "message": format!("{} of {} proxies answered the API within {} ms", passed.len(), list.len(), gate),
        });
        self.save_health();
        Some(passed)
    }

    pub fn api_passed(&self, settings: &Value, url: &str) -> bool {
        let gate = pool_config(settings)
            .get("apiMaxLatencyMs")
            .and_then(Value::as_i64)
            .unwrap_or(2500);
        self.health
            .get(url)
            .map(|h| h.api_ok == Some(true) && h.api_latency <= gate)
            .unwrap_or(false)
    }

    /// `stageOf()` (pool.ts): the tab an entry belongs to. Not the raw
    /// health status: e.g. `blocked`/`limited` count as `failed`, and a
    /// slow API answer is `failed` even when the proxy itself is fine.
    pub fn stage_of(&self, settings: &Value, url: &str, now: i64) -> &'static str {
        if self.is_usable(settings, url, now) {
            return "ready";
        }
        let Some(h) = self.health.get(url) else {
            return "untested";
        };
        if h.exhausted_until > now {
            return "exhausted";
        }
        if matches!(
            h.status.as_str(),
            "unreachable" | "blocked" | "bad" | "limited"
        ) {
            return "failed";
        }
        if h.api_ok == Some(false) {
            return "failed";
        }
        if h.api_ok == Some(true) && !self.api_passed(settings, url) {
            return "failed";
        }
        if self.api_passed(settings, url) {
            return "api";
        }
        "untested"
    }

    /// Pool status page shape (`poolStatus` in pool.ts). Every count the
    /// dashboard reads (`counts.all` etc.) is always present and numeric,
    /// even for an empty pool: the frontend calls `.toLocaleString()` on
    /// them unguarded, so an omitted key crashes the Proxies page.
    /// `list_job` is the proxy-engine job (`engineJob()`), owned by
    /// `Engines` rather than the pool.
    #[allow(clippy::too_many_arguments)]
    pub fn status(
        &self,
        settings: &Value,
        tab: Option<&str>,
        query: Option<&str>,
        proto: Option<&str>,
        sort: Option<&str>,
        page: usize,
        page_size: usize,
        list_job: &Value,
    ) -> Value {
        let now = now_ms();
        let config = pool_config(settings);
        let entries = self.entries();
        let stages: HashMap<&str, &'static str> = entries
            .iter()
            .map(|e| (e.url.as_str(), self.stage_of(settings, &e.url, now)))
            .collect();
        let mut counts = json!({
            "all": entries.len(), "ready": 0, "api": 0,
            "exhausted": 0, "failed": 0, "untested": 0,
        });
        for stage in stages.values() {
            let count = counts.get(stage).and_then(Value::as_i64).unwrap_or(0);
            counts[*stage] = json!(count + 1);
        }
        let needle = query.unwrap_or_default().trim().to_ascii_lowercase();
        let tab = tab
            .filter(|t| matches!(*t, "ready" | "api" | "exhausted" | "failed" | "untested"))
            .unwrap_or("all");
        let mut filtered: Vec<&PoolEntry> = entries
            .iter()
            .filter(|e| {
                (tab == "all" || stages[e.url.as_str()] == tab)
                    && proto.map(|p| e.proto == p).unwrap_or(true)
                    && (needle.is_empty()
                        || format!(
                            "{}:{} {} {}",
                            e.host,
                            e.port,
                            e.proto,
                            e.exit_ip.as_deref().unwrap_or_default()
                        )
                        .to_ascii_lowercase()
                        .contains(&needle))
            })
            .collect();
        let api_ms = |e: &PoolEntry| {
            self.health
                .get(&e.url)
                .filter(|h| h.api_ok == Some(true))
                .map(|h| h.api_latency)
                .unwrap_or(1_000_000_000)
        };
        let model_ms = |e: &PoolEntry| {
            self.health
                .get(&e.url)
                .map(|h| h.latency)
                .filter(|ms| *ms > 0)
                .unwrap_or(1_000_000_000)
        };
        let rank = |e: &PoolEntry| match stages[e.url.as_str()] {
            "ready" => 0,
            "api" => 1,
            "untested" => 2,
            "exhausted" => 3,
            _ => 4,
        };
        match sort {
            Some("api") => filtered.sort_by_key(|e| api_ms(e)),
            Some("model") => filtered.sort_by_key(|e| model_ms(e)),
            Some("latency") => filtered.sort_by_key(|e| e.latency_ms.unwrap_or(1_000_000_000)),
            _ => filtered
                .sort_by_key(|e| (rank(e), api_ms(e), e.latency_ms.unwrap_or(1_000_000_000))),
        }
        let page_size = page_size.clamp(10, 500);
        let pages = filtered.len().div_ceil(page_size).max(1);
        let page = page.clamp(1, pages);
        let shown: Vec<Value> = filtered
            .iter()
            .skip((page - 1) * page_size)
            .take(page_size)
            .map(|e| {
                let mut row = json!({
                    "url": e.url, "proto": e.proto, "host": e.host, "port": e.port,
                    "https": true, "stage": stages[e.url.as_str()],
                    "health": self.health.get(&e.url).map(|h| h.to_json())
                        .unwrap_or_else(|| PoolHealth::blank(&e.url).to_json()),
                });
                if let Some(ms) = e.latency_ms {
                    row["latencyMs"] = json!(ms);
                }
                if let Some(ip) = &e.exit_ip {
                    row["exitIp"] = json!(ip);
                }
                row
            })
            .collect();
        let routes = crate::transport::routes_of(settings);
        let route = routes.iter().find(|r| s(r, "id") == "proxy-pool");
        let attached = route
            .and_then(|r| r.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let previous = routes
            .iter()
            .find(|r| s(r, "id") == s(settings, "previousRouteId"))
            .map(|r| s(r, "name").to_string())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "Direct connection".into());
        let mut api = if self.api_scan.is_object() {
            self.api_scan.clone()
        } else {
            json!({ "running": false, "at": 0, "checked": 0, "passed": 0, "message": "" })
        };
        api["gate"] = config
            .get("apiMaxLatencyMs")
            .cloned()
            .unwrap_or(json!(2500));
        api["url"] = json!(std::env::var("POLYGATE_POOL_API_URL")
            .unwrap_or_else(|_| "https://opencode.ai/inference/v1/models".into()));
        json!({
            "entries": shown,
            "total": filtered.len(),
            "page": page,
            "pages": pages,
            "pageSize": page_size,
            "counts": counts,
            "job": self.job.to_json(),
            "list": list_job,
            "config": config,
            "ready": counts["ready"],
            "standby": self.summary(settings, now),
            "route": {
                "attached": attached,
                "active": attached && s(settings, "routeId") == "proxy-pool",
                "previous": previous,
            },
            "api": api,
        })
    }
}

// --- probe engine (model-checks.ts) ---------------------------------------------

pub const AUTO_CHECK_CHOICES: [i64; 4] = [0, 60, 360, 1440];

/// model-checks.ts `shared()`: providers with a shared allowance get
/// one check at a time with a pause between them. The Rust probe
/// engine is sequential per provider already; this predicate is the
/// ported classification for the coordinator's slot logic.
pub fn shared_provider_kind(kind: &str) -> bool {
    matches!(kind, "free" | "kilo" | "zai" | "freebuff")
}

#[derive(Debug, Clone, PartialEq)]
pub struct CheckRun {
    pub provider_id: String,
    pub total: usize,
    pub done: usize,
    pub ok: usize,
    pub failed: usize,
    pub limited: usize,
    pub running: bool,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub note: Option<String>,
}

impl CheckRun {
    pub fn to_json(&self) -> Value {
        json!({
            "providerId": self.provider_id, "total": self.total, "done": self.done,
            "ok": self.ok, "failed": self.failed, "limited": self.limited,
            "running": self.running, "startedAt": self.started_at,
            "finishedAt": self.finished_at, "note": self.note,
        })
    }
}

/// One probe answer: HTTP status, and whether a 429 is the model's
/// own allowance (`scope: 'model'`) rather than the provider's.
#[derive(Debug, Clone, Copy)]
pub struct ProbeOutcome {
    pub status: u16,
    pub model_scope: bool,
}

#[derive(Default)]
pub struct ProbeEngine {
    pub runs: HashMap<String, CheckRun>,
    stop_requests: HashSet<String>,
    backoff: HashMap<String, i64>,
    attempted: HashMap<String, i64>,
}

impl ProbeEngine {
    pub fn check_runs(&mut self, now: i64) -> Value {
        self.runs
            .retain(|_, run| run.running || now - run.finished_at.unwrap_or(0) <= 10 * 60_000);
        let mut out = json!({});
        for (id, run) in &self.runs {
            out[id] = run.to_json();
        }
        out
    }

    /// Run a provider check synchronously over an injected probe
    /// (the admin layer spawns it in the background). Stops on a
    /// provider-level 429 or a route_unavailable error, counts
    /// model-scope limits and goes on.
    pub fn run_check(
        &mut self,
        provider: &Value,
        models: &[Value],
        now: i64,
        probe: &mut dyn FnMut(&str) -> Result<ProbeOutcome, TransportError>,
    ) -> TResult<CheckRun> {
        let provider_id = s(provider, "id").to_string();
        if let Some(current) = self.runs.get(&provider_id) {
            if current.running {
                return Ok(current.clone());
            }
        }
        let list: Vec<&Value> = models
            .iter()
            .filter(|m| {
                s(m, "providerId") == provider_id
                    && m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now
            })
            .collect();
        if list.is_empty() {
            return Err(TransportError::Invalid(
                "No model of this provider can be checked right now.".into(),
            ));
        }
        let mut run = CheckRun {
            provider_id: provider_id.clone(),
            total: list.len(),
            done: 0,
            ok: 0,
            failed: 0,
            limited: 0,
            running: true,
            started_at: now,
            finished_at: None,
            note: None,
        };
        self.stop_requests.remove(&provider_id);
        let mut halted = String::new();
        for model in &list {
            if !halted.is_empty() || self.stop_requests.contains(&provider_id) {
                break;
            }
            match probe(s(model, "id")) {
                Ok(outcome) => {
                    run.done += 1;
                    if outcome.status < 400 {
                        run.ok += 1;
                    } else {
                        run.failed += 1;
                    }
                    if outcome.status >= 400 && outcome.model_scope {
                        run.limited += 1;
                    } else if outcome.status == 429 {
                        halted = format!(
                            "{} asked to slow down (HTTP 429), so the run stopped. The rest keep their last result.",
                            s(provider, "name")
                        );
                    }
                }
                Err(e) => {
                    run.done += 1;
                    run.failed += 1;
                    if matches!(e, TransportError::Unavailable(_)) {
                        halted = e.to_string();
                    }
                }
            }
        }
        let stopped = self.stop_requests.remove(&provider_id);
        run.running = false;
        run.finished_at = Some(now_ms());
        let own =
            if run.limited > 0 {
                format!(
                "{} {} no allowance of {} own left for now; the other models were still checked.",
                run.limited,
                if run.limited == 1 { "model has" } else { "models have" },
                if run.limited == 1 { "its" } else { "their" }
            )
            } else {
                String::new()
            };
        let head = if !halted.is_empty() {
            halted
        } else if stopped {
            format!("Stopped after {} of {}.", run.done, run.total)
        } else {
            String::new()
        };
        run.note = Some(
            [head, own]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" "),
        );
        if run.note.as_deref() == Some("") {
            run.note = None;
        }
        self.runs.insert(provider_id, run.clone());
        Ok(run)
    }

    pub fn stop_check(&mut self, provider_id: &str) {
        if self
            .runs
            .get(provider_id)
            .map(|r| r.running)
            .unwrap_or(false)
        {
            self.stop_requests.insert(provider_id.to_string());
        }
    }

    pub fn auto_check_minutes(settings: &Value, provider: &Value) -> i64 {
        if let Some(minutes) = provider.get("autoCheckMinutes").and_then(Value::as_i64) {
            return minutes;
        }
        if settings.get("autoProbe").and_then(Value::as_bool) == Some(true)
            && s(provider, "kind") != "kilo"
        {
            settings
                .get("refreshMinutes")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        } else {
            0
        }
    }

    pub fn next_auto_check(
        &self,
        settings: &Value,
        provider: &Value,
        models: &[Value],
        now: i64,
    ) -> Option<String> {
        let minutes = Self::auto_check_minutes(settings, provider);
        if minutes == 0 {
            return None;
        }
        let due = now - minutes * 60_000;
        models
            .iter()
            .filter(|m| {
                s(m, "providerId") == s(provider, "id")
                    && m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now
                    && (m.get("checkedAt").and_then(Value::as_i64).unwrap_or(0))
                        .max(self.attempted.get(s(m, "id")).copied().unwrap_or(0))
                        < due
            })
            .min_by_key(|m| m.get("checkedAt").and_then(Value::as_i64).unwrap_or(0))
            .map(|m| s(m, "id").to_string())
    }

    /// Async-tick half of `autoCheckTick`: the (provider, model)
    /// pairs due now, marking each attempted. The caller probes
    /// them (concurrently, as the original) and reports each
    /// outcome via [`Self::auto_check_result`].
    pub fn auto_check_due(
        &mut self,
        settings: &Value,
        models: &[Value],
        now: i64,
    ) -> Vec<(String, String)> {
        if settings.get("enabled").and_then(Value::as_bool) == Some(false) {
            return Vec::new();
        }
        let providers: Vec<Value> = settings
            .get("providers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut due = Vec::new();
        for provider in providers {
            if provider.get("enabled").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            if self
                .runs
                .get(s(&provider, "id"))
                .map(|r| r.running)
                .unwrap_or(false)
            {
                continue;
            }
            if self.backoff.get(s(&provider, "id")).copied().unwrap_or(0) > now {
                continue;
            }
            if let Some(model_id) = self.next_auto_check(settings, &provider, models, now) {
                self.attempted.insert(model_id.clone(), now);
                due.push((s(&provider, "id").to_string(), model_id));
            }
        }
        due
    }

    /// Record one auto-check outcome: a provider-level 429 or a
    /// route_unavailable failure backs the provider off 15 minutes
    /// (AUTO_BACKOFF_MS).
    pub fn auto_check_result(
        &mut self,
        provider_id: &str,
        outcome: &Result<ProbeOutcome, TransportError>,
        now: i64,
    ) {
        let backoff = match outcome {
            Ok(o) => o.status == 429 && !o.model_scope,
            Err(TransportError::Unavailable(_)) => true,
            Err(_) => false,
        };
        if backoff {
            self.backoff
                .insert(provider_id.to_string(), now + 15 * 60_000);
        }
    }

    /// One timer tick over an injected probe; 429/route failures back
    /// the provider off for 15 minutes.
    pub fn auto_check_tick(
        &mut self,
        settings: &Value,
        models: &[Value],
        now: i64,
        probe: &mut dyn FnMut(&str) -> Result<ProbeOutcome, TransportError>,
    ) {
        if settings.get("enabled").and_then(Value::as_bool) == Some(false) {
            return;
        }
        let providers: Vec<Value> = settings
            .get("providers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for provider in providers {
            if provider.get("enabled").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            if self
                .runs
                .get(s(&provider, "id"))
                .map(|r| r.running)
                .unwrap_or(false)
            {
                continue;
            }
            if self.backoff.get(s(&provider, "id")).copied().unwrap_or(0) > now {
                continue;
            }
            let Some(model_id) = self.next_auto_check(settings, &provider, models, now) else {
                continue;
            };
            self.attempted.insert(model_id.clone(), now);
            match probe(&model_id) {
                Ok(outcome) if outcome.status == 429 && !outcome.model_scope => {
                    self.backoff
                        .insert(s(&provider, "id").to_string(), now + 15 * 60_000);
                }
                Err(TransportError::Unavailable(_)) => {
                    self.backoff
                        .insert(s(&provider, "id").to_string(), now + 15 * 60_000);
                }
                _ => {}
            }
        }
    }
}

// --- relay engine: reroll (deploy APIs in crate::relays) ------------------------------------------

#[derive(Default)]
pub struct RelayEngine {
    rerolling: HashSet<String>,
    last_reroll: HashMap<String, i64>,
}

impl RelayEngine {
    /// `rerollRelay` gate: relay recheck on, relay kind, not already
    /// rerolling, at most once per 9 minutes.
    pub fn reroll_due(&self, settings: &Value, route: &Value, now: i64) -> bool {
        settings.get("relayRecheck").and_then(Value::as_bool) != Some(false)
            && s(route, "kind") == "relay"
            && !self.rerolling.contains(s(route, "id"))
            && now - self.last_reroll.get(s(route, "id")).copied().unwrap_or(0) >= 9 * 60_000
    }
    pub fn reroll_begin(&mut self, route_id: &str, now: i64) {
        self.rerolling.insert(route_id.to_string());
        self.last_reroll.insert(route_id.to_string(), now);
    }
    pub fn reroll_end(&mut self, route_id: &str) {
        self.rerolling.remove(route_id);
    }
}

// --- global engines + plan resolution ---------------------------------------------

pub struct Engines {
    pub router: RouterState,
    pub warp: WarpEngine,
    pub psiphon: PsiphonEngine,
    pub surfshark: SurfsharkEngine,
    pub tor: crate::tor::TorManager,
    pub pool: PoolEngine,
    pub probe: ProbeEngine,
    pub relay: RelayEngine,
    pub proxy_job: Value,
    pub proxy_stop: Arc<std::sync::atomic::AtomicBool>,
}

/// Bounded termination of every exit sidecar on quit (Bob
/// 2026-12-21: aether.exe survived exit; whole class audited):
/// Aether tunnels, Psiphon clients, Surfshark (in-process
/// netstack, disconnect drops it). OpenCode/MCP/captcha-Chromium
/// are terminated by integration::terminate_sidecars_blocking.
/// Idempotent, immediate when nothing runs.
pub fn shutdown_sidecars_blocking(settings: &Value, timeout: std::time::Duration) -> bool {
    let (warp, psiphon_sup, tor) = {
        let guard = engines().lock().unwrap();
        (
            guard.warp.clone(),
            guard.psiphon.sup.clone(),
            guard.tor.clone(),
        )
    };
    let mut ok = warp.shutdown_blocking(timeout);
    // Tor aether (tray Exit leaves no tor process): same bounded
    // tree-kill + Job Object drop as WARP.
    ok = tor.shutdown_blocking(timeout) && ok;
    // Psiphon stopAll waits for client exits; bound it on a thread
    // so a hung client cannot hang Polygate's exit.
    let settings_owned = settings.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let engine = PsiphonEngine::with_supervisor(psiphon_sup);
        let _ = tx.send(engine.disconnect(&settings_owned).is_ok());
    });
    ok = rx.recv_timeout(timeout).unwrap_or(false) && ok;
    {
        let mut guard = engines().lock().unwrap();
        guard.surfshark.disconnect(settings);
    }
    ok
}

impl Engines {
    pub fn load(state_dir: &Path) -> Self {
        Engines {
            router: RouterState::default(),
            warp: WarpEngine::new(state_dir.to_path_buf()),
            psiphon: PsiphonEngine::new(state_dir),
            surfshark: SurfsharkEngine::new(),
            tor: crate::tor::TorManager::new(state_dir.to_path_buf()),
            pool: PoolEngine::load(state_dir),
            probe: ProbeEngine::default(),
            relay: RelayEngine::default(),
            proxy_job: json!({
                "running": false, "kind": "idle", "phase": "idle", "total": 0,
                "done": 0, "passed": 0, "message": "", "startedAt": 0, "finishedAt": 0,
            }),
            proxy_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn readiness(&mut self, settings: &Value, scope: ExitScope) -> Readiness {
        let mut group_ready = HashMap::new();
        let mut group_live = HashMap::new();
        group_ready.insert(
            "surfshark".to_string(),
            self.surfshark.ready_count(settings, scope),
        );
        group_live.insert("surfshark".to_string(), self.surfshark.live_count(settings));
        group_ready.insert(
            "psiphon".to_string(),
            self.psiphon.ready_count(settings, scope),
        );
        group_live.insert("psiphon".to_string(), self.psiphon.live_count(settings));
        // Tor readiness only gates a manually selected tor route;
        // transport excludes it from spread/failover candidates.
        group_ready.insert(
            "tor".to_string(),
            if self.tor.ready_port().is_some() {
                1
            } else {
                0
            },
        );
        group_live.insert("tor".to_string(), if self.tor.is_running() { 1 } else { 0 });
        let warp_ready = !self.warp.ready_ports().is_empty();
        Readiness {
            warp_ready,
            warp_free_ready: warp_ready,
            group_ready,
            group_live,
            pool_clean_standby: self.pool.has_clean_standby(settings, now_ms()),
        }
    }

    /// Resolve the exit plan for one request. Managed exits pick a
    /// concrete exit here; unsupported data planes fail closed.
    pub fn resolve_plan(
        &mut self,
        settings: &Value,
        route: &Value,
        target_url: &str,
        scope: ExitScope,
    ) -> TResult<ExitPlan> {
        let id = s(route, "id");
        if id == crate::admin_deepai::DEEPAI_CLEAN_ROUTE_ID {
            // DeepAI Clean Proxies: one stored clean proxy per request
            // (pickDeepaiCleanProxy), falling back to the route's
            // poolUrls mirror; never a silent direct dial.
            let pick =
                crate::admin_deepai::pick_clean_proxy(self.pool.state_dir(), &HashSet::new());
            if let Some(pick) = pick {
                return proxy_plan(&pick.proxy);
            }
            if let Some(raw) = route
                .get("poolUrls")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().filter_map(Value::as_str).next())
            {
                return proxy_plan(raw);
            }
            return Err(TransportError::Unavailable(
                "DeepAI Clean Proxies has no working proxy right now. Run Fix Routing on the DeepAI page to scan for clean proxies.".into(),
            ));
        }
        if id == "proxy-pool" {
            let now = now_ms();
            let pick = self
                .pool
                .pick(settings, route, &HashSet::new(), now, 0.5)
                .ok_or_else(|| {
                    TransportError::Unavailable(
                        "No model-ready proxy is available in the pool. Test the pool with models on the Proxies page, or add proxies.".into(),
                    )
                })?;
            return proxy_plan(&pick.proxy);
        }
        if id == "psiphon" {
            let (plan, _region) = self.psiphon.plan(settings, &HashSet::new(), scope)?;
            return Ok(plan);
        }
        if let Some(region) = id.strip_prefix("psiphon:") {
            return self.psiphon.plan_region(settings, region);
        }
        if id == "surfshark" {
            let (plan, _region) = self.surfshark.plan(settings, &HashSet::new(), scope)?;
            return Ok(plan);
        }
        if let Some(region) = id.strip_prefix("surfshark:") {
            let mut tried: HashSet<String> = self
                .surfshark
                .group
                .order
                .iter()
                .filter(|r| r.as_str() != region)
                .cloned()
                .collect();
            tried.remove(region);
            let (plan, _) = self.surfshark.plan(settings, &tried, scope)?;
            return Ok(plan);
        }
        if let Some(url) = id.strip_prefix("pool:") {
            let entry = self
                .pool
                .entries()
                .into_iter()
                .find(|e| e.url == url)
                .ok_or_else(|| {
                    TransportError::Unavailable(format!(
                        "Pool proxy {url} is no longer in the pool; the request was not sent directly"
                    ))
                })?;
            return proxy_plan(&entry.proxy);
        }
        if id == "tor" {
            // Opt-in manual exit: only a trace/log-ready Tor SOCKS
            // carries traffic; never a silent direct fallback.
            return match self.tor.ready_port() {
                Some(port) => proxy_plan(&format!("socks5://127.0.0.1:{port}")),
                None => Err(TransportError::Unavailable(
                    "Tor is not connected (or still bootstrapping). Connect it in Routing \u{2192} Tor first; the request was not sent directly.".into(),
                )),
            };
        }
        if id == "warp" || s(route, "kind") == "warp" {
            let ports = self.warp.ready_ports();
            if ports.is_empty() {
                return Err(TransportError::Unavailable(
                    "Cloudflare WARP is not connected (Aether sidecar has no trace-verified tunnel). Connect it first; the request was not sent directly.".into(),
                ));
            }
            // Round-robin across ready pool slots.
            static CURSOR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let i = CURSOR.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % ports.len();
            return proxy_plan(&format!("socks5://127.0.0.1:{}", ports[i]));
        }
        plan_for_route(route, target_url, crate::transport::direct_on(settings))
    }
}

static ENGINES: OnceLock<Mutex<Engines>> = OnceLock::new();

pub fn engines() -> &'static Mutex<Engines> {
    ENGINES.get_or_init(|| {
        let state_dir = crate::vault::state_dir_from_env(|key| std::env::var(key).ok());
        Mutex::new(Engines::load(&state_dir))
    })
}

/// Plan resolution for the provider HTTP upstream, which has the
/// route but not the full settings: managed-exit settings that matter
/// (pool mode/strategy, surfshark mode) fall back to defaults here;
/// the admin/gateway path passes real settings to
/// [`Engines::resolve_plan`].
pub fn resolve_plan_global(route: &Value, target_url: &str, scope: ExitScope) -> TResult<ExitPlan> {
    let settings = json!({
        "routes": [route.clone()],
        "routeId": s(route, "id"),
        "strategy": "single",
    });
    engines()
        .lock()
        .unwrap()
        .resolve_plan(&settings, route, target_url, scope)
}

// --- admin dispatch: pool / proxy / probe / relay / route test ------------------
//
// Hooked from admin.rs before the 501 table (like sidecars.rs).
// WARP/Psiphon/Surfshark control lives in sidecars.rs (parallel
// slice); the engines above are the data-plane layer it can call.

use crate::gateway::{json_response, read_json, AppState, GResult, GatewayError};
use axum::body::Bytes;
use axum::http::Method;

fn gateway_err(e: TransportError) -> GatewayError {
    match e {
        TransportError::Unsupported(m) => GatewayError::new(501, m),
        TransportError::Unavailable(m) => GatewayError::typed(503, "route_unavailable", m),
        TransportError::Invalid(m) => GatewayError::new(400, m),
        TransportError::Io(m) => GatewayError::new(502, m),
    }
}

fn body_json(body: &Bytes) -> Result<Value, GatewayError> {
    read_json(body, 8 * 1024 * 1024)
}

/// Download one proxy list with the original's public-host guard:
/// only public http(s) addresses, redirects followed by hand with
/// each hop re-checked, 8 MB cap, 25 s.
pub async fn fetch_proxy_list(url: &str, hint: &str) -> (Vec<Candidate>, Option<String>) {
    let Ok(mut current) = reqwest::Url::parse(url) else {
        return (Vec::new(), Some("Not a web address".into()));
    };
    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(25))
        .build()
    {
        Ok(client) => client,
        Err(e) => return (Vec::new(), Some(e.to_string())),
    };
    for _hop in 0..4 {
        let host = current.host_str().unwrap_or("");
        if !matches!(current.scheme(), "http" | "https") || !is_public_host(host) {
            return (
                Vec::new(),
                Some("Only public http(s) addresses can be downloaded".into()),
            );
        }
        // A name must resolve only to public addresses.
        if host.parse::<std::net::IpAddr>().is_err() {
            let port = current.port_or_known_default().unwrap_or(443);
            match tokio::net::lookup_host((host, port)).await {
                Ok(addrs) => {
                    let addrs: Vec<_> = addrs.collect();
                    if addrs.is_empty()
                        || addrs.iter().any(|a| !is_public_host(&a.ip().to_string()))
                    {
                        return (
                            Vec::new(),
                            Some("That name does not lead to a public address".into()),
                        );
                    }
                }
                Err(_) => {
                    return (
                        Vec::new(),
                        Some("That name does not lead to a public address".into()),
                    )
                }
            }
        }
        let response = match client
            .get(current.clone())
            .header("user-agent", "polygate")
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) => {
                return (
                    Vec::new(),
                    Some(if e.is_timeout() {
                        "No answer within 25 s".into()
                    } else {
                        e.to_string().chars().take(120).collect()
                    }),
                )
            }
        };
        if response.status().is_redirection() {
            if let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                match current.join(location) {
                    Ok(next) => {
                        current = next;
                        continue;
                    }
                    Err(_) => return (Vec::new(), Some("Bad redirect".into())),
                }
            }
        }
        if !response.status().is_success() {
            return (
                Vec::new(),
                Some(format!("HTTP {}", response.status().as_u16())),
            );
        }
        let bytes = match response.bytes().await {
            Ok(bytes) => bytes,
            Err(e) => return (Vec::new(), Some(e.to_string().chars().take(120).collect())),
        };
        if bytes.len() > 8_000_000 {
            return (
                Vec::new(),
                Some("Refused: proxy list exceeds 8,000,000 decoded bytes".into()),
            );
        }
        let text = String::from_utf8_lossy(&bytes);
        let (found, warning) = parse_proxy_text(&text, hint, true);
        let addresses: HashSet<String> = found
            .iter()
            .map(|c| format!("{}:{}", c.host, c.port))
            .collect();
        if addresses.len() > 150_000 {
            return (
                Vec::new(),
                Some(format!(
                    "Refused: {} addresses is more than a proxy list should hold",
                    addresses.len()
                )),
            );
        }
        return (
            found.clone(),
            warning.or_else(|| {
                if found.is_empty() {
                    Some("No proxy addresses in it".into())
                } else {
                    None
                }
            }),
        );
    }
    (Vec::new(), Some("Too many redirects".into()))
}

async fn run_proxy_job(kind: &'static str, settings: Value, pasted: Option<(String, String)>) {
    let config = pool_config(&settings);
    let gate_ms = config
        .get("apiMaxLatencyMs")
        .and_then(Value::as_i64)
        .unwrap_or(2500);
    let timeout_sec = config
        .get("apiTimeoutSec")
        .and_then(Value::as_u64)
        .unwrap_or(8);
    let stop = engines().lock().unwrap().proxy_stop.clone();
    stop.store(false, std::sync::atomic::Ordering::SeqCst);
    {
        let mut guard = engines().lock().unwrap();
        guard.proxy_job = json!({
            "running": true, "kind": kind,
            "phase": if kind == "scan" { "download" } else { "check" },
            "total": 0, "done": 0, "passed": 0,
            "message": if kind == "scan" { "Downloading public proxy lists…" } else { "Reading the list…" },
            "startedAt": now_ms(), "finishedAt": 0,
        });
    }
    let mut warning: Option<String> = None;
    let candidates: Vec<Candidate> = match pasted {
        Some((text, hint)) => {
            let (links, rest) = split_links(&text.chars().take(4_000_000).collect::<String>());
            let (mut found, warn) = parse_proxy_text(&rest, &hint, false);
            warning = warn;
            let mut failed = Vec::new();
            for link in links {
                let (list, error) = fetch_proxy_list(&link, &hint).await;
                if error.as_deref() == Some(TLS_PROXY_UNSUPPORTED) {
                    warning = error.clone();
                }
                if list.is_empty() {
                    if let Some(error) = error {
                        failed.push(error);
                    }
                }
                for candidate in list {
                    if !found.iter().any(|c| c.url == candidate.url) {
                        found.push(candidate);
                    }
                }
            }
            if found.is_empty() && !failed.is_empty() {
                let mut guard = engines().lock().unwrap();
                let started_at = guard
                    .proxy_job
                    .get("startedAt")
                    .cloned()
                    .unwrap_or(json!(0));
                guard.proxy_job = json!({
                    "running": false, "kind": kind, "phase": "error", "total": 0,
                    "done": 0, "passed": 0,
                    "message": format!("Nothing found. {}", failed.iter().take(3).cloned().collect::<Vec<_>>().join(" · ")),
                    "startedAt": started_at,
                    "finishedAt": now_ms(),
                });
                return;
            }
            found.truncate(MAX_CANDIDATES);
            found
        }
        None => {
            let lists = settings.get("proxyLists").cloned().unwrap_or(json!({}));
            let own: Vec<(String, String)> = lists
                .get("sources")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|source| {
                            source.get("enabled").and_then(Value::as_bool) != Some(false)
                        })
                        .map(|source| {
                            (s(source, "proto").to_string(), s(source, "url").to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut sources = own;
            if lists.get("builtin").and_then(Value::as_bool) != Some(false) {
                sources.extend(
                    PROXY_SOURCES
                        .iter()
                        .map(|(proto, url)| (proto.to_string(), url.to_string())),
                );
            }
            if sources.is_empty() {
                let mut guard = engines().lock().unwrap();
                guard.proxy_job["running"] = json!(false);
                guard.proxy_job["phase"] = json!("error");
                guard.proxy_job["message"] = json!(
                    "No lists to download: add a list link or switch the public lists back on."
                );
                guard.proxy_job["finishedAt"] = json!(now_ms());
                return;
            }
            let mut found: Vec<Candidate> = Vec::new();
            for (proto, url) in sources {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let (list, error) = fetch_proxy_list(&url, &proto).await;
                if error.as_deref() == Some(TLS_PROXY_UNSUPPORTED) {
                    warning = error;
                }
                for candidate in list {
                    if !found.iter().any(|c| c.url == candidate.url) {
                        found.push(candidate);
                    }
                }
                let mut guard = engines().lock().unwrap();
                let done = guard
                    .proxy_job
                    .get("done")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    + 1;
                guard.proxy_job["done"] = json!(done);
                guard.proxy_job["message"] = json!(format!(
                    "Downloaded {done} lists ({} proxy addresses)…",
                    found.len()
                ));
            }
            found.truncate(MAX_CANDIDATES);
            found
        }
    };
    if candidates.is_empty() {
        let mut guard = engines().lock().unwrap();
        guard.proxy_job["running"] = json!(false);
        guard.proxy_job["phase"] = json!(if stop.load(std::sync::atomic::Ordering::SeqCst) {
            "stopped"
        } else {
            "done"
        });
        guard.proxy_job["message"] =
            json!(warning.unwrap_or_else(|| "No proxy addresses were found.".into()));
        guard.proxy_job["finishedAt"] = json!(now_ms());
        return;
    }
    {
        let mut guard = engines().lock().unwrap();
        guard.proxy_job["phase"] = json!("check");
        guard.proxy_job["total"] = json!(candidates.len());
        guard.proxy_job["done"] = json!(0);
        guard.proxy_job["message"] = json!(format!(
            "Checking {} proxies for HTTPS connectivity…",
            candidates.len()
        ));
    }
    let found = verify_candidates(
        &candidates,
        &alive_url(),
        Duration::from_secs(timeout_sec),
        200,
        &stop,
    )
    .await;
    let fast: HashMap<String, ApiResult> = found
        .into_iter()
        .filter(|(_, result)| result.latency <= gate_ms)
        .collect();
    let passed = fast.len();
    let mut guard = engines().lock().unwrap();
    let started_at = guard
        .proxy_job
        .get("startedAt")
        .cloned()
        .unwrap_or(json!(0));
    guard.pool.add_verified(&candidates, &fast, now_ms());
    let stopped = stop.load(std::sync::atomic::Ordering::SeqCst);
    guard.proxy_job = json!({
        "running": false, "kind": kind,
        "phase": if stopped { "stopped" } else { "done" },
        "total": candidates.len(), "done": candidates.len(), "passed": passed,
        "message": format!(
            "{}{} of {} passed the HTTPS alive check within {} ms{}",
            if stopped { "Stopped. " } else { "" },
            passed, candidates.len(), gate_ms,
            warning.map(|w| format!(" {w}")).unwrap_or_default()
        ),
        "startedAt": started_at,
        "finishedAt": now_ms(),
    });
}

pub async fn admin_engines(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    body: &Bytes,
) -> Option<GResult> {
    let settings = state.settings_snapshot();
    let result: GResult = match (method.as_str(), path) {
        ("GET", "/admin/pool") => {
            let param = |key: &str| {
                query.split('&').find_map(|pair| {
                    pair.split_once('=')
                        .filter(|(k, _)| *k == key)
                        .map(|(_, v)| v.to_string())
                })
            };
            let guard = engines().lock().unwrap();
            Ok(json_response(
                200,
                guard.pool.status(
                    &settings,
                    param("tab").as_deref(),
                    param("q").as_deref(),
                    param("proto").as_deref(),
                    param("sort").as_deref(),
                    param("page").and_then(|v| v.parse().ok()).unwrap_or(1),
                    param("pageSize").and_then(|v| v.parse().ok()).unwrap_or(50),
                    &guard.proxy_job,
                ),
            ))
        }
        ("POST", "/admin/pool/stop") => {
            let mut guard = engines().lock().unwrap();
            guard.pool.stop_requested = true;
            guard.pool.job.running = false;
            Ok(json_response(200, json!({ "ok": true })))
        }
        ("POST", "/admin/pool/test") => pool_test(state, &settings, body).await,
        ("POST", "/admin/pool/find") => Err(GatewayError::new(
            501,
            "Deep pool testing (model requests through each proxy) is not ported in backend-rs yet; the quick/API pool test and proxy scan are. No proxy was marked ready without a test.",
        )),
        ("POST", "/admin/pool/role") => pool_role(state, body),
        ("POST", "/admin/proxy/attach") => proxy_attach(state, body),
        ("POST", "/admin/proxies/scan") => {
            let settings = settings.clone();
            tokio::spawn(run_proxy_job("scan", settings, None));
            let guard = engines().lock().unwrap();
            Ok(json_response(200, guard.proxy_job.clone()))
        }
        ("POST", "/admin/proxies/import") => {
            let parsed = match body_json(body) {
                Ok(parsed) => parsed,
                Err(e) => return Some(Err(e)),
            };
            let text = s(&parsed, "text").to_string();
            if text.trim().is_empty() {
                return Some(Err(GatewayError::new(
                    400,
                    "Paste at least one proxy address or list link",
                )));
            }
            let hint = match s(&parsed, "proto") {
                proto @ ("http" | "https" | "socks4" | "socks5") => proto.to_string(),
                _ => "all".to_string(),
            };
            tokio::spawn(run_proxy_job("import", settings.clone(), Some((text, hint))));
            let guard = engines().lock().unwrap();
            Ok(json_response(200, guard.proxy_job.clone()))
        }
        ("POST", "/admin/proxies/stop") => {
            let guard = engines().lock().unwrap();
            guard
                .proxy_stop
                .store(true, std::sync::atomic::Ordering::SeqCst);
            drop(guard);
            let mut guard = engines().lock().unwrap();
            guard.pool.stop_requested = true;
            Ok(json_response(200, json!({ "ok": true })))
        }
        ("POST", "/admin/proxies/remove") => {
            let parsed = match body_json(body) {
                Ok(parsed) => parsed,
                Err(e) => return Some(Err(e)),
            };
            let mut guard = engines().lock().unwrap();
            if parsed.get("all").and_then(Value::as_bool) == Some(true) {
                guard.pool.remove_proxies(None);
            } else if let Some(urls) = parsed.get("urls").and_then(Value::as_array) {
                let urls: Vec<String> = urls
                    .iter()
                    .filter_map(Value::as_str)
                    .take(5000)
                    .map(str::to_string)
                    .collect();
                guard.pool.remove_proxies(Some(&urls));
            } else {
                return Some(Err(GatewayError::new(
                    400,
                    "Say which proxies to remove",
                )));
            }
            Ok(json_response(200, json!({ "ok": true })))
        }
        ("POST", "/admin/proxies/sources/test") => {
            let parsed = match body_json(body) {
                Ok(parsed) => parsed,
                Err(e) => return Some(Err(e)),
            };
            let link = s(&parsed, "url").to_string();
            let hint = match s(&parsed, "proto") {
                proto @ ("http" | "https" | "socks4" | "socks5") => proto,
                _ => "all",
            };
            let (found, error) = fetch_proxy_list(&link, hint).await;
            let mut by = json!({});
            for candidate in &found {
                let count = by.get(&candidate.proto).and_then(Value::as_i64).unwrap_or(0);
                by[candidate.proto.clone()] = json!(count + 1);
            }
            Ok(json_response(
                200,
                json!({
                    "count": found.len(),
                    "byProtocol": by,
                    "error": error,
                    "sample": found.iter().take(5).map(|c| c.url.clone()).collect::<Vec<_>>(),
                }),
            ))
        }
        ("POST", "/admin/probe/provider") => probe_provider(state, &settings, body),
        ("POST", "/admin/routes/test") => route_test(state, &settings, body).await,
        _ => return None,
    };
    Some(result)
}

async fn pool_test(state: &AppState, settings: &Value, body: &Bytes) -> GResult {
    let parsed = body_json(body)?;
    if parsed.get("deep").and_then(Value::as_bool) == Some(true) {
        return Err(GatewayError::new(
            501,
            "Deep pool testing (model requests through each proxy) is not ported in backend-rs yet; run the quick test instead. No proxy was marked ready without a test.",
        ));
    }
    let _ = state;
    let config = pool_config(settings);
    let max_tested = config
        .get("maxTested")
        .and_then(Value::as_u64)
        .unwrap_or(60) as usize;
    let concurrency = config
        .get("concurrency")
        .and_then(Value::as_u64)
        .unwrap_or(6) as usize;
    let only: Option<HashSet<String>> = parsed.get("urls").and_then(Value::as_array).map(|a| {
        a.iter()
            .filter_map(Value::as_str)
            .take(1000)
            .map(str::to_string)
            .collect()
    });
    let entries: Vec<PoolEntry> = {
        let mut guard = engines().lock().unwrap();
        guard.pool.stop_requested = false;
        guard.pool.job = PoolJob {
            running: true,
            phase: "quick".into(),
            started_at: now_ms(),
            message: "Testing proxies against the model catalog…".into(),
            ..Default::default()
        };
        guard
            .pool
            .entries()
            .into_iter()
            .filter(|e| {
                only.as_ref()
                    .map(|set| set.contains(&e.url))
                    .unwrap_or(true)
            })
            .take(max_tested.max(1))
            .collect()
    };
    let candidates: Vec<Candidate> = entries
        .iter()
        .map(|e| Candidate {
            url: e.url.clone(),
            proxy: e.proxy.clone(),
            proto: e.proto.clone(),
            host: e.host.clone(),
            port: e.port,
        })
        .collect();
    let catalog_url = std::env::var("POLYGATE_POOL_CATALOG_URL")
        .unwrap_or_else(|_| "https://opencode.ai/inference/v1/models".into());
    let stop = std::sync::atomic::AtomicBool::new(false);
    let found = verify_candidates(
        &candidates,
        &catalog_url,
        Duration::from_secs(12),
        concurrency,
        &stop,
    )
    .await;
    let now = now_ms();
    let mut guard = engines().lock().unwrap();
    let mut ready = 0;
    for entry in &entries {
        let h = guard.pool.entry_health(&entry.url);
        h.checked_at = now;
        match found.get(&entry.url) {
            Some(result) => {
                h.latency = result.latency;
                h.deep = false;
                h.error.clear();
                h.status = if pool_config(settings)
                    .get("deepTest")
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    "reachable".into()
                } else {
                    ready += 1;
                    "ready".into()
                };
                h.failures = 0;
                h.opened = 0;
                h.cool_until = 0;
                h.successes += 1;
            }
            None => {
                h.status = "unreachable".into();
                h.error = "Could not load the model catalog through this proxy".into();
                h.deep = false;
                h.cool_until = now + 5 * 60_000;
            }
        }
    }
    guard.pool.save_health();
    let job_started_at = guard.pool.job.started_at;
    guard.pool.job = PoolJob {
        running: false,
        phase: "done".into(),
        total: entries.len(),
        done: entries.len(),
        ready,
        failed: entries.len() - found.len(),
        started_at: job_started_at,
        finished_at: now,
        deep: false,
        message: format!(
            "{} of {} proxies could load the model catalog",
            found.len(),
            entries.len()
        ),
    };
    Ok(json_response(200, guard.pool.job.to_json()))
}

fn pool_role(state: &AppState, body: &Bytes) -> GResult {
    let parsed = body_json(body)?;
    let Some(select) = parsed.get("select").and_then(Value::as_bool) else {
        return Err(GatewayError::new(
            400,
            "Expected select to be true or false",
        ));
    };
    let route_id = state.update_settings(|settings| {
        let attached = crate::transport::routes_of(settings).iter().any(|r| {
            s(r, "id") == "proxy-pool" && r.get("enabled").and_then(Value::as_bool) == Some(true)
        });
        if !attached {
            return Err(GatewayError::new(400, "Attach the pool first"));
        }
        if select {
            if s(settings, "routeId") != "proxy-pool" {
                settings["previousRouteId"] = json!(s(settings, "routeId"));
            }
            settings["routeId"] = json!("proxy-pool");
        } else if s(settings, "routeId") == "proxy-pool" {
            let previous = s(settings, "previousRouteId").to_string();
            let fallback = crate::transport::routes_of(settings)
                .into_iter()
                .find(|r| {
                    s(r, "id") == previous
                        && r.get("enabled").and_then(Value::as_bool) == Some(true)
                        && s(r, "id") != "proxy-pool"
                })
                .or_else(|| {
                    crate::transport::routes_of(settings).into_iter().find(|r| {
                        r.get("enabled").and_then(Value::as_bool) == Some(true)
                            && s(r, "id") != "proxy-pool"
                    })
                })
                .map(|r| s(&r, "id").to_string())
                .unwrap_or_else(|| "direct".into());
            settings["routeId"] = json!(fallback);
        }
        Ok(s(settings, "routeId").to_string())
    })?;
    Ok(json_response(
        200,
        json!({ "ok": true, "routeId": route_id }),
    ))
}

fn proxy_attach(state: &AppState, body: &Bytes) -> GResult {
    let parsed = body_json(body)?;
    let settings = state.settings_snapshot();
    let config = pool_config(&settings);
    let mode = s(&config, "mode").to_string();
    let selected: Vec<String> = parsed
        .get("urls")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let count = {
        let guard = engines().lock().unwrap();
        if mode == "selected" && !selected.is_empty() {
            selected.len()
        } else {
            guard.pool.entries().len()
        }
    };
    state.update_settings(|settings| {
        let route = json!({
            "id": "proxy-pool",
            "name": "Verified proxy pool",
            "kind": "proxy",
            "url": "pool://verified",
            "enabled": true,
            "models": [],
            "status": "connected",
            "poolUrls": if mode == "selected" { json!(selected) } else { json!([]) },
            "poolCount": count,
            "managed": true,
        });
        let routes = settings
            .get_mut("routes")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| GatewayError::new(500, "Settings have no routes"))?;
        match routes.iter_mut().find(|r| s(r, "id") == "proxy-pool") {
            Some(existing) => *existing = route,
            None => routes.push(route),
        }
        if parsed.get("select").and_then(Value::as_bool) == Some(true) {
            if s(settings, "routeId") != "proxy-pool" {
                settings["previousRouteId"] = json!(s(settings, "routeId"));
            }
            settings["routeId"] = json!("proxy-pool");
        }
        Ok(())
    })?;
    Ok(json_response(
        200,
        json!({ "ok": true, "poolCount": count }),
    ))
}

fn probe_provider(state: &AppState, settings: &Value, body: &Bytes) -> GResult {
    let parsed = body_json(body)?;
    let id = s(&parsed, "id").to_string();
    if parsed.get("stop").and_then(Value::as_bool) == Some(true) {
        engines().lock().unwrap().probe.stop_check(&id);
        return Ok(json_response(200, json!({ "ok": true })));
    }
    let provider = settings
        .get("providers")
        .and_then(Value::as_array)
        .and_then(|providers| providers.iter().find(|p| s(p, "id") == id).cloned())
        .ok_or_else(|| GatewayError::new(404, "Provider not found"))?;
    if provider.get("enabled").and_then(Value::as_bool) != Some(true) {
        return Err(GatewayError::new(
            400,
            "This provider is switched off. Switch it on first.",
        ));
    }
    {
        let guard = engines().lock().unwrap();
        if let Some(run) = guard.probe.runs.get(&id) {
            if run.running {
                return Ok(json_response(200, run.to_json()));
            }
        }
    }
    let models: Vec<Value> = state
        .models_snapshot()
        .into_iter()
        .filter(|m| {
            s(m, "providerId") == id
                && m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now_ms()
        })
        .collect();
    if models.is_empty() {
        return Err(GatewayError::new(
            400,
            "No model of this provider can be checked right now.",
        ));
    }
    let run = CheckRun {
        provider_id: id.clone(),
        total: models.len(),
        done: 0,
        ok: 0,
        failed: 0,
        limited: 0,
        running: true,
        started_at: now_ms(),
        finished_at: None,
        note: None,
    };
    engines()
        .lock()
        .unwrap()
        .probe
        .runs
        .insert(id.clone(), run.clone());
    let state = state.clone();
    tokio::spawn(async move {
        let mut halted = String::new();
        for model in &models {
            if !halted.is_empty() {
                break;
            }
            if engines().lock().unwrap().probe.stop_requests.contains(&id) {
                break;
            }
            let outcome = crate::gateway::probe_model(&state, s(model, "id")).await;
            let mut guard = engines().lock().unwrap();
            let Some(run) = guard.probe.runs.get_mut(&id) else {
                return;
            };
            run.done += 1;
            match outcome {
                Ok((_, status)) => {
                    if status < 400 {
                        run.ok += 1;
                    } else {
                        run.failed += 1;
                    }
                    if status == 429 {
                        halted = format!(
                            "{} asked to slow down (HTTP 429), so the run stopped. The rest keep their last result.",
                            s(&provider, "name")
                        );
                    }
                }
                Err(e) => {
                    run.failed += 1;
                    if e.status == 503 {
                        halted = e.message.clone();
                    }
                }
            }
        }
        let mut guard = engines().lock().unwrap();
        let stopped = guard.probe.stop_requests.remove(&id);
        if let Some(run) = guard.probe.runs.get_mut(&id) {
            run.running = false;
            run.finished_at = Some(now_ms());
            run.note = if !halted.is_empty() {
                Some(halted)
            } else if stopped {
                Some(format!("Stopped after {} of {}.", run.done, run.total))
            } else {
                None
            };
        }
    });
    Ok(json_response(200, run.to_json()))
}

/// exhaustion.ts `resetTime`: "YYYY-MM-DD HH:MM UTC".
fn reset_time(until_ms: i64) -> String {
    let secs = until_ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Civil from days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60
    )
}

/// transport.ts `chatCheck(route, provider)` for a chosen non-free
/// provider: one small streaming chat through exactly this route,
/// 30 s timeout, classified ok/incomplete/limited/busy/refused/
/// unknown. Returns (chat, line, model).
/// A model-level error (400/404/410/502/503 — e.g. Kilo lists a free
/// model whose NVIDIA backend function is gone, 404 "Function ...
/// Not found") says nothing about the exit, so up to three models are
/// tried, mirroring canaryResponse; skipped models are named.
async fn provider_chat_check(
    state: &AppState,
    route: &Value,
    provider: &Value,
) -> (String, String, Option<String>) {
    use futures::StreamExt as _;
    let pname = s(provider, "name").to_string();
    let mut usable: Vec<Value> = state
        .ranked_models()
        .into_iter()
        .filter(|m| {
            m.get("providerId") == provider.get("id")
                && s(m, "state") != "unavailable"
                && m.get("cooldownUntil").and_then(Value::as_i64).unwrap_or(0) <= now_ms()
        })
        .collect();
    usable.sort_by_key(|m| {
        (
            if s(m, "state") == "available" { 0 } else { 1 },
            m.get("latency")
                .and_then(Value::as_i64)
                .filter(|l| *l > 0)
                .unwrap_or(i64::MAX),
        )
    });
    if usable.is_empty() {
        return (
            "unknown".into(),
            format!("a chat request could not be sent: no {pname} model is ready"),
            None,
        );
    }
    let mut skipped: Vec<String> = Vec::new();
    let mut last: Option<(String, String, Option<String>)> = None;
    for model in usable.into_iter().take(3) {
        let model_name = {
            let n = s(&model, "name");
            if n.is_empty() {
                s(&model, "id").to_string()
            } else {
                n.to_string()
            }
        };
        let attempt = async {
            let response = state.upstream.chat(crate::providers::ChatRequest {
                protocol: String::new(), raw_body: Value::Null, workspace_id: String::new(),
                client_stream: false, provider: provider.clone(), model: model.clone(),
                chat: json!({"messages": [{"role": "user", "content": "Reply with OK."}], "max_tokens": 8, "stream": true}),
                route: route.clone(),
                session: crate::providers::session_for("route-test", &[json!({"role": "user", "content": "route-test"})], None),
                request_id: format!("canary-{}", crate::settings::new_uuid()),
            }).await?;
            let status = response.status;
            let mut stream = response.body;
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                if let Ok(chunk) = chunk {
                    bytes.extend_from_slice(&chunk);
                    if bytes.len() > 64 * 1024 {
                        break;
                    }
                }
            }
            Ok::<_, crate::providers::UpstreamError>((
                status,
                String::from_utf8_lossy(&bytes).into_owned(),
            ))
        };
        let (status, text) = match tokio::time::timeout(Duration::from_secs(30), attempt).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                return (
                    "unknown".into(),
                    format!(
                        "a chat request could not be sent ({})",
                        crate::settings::redact_error(
                            &state.settings_snapshot(),
                            &e.to_string(),
                            140
                        )
                    ),
                    None,
                )
            }
            Err(_) => {
                return (
                    "unknown".into(),
                    "a chat request could not be sent (the chat request timed out after 30s)"
                        .into(),
                    None,
                )
            }
        };
        let note = if skipped.is_empty() {
            String::new()
        } else {
            format!(" ({} unavailable, tried next model)", skipped.join(", "))
        };
        if (200..300).contains(&status) {
            return match crate::background::unfinished_reason(&text) {
                Some(why) => ("incomplete".into(), format!("and {pname} accepted a small chat request to {model_name}, but {why}{note}"), Some(model_name)),
                None => ("ok".into(), format!("and {model_name} answered a small {pname} chat request{note}"), Some(model_name)),
            };
        }
        let brief = crate::settings::redact_error(
            &state.settings_snapshot(),
            &text.split_whitespace().collect::<Vec<_>>().join(" "),
            140,
        );
        if s(provider, "kind") == "kilo"
            && status == 429
            && text.contains("PROMOTION_MODEL_LIMIT_REACHED")
        {
            return ("limited".into(), "but Kilo's free tier has stopped answering from this network address (it limits anonymous use per address). Try again later, from another exit, or with a saved Kilo key".into(), None);
        }
        if status == 429 {
            return (
                "busy".into(),
                format!("but {model_name} was busy (HTTP 429). Try again in a minute"),
                Some(model_name),
            );
        }
        if status == 401 || status == 403 {
            return ("refused".into(), format!("but {pname} refused the request to {model_name} (HTTP {status}) from this exit{}", if brief.is_empty() { String::new() } else { format!(": {brief}") }), Some(model_name));
        }
        last = Some((
            "unknown".into(),
            format!(
                "but a chat request to {model_name} through it failed (HTTP {status}{})",
                if brief.is_empty() {
                    String::new()
                } else {
                    format!(" {brief}")
                }
            ),
            Some(model_name.clone()),
        ));
        if ![400, 404, 410, 502, 503].contains(&status) {
            break;
        }
        skipped.push(format!("{model_name} HTTP {status}"));
    }
    last.unwrap_or_else(|| {
        (
            "unknown".into(),
            format!("a chat request could not be sent: no {pname} model is ready"),
            None,
        )
    })
}

async fn route_test(state: &AppState, settings: &Value, body: &Bytes) -> GResult {
    let parsed = body_json(body)?;
    let id = s(&parsed, "id").to_string();
    if id.is_empty() {
        return Err(GatewayError::new(400, "Say which route to test"));
    }
    let route = crate::transport::routes_of(settings)
        .into_iter()
        .find(|r| s(r, "id") == id)
        .or_else(|| {
            let guard = engines().lock().unwrap();
            id.strip_prefix("pool:")
                .and_then(|url| guard.pool.virtual_route(url))
        })
        .ok_or_else(|| GatewayError::new(404, "Route not found"))?;
    let provider_id = s(&parsed, "providerId");
    let provider = if provider_id.is_empty() {
        None
    } else {
        settings
            .get("providers")
            .and_then(Value::as_array)
            .and_then(|providers| {
                providers
                    .iter()
                    .find(|p| {
                        s(p, "id") == provider_id
                            && p.get("enabled").and_then(Value::as_bool) == Some(true)
                    })
                    .cloned()
            })
    };
    if !provider_id.is_empty() && provider.is_none() {
        return Err(GatewayError::new(400, "That provider is not enabled"));
    }
    // testProvider(): pooled kinds need a usable account (freebuff:
    // an enabled account or the workspace transport).
    if let Some(provider) = &provider {
        let usable = match s(provider, "kind") {
            "zai" => settings
                .pointer("/zai/accounts")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .any(|x| x.get("enabled").and_then(Value::as_bool) == Some(true))
                })
                .unwrap_or(false),
            "deepai" => settings
                .pointer("/deepai/accounts")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .any(|x| x.get("enabled").and_then(Value::as_bool) == Some(true))
                })
                .unwrap_or(false),
            "freebuff" => {
                settings
                    .pointer("/freebuff/accounts")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .any(|x| x.get("enabled").and_then(Value::as_bool) == Some(true))
                    })
                    .unwrap_or(false)
                    || settings
                        .pointer("/freebuff/workspace/enabled")
                        .and_then(Value::as_bool)
                        == Some(true)
            }
            _ => true,
        };
        if !usable {
            return Err(GatewayError::new(400, "That provider is not enabled"));
        }
        if let Some(only) = route.get("only").and_then(Value::as_str) {
            let kind = s(provider, "kind");
            if only != kind
                && !(only == "kilo"
                    && matches!(
                        kind,
                        "openai" | "workbuddy" | "qwenwork" | "zai" | "deepai" | "freebuff"
                    ))
            {
                return Err(GatewayError::new(
                    400,
                    format!(
                        "This relay carries {} only, so it cannot be tested with {}",
                        if only == "kilo" { "Kilo" } else { only },
                        s(provider, "name")
                    ),
                ));
            }
        }
    }
    // Freebuff route tests send no catalog/chat traffic: upstream
    // chatCheck() is freebuffRouteCheck() — a read-only session
    // check through exactly this route (transport.ts testRouteOnce
    // skips the catalog fetch for freebuff).
    if let Some(provider) = &provider {
        if s(provider, "kind") == "freebuff" {
            return freebuff_route_test(state, settings, &route, provider, &id).await;
        }
    }
    let catalog = match &provider {
        Some(provider)
            if !matches!(
                s(provider, "kind"),
                "free" | "opencode" | "zai" | "deepai" | "freebuff"
            ) && !s(provider, "baseUrl").is_empty() =>
        {
            format!("{}/models", s(provider, "baseUrl").trim_end_matches('/'))
        }
        _ => "https://opencode.ai/inference/v1/models".to_string(),
    };
    let scope = crate::transport::scope_of_kind(provider.as_ref().map(|p| s(p, "kind")));
    // WARP pool: try each ready slot in turn on transport failure
    // (a single idle-dead slot must not fail the whole route test
    // while its sibling is live; failures cool the slot down via
    // note_failure, as original warpFailure). Other routes: one
    // resolved plan, as before.
    let warp_ports: Vec<u16> = if id == "warp" || s(&route, "kind") == "warp" {
        engines().lock().unwrap().warp.ready_ports()
    } else {
        Vec::new()
    };
    let plans: Vec<(Option<u16>, ExitPlan)> = if warp_ports.is_empty() {
        let plan = {
            let mut guard = engines().lock().unwrap();
            guard
                .resolve_plan(settings, &route, &catalog, scope)
                .map_err(gateway_err)?
        };
        vec![(None, plan)]
    } else {
        warp_ports
            .iter()
            .map(|port| {
                proxy_plan(&format!("socks5://127.0.0.1:{port}"))
                    .map(|plan| (Some(*port), plan))
                    .map_err(gateway_err)
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let headers: Vec<(String, String)> = match &provider {
        Some(provider) if !s(provider, "apiKey").is_empty() => {
            vec![(
                "authorization".into(),
                format!("Bearer {}", s(provider, "apiKey")),
            )]
        }
        _ => Vec::new(),
    };
    let started = std::time::Instant::now();
    let mut outcome = None;
    for (port, plan) in &plans {
        let client = client_for_plan(plan).map_err(gateway_err)?;
        let (url, headers) =
            crate::transport::rewrite_for_plan(plan, &catalog, &headers).map_err(gateway_err)?;
        let mut builder = client.get(url).timeout(Duration::from_secs(15));
        for (key, value) in headers {
            builder = builder.header(key, value);
        }
        let result = builder.send().await;
        match (&result, port) {
            (Ok(_), Some(port)) => engines().lock().unwrap().warp.note_success(*port),
            (Err(_), Some(port)) => engines().lock().unwrap().warp.note_failure(*port),
            _ => {}
        }
        let done = result.is_ok();
        outcome = Some(result);
        if done {
            break;
        }
    }
    let outcome = outcome.expect("at least one plan");
    let latency = started.elapsed().as_millis() as i64;
    match outcome {
        Ok(response) => {
            let status = response.status().as_u16();
            let reached = response.status().is_success();
            drop(response);
            // Chat check (transport.ts testRouteOnce): a chosen
            // non-free provider gets chatCheck(); otherwise the
            // OpenCode Free canary (checkChat complete=true) runs
            // through exactly this route — exit-plan egress inside
            // the free provider, fail closed, never silent direct.
            // Pool routes are skipped, as in the original.
            let chosen = provider.as_ref().filter(|p| s(p, "kind") != "free");
            let (chat, summary, provider_name, model, until) = if let Some(p) = chosen {
                let (chat, line, model) = if reached {
                    provider_chat_check(state, &route, p).await
                } else {
                    (
                        "unknown".to_string(),
                        format!("but {}'s model list answered HTTP {status}", s(p, "name")),
                        None,
                    )
                };
                (
                    chat,
                    format!(
                        "{}: {}{line}.",
                        s(&route, "name"),
                        if reached { "connected, " } else { "reached, " }
                    ),
                    s(p, "name").to_string(),
                    model,
                    None,
                )
            } else {
                let check = if reached && !id.starts_with("pool:") && id != "proxy-pool" {
                    crate::background::check_chat_detailed(state, &route, true).await
                } else {
                    crate::background::CanaryCheck {
                        chat: "unknown",
                        model: None,
                        note: None,
                        unfinished: None,
                        until: None,
                    }
                };
                let asked = check
                    .model
                    .as_deref()
                    .map(|m| format!(" to {m}"))
                    .unwrap_or_default();
                let summary = match (check.chat, &check.unfinished) {
                    ("ok", Some(why)) => format!(
                        "{}: connected, and OpenCode Free accepted a small chat request{asked}, but {why}.",
                        s(&route, "name")),
                    ("ok", None) => format!(
                        "{}: connected, and {} answered a small OpenCode Free chat request.",
                        s(&route, "name"),
                        check.model.as_deref().unwrap_or("a model")),
                    // The canary note carries the HTTP status, the
                    // sanitized upstream detail, the relay runtime
                    // verdict and the next step; surface it instead
                    // of discarding it (the original summary dropped
                    // all of that, leaving a bare "refused").
                    ("used-up", _) => format!(
                        "{}: connected, but OpenCode Free reported this exit used up{asked} (provider retry time {}; reset not guaranteed).{}",
                        s(&route, "name"),
                        reset_time(check.until.unwrap_or(0)),
                        check.note.as_deref()
                            .map(|n| format!(" {n}")).unwrap_or_default()),
                    ("refused", _) => format!(
                        "{}: connected, but OpenCode Free refused a chat request{asked} through it.{} Recheck {}.",
                        s(&route, "name"),
                        check.note.as_deref()
                            .map(|n| format!(" {n}")).unwrap_or_default(),
                        reset_time(check.until.unwrap_or(0))),
                    _ => format!(
                        "{}: {}connected, but a chat request could not be checked{}.",
                        s(&route, "name"),
                        if reached { "" } else { "reached, " },
                        check.note.as_deref()
                            .map(|n| format!(" ({n})")).unwrap_or_default()),
                };
                let chat = if check.chat == "ok" && check.unfinished.is_some() {
                    "incomplete".to_string()
                } else {
                    check.chat.to_string()
                };
                (
                    chat,
                    summary,
                    "OpenCode Free".to_string(),
                    check.model,
                    check.until,
                )
            };
            let latency = started.elapsed().as_millis() as i64;
            let _ = state.update_settings(|settings| {
                if let Some(route) = settings
                    .get_mut("routes")
                    .and_then(Value::as_array_mut)
                    .and_then(|routes| routes.iter_mut().find(|r| s(r, "id") == id))
                {
                    // A canary verdict already set status/exhaustion;
                    // only the catalog outcome is recorded here when
                    // chat is ok/unknown, mirroring testRouteOnce
                    // order (status first, check may overwrite).
                    if chat == "ok" || chat == "incomplete" || chat == "unknown" {
                        route["status"] = json!(if reached {
                            "healthy".to_string()
                        } else {
                            format!("HTTP {status}")
                        });
                    }
                    route["latency"] = json!(latency);
                    if status < 500 {
                        route["failures"] = json!(0);
                        route["opened"] = json!(0);
                        if chat != "used-up" && chat != "refused" {
                            route["cooldownUntil"] = json!(0);
                        }
                    }
                }
                Ok(())
            });
            let mut out = json!({
                "ok": reached,
                "status": status,
                "latency": latency,
                "buffered": route.get("buffered").and_then(Value::as_bool).unwrap_or(false),
                "chat": chat,
                "summary": summary,
                "provider": provider_name,
            });
            if let Some(model) = model {
                out["model"] = json!(model);
            }
            if let Some(until) = until {
                out["until"] = json!(until);
            }
            Ok(json_response(200, out))
        }
        Err(e) => {
            // Carry the cause chain (connect/timeout/TLS stage +
            // underlying error), not reqwest's bare "error sending
            // request for url …" — that dropped detail is what
            // Bob saw (2026-12-22).
            let detail = crate::transport::fetch_error_detail(&e, &catalog);
            let said = crate::transport::plain_route_error(&detail, Some(s(&route, "kind")));
            let said = if said == detail || detail.contains(&said) {
                said
            } else {
                format!("{said} — {detail}")
            };
            let _ = state.update_settings(|settings| {
                if let Some(route) = settings
                    .get_mut("routes")
                    .and_then(Value::as_array_mut)
                    .and_then(|routes| routes.iter_mut().find(|r| s(r, "id") == id))
                {
                    route["status"] = json!("unreachable");
                }
                Ok(())
            });
            Ok(json_response(
                200,
                json!({
                    "ok": false,
                    "status": 0,
                    "latency": latency,
                    "buffered": route.get("buffered").and_then(Value::as_bool).unwrap_or(false),
                    "chat": "unknown",
                    "summary": format!("{}: could not connect ({said})", s(&route, "name")),
                }),
            ))
        }
    }
}

/// `freebuffRouteCheck(routeId)` as a route test (transport.ts):
/// chat ok/refused/busy/unknown from the read-only session check,
/// route status/latency/failure bookkeeping as in testRouteOnce.
async fn freebuff_route_test(
    state: &AppState,
    settings: &Value,
    route: &Value,
    provider: &Value,
    id: &str,
) -> GResult {
    let fb = crate::providers_freebuff::effective_transport_kind(settings);
    let target = match fb {
        Some("workspace") | Some("web_cookie") => crate::providers_freebuff::web_host_of(settings),
        _ => crate::providers_freebuff::codebuff_base_of(settings),
    };
    // Exit plan first: non-direct routes fail closed, never direct.
    let client = crate::providers::RouteClient::planned(
        route,
        crate::providers_freebuff::FREEBUFF_ID,
        &target,
    )
    .map_err(|e| match e {
        crate::providers::UpstreamError::Unsupported(m) => GatewayError::new(501, m),
        crate::providers::UpstreamError::Gateway(status, ty, m) => {
            GatewayError::typed(status, ty, m)
        }
        crate::providers::UpstreamError::Transport(m) => {
            GatewayError::typed(502, "route_unreachable", m)
        }
    })?;
    let started = std::time::Instant::now();
    let check =
        crate::providers_freebuff::route_check_with(&client, settings, &state.config.state_dir)
            .await;
    let latency = started.elapsed().as_millis() as i64;
    let chat = s(&check, "status").to_string();
    let message = s(&check, "message").to_string();
    let reached = chat == "ok";
    let code = if reached {
        200
    } else if chat == "refused" {
        403
    } else if chat == "busy" {
        429
    } else {
        502
    };
    let line = if reached {
        match fb {
            Some("workspace") => {
                "and Freebuff workspace cookie session check succeeded (no Freebucks spent)"
                    .to_string()
            }
            Some("web_cookie") => {
                "and Freebuff web session check succeeded (no Freebucks spent)".to_string()
            }
            _ => "and Freebuff API answered a read-only session check (no Freebucks spent)"
                .to_string(),
        }
    } else {
        format!("but {message}")
    };
    let summary = format!(
        "{}: {}, {line}.",
        s(route, "name"),
        if reached { "connected" } else { "reached" }
    );
    let route_status = if reached {
        "healthy".to_string()
    } else if chat == "unknown" {
        "unreachable".to_string()
    } else {
        format!("HTTP {code}")
    };
    let _ = state.update_settings(|settings| {
        if let Some(route) = settings
            .get_mut("routes")
            .and_then(Value::as_array_mut)
            .and_then(|routes| routes.iter_mut().find(|r| s(r, "id") == id))
        {
            route["status"] = json!(route_status);
            route["latency"] = json!(latency);
            if reached && code < 500 {
                route["failures"] = json!(0);
                route["opened"] = json!(0);
                route["cooldownUntil"] = json!(0);
            }
        }
        Ok(())
    });
    state.log_event(if reached { "info" } else { "warn" }, "routes", &summary);
    Ok(json_response(
        200,
        json!({
            "ok": reached,
            "status": code,
            "latency": latency,
            "buffered": route.get("buffered").and_then(Value::as_bool).unwrap_or(false),
            "chat": chat,
            "provider": s(provider, "name"),
            "summary": summary,
        }),
    ))
}
