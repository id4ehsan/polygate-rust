//! Pure-logic Rust port (Task D final sweep, 2026-12-13) of the
//! previously unattempted captcha-mint units:
//! `captcha-pool.ts` (706 lines), `captcha-solver.ts` (28),
//! `mint.ts` (71, pure parts), `captcha-worker-dispatch.ts` (236,
//! decision parts) and `captcha-cpu-governor.ts` (243, state machine).
//!
//! What is ported: option resolution with the original env defaults,
//! the certifyId registry, token bank push/pop/prune/trim, demand
//! sizing, idle/deep-idle floor decay, mint-storm detection, the CPU
//! governor ramp/throttle state machine (fed a sampled CPU percent),
//! solver backend validation, mint config/protocol validation, and
//! worker-dispatch fallback classification.
//!
//! The async wiring lives in [`driver`]: refill/demand/decay/governor
//! driving mint attempts through `captcha_happy_rs::CaptchaBackend`,
//! worker-dispatch decisions with an explicit unsupported spawn seam,
//! tokio refill + governor sampling loops. What is NOT ported (explicit,
//! no fake success): actually solving — `ShimBackend` returns an
//! explicit unsupported error (Bob's backend decision is pending), so
//! with the shim every mint fails, no tickets are banked, and the
//! mint-storm guard is what fires. `backend-rs` admin_zai still holds
//! only a ticket list; adopting [`driver::PoolDriver`] there is the
//! coordinator's cutover step.
//! Clock is injected (`now_ms`) everywhere the original used
//! `Date.now()`, so every transition is deterministic in tests.

pub mod dispatch;
pub mod driver;

use std::collections::HashMap;

// ---------- captcha-token helpers (already ported in captcha-token-rs;
// re-implemented minimally here to keep this crate dependency-free) ----------

/// `parseCertifyId`: base64 JSON blob -> non-empty `certifyId` string.
/// Divergence: extracts the field textually instead of full JSON parse;
/// equivalent for the flat Aliyun blob, may differ on pathological JSON
/// (duplicate keys / escapes inside the id).
pub fn parse_certify_id(param: &str) -> Option<String> {
    let bytes = base64_decode(param)?;
    let text = String::from_utf8(bytes).ok()?;
    let key = "\"certifyId\"";
    let at = text.find(key)? + key.len();
    let rest = text[at..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let id = &rest[..end];
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut acc: u32 = 0;
        let mut n = 0;
        for &c in chunk {
            if c == b'=' {
                break;
            }
            acc = (acc << 6) | val(c)?;
            n += 1;
        }
        match n {
            4 => out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]),
            3 => out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]),
            2 => out.push((acc >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

/// `isCaptchaDuplicateError`: /F008|"verifyCode"\s*:\s*"F008"/i
pub fn is_captcha_duplicate_error(message: &str) -> bool {
    message.to_ascii_lowercase().contains("f008")
}

/// `isCaptchaIpBlockError` (duplicate errors are never IP blocks).
pub fn is_captcha_ip_block_error(message: &str) -> bool {
    if is_captcha_duplicate_error(message) {
        return false;
    }
    let m = message.to_ascii_lowercase();
    const NEEDLES: &[&str] = &[
        "too many",
        "request was denied",
        "risk control",
        "frequent",
        "denied due to",
        "retry later",
        "ip suspicious",
    ];
    if NEEDLES.iter().any(|n| m.contains(n)) {
        return true;
    }
    // rate\s*limit, ip\s*suspicious, exceeded.*(?:request|limit)
    let squashed: String = m.chars().filter(|c| !c.is_whitespace()).collect();
    if squashed.contains("ratelimit") || squashed.contains("ipsuspicious") {
        return true;
    }
    if let Some(at) = m.find("exceeded") {
        let tail = &m[at..];
        if tail.contains("request") || tail.contains("limit") {
            return true;
        }
    }
    false
}

// ---------- captcha-solver.ts ----------

/// Backend selection: only "happy" exists; anything else is the
/// original's exact error. `env_value` is `ZCODE_CAPTCHA_BACKEND`.
pub fn solver_backend(env_value: Option<&str>) -> Result<(), String> {
    let backend = env_value
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "happy".to_string());
    if backend != "happy" {
        return Err(format!(
            "captcha backend \"{backend}\" is not available; use ZCODE_CAPTCHA_BACKEND=happy"
        ));
    }
    Ok(())
}

/// `captchaSolverConcurrency`: `CAPTCHA_DAEMON_CONCURRENCY || 4`
/// (JS `Number(...)`; non-numeric yields NaN there, 4 here — noted).
pub fn solver_concurrency(env_value: Option<&str>) -> i64 {
    env_value
        .and_then(|v| v.trim().parse::<f64>().ok())
        .map(|n| n as i64)
        .unwrap_or(4)
}

// ---------- mint.ts (pure parts) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptchaConfig {
    pub enabled: bool,
    pub prefix: String,
    pub scene_id: String,
    pub region: String,
}

impl CaptchaConfig {
    /// Gate shared by take/start-refill/prefill in captcha-pool.ts.
    pub fn usable(&self) -> bool {
        self.enabled && !self.prefix.is_empty() && !self.scene_id.is_empty()
    }
}

/// Env override branch of `readConfig`: scene+prefix set wins,
/// region defaults to "sgp".
pub fn mint_config_from_env(
    scene: Option<&str>,
    prefix: Option<&str>,
    region: Option<&str>,
) -> Option<CaptchaConfig> {
    let scene = scene.unwrap_or("").trim();
    let prefix = prefix.unwrap_or("").trim();
    if scene.is_empty() || prefix.is_empty() {
        return None;
    }
    let region = region.unwrap_or("").trim();
    Some(CaptchaConfig {
        enabled: true,
        prefix: prefix.to_string(),
        scene_id: scene.to_string(),
        region: if region.is_empty() {
            "sgp".into()
        } else {
            region.to_string()
        },
    })
}

/// Remote-config branch: `data.configs.captcha` must be enabled with
/// sceneId+prefix, else the original's exact error shape.
pub fn mint_config_from_remote(
    enabled: bool,
    scene_id: Option<&str>,
    prefix: Option<&str>,
    region: Option<&str>,
    raw_json: &str,
) -> Result<CaptchaConfig, String> {
    match (enabled, scene_id, prefix) {
        (true, Some(scene), Some(prefix)) if !scene.is_empty() && !prefix.is_empty() => {
            Ok(CaptchaConfig {
                enabled: true,
                prefix: prefix.to_string(),
                scene_id: scene.to_string(),
                region: region
                    .filter(|r| !r.is_empty())
                    .unwrap_or("sgp")
                    .to_string(),
            })
        }
        _ => Err(format!("captcha config unavailable: {raw_json}")),
    }
}

/// mint.ts stdout protocol: param >20 chars, no whitespace, region
/// `[A-Za-z0-9_-]+`; output line is `"<param> <region>"`.
pub fn mint_output_line(param: &str, region: &str) -> Result<String, String> {
    let region_ok = !region.is_empty()
        && region
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if param.len() <= 20 || param.chars().any(|c| c.is_whitespace()) || !region_ok {
        return Err("solver returned invalid token protocol".into());
    }
    Ok(format!("{param} {region}\n"))
}

// ---------- captcha-worker-dispatch.ts (decisions) ----------

/// `isEntryUnavailableError`: only load-stage failures fall back to
/// in-process; runtime crashes stay hard failures.
pub fn is_entry_unavailable_error(code: Option<&str>, message: &str) -> bool {
    if code == Some("ERR_MODULE_NOT_FOUND") {
        return true;
    }
    let m = message.to_ascii_lowercase();
    m.contains("cannot find module") || m.contains("module not found")
}

/// Mode-transition announcer (`noteMode`): returns the line to emit
/// only when the mode changed since the last announcement.
#[derive(Default, Debug)]
pub struct ModeAnnouncer {
    last: String,
}
impl ModeAnnouncer {
    pub fn note(&mut self, mode: &str, line: &str) -> Option<String> {
        if mode == self.last {
            return None;
        }
        self.last = mode.to_string();
        Some(line.to_string())
    }
}

// ---------- captcha-cpu-governor.ts ----------

#[derive(Debug, Clone, PartialEq)]
pub struct CpuGovernorConfig {
    pub cpu_limit_percent: f64,
    pub hysteresis_percent: f64,
    pub pool_size_min: i64,
    pub pool_size_max: i64,
    pub max_solve_concurrency: i64,
    pub interval_ms: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CpuGovernorSnapshot {
    pub cpu_percent: f64,
    pub limit_percent: f64,
    pub concurrency: i64,
    pub max_effective_target: i64,
    pub throttled: bool,
}

const GOVERNOR_TARGET_STEP: i64 = 15;

#[derive(Debug, Clone)]
pub struct CpuGovernor {
    cfg: CpuGovernorConfig,
    last_cpu_percent: f64,
    concurrency: i64,
    max_effective_target: i64,
}

impl CpuGovernor {
    pub fn new(cfg: CpuGovernorConfig) -> Self {
        Self {
            max_effective_target: cfg.pool_size_min,
            cfg,
            last_cpu_percent: 0.0,
            concurrency: 1,
        }
    }
    pub fn enabled(&self) -> bool {
        self.cfg.cpu_limit_percent > 0.0
    }
    pub fn configure(&mut self, cfg: CpuGovernorConfig) {
        self.cfg = cfg;
        self.max_effective_target = self
            .cfg
            .pool_size_min
            .max(self.max_effective_target.min(self.cfg.pool_size_max));
        self.concurrency = self.concurrency.min(self.cfg.max_solve_concurrency);
    }
    pub fn snapshot(&self) -> CpuGovernorSnapshot {
        CpuGovernorSnapshot {
            cpu_percent: (self.last_cpu_percent * 10.0).round() / 10.0,
            limit_percent: self.cfg.cpu_limit_percent,
            concurrency: self.concurrency,
            max_effective_target: self.max_effective_target,
            throttled: self.last_cpu_percent >= self.cfg.cpu_limit_percent - 3.0,
        }
    }
    pub fn background_concurrency(&self, ready_tokens: i64) -> i64 {
        if !self.enabled() {
            return self.cfg.max_solve_concurrency;
        }
        let cpu = self.last_cpu_percent;
        let limit = self.cfg.cpu_limit_percent;
        let mut allowed = self.concurrency;
        if cpu >= limit {
            allowed = 0;
        } else if cpu >= limit - 4.0 {
            allowed = allowed.min(1);
        } else if cpu >= limit - 10.0 {
            allowed = allowed.min(2);
        }
        if ready_tokens < self.cfg.pool_size_min {
            return allowed.max(1);
        }
        allowed
    }
    pub fn max_pool_target(&self) -> i64 {
        self.max_effective_target
    }
    pub fn config_interval_ms(&self) -> i64 {
        self.cfg.interval_ms
    }
    /// One governor tick with an already-sampled CPU percent
    /// (the original samples /proc/stat or os.cpus() first).
    pub fn tick_with_cpu(&mut self, cpu: f64) {
        self.last_cpu_percent = cpu;
        let limit = self.cfg.cpu_limit_percent;
        let ramp_threshold = limit - self.cfg.hysteresis_percent;
        if cpu >= limit {
            self.concurrency = 1;
            self.max_effective_target = self.cfg.pool_size_min;
        } else if cpu >= limit - 4.0 {
            if self.concurrency > 1 {
                self.concurrency -= 1;
            }
            self.max_effective_target = self.cfg.pool_size_min;
        } else if cpu >= limit - 10.0 {
            if self.concurrency > 2 {
                self.concurrency -= 1;
            }
            self.max_effective_target = self
                .cfg
                .pool_size_min
                .max(self.max_effective_target - GOVERNOR_TARGET_STEP);
        } else if cpu <= ramp_threshold {
            if self.concurrency < self.cfg.max_solve_concurrency {
                self.concurrency += 1;
            }
            if self.max_effective_target < self.cfg.pool_size_max {
                self.max_effective_target = self
                    .cfg
                    .pool_size_max
                    .min(self.max_effective_target + GOVERNOR_TARGET_STEP);
            }
        }
    }
}

/// Parse the first line of /proc/stat into (idle, total) counters,
/// exactly as `readProcStatCounters` (idle = idle + iowait fields).
pub fn parse_proc_stat_counters(stat: &str) -> Option<(f64, f64)> {
    let line = stat.lines().next()?;
    let parts: Vec<f64> = line
        .split_whitespace()
        .skip(1)
        .map(|v| v.parse::<f64>().unwrap_or(0.0))
        .collect();
    let idle = parts.get(3).copied().unwrap_or(0.0) + parts.get(4).copied().unwrap_or(0.0);
    let total: f64 = parts.iter().sum();
    if total <= 0.0 {
        None
    } else {
        Some((idle, total))
    }
}

/// Busy percent from counter deltas; `None` = keep last reading
/// (reset/inverted counters), as in `sampleCpuPercent`.
pub fn cpu_percent_from_deltas(prev: (f64, f64), cur: (f64, f64), last: f64) -> f64 {
    let idle_delta = cur.0 - prev.0;
    let total_delta = cur.1 - prev.1;
    if total_delta <= 0.0 || idle_delta < 0.0 || idle_delta > total_delta {
        return last;
    }
    (((total_delta - idle_delta) / total_delta) * 100.0).clamp(0.0, 100.0)
}

/// `resolveCpuGovernorConfig` with injected env (hermetic in tests).
/// Note the original's defaults: limit 100 (enabled) unless
/// `CAPTCHA_CPU_GOVERNOR=0`, interval 2s, hysteresis 5, and
/// `ZCODE_CAPTCHA_LOW_CPU=0` raising solve concurrency to 6 here
/// (the pool's own default uses 8 — preserved as-is).
pub fn resolve_cpu_governor_config(
    pool_size_min: Option<i64>,
    pool_size_max: Option<i64>,
    solve_concurrency: Option<i64>,
    cpu_limit_percent: Option<f64>,
    cpu_governor_interval_sec: Option<i64>,
    get_env: &dyn Fn(&str) -> Option<String>,
) -> CpuGovernorConfig {
    fn num(get_env: &dyn Fn(&str) -> Option<String>, name: &str, fallback: i64) -> i64 {
        get_env(name)
            .and_then(|v| v.trim().parse::<f64>().ok())
            .map(|n| n as i64)
            .unwrap_or(fallback)
    }
    let pool_size_min = pool_size_min.unwrap_or_else(|| num(get_env, "CAPTCHA_POOL_MIN", 15));
    let pool_size_max =
        pool_size_min.max(pool_size_max.unwrap_or_else(|| num(get_env, "CAPTCHA_POOL_MAX", 60)));
    let max_solve_concurrency = solve_concurrency.unwrap_or_else(|| {
        num(
            get_env,
            "CAPTCHA_SOLVE_CONCURRENCY",
            if get_env("ZCODE_CAPTCHA_LOW_CPU").as_deref() == Some("0") {
                6
            } else {
                3
            },
        )
    });
    let cpu_limit_percent = cpu_limit_percent.unwrap_or_else(|| {
        if get_env("CAPTCHA_CPU_GOVERNOR").as_deref() == Some("0") {
            0.0
        } else {
            num(get_env, "CAPTCHA_CPU_LIMIT_PCT", 100) as f64
        }
    });
    let interval_ms = match cpu_governor_interval_sec {
        Some(sec) => sec * 1000,
        None => num(get_env, "CAPTCHA_CPU_GOVERNOR_INTERVAL_MS", 2_000),
    };
    CpuGovernorConfig {
        cpu_limit_percent,
        hysteresis_percent: 5.0,
        pool_size_min,
        pool_size_max,
        max_solve_concurrency,
        interval_ms,
    }
}

// ---------- captcha-pool.ts ----------

#[derive(Debug, Clone, Default)]
pub struct CaptchaPoolOptions {
    pub pool_size: Option<i64>,
    pub pool_size_min: Option<i64>,
    pub pool_size_max: Option<i64>,
    pub scale_down_idle_ms: Option<i64>,
    pub idle_floor: Option<i64>,
    pub deep_idle_after_ms: Option<i64>,
    pub token_ttl_ms: Option<i64>,
    pub refill_interval_ms: Option<i64>,
    pub solve_retries: Option<i64>,
    pub stagger_ms: Option<i64>,
    pub solve_concurrency: Option<i64>,
    pub empty_take_race: Option<i64>,
    pub cpu_limit_percent: Option<f64>,
    pub cpu_governor_interval_sec: Option<i64>,
}

/// Env-derived defaults (`DEFAULT_*` consts), injected so tests are
/// hermetic; `from_env` reads the same variable names as the original.
#[derive(Debug, Clone)]
pub struct PoolEnvDefaults {
    pub pool_min: i64,
    pub pool_max: i64,
    pub token_ttl_ms: i64,
    pub refill_interval_ms: i64,
    pub stagger_ms: i64,
    pub solve_concurrency: i64,
    pub scale_down_idle_ms: i64,
    pub idle_floor: i64,
    pub deep_idle_after_ms: i64,
    pub empty_take_race: i64,
    pub solve_retries: i64,
}

impl Default for PoolEnvDefaults {
    fn default() -> Self {
        Self {
            pool_min: 15,
            pool_max: 60,
            token_ttl_ms: 95_000,
            refill_interval_ms: 1_000,
            stagger_ms: 0,
            solve_concurrency: 3,
            scale_down_idle_ms: 120_000,
            idle_floor: 1,
            deep_idle_after_ms: 900_000,
            empty_take_race: 3,
            solve_retries: 4,
        }
    }
}

impl PoolEnvDefaults {
    pub fn from_env() -> Self {
        fn num(name: &str, fallback: i64) -> i64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .map(|n| n as i64)
                .unwrap_or(fallback)
        }
        let d = Self::default();
        Self {
            pool_min: num("CAPTCHA_POOL_MIN", d.pool_min),
            pool_max: num("CAPTCHA_POOL_MAX", d.pool_max),
            token_ttl_ms: num("CAPTCHA_CACHE_TTL_MS", d.token_ttl_ms),
            refill_interval_ms: num("CAPTCHA_REFILL_INTERVAL_MS", d.refill_interval_ms),
            stagger_ms: num("CAPTCHA_SOLVE_STAGGER_MS", d.stagger_ms),
            solve_concurrency: num(
                "CAPTCHA_SOLVE_CONCURRENCY",
                if std::env::var("ZCODE_CAPTCHA_LOW_CPU").as_deref() == Ok("0") {
                    8
                } else {
                    3
                },
            ),
            scale_down_idle_ms: num("CAPTCHA_POOL_SCALE_DOWN_IDLE_MS", d.scale_down_idle_ms),
            idle_floor: num("CAPTCHA_POOL_IDLE_FLOOR", d.idle_floor),
            deep_idle_after_ms: num("CAPTCHA_DEEP_IDLE_AFTER_MS", d.deep_idle_after_ms),
            empty_take_race: num("CAPTCHA_EMPTY_TAKE_RACE", d.empty_take_race).max(1),
            solve_retries: num("ZCODE_CAPTCHA_RETRIES", d.solve_retries),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPoolOpts {
    pub pool_size_min: i64,
    pub pool_size_max: i64,
    pub idle_floor: i64,
    pub deep_idle_after_ms: i64,
    pub scale_down_idle_ms: i64,
    pub token_ttl_ms: i64,
    pub refill_interval_ms: i64,
    pub solve_retries: i64,
    pub stagger_ms: i64,
    pub solve_concurrency: i64,
    pub empty_take_race: i64,
}

/// `resolvePoolOpts` with explicit env defaults.
pub fn resolve_pool_opts(opts: &CaptchaPoolOptions, env: &PoolEnvDefaults) -> ResolvedPoolOpts {
    let max = opts
        .pool_size_max
        .or(opts.pool_size)
        .unwrap_or(env.pool_max);
    let min = opts.pool_size_min.unwrap_or(env.pool_min).min(max);
    ResolvedPoolOpts {
        pool_size_min: min,
        pool_size_max: max,
        idle_floor: opts.idle_floor.unwrap_or(env.idle_floor).min(min),
        deep_idle_after_ms: opts
            .deep_idle_after_ms
            .unwrap_or(env.deep_idle_after_ms)
            .max(opts.scale_down_idle_ms.unwrap_or(env.scale_down_idle_ms)),
        scale_down_idle_ms: opts.scale_down_idle_ms.unwrap_or(env.scale_down_idle_ms),
        token_ttl_ms: opts.token_ttl_ms.unwrap_or(env.token_ttl_ms),
        refill_interval_ms: opts.refill_interval_ms.unwrap_or(env.refill_interval_ms),
        solve_retries: opts.solve_retries.unwrap_or(env.solve_retries),
        stagger_ms: opts.stagger_ms.unwrap_or(env.stagger_ms),
        solve_concurrency: opts.solve_concurrency.unwrap_or(env.solve_concurrency),
        empty_take_race: opts.empty_take_race.unwrap_or(env.empty_take_race).max(1),
    }
}

/// CertifyIds already handed out or queued (F008 duplicate guard).
#[derive(Debug, Clone)]
pub struct CertifyIdRegistry {
    seen: HashMap<String, i64>,
    ttl_ms: i64,
}
impl CertifyIdRegistry {
    pub fn new(ttl_ms: i64) -> Self {
        Self {
            seen: HashMap::new(),
            ttl_ms,
        }
    }
    pub fn set_ttl_ms(&mut self, ttl_ms: i64) {
        self.ttl_ms = ttl_ms;
    }
    fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms - self.ttl_ms;
        self.seen.retain(|_, at| *at >= cutoff);
    }
    pub fn has(&mut self, id: &str, now_ms: i64) -> bool {
        self.prune(now_ms);
        self.seen.contains_key(id)
    }
    pub fn add(&mut self, id: &str, now_ms: i64) {
        self.prune(now_ms);
        self.seen.insert(id.to_string(), now_ms);
    }
    pub fn clear(&mut self) {
        self.seen.clear();
    }
}

#[derive(Debug, Clone)]
struct TokenEntry {
    param: String,
    cached_at: i64,
    certify_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PoolStats {
    pub ready: i64,
    pub target: i64,
    pub min: i64,
    pub max: i64,
    pub active_solves: i64,
}

const SCALE_UP_STEP: i64 = 20;
const TAKE_RATE_WINDOW_MS: i64 = 120_000;

/// One refill decision: solves to run and the wave concurrency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefillPlan {
    pub need: i64,
    pub concurrency: i64,
}

/// The pool state machine. Solving itself is the caller's job:
/// `push_token` banks a minted param, `pop_fresh` serves a take,
/// `deficit`/`refill_decision` say how many solves to run.
#[derive(Debug, Clone)]
pub struct CaptchaTokenPool {
    tokens: Vec<TokenEntry>,
    opts: ResolvedPoolOpts,
    effective_target: i64,
    pub active_solves: i64,
    paused_until: i64,
    last_take_at: i64,
    take_timestamps: Vec<i64>,
    certify_ids: CertifyIdRegistry,
    mint_failures: Vec<i64>,
    mint_successes: Vec<i64>,
    last_storm_reset_at: i64,
    /// Set when an IP-block / mint-storm reset should fire
    /// (the original's `onCaptchaIpBlock` callback); drained by caller.
    pub pending_ip_block: Option<String>,
}

impl CaptchaTokenPool {
    /// `has_opts=false` mirrors the module singleton: target 0 until
    /// the first `configure`, so boot does not mint a storm.
    pub fn new(
        opts: &CaptchaPoolOptions,
        env: &PoolEnvDefaults,
        has_opts: bool,
        now_ms: i64,
    ) -> Self {
        let resolved = resolve_pool_opts(opts, env);
        Self {
            effective_target: if has_opts { resolved.pool_size_min } else { 0 },
            certify_ids: CertifyIdRegistry::new(resolved.token_ttl_ms),
            opts: resolved,
            tokens: Vec::new(),
            active_solves: 0,
            paused_until: 0,
            last_take_at: now_ms,
            take_timestamps: Vec::new(),
            mint_failures: Vec::new(),
            mint_successes: Vec::new(),
            last_storm_reset_at: 0,
            pending_ip_block: None,
        }
    }

    pub fn opts(&self) -> &ResolvedPoolOpts {
        &self.opts
    }
    pub fn effective_target(&self) -> i64 {
        self.effective_target
    }

    pub fn configure(&mut self, opts: &CaptchaPoolOptions, env: &PoolEnvDefaults, now_ms: i64) {
        // Original spreads current resolved opts under new opts; fields
        // not re-specified keep their resolved values. Approximated by
        // seeding from current opts.
        let seeded = CaptchaPoolOptions {
            pool_size: None,
            pool_size_min: Some(self.opts.pool_size_min),
            pool_size_max: Some(self.opts.pool_size_max),
            scale_down_idle_ms: Some(self.opts.scale_down_idle_ms),
            idle_floor: Some(self.opts.idle_floor),
            deep_idle_after_ms: Some(self.opts.deep_idle_after_ms),
            token_ttl_ms: Some(self.opts.token_ttl_ms),
            refill_interval_ms: Some(self.opts.refill_interval_ms),
            solve_retries: Some(self.opts.solve_retries),
            stagger_ms: Some(self.opts.stagger_ms),
            solve_concurrency: Some(self.opts.solve_concurrency),
            empty_take_race: Some(self.opts.empty_take_race),
            cpu_limit_percent: None,
            cpu_governor_interval_sec: None,
        };
        let merged = CaptchaPoolOptions {
            pool_size: opts.pool_size.or(seeded.pool_size),
            pool_size_min: opts.pool_size_min.or(seeded.pool_size_min),
            pool_size_max: opts.pool_size_max.or(seeded.pool_size_max),
            scale_down_idle_ms: opts.scale_down_idle_ms.or(seeded.scale_down_idle_ms),
            idle_floor: opts.idle_floor.or(seeded.idle_floor),
            deep_idle_after_ms: opts.deep_idle_after_ms.or(seeded.deep_idle_after_ms),
            token_ttl_ms: opts.token_ttl_ms.or(seeded.token_ttl_ms),
            refill_interval_ms: opts.refill_interval_ms.or(seeded.refill_interval_ms),
            solve_retries: opts.solve_retries.or(seeded.solve_retries),
            stagger_ms: opts.stagger_ms.or(seeded.stagger_ms),
            solve_concurrency: opts.solve_concurrency.or(seeded.solve_concurrency),
            empty_take_race: opts.empty_take_race.or(seeded.empty_take_race),
            cpu_limit_percent: opts.cpu_limit_percent,
            cpu_governor_interval_sec: opts.cpu_governor_interval_sec,
        };
        self.opts = resolve_pool_opts(&merged, env);
        self.certify_ids.set_ttl_ms(self.opts.token_ttl_ms);
        self.effective_target = self
            .opts
            .pool_size_min
            .max(self.effective_target.min(self.opts.pool_size_max));
        self.trim_to_target(now_ms);
    }

    pub fn stats(&mut self, now_ms: i64) -> PoolStats {
        self.prune_expired(now_ms);
        PoolStats {
            ready: self.tokens.len() as i64,
            target: self.effective_target,
            min: self.opts.pool_size_min,
            max: self.opts.pool_size_max,
            active_solves: self.active_solves,
        }
    }

    pub fn invalidate(&mut self, now_ms: i64) {
        self.tokens.clear();
        self.certify_ids.clear();
        self.paused_until = now_ms + self.opts.stagger_ms;
    }

    fn pool_has_certify_id(&self, id: &str) -> bool {
        self.tokens
            .iter()
            .any(|t| t.certify_id.as_deref() == Some(id))
    }

    pub fn is_duplicate_param(&mut self, param: &str, now_ms: i64) -> bool {
        match parse_certify_id(param) {
            None => false,
            Some(id) => self.certify_ids.has(&id, now_ms) || self.pool_has_certify_id(&id),
        }
    }

    pub fn mark_param_issued(&mut self, param: &str, now_ms: i64) {
        if let Some(id) = parse_certify_id(param) {
            self.certify_ids.add(&id, now_ms);
        }
    }

    /// Serve a banked token (LIFO, skipping already-issued certifyIds).
    pub fn pop_fresh(&mut self, now_ms: i64) -> Option<String> {
        self.prune_expired(now_ms);
        while let Some(entry) = self.tokens.pop() {
            if let Some(id) = &entry.certify_id {
                if self.certify_ids.has(id, now_ms) {
                    continue;
                }
            }
            self.mark_param_issued(&entry.param, now_ms);
            return Some(entry.param);
        }
        None
    }

    /// Bank a minted token unless at target or a duplicate certifyId.
    pub fn push_token(&mut self, param: &str, now_ms: i64) {
        self.prune_expired(now_ms);
        if self.tokens.len() as i64 >= self.effective_target {
            return;
        }
        let certify_id = parse_certify_id(param);
        if let Some(id) = &certify_id {
            if self.certify_ids.has(id, now_ms) || self.pool_has_certify_id(id) {
                return;
            }
        }
        self.tokens.push(TokenEntry {
            param: param.to_string(),
            cached_at: now_ms,
            certify_id,
        });
    }

    fn prune_expired(&mut self, now_ms: i64) {
        let ttl = self.opts.token_ttl_ms;
        self.tokens.retain(|t| now_ms - t.cached_at < ttl);
    }

    pub fn deficit(&mut self, now_ms: i64) -> i64 {
        self.prune_expired(now_ms);
        (self.effective_target - self.tokens.len() as i64 - self.active_solves).max(0)
    }

    fn prune_take_window(&mut self, now_ms: i64) {
        let cutoff = now_ms - TAKE_RATE_WINDOW_MS;
        self.take_timestamps.retain(|t| *t > cutoff);
    }

    fn demand_target(&mut self, now_ms: i64) -> i64 {
        self.prune_take_window(now_ms);
        if self.take_timestamps.is_empty() {
            return self.opts.pool_size_min;
        }
        let rate_per_sec =
            self.take_timestamps.len() as f64 / (TAKE_RATE_WINDOW_MS as f64 / 1000.0);
        let ttl_sec = self.opts.token_ttl_ms as f64 / 1000.0;
        (rate_per_sec * ttl_sec * 1.25).ceil() as i64
    }

    /// Sizing authority while traffic is recent. `governor_max` is
    /// `CpuGovernor::max_pool_target` when a governor is enabled.
    pub fn compute_active_target(&mut self, now_ms: i64, governor_max: Option<i64>) -> i64 {
        let demand = self.demand_target(now_ms).max(self.opts.pool_size_min);
        let raw = (demand as f64 * 1.25).ceil() as i64 + 1;
        let governor_max = governor_max.unwrap_or(self.opts.pool_size_max);
        self.current_floor(now_ms)
            .max(self.opts.pool_size_max.min(governor_max).min(raw))
    }

    pub fn on_token_taken(&mut self, now_ms: i64) {
        self.last_take_at = now_ms;
        self.take_timestamps.push(now_ms);
        self.prune_take_window(now_ms);
        if self.effective_target < self.opts.pool_size_min {
            self.effective_target = self.opts.pool_size_min;
        }
    }

    pub fn current_floor(&self, now_ms: i64) -> i64 {
        if self.last_take_at == 0 {
            return self.opts.pool_size_min;
        }
        let idle_ms = now_ms - self.last_take_at;
        if idle_ms >= self.opts.deep_idle_after_ms {
            return 0;
        }
        if idle_ms >= self.opts.scale_down_idle_ms {
            return self.opts.idle_floor.min(self.opts.pool_size_min);
        }
        self.opts.pool_size_min
    }

    pub fn maybe_scale_down(&mut self, now_ms: i64) {
        if self.last_take_at == 0 {
            return;
        }
        if now_ms - self.last_take_at < self.opts.scale_down_idle_ms {
            return;
        }
        self.prune_take_window(now_ms);
        let recent = self
            .take_timestamps
            .iter()
            .filter(|t| **t > now_ms - 60_000)
            .count();
        if recent > 1 {
            return;
        }
        let floor = self.current_floor(now_ms);
        if self.effective_target > floor {
            self.effective_target = floor.max(self.effective_target - SCALE_UP_STEP);
            self.trim_to_target(now_ms);
        }
    }

    fn trim_to_target(&mut self, now_ms: i64) {
        self.prune_expired(now_ms);
        // Never trim the last banked token (wake-up serve).
        let floor = self.effective_target.max(1) as usize;
        while self.tokens.len() > floor {
            self.tokens.remove(0);
        }
    }

    /// Refill decision (the original's `refill` minus timers/solving):
    /// refreshes sizing, applies idle-decay and pause gates, returns
    /// how many solves to run (0 = skip).
    pub fn refill_decision(
        &mut self,
        now_ms: i64,
        urgent: bool,
        governor: Option<&CpuGovernor>,
    ) -> i64 {
        self.refill_plan(now_ms, urgent, governor).need
    }

    /// Full refill plan: sizing refresh + gates + the concurrency the
    /// original's `refill` would run `solveBatch` with. Governor caps
    /// apply only when enabled, but `computeActiveTarget` reads
    /// `governor.maxPoolTarget()` whenever a governor exists (the
    /// original always constructs one), enabled or not.
    pub fn refill_plan(
        &mut self,
        now_ms: i64,
        urgent: bool,
        governor: Option<&CpuGovernor>,
    ) -> RefillPlan {
        let idle_decay =
            self.last_take_at > 0 && now_ms - self.last_take_at >= self.opts.scale_down_idle_ms;
        if !idle_decay {
            let gmax = governor.map(|g| g.max_pool_target());
            self.effective_target = self.compute_active_target(now_ms, gmax);
        } else {
            self.maybe_scale_down(now_ms);
        }
        let mut concurrency = self.opts.solve_concurrency;
        if !urgent && idle_decay {
            self.prune_expired(now_ms);
            if self.tokens.len() as i64 >= self.current_floor(now_ms).max(1) {
                return RefillPlan {
                    need: 0,
                    concurrency,
                };
            }
        }
        if now_ms < self.paused_until {
            return RefillPlan {
                need: 0,
                concurrency,
            };
        }
        if let Some(g) = governor.filter(|g| g.enabled()) {
            let floor = self.current_floor(now_ms);
            self.effective_target = floor.max(
                self.effective_target
                    .min(g.max_pool_target())
                    .min(self.opts.pool_size_max),
            );
            let ready = self.tokens.len() as i64;
            let bg = g.background_concurrency(ready);
            concurrency = if urgent {
                // original: max(1, backgroundConcurrency || snapshot.concurrency)
                if bg == 0 {
                    g.snapshot().concurrency.max(1)
                } else {
                    bg.max(1)
                }
            } else {
                bg
            };
            if !urgent && concurrency == 0 && ready >= self.opts.pool_size_min {
                return RefillPlan {
                    need: 0,
                    concurrency,
                };
            }
        }
        RefillPlan {
            need: self.deficit(now_ms),
            concurrency,
        }
    }

    /// Empty-pool take sizing: `effectiveTarget = max(effectiveTarget,
    /// computeActiveTarget())` after `on_token_taken`.
    pub fn resize_for_take(&mut self, now_ms: i64, governor: Option<&CpuGovernor>) {
        let gmax = governor.map(|g| g.max_pool_target());
        let active = self.compute_active_target(now_ms, gmax);
        if active > self.effective_target {
            self.effective_target = active;
        }
    }

    /// Empty-pool race width: `min(emptyTakeRace, solveConcurrency)`.
    pub fn race_width(&self) -> i64 {
        self.opts
            .empty_take_race
            .min(self.opts.solve_concurrency)
            .max(1)
    }

    pub fn note_mint_success(&mut self, now_ms: i64) {
        self.mint_successes.push(now_ms);
        let cutoff = now_ms - 360_000;
        self.mint_successes.retain(|t| *t > cutoff);
    }

    pub fn note_mint_failure(&mut self, now_ms: i64, _reason: &str) {
        self.mint_failures.push(now_ms);
        let cutoff = now_ms - 360_000;
        self.mint_failures.retain(|t| *t > cutoff);
        // Mint-storm: >=8 failures/5min, 0 successes/3min, 12min cooldown.
        let fails = self
            .mint_failures
            .iter()
            .filter(|t| **t > now_ms - 300_000)
            .count();
        let succs = self
            .mint_successes
            .iter()
            .filter(|t| **t > now_ms - 180_000)
            .count();
        if fails < 8 || succs > 0 {
            return;
        }
        if now_ms - self.last_storm_reset_at < 12 * 60_000 {
            return;
        }
        self.last_storm_reset_at = now_ms;
        self.pending_ip_block = Some(format!("mint storm: {fails} failed mints in 5min"));
    }

    /// Classify one solve attempt's error for the retry ladder
    /// (`solveFresh`): returns the recorded last-error text and
    /// whether an IP block was seen.
    pub fn classify_solve_error(&mut self, now_ms: i64, message: &str) -> (String, bool) {
        let mut saw_ip_block = false;
        let last_err = if is_captcha_duplicate_error(message) {
            "duplicate certifyId (F008)".to_string()
        } else {
            if is_captcha_ip_block_error(message) {
                saw_ip_block = true;
            }
            message.to_string()
        };
        self.note_mint_failure(now_ms, &last_err);
        (last_err, saw_ip_block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn param_with_id(id: &str) -> String {
        // base64 of {"certifyId":"<id>"} via a tiny encoder
        let json = format!("{{\"certifyId\":\"{id}\"}}");
        base64_encode(json.as_bytes())
    }
    fn base64_encode(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn certify_id_and_error_classification() {
        assert_eq!(
            parse_certify_id(&param_with_id("abc123")).as_deref(),
            Some("abc123")
        );
        assert_eq!(parse_certify_id("not-base64!!"), None);
        assert_eq!(parse_certify_id(&base64_encode(b"{}")), None);
        assert!(is_captcha_duplicate_error("verifyCode F008"));
        assert!(!is_captcha_ip_block_error("F008 too many"));
        assert!(is_captcha_ip_block_error("Too many captcha requests"));
        assert!(is_captcha_ip_block_error("rate limit exceeded"));
        assert!(!is_captcha_ip_block_error("pe stall timeout"));
    }

    #[test]
    fn solver_and_mint_gates() {
        assert!(solver_backend(None).is_ok());
        assert!(solver_backend(Some(" Happy ")).is_ok());
        assert_eq!(
            solver_backend(Some("chromium")).unwrap_err(),
            "captcha backend \"chromium\" is not available; use ZCODE_CAPTCHA_BACKEND=happy"
        );
        assert_eq!(solver_concurrency(None), 4);
        assert_eq!(solver_concurrency(Some("7")), 7);
        let cfg = mint_config_from_env(Some(" scene "), Some("pfx"), None).unwrap();
        assert_eq!(cfg.region, "sgp");
        assert!(mint_config_from_env(Some("s"), None, None).is_none());
        assert!(
            mint_config_from_remote(false, Some("s"), Some("p"), None, "null")
                .unwrap_err()
                .contains("captcha config unavailable: null")
        );
        assert_eq!(
            mint_output_line("123456789012345678901", "sgp").unwrap(),
            "123456789012345678901 sgp\n"
        );
        assert!(mint_output_line("short", "sgp").is_err());
        assert!(mint_output_line("12345678901234567890 1", "sgp").is_err());
        assert!(mint_output_line("123456789012345678901", "bad region!").is_err());
    }

    #[test]
    fn dispatch_classification() {
        assert!(is_entry_unavailable_error(
            Some("ERR_MODULE_NOT_FOUND"),
            "x"
        ));
        assert!(is_entry_unavailable_error(None, "Cannot find module './x'"));
        assert!(!is_entry_unavailable_error(None, "worker crashed OOM"));
        let mut a = ModeAnnouncer::default();
        assert!(a.note("worker", "w\n").is_some());
        assert!(a.note("worker", "w\n").is_none());
        assert!(a.note("in-process", "i\n").is_some());
    }

    #[test]
    fn governor_ramps_and_throttles() {
        let mut g = CpuGovernor::new(CpuGovernorConfig {
            cpu_limit_percent: 100.0,
            hysteresis_percent: 5.0,
            pool_size_min: 15,
            pool_size_max: 60,
            max_solve_concurrency: 3,
            interval_ms: 2000,
        });
        assert!(g.enabled());
        g.tick_with_cpu(10.0);
        assert_eq!(g.snapshot().concurrency, 2);
        assert_eq!(g.max_pool_target(), 30);
        g.tick_with_cpu(10.0);
        g.tick_with_cpu(10.0);
        assert_eq!(g.snapshot().concurrency, 3);
        assert_eq!(g.max_pool_target(), 60);
        assert_eq!(g.background_concurrency(20), 3);
        g.tick_with_cpu(100.0);
        assert_eq!(g.snapshot().concurrency, 1);
        assert_eq!(g.max_pool_target(), 15);
        assert_eq!(g.background_concurrency(20), 0);
        assert_eq!(g.background_concurrency(3), 1); // warm-up floor
        assert!(g.snapshot().throttled);
        let (idle, total) =
            parse_proc_stat_counters("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 ...").unwrap();
        assert_eq!((idle, total), (800.0, 1000.0));
        assert_eq!(
            cpu_percent_from_deltas((800.0, 1000.0), (900.0, 2000.0), 0.0),
            90.0
        );
        assert_eq!(
            cpu_percent_from_deltas((900.0, 2000.0), (100.0, 300.0), 42.0),
            42.0
        );
    }

    #[test]
    fn pool_bank_pop_duplicate_and_expiry() {
        let env = PoolEnvDefaults::default();
        let opts = CaptchaPoolOptions {
            pool_size_min: Some(2),
            pool_size_max: Some(4),
            token_ttl_ms: Some(1000),
            ..Default::default()
        };
        let mut pool = CaptchaTokenPool::new(&opts, &env, true, 0);
        assert_eq!(pool.effective_target(), 2);
        pool.push_token(&param_with_id("a"), 0);
        pool.push_token(&param_with_id("a"), 0); // duplicate in pool
        pool.push_token(&param_with_id("b"), 0);
        pool.push_token(&param_with_id("c"), 0); // at target
        assert_eq!(pool.stats(0).ready, 2);
        let taken = pool.pop_fresh(10).unwrap();
        assert_eq!(parse_certify_id(&taken).as_deref(), Some("b")); // LIFO
        pool.push_token(&param_with_id("b"), 20); // already issued
        assert_eq!(pool.stats(20).ready, 1);
        assert!(pool.pop_fresh(2000).is_none()); // expired
                                                 // singleton construction defers sizing
        let single = CaptchaTokenPool::new(&CaptchaPoolOptions::default(), &env, false, 0);
        assert_eq!(single.effective_target(), 0);
    }

    #[test]
    fn pool_sizing_idle_decay_and_wake() {
        let env = PoolEnvDefaults::default();
        let opts = CaptchaPoolOptions {
            pool_size_min: Some(10),
            pool_size_max: Some(60),
            ..Default::default()
        };
        let mut pool = CaptchaTokenPool::new(&opts, &env, true, 0);
        // no takes: demand = min, target = ceil(10*1.25)+1 = 14
        assert_eq!(pool.compute_active_target(0, None), 14);
        pool.on_token_taken(1000);
        assert_eq!(pool.current_floor(1000), 10);
        assert_eq!(pool.current_floor(1000 + 120_000), 1); // idleFloor
        assert_eq!(pool.current_floor(1000 + 900_000), 0); // deep idle
        pool.effective_target = 50;
        pool.maybe_scale_down(1000 + 120_000);
        assert_eq!(pool.effective_target(), 30); // -SCALE_UP_STEP
        pool.maybe_scale_down(1000 + 900_000);
        assert_eq!(pool.effective_target(), 10);
        pool.on_token_taken(1000 + 900_001); // wake restores floor
        assert!(pool.effective_target() >= 10);
        assert_eq!(pool.race_width(), 3);
    }

    #[test]
    fn mint_storm_and_refill_decision() {
        let env = PoolEnvDefaults::default();
        // realistic epoch: lastStormResetAt starts at 0 in the original
        let t0 = 1_700_000_000_000;
        let mut pool = CaptchaTokenPool::new(&CaptchaPoolOptions::default(), &env, true, t0);
        for i in 0..7 {
            pool.note_mint_failure(t0 + i * 1000, "boom");
        }
        assert!(pool.pending_ip_block.is_none());
        pool.note_mint_failure(t0 + 7000, "boom");
        assert_eq!(
            pool.pending_ip_block.as_deref(),
            Some("mint storm: 8 failed mints in 5min")
        );
        // success in window suppresses a fresh storm
        let mut pool2 = CaptchaTokenPool::new(&CaptchaPoolOptions::default(), &env, true, t0);
        pool2.note_mint_success(t0);
        for i in 0..9 {
            pool2.note_mint_failure(t0 + i * 1000, "boom");
        }
        assert!(pool2.pending_ip_block.is_none());
        // refill: empty pool, min 15 -> target ceil(15*1.25)+1 = 20
        let mut pool3 = CaptchaTokenPool::new(&CaptchaPoolOptions::default(), &env, true, 0);
        assert_eq!(pool3.refill_decision(0, false, None), 20);
        pool3.invalidate(0);
        assert_eq!(pool3.stats(0).ready, 0);
        let (err, ip) = pool3.classify_solve_error(0, "too many requests");
        assert!(ip && err.contains("too many"));
        let (err, ip) = pool3.classify_solve_error(0, "F008 duplicate");
        assert!(!ip && err == "duplicate certifyId (F008)");
    }

    #[test]
    fn resolve_opts_clamps() {
        let env = PoolEnvDefaults::default();
        let r = resolve_pool_opts(
            &CaptchaPoolOptions {
                pool_size_min: Some(100),
                pool_size_max: Some(40),
                idle_floor: Some(50),
                deep_idle_after_ms: Some(1000),
                scale_down_idle_ms: Some(5000),
                empty_take_race: Some(0),
                ..Default::default()
            },
            &env,
        );
        assert_eq!(r.pool_size_min, 40);
        assert_eq!(r.idle_floor, 40);
        assert_eq!(r.deep_idle_after_ms, 5000);
        assert_eq!(r.empty_take_race, 1);
    }
}
