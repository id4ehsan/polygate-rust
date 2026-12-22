//! Async pool wiring: `captcha-pool.ts` refill/take/prefill driving mint
//! attempts through `captcha_happy_rs::CaptchaBackend`, with the CPU
//! governor, demand sizing, idle/deep-idle decay and mint-storm guard
//! from the state machine in [`crate`], plus worker-dispatch decisions
//! from [`crate::dispatch`].
//!
//! Behaviour ported from the original:
//! - `refill`: sizing refresh before the in-flight guard, idle-decay
//!   skip, pause gate, governor caps/concurrency, `solveBatch` waves of
//!   `solveConcurrency` with stagger waits, all-rejected wave breaks the
//!   batch (that, the refill interval and the stagger are the backoff —
//!   `solveFresh` itself retries immediately, as in the original).
//! - `solveFresh`: `solveRetries` attempts, empty/duplicate-certifyId
//!   rejection, mint success/failure windows, IP-block + mint-storm
//!   callbacks (`onCaptchaIpBlock`).
//! - `takeToken`: banked-token serve + urgent refill, empty-pool race
//!   (`emptyTakeRace` racers, losers banked) under the race deadline,
//!   then the grace window polling for a background-refill token.
//! - `prefill`, `startBackgroundRefill` (immediate refill + interval
//!   timer + governor sampling loop), `stopBackgroundRefill`,
//!   `invalidate`, `configure`, `stats`.
//!
//! With `ShimBackend` every mint returns the shim's explicit unsupported
//! error: no tickets are banked, takes fail with that error, and the
//! mint-storm guard fires after 8 failed mints in 5 minutes with no
//! successes. Nothing is faked; a real backend is Bob's pending
//! decision (Chromium/CDP, JS engine, or happy-dom sidecar).
//!
//! Divergences (documented): `prefill` breaks on a zero-progress batch
//! instead of looping forever when every solve fails; a race-deadline
//! timeout banks late successes instead of discarding the winner;
//! governor sampling reads `/proc/stat` only (the original's `os.cpus()`
//! fallback is a host seam — feed [`PoolDriver::tick_governor_cpu`]);
//! urgent refill after a take is spawned on the current tokio runtime,
//! or recorded as pending for [`PoolDriver::drain_pending_refill`] when
//! no runtime is present. Clock is injectable for deterministic tests.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use captcha_happy_rs::{solve_traceless_with_backend, CaptchaBackend, GuestErrorLog, SolveOptions};
use captcha_lease_rs::CaptchaLease;
use tokio::sync::{mpsc, oneshot};

use crate::dispatch::{
    solve_worker_timeout_ms, SolveExecution, SpawnError, UnsupportedWorkerSpawner, WorkerDispatch,
    WorkerSpawner,
};
use crate::{
    cpu_percent_from_deltas, parse_certify_id, parse_proc_stat_counters,
    resolve_cpu_governor_config, solver_concurrency, CaptchaConfig, CaptchaPoolOptions,
    CaptchaTokenPool, CpuGovernor, CpuGovernorSnapshot, PoolEnvDefaults, PoolStats,
};

/// Driver knobs beyond the pool options (env-backed in the original).
#[derive(Debug, Clone)]
pub struct DriverConfig {
    /// Worker-per-solve via the spawn seam, or in-process. Worker mode
    /// with the unsupported spawner degrades to in-process, exactly as
    /// the original does when the worker asset is missing.
    pub execution: SolveExecution,
    /// `CAPTCHA_SOLVE_RACE_DEADLINE_MS` (default 25_000, floored at 1_000).
    pub race_deadline_ms: i64,
    /// `CAPTCHA_TAKE_GRACE_MS` (default 10_000).
    pub take_grace_ms: i64,
    /// Grace poll interval (original: 400ms).
    pub grace_poll_ms: u64,
    /// Per-solve timeout passed to the backend (`None` = backend env
    /// default, 20s).
    pub solve_timeout_ms: Option<f64>,
    /// Serialize in-process solves on one lease (the original's
    /// in-process fallback lease). Worker-isolated backends can disable
    /// this; each attempt then gets its own lease.
    pub shared_lease: bool,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            execution: SolveExecution::InProcess,
            race_deadline_ms: 25_000,
            take_grace_ms: 10_000,
            grace_poll_ms: 400,
            solve_timeout_ms: None,
            shared_lease: true,
        }
    }
}

impl DriverConfig {
    pub fn from_env() -> Self {
        fn num(name: &str, fallback: i64) -> i64 {
            std::env::var(name)
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .map(|n| n as i64)
                .unwrap_or(fallback)
        }
        Self {
            race_deadline_ms: num("CAPTCHA_SOLVE_RACE_DEADLINE_MS", 25_000),
            take_grace_ms: num("CAPTCHA_TAKE_GRACE_MS", 10_000),
            ..Self::default()
        }
    }
}

/// Outcome of one refill pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefillOutcome {
    pub need: i64,
    pub concurrency: i64,
    pub banked: i64,
    pub failed: i64,
    /// Sizing was refreshed but a previous refill is still running.
    pub skipped_in_flight: bool,
    /// Mint-storm / IP-block reason drained this pass, if any (also
    /// delivered to the `onCaptchaIpBlock` callback when set).
    pub ip_block: Option<String>,
}

/// `stats()` shape.
#[derive(Debug, Clone, PartialEq)]
pub struct DriverStats {
    pub pool: PoolStats,
    pub solver_workers: i64,
    pub cpu: Option<CpuGovernorSnapshot>,
}

struct Inner<B, F, S>
where
    F: Fn() -> B,
{
    pool: Mutex<CaptchaTokenPool>,
    governor: Mutex<CpuGovernor>,
    cfg: Mutex<Option<CaptchaConfig>>,
    refill_in_flight: AtomicBool,
    last_solve_at_ms: Mutex<i64>,
    factory: F,
    spawner: S,
    dispatch: WorkerDispatch,
    config: DriverConfig,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    on_ip_block: Option<Arc<dyn Fn(String) + Send + Sync>>,
    lease: CaptchaLease,
    pending_refill: AtomicBool,
    refill_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    governor_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    prev_cpu_counters: Mutex<Option<(f64, f64)>>,
    env: PoolEnvDefaults,
}

/// The wired pool. Clone is cheap (shared inner); background tasks and
/// racers hold clones.
pub struct PoolDriver<B, F, S = UnsupportedWorkerSpawner>
where
    F: Fn() -> B,
{
    inner: Arc<Inner<B, F, S>>,
}

impl<B, F, S> Clone for PoolDriver<B, F, S>
where
    F: Fn() -> B,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<B, F> PoolDriver<B, F, UnsupportedWorkerSpawner>
where
    B: CaptchaBackend + Send + 'static,
    F: Fn() -> B + Send + Sync + 'static,
{
    /// Construct with the unsupported worker spawner (in-process
    /// execution until a solve backend exists).
    pub fn new(
        opts: &CaptchaPoolOptions,
        has_opts: bool,
        env: &PoolEnvDefaults,
        factory: F,
        config: DriverConfig,
    ) -> Self {
        Self::with_spawner(
            opts,
            has_opts,
            env,
            factory,
            config,
            UnsupportedWorkerSpawner,
        )
    }
}

impl<B, F, S> PoolDriver<B, F, S>
where
    B: CaptchaBackend + Send + 'static,
    F: Fn() -> B + Send + Sync + 'static,
    S: WorkerSpawner + 'static,
{
    pub fn with_spawner(
        opts: &CaptchaPoolOptions,
        has_opts: bool,
        env: &PoolEnvDefaults,
        factory: F,
        config: DriverConfig,
        spawner: S,
    ) -> Self {
        let pool = CaptchaTokenPool::new(opts, env, has_opts, epoch_ms());
        let governor = CpuGovernor::new(resolve_cpu_governor_config(
            opts.pool_size_min,
            opts.pool_size_max.or(opts.pool_size),
            opts.solve_concurrency,
            opts.cpu_limit_percent,
            opts.cpu_governor_interval_sec,
            &|k| std::env::var(k).ok(),
        ));
        Self {
            inner: Arc::new(Inner {
                pool: Mutex::new(pool),
                governor: Mutex::new(governor),
                cfg: Mutex::new(None),
                refill_in_flight: AtomicBool::new(false),
                last_solve_at_ms: Mutex::new(0),
                factory,
                spawner,
                dispatch: WorkerDispatch::new(),
                config,
                clock: Arc::new(epoch_ms),
                on_ip_block: None,
                lease: CaptchaLease::new(),
                pending_refill: AtomicBool::new(false),
                refill_task: Mutex::new(None),
                governor_task: Mutex::new(None),
                prev_cpu_counters: Mutex::new(None),
                env: env.clone(),
            }),
        }
    }

    /// Inject a deterministic clock (epoch ms).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("with_clock before sharing the driver")
            .clock = clock;
        self
    }

    /// `onCaptchaIpBlock` callback (best-effort; panics are swallowed,
    /// as in the original).
    pub fn with_ip_block_callback(mut self, callback: Arc<dyn Fn(String) + Send + Sync>) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("with_ip_block_callback before sharing the driver")
            .on_ip_block = Some(callback);
        self
    }

    fn now(&self) -> i64 {
        (self.inner.clock)()
    }

    /// `configure(opts)`: pool opts + governor re-resolution.
    pub fn configure(&self, opts: &CaptchaPoolOptions) {
        let now = self.now();
        let mut governor = self.inner.governor.lock().unwrap();
        governor.configure(resolve_cpu_governor_config(
            opts.pool_size_min,
            opts.pool_size_max.or(opts.pool_size),
            opts.solve_concurrency,
            opts.cpu_limit_percent,
            opts.cpu_governor_interval_sec,
            &|k| std::env::var(k).ok(),
        ));
        let mut pool = self.inner.pool.lock().unwrap();
        pool.configure(opts, &self.inner.env, now);
    }

    pub fn stats(&self) -> DriverStats {
        let now = self.now();
        let governor = self.inner.governor.lock().unwrap();
        let cpu = if governor.enabled() {
            Some(governor.snapshot())
        } else {
            None
        };
        let pool = self.inner.pool.lock().unwrap().stats(now);
        DriverStats {
            pool,
            solver_workers: solver_concurrency(
                std::env::var("CAPTCHA_DAEMON_CONCURRENCY").ok().as_deref(),
            ),
            cpu,
        }
    }

    /// `invalidate()`: drop banked tokens + certify registry, pause for
    /// the stagger window.
    pub fn invalidate(&self) {
        let now = self.now();
        self.inner.pool.lock().unwrap().invalidate(now);
    }

    /// Feed one sampled CPU percent to the governor (host seam for
    /// platforms without `/proc/stat`).
    pub fn tick_governor_cpu(&self, cpu_percent: f64) {
        self.inner
            .governor
            .lock()
            .unwrap()
            .tick_with_cpu(cpu_percent);
    }

    /// One governor sampling tick from `/proc/stat`. First sample only
    /// baselines the counters and ticks with the last reading (0), as
    /// the original does. Returns `false` when `/proc/stat` is
    /// unavailable (host must feed [`Self::tick_governor_cpu`]).
    pub fn sample_governor_once(&self) -> bool {
        let Ok(stat) = std::fs::read_to_string("/proc/stat") else {
            return false;
        };
        let Some(cur) = parse_proc_stat_counters(&stat) else {
            return false;
        };
        let mut prev = self.inner.prev_cpu_counters.lock().unwrap();
        let mut governor = self.inner.governor.lock().unwrap();
        let last = governor.snapshot().cpu_percent;
        let cpu = match *prev {
            Some(prev) => cpu_percent_from_deltas(prev, cur, last),
            None => last,
        };
        *prev = Some(cur);
        governor.tick_with_cpu(cpu);
        true
    }

    /// Drain a pending mint-storm/IP-block notification, delivering it
    /// to the callback when one is set.
    pub fn take_pending_ip_block(&self) -> Option<String> {
        let pending = self.inner.pool.lock().unwrap().pending_ip_block.take();
        if let (Some(reason), Some(callback)) = (&pending, &self.inner.on_ip_block) {
            let callback = callback.clone();
            let reason = reason.clone();
            let _ =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || callback(reason)));
        }
        pending
    }

    /// `startBackgroundRefill(cfg)` + the `startCaptchaPoolRefill` gate.
    /// Spawns the governor sampling loop and the refill interval on the
    /// current tokio runtime; explicit error without one.
    pub fn start_background_refill(&self, cfg: &CaptchaConfig) -> Result<bool, String> {
        if !cfg.usable() {
            return Ok(false);
        }
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            "captcha pool background refill unsupported: no tokio runtime".to_string()
        })?;
        *self.inner.cfg.lock().unwrap() = Some(cfg.clone());
        self.stop_background_refill();

        // Governor loop (governor.start(): immediate tick + interval).
        let governor_interval = {
            let governor = self.inner.governor.lock().unwrap();
            if governor.enabled() {
                Some(governor_interval_ms(&governor))
            } else {
                None
            }
        };
        if let Some(interval_ms) = governor_interval {
            let driver = self.clone();
            let task = handle.spawn(async move {
                driver.sample_governor_once();
                let mut ticker =
                    tokio::time::interval(Duration::from_millis(interval_ms.max(1) as u64));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    driver.sample_governor_once();
                }
            });
            *self.inner.governor_task.lock().unwrap() = Some(task);
        }

        // Refill loop: immediate refill, then every refillIntervalMs.
        let refill_interval = self.inner.pool.lock().unwrap().opts().refill_interval_ms;
        let driver = self.clone();
        let task = handle.spawn(async move {
            driver.refill_now(false).await;
            let mut ticker =
                tokio::time::interval(Duration::from_millis(refill_interval.max(1) as u64));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                driver.refill_now(false).await;
            }
        });
        *self.inner.refill_task.lock().unwrap() = Some(task);
        Ok(true)
    }

    /// `stopBackgroundRefill()` (+ governor stop).
    pub fn stop_background_refill(&self) {
        if let Some(task) = self.inner.refill_task.lock().unwrap().take() {
            task.abort();
        }
        if let Some(task) = self.inner.governor_task.lock().unwrap().take() {
            task.abort();
        }
    }

    /// One refill pass (`refill({ urgent })`). No stored config = no-op,
    /// as in the original.
    pub async fn refill_now(&self, urgent: bool) -> RefillOutcome {
        let Some(cfg) = self.inner.cfg.lock().unwrap().clone() else {
            return RefillOutcome {
                need: 0,
                concurrency: 0,
                banked: 0,
                failed: 0,
                skipped_in_flight: false,
                ip_block: None,
            };
        };
        self.refill_with_cfg(&cfg, urgent).await
    }

    async fn refill_with_cfg(&self, cfg: &CaptchaConfig, urgent: bool) -> RefillOutcome {
        let now = self.now();
        let plan = {
            let governor = self.inner.governor.lock().unwrap();
            let mut pool = self.inner.pool.lock().unwrap();
            pool.refill_plan(now, urgent, Some(&governor))
        };
        let mut outcome = RefillOutcome {
            need: plan.need,
            concurrency: plan.concurrency,
            banked: 0,
            failed: 0,
            skipped_in_flight: false,
            ip_block: None,
        };
        if plan.need <= 0 {
            return outcome;
        }
        if self.inner.refill_in_flight.swap(true, Ordering::SeqCst) {
            outcome.skipped_in_flight = true;
            return outcome;
        }
        let (banked, failed) = self
            .solve_batch(cfg, plan.need, plan.concurrency.max(1))
            .await;
        self.inner.refill_in_flight.store(false, Ordering::SeqCst);
        outcome.banked = banked;
        outcome.failed = failed;
        outcome.ip_block = self.take_pending_ip_block();
        outcome
    }

    /// `solveBatch`: waves of `concurrency` solves until `need` is met
    /// or a wave fully rejects (backoff: the next refill interval
    /// retries). Returns (banked, failed).
    async fn solve_batch(&self, cfg: &CaptchaConfig, need: i64, concurrency: i64) -> (i64, i64) {
        let mut remaining = need;
        let mut banked = 0;
        let mut failed = 0;
        while remaining > 0 {
            let (ready, active, target, deficit) = {
                let now = self.now();
                let mut pool = self.inner.pool.lock().unwrap();
                let stats = pool.stats(now);
                (
                    stats.ready,
                    pool.active_solves,
                    pool.effective_target(),
                    pool.deficit(now),
                )
            };
            if ready + active >= target {
                break;
            }
            let wave = remaining.min(concurrency).min(deficit);
            if wave <= 0 {
                break;
            }
            self.wait_for_stagger().await;
            let mut handles = Vec::new();
            for _ in 0..wave {
                let driver = self.clone();
                let cfg = cfg.clone();
                handles.push(tokio::spawn(async move { driver.solve_fresh(&cfg).await }));
            }
            let mut wave_failed = 0;
            for handle in handles {
                match handle.await {
                    Ok(Ok(param)) => {
                        let now = self.now();
                        let mut pool = self.inner.pool.lock().unwrap();
                        let before = pool.stats(now).ready;
                        pool.push_token(&param, now);
                        if pool.stats(now).ready > before {
                            banked += 1;
                        }
                    }
                    _ => {
                        wave_failed += 1;
                        failed += 1;
                    }
                }
            }
            remaining -= wave;
            if wave_failed == wave {
                break;
            }
        }
        (banked, failed)
    }

    async fn wait_for_stagger(&self) {
        let stagger_ms = self.inner.pool.lock().unwrap().opts().stagger_ms;
        if stagger_ms <= 0 {
            return;
        }
        let elapsed = self.now() - *self.inner.last_solve_at_ms.lock().unwrap();
        let wait = stagger_ms - elapsed;
        if wait > 0 {
            tokio::time::sleep(Duration::from_millis(wait as u64)).await;
        }
    }

    /// `solveFresh`: retry ladder over dispatch + backend.
    pub async fn solve_fresh(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        {
            let mut pool = self.inner.pool.lock().unwrap();
            pool.active_solves += 1;
        }
        *self.inner.last_solve_at_ms.lock().unwrap() = self.now();
        let result = self.solve_fresh_inner(cfg).await;
        {
            let mut pool = self.inner.pool.lock().unwrap();
            pool.active_solves -= 1;
        }
        result
    }

    async fn solve_fresh_inner(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        let retries = self.inner.pool.lock().unwrap().opts().solve_retries;
        let mut last_err: Option<String> = None;
        let mut saw_ip_block = false;
        for _attempt in 1..=retries {
            match self.dispatch_attempt(cfg).await {
                Ok(param) => {
                    if param.is_empty() {
                        last_err = Some("solver returned empty".to_string());
                        continue;
                    }
                    let now = self.now();
                    let mut pool = self.inner.pool.lock().unwrap();
                    if pool.is_duplicate_param(&param, now) {
                        last_err = Some(format!(
                            "duplicate certifyId {}",
                            parse_certify_id(&param).unwrap_or_else(|| "?".to_string())
                        ));
                        continue;
                    }
                    pool.note_mint_success(now);
                    return Ok(param);
                }
                Err(message) => {
                    let now = self.now();
                    let (classified, ip_block) = self
                        .inner
                        .pool
                        .lock()
                        .unwrap()
                        .classify_solve_error(now, &message);
                    if ip_block {
                        saw_ip_block = true;
                    }
                    last_err = Some(classified);
                }
            }
        }
        // Mint-storm notification (fired during attempts in the
        // original), then the IP-block callback.
        self.take_pending_ip_block();
        if saw_ip_block {
            if let Some(callback) = &self.inner.on_ip_block {
                let callback = callback.clone();
                let reason = last_err
                    .clone()
                    .unwrap_or_else(|| "captcha ip block".to_string());
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    callback(reason)
                }));
            }
        }
        Err(format!(
            "captcha failed after {retries} attempts: {}",
            last_err.unwrap_or_else(|| "unknown".to_string())
        ))
    }

    /// One mint attempt: worker dispatch when configured (entry
    /// resolution cached; entry-unavailable degrades in-process), else
    /// in-process through the backend trait.
    async fn dispatch_attempt(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        if self.inner.config.execution == SolveExecution::Worker {
            // Probe the spawner until entry resolution is cached (the
            // original's getWorkerEntryPath + solveInWorker); a cached
            // miss goes straight in-process, a resolved entry always
            // tries the worker first.
            if self.inner.dispatch.execution(SolveExecution::Worker) == SolveExecution::Worker
                || !self.inner.dispatch.entry_resolved()
            {
                return self.worker_attempt(cfg).await;
            }
        }
        self.in_process_attempt(cfg).await
    }

    async fn worker_attempt(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        let timeout_ms = solve_worker_timeout_ms(&|k| std::env::var(k).ok());
        let deadline_at_ms = self.now() + timeout_ms;
        let request = self.inner.dispatch.next_request(
            &cfg.scene_id,
            &cfg.region,
            &cfg.prefix,
            deadline_at_ms,
        );
        match self.inner.spawner.solve_via_worker(&request).await {
            Ok(param) => {
                self.inner.dispatch.note_entry_resolved(true);
                Ok(param)
            }
            Err(SpawnError::EntryUnavailable(message)) => {
                // Degrade in-process (asset missing / spawn failed).
                if let Some(line) = self.inner.dispatch.note_entry_resolved(false) {
                    eprint!("{line}");
                }
                let _ = message;
                self.in_process_attempt(cfg).await
            }
            Err(SpawnError::Runtime(message)) => {
                self.inner.dispatch.note_entry_resolved(true);
                Err(message)
            }
        }
    }

    async fn in_process_attempt(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        let mut backend = (self.inner.factory)();
        let opts = SolveOptions {
            scene: cfg.scene_id.clone(),
            region: cfg.region.clone(),
            prefix: cfg.prefix.clone(),
            timeout_ms: self.inner.config.solve_timeout_ms,
            ..SolveOptions::default()
        };
        let guest_errors = GuestErrorLog::default();
        if self.inner.config.shared_lease {
            solve_traceless_with_backend(&mut backend, &self.inner.lease, &opts, &guest_errors)
                .await
                .map_err(|e| e.0)
        } else {
            let lease = CaptchaLease::new();
            solve_traceless_with_backend(&mut backend, &lease, &opts, &guest_errors)
                .await
                .map_err(|e| e.0)
        }
    }

    /// `takeToken` (+ the `takeCaptchaToken` config gate).
    pub async fn take_token(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        if !cfg.usable() {
            return Err("Captcha config unavailable from ZCode API".to_string());
        }
        *self.inner.cfg.lock().unwrap() = Some(cfg.clone());
        let now = self.now();
        let banked = {
            let mut pool = self.inner.pool.lock().unwrap();
            let token = pool.pop_fresh(now);
            if token.is_some() {
                pool.on_token_taken(now);
            }
            token
        };
        if let Some(token) = banked {
            self.spawn_urgent_refill();
            return Ok(token);
        }
        {
            let governor = self.inner.governor.lock().unwrap();
            let mut pool = self.inner.pool.lock().unwrap();
            pool.on_token_taken(now);
            pool.resize_for_take(now, Some(&governor));
        }
        let race_deadline =
            Duration::from_millis(self.inner.config.race_deadline_ms.max(1_000) as u64);
        let raced = tokio::time::timeout(race_deadline, self.solve_raced(cfg)).await;
        let race_error = match raced {
            Ok(Ok(param)) => {
                let now = self.now();
                self.inner
                    .pool
                    .lock()
                    .unwrap()
                    .mark_param_issued(&param, now);
                self.spawn_urgent_refill();
                return Ok(param);
            }
            Ok(Err(message)) => message,
            Err(_) => format!(
                "captcha take deadline ({}ms)",
                self.inner.config.race_deadline_ms
            ),
        };
        // Grace window: background refill waves may land a token.
        let grace_deadline = self.now() + self.inner.config.take_grace_ms.max(0);
        while self.now() < grace_deadline {
            tokio::time::sleep(Duration::from_millis(
                self.inner.config.grace_poll_ms.max(1),
            ))
            .await;
            let now = self.now();
            let token = self.inner.pool.lock().unwrap().pop_fresh(now);
            if let Some(token) = token {
                self.inner
                    .pool
                    .lock()
                    .unwrap()
                    .mark_param_issued(&token, now);
                self.spawn_urgent_refill();
                return Ok(token);
            }
        }
        Err(race_error)
    }

    /// `solveRaced`: first success serves, loser successes bank, the
    /// race rejects only when every racer fails.
    async fn solve_raced(&self, cfg: &CaptchaConfig) -> Result<String, String> {
        let racers = self.inner.pool.lock().unwrap().race_width();
        if racers <= 1 {
            return self.solve_fresh(cfg).await;
        }
        let (tx, mut rx) = mpsc::channel::<Result<String, String>>(racers as usize);
        for _ in 0..racers {
            let driver = self.clone();
            let cfg = cfg.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let result = driver.solve_fresh(&cfg).await;
                let _ = tx.send(result).await;
            });
        }
        drop(tx);
        let (winner_tx, winner_rx) = oneshot::channel::<Result<String, String>>();
        let driver = self.clone();
        tokio::spawn(async move {
            let mut winner_tx = Some(winner_tx);
            let mut last_err: Option<String> = None;
            while let Some(result) = rx.recv().await {
                match result {
                    Ok(param) => {
                        let delivered = match winner_tx.take() {
                            Some(tx) => tx.send(Ok(param.clone())).is_ok(),
                            None => false,
                        };
                        if !delivered {
                            // Loser (or take already timed out): bank it.
                            let now = driver.now();
                            driver.inner.pool.lock().unwrap().push_token(&param, now);
                        }
                    }
                    Err(message) => last_err = Some(message),
                }
            }
            if let Some(tx) = winner_tx.take() {
                let _ = tx.send(Err(
                    last_err.unwrap_or_else(|| "captcha race failed".to_string())
                ));
            }
        });
        match winner_rx.await {
            Ok(result) => result,
            Err(_) => Err("captcha race failed".to_string()),
        }
    }

    /// `prefill(cfg, count)` (+ the `prefillCaptchaPool` gate).
    pub async fn prefill(&self, cfg: &CaptchaConfig, count: Option<i64>) {
        if !cfg.usable() {
            return;
        }
        *self.inner.cfg.lock().unwrap() = Some(cfg.clone());
        loop {
            let (ready, active, target, concurrency) = {
                let now = self.now();
                let governor = self.inner.governor.lock().unwrap();
                let mut pool = self.inner.pool.lock().unwrap();
                let stats = pool.stats(now);
                let target = count
                    .unwrap_or(pool.effective_target())
                    .min(pool.effective_target());
                let concurrency = if governor.enabled() {
                    governor.background_concurrency(stats.ready)
                } else {
                    pool.opts().solve_concurrency
                };
                (stats.ready, pool.active_solves, target, concurrency)
            };
            if ready + active >= target {
                break;
            }
            let need = target - ready - active;
            let (banked, _failed) = self.solve_batch(cfg, need, concurrency.max(1)).await;
            if banked == 0 {
                // Zero progress (e.g. shim cannot solve): the original
                // would loop forever; break instead (documented).
                break;
            }
        }
        self.take_pending_ip_block();
    }

    fn spawn_urgent_refill(&self) {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let driver = self.clone();
                handle.spawn(async move {
                    driver.refill_now(true).await;
                });
            }
            Err(_) => {
                self.inner.pending_refill.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Run a refill recorded while no tokio runtime was present.
    pub async fn drain_pending_refill(&self) -> Option<RefillOutcome> {
        if self.inner.pending_refill.swap(false, Ordering::SeqCst) {
            Some(self.refill_now(true).await)
        } else {
            None
        }
    }
}

fn governor_interval_ms(governor: &CpuGovernor) -> i64 {
    governor.config_interval_ms()
}

fn epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
