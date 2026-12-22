//! Pool-driver wiring tests: refill/demand/decay/governor driving mint
//! attempts through the CaptchaBackend trait. ShimBackend must never
//! produce a ticket; a fake backend proves the success paths.

use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use captcha_happy_rs::{CaptchaBackend, RequestLog, ShimBackend, SolveOptions};
use captcha_pool_rs::dispatch::{SolveExecution, SolveRequest, SpawnError, WorkerSpawner};
use captcha_pool_rs::driver::{DriverConfig, PoolDriver};
use captcha_pool_rs::{parse_certify_id, CaptchaConfig, CaptchaPoolOptions, PoolEnvDefaults};

// --- fake backend -----------------------------------------------------------

const MODE_FAIL: u8 = 1;
const MODE_IP_BLOCK: u8 = 2;
const MODE_DUPLICATE: u8 = 3;

#[derive(Default)]
struct Behavior {
    mode: AtomicU8,
    attempts: AtomicI64,
    delay_ms: AtomicI64,
    concurrent: AtomicI64,
    max_concurrent: AtomicI64,
}

struct FakeBackend {
    behavior: Arc<Behavior>,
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

/// A verify param extract_verify_param accepts: >=200 chars base64-JSON
/// with a >=50-char securityToken and a unique certifyId.
fn valid_param(id: i64) -> String {
    let json = format!(
        "{{\"certifyId\":\"id-{id}\",\"securityToken\":\"{}\",\"pad\":\"{}\"}}",
        "s".repeat(80),
        "p".repeat(80)
    );
    base64_encode(json.as_bytes())
}

impl CaptchaBackend for FakeBackend {
    fn name(&self) -> &'static str {
        "fake"
    }
    async fn solve_param(
        &mut self,
        _opts: &SolveOptions,
        deadline: &captcha_deadline_rs::CaptchaDeadline,
        _log: &Mutex<RequestLog>,
        _solve_start_ms: f64,
    ) -> captcha_deadline_rs::Result<serde_json::Value> {
        deadline.remaining()?;
        let attempt = self.behavior.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        let concurrent = self.behavior.concurrent.fetch_add(1, Ordering::SeqCst) + 1;
        self.behavior
            .max_concurrent
            .fetch_max(concurrent, Ordering::SeqCst);
        let delay = self.behavior.delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay as u64)).await;
        }
        self.behavior.concurrent.fetch_sub(1, Ordering::SeqCst);
        match self.behavior.mode.load(Ordering::SeqCst) {
            MODE_FAIL => Err(captcha_deadline_rs::CaptchaError::new("pe stall timeout")),
            MODE_IP_BLOCK => Err(captcha_deadline_rs::CaptchaError::new(
                "too many captcha requests",
            )),
            MODE_DUPLICATE => Ok(serde_json::json!(valid_param(1))),
            _ => Ok(serde_json::json!(valid_param(attempt))),
        }
    }
}

// --- helpers ----------------------------------------------------------------

fn cfg() -> CaptchaConfig {
    CaptchaConfig {
        enabled: true,
        prefix: "pfx".into(),
        scene_id: "scene".into(),
        region: "sgp".into(),
    }
}

fn small_opts() -> CaptchaPoolOptions {
    CaptchaPoolOptions {
        pool_size_min: Some(2),
        pool_size_max: Some(4),
        token_ttl_ms: Some(600_000),
        refill_interval_ms: Some(30),
        solve_retries: Some(1),
        solve_concurrency: Some(2),
        empty_take_race: Some(2),
        ..Default::default()
    }
}

fn fake_driver(
    behavior: Arc<Behavior>,
    opts: &CaptchaPoolOptions,
    config: DriverConfig,
) -> PoolDriver<FakeBackend, impl Fn() -> FakeBackend> {
    PoolDriver::new(
        opts,
        true,
        &PoolEnvDefaults::default(),
        move || FakeBackend {
            behavior: behavior.clone(),
        },
        config,
    )
}

fn clocked<B, F, S>(driver: PoolDriver<B, F, S>) -> (PoolDriver<B, F, S>, Arc<AtomicI64>)
where
    B: CaptchaBackend + Send + 'static,
    F: Fn() -> B + Send + Sync + 'static,
    S: WorkerSpawner + 'static,
{
    let base = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let clock = Arc::new(AtomicI64::new(base));
    let clock2 = clock.clone();
    (
        driver.with_clock(Arc::new(move || clock2.load(Ordering::SeqCst))),
        clock,
    )
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not met within 2s");
}

// --- shim: explicit unsupported, no fake tickets ----------------------------

#[tokio::test]
async fn shim_refill_banks_nothing_and_take_fails_explicitly() {
    let opts = small_opts();
    let driver = PoolDriver::new(
        &opts,
        true,
        &PoolEnvDefaults::default(),
        || ShimBackend,
        DriverConfig {
            take_grace_ms: 0,
            ..DriverConfig::default()
        },
    );
    driver.prefill(&cfg(), None).await; // zero-progress break, no hang
    assert_eq!(driver.stats().pool.ready, 0);

    let outcome = driver.refill_now(false).await;
    assert_eq!(outcome.banked, 0);
    assert!(outcome.failed > 0);
    assert_eq!(driver.stats().pool.ready, 0);

    let err = driver.take_token(&cfg()).await.unwrap_err();
    assert!(err.contains("captcha failed after 1 attempts"), "{err}");
    assert!(err.contains("cannot solve"), "{err}");
    assert_eq!(driver.stats().pool.ready, 0);
}

#[tokio::test]
async fn mint_storm_guard_and_all_rejected_wave_break() {
    // Storm: 8 failed mints / 5min, 0 successes => ip-block callback.
    let behavior = Arc::new(Behavior::default());
    behavior.mode.store(MODE_FAIL, Ordering::SeqCst);
    let callbacks = Arc::new(Mutex::new(Vec::new()));
    let callbacks2 = callbacks.clone();
    let opts = CaptchaPoolOptions {
        pool_size_min: Some(3),
        pool_size_max: Some(6),
        solve_concurrency: Some(3),
        ..small_opts()
    };
    let driver = fake_driver(behavior.clone(), &opts, DriverConfig::default())
        .with_ip_block_callback(Arc::new(move |reason| {
            callbacks2.lock().unwrap().push(reason)
        }));
    driver.prefill(&cfg(), Some(0)).await; // store cfg without solving
                                           // Governor starts at concurrency 1; ramp it to the configured 3.
    driver.tick_governor_cpu(0.0);
    driver.tick_governor_cpu(0.0);
    for _ in 0..4 {
        let outcome = driver.refill_now(false).await;
        assert_eq!(outcome.banked, 0);
        if !callbacks.lock().unwrap().is_empty() {
            break;
        }
    }
    // Storm fires at the 8th failed mint, delivered to the callback
    // during solveFresh (as in the original).
    assert_eq!(
        callbacks.lock().unwrap().as_slice(),
        ["mint storm: 8 failed mints in 5min"]
    );
    assert_eq!(driver.stats().pool.ready, 0);

    // Backoff: need (5) > wave (2) and the wave fully rejects =>
    // batch breaks after one wave instead of grinding the deficit.
    let behavior = Arc::new(Behavior::default());
    behavior.mode.store(MODE_FAIL, Ordering::SeqCst);
    let opts = CaptchaPoolOptions {
        pool_size_min: Some(3),
        pool_size_max: Some(60),
        solve_concurrency: Some(2),
        ..small_opts()
    };
    let driver = fake_driver(behavior.clone(), &opts, DriverConfig::default());
    for _ in 0..4 {
        driver.tick_governor_cpu(0.0); // ramp governor cap past demand
    }
    driver.prefill(&cfg(), Some(0)).await;
    let outcome = driver.refill_now(false).await;
    assert_eq!(outcome.need, 5);
    assert_eq!(outcome.failed, 2);
    assert_eq!(behavior.attempts.load(Ordering::SeqCst), 2);
}

// --- success paths ----------------------------------------------------------

#[tokio::test]
async fn refill_take_and_race_loser_banking() {
    let behavior = Arc::new(Behavior::default());
    let driver = fake_driver(
        behavior.clone(),
        &small_opts(),
        DriverConfig {
            shared_lease: false,
            ..DriverConfig::default()
        },
    );
    driver.prefill(&cfg(), None).await;
    assert_eq!(driver.stats().pool.ready, 2);

    let token = driver.take_token(&cfg()).await.unwrap();
    assert!(parse_certify_id(&token).is_some());
    // Urgent refill after the take tops the pool back up.
    let driver2 = driver.clone();
    wait_until(move || driver2.stats().pool.ready >= 2).await;

    // Empty-pool race: first success serves, loser banks.
    let behavior = Arc::new(Behavior::default());
    behavior.delay_ms.store(20, Ordering::SeqCst);
    let driver = fake_driver(
        behavior.clone(),
        &small_opts(),
        DriverConfig {
            shared_lease: false,
            take_grace_ms: 0,
            ..DriverConfig::default()
        },
    );
    let token = driver.take_token(&cfg()).await.unwrap();
    assert!(parse_certify_id(&token).is_some());
    let driver2 = driver.clone();
    wait_until(move || driver2.stats().pool.ready >= 1).await;
    assert!(behavior.attempts.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn duplicate_and_ip_block_classification() {
    let behavior = Arc::new(Behavior::default());
    behavior.mode.store(MODE_DUPLICATE, Ordering::SeqCst);
    let opts = CaptchaPoolOptions {
        solve_retries: Some(2),
        ..small_opts()
    };
    let driver = fake_driver(behavior.clone(), &opts, DriverConfig::default());
    driver.prefill(&cfg(), Some(1)).await;
    assert_eq!(driver.stats().pool.ready, 1);
    let err = driver.solve_fresh(&cfg()).await.unwrap_err();
    assert!(err.contains("duplicate certifyId id-1"), "{err}");

    let behavior = Arc::new(Behavior::default());
    behavior.mode.store(MODE_IP_BLOCK, Ordering::SeqCst);
    let callbacks = Arc::new(Mutex::new(Vec::new()));
    let callbacks2 = callbacks.clone();
    let driver = fake_driver(behavior, &small_opts(), DriverConfig::default())
        .with_ip_block_callback(Arc::new(move |reason| {
            callbacks2.lock().unwrap().push(reason)
        }));
    let err = driver.solve_fresh(&cfg()).await.unwrap_err();
    assert!(err.contains("too many captcha requests"), "{err}");
    assert_eq!(
        callbacks.lock().unwrap().as_slice(),
        ["too many captcha requests"]
    );
}

// --- governor / decay / demand ----------------------------------------------

#[tokio::test]
async fn governor_throttle_idle_decay_and_wake() {
    let behavior = Arc::new(Behavior::default());
    let (driver, clock) = clocked(fake_driver(
        behavior.clone(),
        &small_opts(),
        DriverConfig {
            shared_lease: false,
            take_grace_ms: 0,
            ..DriverConfig::default()
        },
    ));
    driver.prefill(&cfg(), None).await;
    assert_eq!(driver.stats().pool.ready, 2);
    assert!(driver.stats().cpu.is_some());

    // Saturated CPU: governor throttles, background concurrency floored
    // at 1 while the pool is below min.
    driver.tick_governor_cpu(100.0);
    assert!(driver.stats().cpu.unwrap().throttled);
    driver.invalidate();
    let outcome = driver.refill_now(false).await;
    assert_eq!(outcome.concurrency, 1);
    // Concurrency 1 serializes waves; the deficit still fills.
    assert_eq!(outcome.banked, 2);
    driver.tick_governor_cpu(0.0);

    // Idle decay: past scaleDownIdleMs the target drops to idleFloor
    // and background refill skips while the keeper token remains.
    clock.fetch_add(121_000, Ordering::SeqCst);
    let attempts_before = behavior.attempts.load(Ordering::SeqCst);
    let outcome = driver.refill_now(false).await;
    assert_eq!(outcome.need, 0);
    assert_eq!(behavior.attempts.load(Ordering::SeqCst), attempts_before);
    assert_eq!(driver.stats().pool.target, 1);

    // Deep idle: floor 0, no background minting at all.
    clock.fetch_add(900_000, Ordering::SeqCst);
    let outcome = driver.refill_now(false).await;
    assert_eq!(outcome.need, 0);
    assert_eq!(driver.stats().pool.target, 0);

    // Wake: a take restores the floor and races a fresh solve (banked
    // keeper expired during deep idle: TTL 600s < 1021s).
    let token = driver.take_token(&cfg()).await.unwrap();
    assert!(parse_certify_id(&token).is_some());
    assert!(driver.stats().pool.target >= 2);
}

#[tokio::test]
async fn invalidate_pause_is_refill_backoff() {
    let behavior = Arc::new(Behavior::default());
    let opts = CaptchaPoolOptions {
        stagger_ms: Some(60_000),
        // Cap target at min so the post-pause refill is one wave.
        pool_size_max: Some(2),
        ..small_opts()
    };
    let (driver, clock) = clocked(fake_driver(
        behavior.clone(),
        &small_opts(),
        DriverConfig::default(),
    ));
    driver.prefill(&cfg(), None).await;
    assert_eq!(driver.stats().pool.ready, 2);
    // Arm the stagger pause only now (a 60s stagger would otherwise
    // space the prefill waves a real minute apart, as in the original).
    driver.configure(&opts);
    driver.invalidate();
    assert_eq!(driver.stats().pool.ready, 0);
    let outcome = driver.refill_now(false).await;
    assert_eq!(outcome.need, 0); // paused for the stagger window
    clock.fetch_add(61_000, Ordering::SeqCst);
    // Stagger wait itself is real time in the original; last solve was
    // at the pre-advance clock, so the wait has already elapsed. Ramp
    // governor concurrency so the refill is a single wave (a second
    // wave would stagger a real 60s behind the first).
    driver.tick_governor_cpu(0.0);
    let outcome = driver.refill_now(true).await;
    assert!(outcome.banked > 0);
}

// --- worker dispatch seam ----------------------------------------------------

struct CountingSpawner {
    probes: Arc<AtomicI64>,
    runtime_failure: bool,
}

impl WorkerSpawner for CountingSpawner {
    async fn solve_via_worker(&self, _request: &SolveRequest) -> Result<String, SpawnError> {
        self.probes.fetch_add(1, Ordering::SeqCst);
        if self.runtime_failure {
            Err(SpawnError::Runtime(
                "captcha worker error: heap out of memory".into(),
            ))
        } else {
            Err(SpawnError::EntryUnavailable(
                "captcha worker entry unavailable".into(),
            ))
        }
    }
}

#[tokio::test]
async fn worker_dispatch_falls_back_in_process_once() {
    let probes = Arc::new(AtomicI64::new(0));
    let opts = CaptchaPoolOptions {
        solve_retries: Some(2),
        ..small_opts()
    };
    let driver = PoolDriver::with_spawner(
        &opts,
        true,
        &PoolEnvDefaults::default(),
        || ShimBackend,
        DriverConfig {
            execution: SolveExecution::Worker,
            ..DriverConfig::default()
        },
        CountingSpawner {
            probes: probes.clone(),
            runtime_failure: false,
        },
    );
    let err = driver.solve_fresh(&cfg()).await.unwrap_err();
    assert!(err.contains("cannot solve"), "{err}");
    // Entry miss cached: probed once across both attempts, then the
    // in-process shim answered (explicitly unsupported).
    assert_eq!(probes.load(Ordering::SeqCst), 1);

    // Runtime worker crash: hard failure, no in-process fallback.
    let probes = Arc::new(AtomicI64::new(0));
    let behavior = Arc::new(Behavior::default());
    let behavior2 = behavior.clone();
    let driver = PoolDriver::with_spawner(
        &small_opts(),
        true,
        &PoolEnvDefaults::default(),
        move || FakeBackend {
            behavior: behavior2.clone(),
        },
        DriverConfig {
            execution: SolveExecution::Worker,
            ..DriverConfig::default()
        },
        CountingSpawner {
            probes: probes.clone(),
            runtime_failure: true,
        },
    );
    let err = driver.solve_fresh(&cfg()).await.unwrap_err();
    assert!(err.contains("heap out of memory"), "{err}");
    assert_eq!(behavior.attempts.load(Ordering::SeqCst), 0);
}

// --- background loop + lease serialization ----------------------------------

#[tokio::test]
async fn background_refill_loop_and_gates() {
    let behavior = Arc::new(Behavior::default());
    let driver = fake_driver(behavior, &small_opts(), DriverConfig::default());
    let unusable = CaptchaConfig {
        enabled: false,
        ..cfg()
    };
    assert!(!driver.start_background_refill(&unusable).unwrap());
    assert!(driver.start_background_refill(&cfg()).unwrap());
    let driver2 = driver.clone();
    wait_until(move || driver2.stats().pool.ready >= 2).await;
    driver.stop_background_refill();

    // takeToken config gate, exact original message.
    let err = driver.take_token(&unusable).await.unwrap_err();
    assert_eq!(err, "Captcha config unavailable from ZCode API");
}

#[test]
fn background_refill_without_runtime_is_explicit() {
    let behavior = Arc::new(Behavior::default());
    let driver = fake_driver(behavior, &small_opts(), DriverConfig::default());
    let err = driver.start_background_refill(&cfg()).unwrap_err();
    assert!(err.contains("no tokio runtime"), "{err}");
}

#[tokio::test]
async fn shared_lease_serializes_in_process_solves() {
    for (shared, expected_max) in [(true, 1), (false, 2)] {
        let behavior = Arc::new(Behavior::default());
        behavior.delay_ms.store(30, Ordering::SeqCst);
        let driver = fake_driver(
            behavior.clone(),
            &small_opts(),
            DriverConfig {
                shared_lease: shared,
                ..DriverConfig::default()
            },
        );
        driver.tick_governor_cpu(0.0); // governor concurrency 1 -> 2
        driver.prefill(&cfg(), None).await;
        assert_eq!(driver.stats().pool.ready, 2);
        assert_eq!(
            behavior.max_concurrent.load(Ordering::SeqCst),
            expected_max,
            "shared_lease={shared}"
        );
    }
}
