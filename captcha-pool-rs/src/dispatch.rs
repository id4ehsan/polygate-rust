//! Worker-dispatch wiring for the worker-dispatch and solver units in
//! `vendor/captcha-mint/`: one worker per solve with an in-process
//! fallback, mode-transition announcements, and the exact failure
//! classification that decides fallback vs hard failure.
//!
//! Ported: request/response protocol validation ([`WorkerSolveSession`]:
//! id matching, deadline checks, settle-once, exit/error/timeout
//! messages), entry-unavailable classification, mode announcer use,
//! spawn seam ([`WorkerSpawner`]).
//!
//! Explicit unsupported: actually spawning a worker thread running a
//! solve backend. There is no Rust worker entry asset and no solve
//! backend yet (ShimBackend cannot solve — Bob's decision), so
//! [`UnsupportedWorkerSpawner`] reports entry-unavailable, dispatch
//! degrades to in-process exactly as the original does when the asset
//! is missing, and the in-process shim then returns its explicit
//! unsupported solve error. No solve is faked at any layer.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use crate::{is_entry_unavailable_error, ModeAnnouncer};

/// `SOLVE_WORKER_TIMEOUT_MS` default (`CAPTCHA_SOLVE_TIMEOUT_MS || 20_000`).
pub const DEFAULT_SOLVE_WORKER_TIMEOUT_MS: i64 = 20_000;

pub fn solve_worker_timeout_ms(get_env: &dyn Fn(&str) -> Option<String>) -> i64 {
    get_env("CAPTCHA_SOLVE_TIMEOUT_MS")
        .and_then(|v| v.trim().parse::<f64>().ok())
        .map(|n| n as i64)
        .filter(|n| *n != 0)
        .unwrap_or(DEFAULT_SOLVE_WORKER_TIMEOUT_MS)
}

/// `SolveRequest` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolveRequest {
    pub id: i64,
    pub scene: String,
    pub region: String,
    pub prefix: String,
    pub deadline_at_ms: i64,
}

/// `SolveResponse` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolveResponse {
    Ok { id: i64, param: String },
    Err { id: i64, error: String },
}

impl SolveResponse {
    pub fn id(&self) -> i64 {
        match self {
            Self::Ok { id, .. } | Self::Err { id, .. } => *id,
        }
    }
}

/// How a solve attempt is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SolveExecution {
    /// Worker-per-solve via the spawn seam, in-process fallback on
    /// entry-unavailable (the original's default when the asset exists).
    Worker,
    /// Directly in-process (asset unavailable / degraded mode).
    InProcess,
}

/// A spawn failure, classified for the fallback decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    /// Entry missing/unloadable or spawn itself failed:
    /// `WorkerUnavailableError` — degrade to in-process.
    EntryUnavailable(String),
    /// Runtime crash inside a loaded worker: hard failure, no fallback
    /// (retrying on the main thread is the #54/#50 failure shape).
    Runtime(String),
}

impl SpawnError {
    /// Classify a worker `error` event as the original does.
    pub fn from_worker_error(code: Option<&str>, message: &str) -> Self {
        if is_entry_unavailable_error(code, message) {
            Self::EntryUnavailable(format!("captcha worker entry failed to load: {message}"))
        } else {
            Self::Runtime(format!("captcha worker error: {message}"))
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::EntryUnavailable(m) | Self::Runtime(m) => m,
        }
    }
}

/// Spawn seam: a real backend spawns one worker per solve, drives a
/// [`WorkerSolveSession`] with the worker's events, and terminates the
/// worker on settlement / at `request.deadline_at_ms`.
pub trait WorkerSpawner: Send + Sync {
    fn solve_via_worker(
        &self,
        request: &SolveRequest,
    ) -> impl std::future::Future<Output = Result<String, SpawnError>> + Send;
}

/// No worker entry / solve backend exists yet: entry-unavailable, so
/// dispatch falls back in-process (where the shim fails explicitly).
#[derive(Debug, Default)]
pub struct UnsupportedWorkerSpawner;

impl WorkerSpawner for UnsupportedWorkerSpawner {
    async fn solve_via_worker(&self, _request: &SolveRequest) -> Result<String, SpawnError> {
        Err(SpawnError::EntryUnavailable(
            "captcha worker entry unavailable: no Rust worker entry or solve backend \
             (ShimBackend cannot solve; pending Bob captcha-backend decision)"
                .to_string(),
        ))
    }
}

/// Settlement decision for one worker solve (`solveInWorker`'s
/// settle-once promise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerDecision {
    /// Not settled yet (foreign id, or no event yet).
    Pending,
    Solved(String),
    /// Hard failure with the original's exact message.
    Failed(String),
    /// Entry-unavailable: caller degrades to in-process.
    FallbackToInProcess(String),
}

/// One in-flight worker solve: id + deadline + settled flag, fed worker
/// events. Every settlement terminates the worker in the original; here
/// the spawner owns termination and reads `is_settled`.
#[derive(Debug, Clone)]
pub struct WorkerSolveSession {
    id: i64,
    deadline_at_ms: i64,
    timeout_ms: i64,
    settled: bool,
}

impl WorkerSolveSession {
    pub fn new(request: &SolveRequest, timeout_ms: i64) -> Self {
        Self {
            id: request.id,
            deadline_at_ms: request.deadline_at_ms,
            timeout_ms,
            settled: false,
        }
    }

    pub fn is_settled(&self) -> bool {
        self.settled
    }

    fn settle(&mut self, decision: WorkerDecision) -> WorkerDecision {
        if self.settled {
            return WorkerDecision::Pending;
        }
        self.settled = true;
        decision
    }

    /// Worker `message` event: foreign ids are ignored; a response at
    /// or past the deadline is a deadline failure, not a solve.
    pub fn on_message(&mut self, response: &SolveResponse, now_ms: i64) -> WorkerDecision {
        if self.settled || response.id() != self.id {
            return WorkerDecision::Pending;
        }
        if now_ms >= self.deadline_at_ms {
            return self.settle(WorkerDecision::Failed(
                "captcha worker deadline exceeded".to_string(),
            ));
        }
        match response {
            SolveResponse::Ok { param, .. } => self.settle(WorkerDecision::Solved(param.clone())),
            SolveResponse::Err { error, .. } => self.settle(WorkerDecision::Failed(error.clone())),
        }
    }

    /// Worker `error` event.
    pub fn on_error(&mut self, code: Option<&str>, message: &str) -> WorkerDecision {
        if self.settled {
            return WorkerDecision::Pending;
        }
        match SpawnError::from_worker_error(code, message) {
            SpawnError::EntryUnavailable(m) => self.settle(WorkerDecision::FallbackToInProcess(m)),
            SpawnError::Runtime(m) => self.settle(WorkerDecision::Failed(m)),
        }
    }

    /// Worker `exit` event before settlement.
    pub fn on_exit(&mut self, code: i64) -> WorkerDecision {
        if self.settled {
            return WorkerDecision::Pending;
        }
        if code != 0 {
            self.settle(WorkerDecision::Failed(format!(
                "captcha worker exited (code {code}) before solving"
            )))
        } else {
            self.settle(WorkerDecision::Failed(
                "captcha worker exited before responding".to_string(),
            ))
        }
    }

    /// Deadline timer (`captcha worker timeout (<SOLVE_WORKER_TIMEOUT_MS>ms)`
    /// — the configured timeout, not the remaining budget, as in the
    /// original).
    pub fn on_timeout(&mut self) -> WorkerDecision {
        if self.settled {
            return WorkerDecision::Pending;
        }
        self.settle(WorkerDecision::Failed(format!(
            "captcha worker timeout ({}ms)",
            self.timeout_ms
        )))
    }

    /// `postMessage` throwing rejects with the raw error.
    pub fn on_post_message_error(&mut self, message: &str) -> WorkerDecision {
        if self.settled {
            return WorkerDecision::Pending;
        }
        self.settle(WorkerDecision::Failed(message.to_string()))
    }
}

/// Dispatch state: solve id sequence + mode announcer + entry-path
/// cache (`entryPathCache`: a miss is permanent for the process).
#[derive(Debug, Default)]
pub struct WorkerDispatch {
    next_solve_id: AtomicI64,
    announcer: Mutex<ModeAnnouncer>,
    entry_available: Mutex<Option<bool>>,
}

impl WorkerDispatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// `const id = ++nextSolveId`.
    pub fn next_request(
        &self,
        scene: &str,
        region: &str,
        prefix: &str,
        deadline_at_ms: i64,
    ) -> SolveRequest {
        SolveRequest {
            id: self.next_solve_id.fetch_add(1, Ordering::SeqCst) + 1,
            scene: scene.to_string(),
            region: region.to_string(),
            prefix: prefix.to_string(),
            deadline_at_ms,
        }
    }

    /// Record the entry-resolution outcome once; returns the operator
    /// line to emit on a mode transition, if any.
    pub fn note_entry_resolved(&self, available: bool) -> Option<String> {
        let mut cache = self.entry_available.lock().unwrap();
        if cache.is_none() {
            *cache = Some(available);
        }
        let available = cache.unwrap();
        drop(cache);
        if available {
            self.note_mode("worker", "[captcha-solver] worker-thread solving active\n")
        } else {
            self.note_mode(
                "in-process",
                "[captcha-solver] worker entry unavailable — solving in-process \
                 (run scripts/build-fork-worker.ts / bun run build to embed workers)\n",
            )
        }
    }

    /// Spawn-failure degradation announcement.
    pub fn note_spawn_failed(&self, message: &str) -> Option<String> {
        self.note_mode(
            "in-process",
            &format!(
                "[captcha-solver] captcha worker spawn failed: {message} — \
                 degrading to in-process solving\n"
            ),
        )
    }

    /// Entry load-failure degradation announcement.
    pub fn note_entry_load_failed(&self, message: &str) -> Option<String> {
        self.note_mode(
            "in-process",
            &format!(
                "[captcha-solver] captcha worker entry failed to load: {message} — \
                 degrading to in-process solving\n"
            ),
        )
    }

    fn note_mode(&self, mode: &str, line: &str) -> Option<String> {
        self.announcer.lock().unwrap().note(mode, line)
    }

    /// Whether entry resolution has been recorded (hit or miss).
    pub fn entry_resolved(&self) -> bool {
        self.entry_available.lock().unwrap().is_some()
    }

    /// Decide execution for one attempt: worker only when requested
    /// *and* the entry resolved available (unknown counts as
    /// unavailable until resolved — the Rust build has no entry asset).
    pub fn execution(&self, requested: SolveExecution) -> SolveExecution {
        match requested {
            SolveExecution::InProcess => SolveExecution::InProcess,
            SolveExecution::Worker => {
                if *self.entry_available.lock().unwrap() == Some(true) {
                    SolveExecution::Worker
                } else {
                    SolveExecution::InProcess
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn futures_block_on<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll};
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut future = Box::pin(future);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    fn request() -> SolveRequest {
        SolveRequest {
            id: 7,
            scene: "scene".into(),
            region: "sgp".into(),
            prefix: "pfx".into(),
            deadline_at_ms: 10_000,
        }
    }

    #[test]
    fn session_message_rules() {
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        // Foreign id ignored.
        assert_eq!(
            s.on_message(
                &SolveResponse::Ok {
                    id: 8,
                    param: "x".into()
                },
                0
            ),
            WorkerDecision::Pending
        );
        assert!(!s.is_settled());
        assert_eq!(
            s.on_message(
                &SolveResponse::Ok {
                    id: 7,
                    param: "param".into()
                },
                9_999
            ),
            WorkerDecision::Solved("param".into())
        );
        // Settle-once: later events are inert.
        assert_eq!(s.on_exit(1), WorkerDecision::Pending);
        assert_eq!(s.on_timeout(), WorkerDecision::Pending);

        // Response at the deadline is a failure, not a solve.
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_message(
                &SolveResponse::Ok {
                    id: 7,
                    param: "late".into()
                },
                10_000
            ),
            WorkerDecision::Failed("captcha worker deadline exceeded".into())
        );

        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_message(
                &SolveResponse::Err {
                    id: 7,
                    error: "pe stall".into()
                },
                0
            ),
            WorkerDecision::Failed("pe stall".into())
        );
    }

    #[test]
    fn session_error_exit_timeout_classification() {
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_error(Some("ERR_MODULE_NOT_FOUND"), "nope"),
            WorkerDecision::FallbackToInProcess("captcha worker entry failed to load: nope".into())
        );
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_error(None, "Cannot find module './asset'"),
            WorkerDecision::FallbackToInProcess(
                "captcha worker entry failed to load: Cannot find module './asset'".into()
            )
        );
        // Runtime crash: hard failure, never fallback.
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_error(None, "heap out of memory"),
            WorkerDecision::Failed("captcha worker error: heap out of memory".into())
        );
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_exit(3),
            WorkerDecision::Failed("captcha worker exited (code 3) before solving".into())
        );
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_exit(0),
            WorkerDecision::Failed("captcha worker exited before responding".into())
        );
        let mut s = WorkerSolveSession::new(&request(), 20_000);
        assert_eq!(
            s.on_timeout(),
            WorkerDecision::Failed("captcha worker timeout (20000ms)".into())
        );
    }

    #[test]
    fn dispatch_state_and_unsupported_spawner() {
        let dispatch = WorkerDispatch::new();
        assert_eq!(dispatch.next_request("s", "sgp", "p", 1).id, 1);
        assert_eq!(dispatch.next_request("s", "sgp", "p", 1).id, 2);
        // Unknown entry: worker requests degrade in-process.
        assert_eq!(
            dispatch.execution(SolveExecution::Worker),
            SolveExecution::InProcess
        );
        let line = dispatch.note_entry_resolved(false).unwrap();
        assert!(line.contains("worker entry unavailable"));
        // Announced once; cached miss is permanent.
        assert!(dispatch.note_entry_resolved(true).is_none());
        assert_eq!(
            dispatch.execution(SolveExecution::Worker),
            SolveExecution::InProcess
        );

        let spawner = UnsupportedWorkerSpawner;
        match futures_block_on(spawner.solve_via_worker(&request())) {
            Err(SpawnError::EntryUnavailable(m)) => {
                assert!(m.contains("no Rust worker entry"))
            }
            other => panic!("expected entry-unavailable, got {other:?}"),
        }
        assert_eq!(
            solve_worker_timeout_ms(&|_| None),
            DEFAULT_SOLVE_WORKER_TIMEOUT_MS
        );
        assert_eq!(
            solve_worker_timeout_ms(
                &|k| (k == "CAPTCHA_SOLVE_TIMEOUT_MS").then(|| "5000".to_string())
            ),
            5000
        );
    }
}
