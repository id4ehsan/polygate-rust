//! Native Rust port of `vendor/captcha-mint/captcha-lease.ts` (36 lines).
//!
//! The rust-anything bridge refused this unit (sole export is a class whose
//! only method is async, takes a `CaptchaDeadline`, and returns a release
//! callback); per ADR-016 it is ported natively, in-process, alongside
//! `captcha-deadline-rs`. Nothing is wired into the live path.
//!
//! Contract reproduced from the TS original:
//! - `acquire` first calls `deadline.remaining()` — an exceeded/disposed
//!   deadline throws `Error("captcha deadline exceeded")` before queueing,
//!   even if the lease is free.
//! - Free lease: ownership taken synchronously on the fast path.
//! - Busy lease: waiters queue FIFO. A waiter whose deadline aborts while
//!   queued is removed and rejects with
//!   `Error("captcha deadline exceeded waiting for in-process lease")`;
//!   timed-out waiters never take ownership and the next waiter is still
//!   served on release.
//! - Release is idempotent: a second call is a no-op and must not hand
//!   ownership to the next waiter early. Release hands ownership to the head
//!   waiter (`busy` stays true across the handoff) or frees the lease.
//! - After acquiring (either path) `deadline.remaining()` is re-checked; on
//!   failure the lease is released (handing to the next waiter) and the error
//!   rethrown — a waiter woken after its deadline does not keep ownership.
//!
//! Rust shape: the release callback becomes [`LeaseGuard`] (explicit
//! `release()` plus `Drop`, sharing one idempotence flag so the two cannot
//! double-release). One addition with no TS equivalent: if an `acquire`
//! future is dropped while queued (task cancellation), its queue entry is
//! skipped at handoff instead of consuming ownership — TS promises cannot be
//! dropped, so there is no behaviour to mirror; wedging the lease forever
//! would be strictly worse.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use captcha_deadline_rs::{CaptchaDeadline, CaptchaError, Result};
use tokio::sync::oneshot;

/// One host-global guest realm at a time; timed-out waiters never take
/// ownership. (TS doc comment, preserved.)
#[derive(Clone, Default)]
pub struct CaptchaLease {
    inner: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    busy: bool,
    waiters: VecDeque<(u64, oneshot::Sender<()>)>,
    next_id: u64,
}

impl CaptchaLease {
    pub fn new() -> Self {
        Self::default()
    }

    /// TS `acquire(deadline): Promise<() => void>`.
    pub async fn acquire(&self, deadline: &CaptchaDeadline) -> Result<LeaseGuard> {
        deadline.remaining()?;
        let waiter = {
            let mut state = self.inner.lock().unwrap();
            if state.busy {
                let id = state.next_id;
                state.next_id += 1;
                let (tx, rx) = oneshot::channel();
                state.waiters.push_back((id, tx));
                Some((id, rx))
            } else {
                state.busy = true;
                None
            }
        };
        if let Some((id, rx)) = waiter {
            tokio::select! {
                // Biased toward handoff: in TS, release() calls ready(),
                // which removes the abort listener before resolving — a
                // handoff that already happened wins over a simultaneous
                // abort, and the post-acquire remaining() check below then
                // decides (releasing to the next waiter if expired).
                biased;
                _ = rx => {}
                _ = deadline.token.cancelled() => {
                    let removed = {
                        let mut state = self.inner.lock().unwrap();
                        let before = state.waiters.len();
                        state.waiters.retain(|(wid, _)| *wid != id);
                        state.waiters.len() != before
                    };
                    if removed {
                        return Err(CaptchaError::new(
                            "captcha deadline exceeded waiting for in-process lease",
                        ));
                    }
                    // Not in queue: ownership was already handed to us.
                    // Fall through to the post-acquire check, which will
                    // throw "captcha deadline exceeded" and release.
                }
            }
        }
        let mut guard = LeaseGuard {
            lease: self.clone(),
            released: false,
        };
        if let Err(err) = deadline.remaining() {
            guard.release();
            return Err(err);
        }
        Ok(guard)
    }

    fn release_inner(&self) {
        let mut state = self.inner.lock().unwrap();
        // Hand off to the head live waiter; skip dropped acquire futures.
        while let Some((_id, tx)) = state.waiters.pop_front() {
            if tx.send(()).is_ok() {
                return; // busy stays true across the handoff
            }
        }
        state.busy = false;
    }

    /// Test/debug observability (no TS equivalent; the TS fields are private).
    pub fn is_busy(&self) -> bool {
        self.inner.lock().unwrap().busy
    }
    pub fn waiter_count(&self) -> usize {
        self.inner.lock().unwrap().waiters.len()
    }
}

/// The release callback, as an RAII guard. `release()` and `Drop` share the
/// idempotence flag: whichever runs first hands ownership on; the other is a
/// no-op (TS `released` flag).
pub struct LeaseGuard {
    lease: CaptchaLease,
    released: bool,
}

impl LeaseGuard {
    pub fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.lease.release_inner();
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

impl std::fmt::Debug for LeaseGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseGuard")
            .field("released", &self.released)
            .finish()
    }
}
