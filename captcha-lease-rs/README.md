# captcha-lease-rs — native port (ADR-016)

Unit: `original/vendor/captcha-mint/captcha-lease.ts` (36 lines).
Previously bridge-blocked (notes only); now ported natively in-process,
depending on `captcha-deadline-rs`. Not wired into the live path.

- `CaptchaLease::acquire(&deadline) -> LeaseGuard`: pre-queue and
  post-acquire `remaining()` checks, FIFO waiters, waiter timeout removal
  with exact error string, handoff keeps `busy` true, idempotent release
  (explicit `release()` + `Drop` share the flag).
- Addition with no TS equivalent: a dropped `acquire` future is skipped at
  handoff instead of wedging the lease (TS promises cannot be dropped).
- Tests: `tests/lease.rs` — 8 tests (free/disposed, double-release, FIFO,
  waiter timeout + next served, woken-after-deadline, dropped future,
  16-way serialization). Run:
  `cargo test --manifest-path rust/captcha-lease-rs/Cargo.toml`
- rust-anything bridge/record/diff/bench/gate cannot verify this unit
  (async class returning a callback); native async tests are the
  verification.
