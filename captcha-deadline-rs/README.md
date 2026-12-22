# captcha-deadline-rs — native port (ADR-016)

Unit: `original/vendor/captcha-mint/captcha-deadline.ts` (75 lines).
Previously bridge-blocked (notes only); now ported natively in-process with
tokio, as recommended. Not wired into the live path; no napi binding.

- `CaptchaDeadline`: env `CAPTCHA_SOLVE_TIMEOUT_MS` with JS `Number()`
  semantics, `at` capping, timer auto-abort, `remaining()` (throws when
  exhausted **or** disposed), `run()` race with pre/post checks,
  `fetch_with()` transport-agnostic fetch/consume race, `fetch()` real HTTP
  behind the `http` feature (reqwest), idempotent `dispose()`,
  cloneable `CancellationToken` (the AbortSignal stand-in), route proxy URL
  with `validateCaptchaProxy` error strings.
- Divergences recorded in crate docs: monotonic `remaining()`, timer arms
  only inside a tokio runtime, body-cancel = future drop, route carries no
  undici dispatcher, proxy validation is not a full WHATWG URL parser.
- Tests: `tests/deadline.rs` — 15 tests (validation, capping, dispose,
  timer, run races incl. value-discarded-after-deadline, fetch races,
  loopback HTTP). Run:
  `cargo test --manifest-path rust/captcha-deadline-rs/Cargo.toml --features http`
- rust-anything bridge/record/diff/bench/gate cannot verify this unit
  (async class, callbacks, timers — bridge exits 2); native tests are the
  verification. That limitation is stated, not papered over.
