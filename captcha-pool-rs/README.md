# captcha-pool-rs (Task D + final gaps, 2026-12-13)

Rust port of the captcha-mint pool units: `captcha-pool.ts` (706 lines),
`captcha-solver.ts`, `mint.ts` (pure parts), `captcha-worker-dispatch.ts`,
`captcha-cpu-governor.ts`.

State machine (std-only core in `src/lib.rs`): option/env resolution,
certifyId registry (F008 guard), token bank push/pop/prune/trim (LIFO,
last-token wake-up floor), demand sizing (`computeActiveTarget`),
idle/deep-idle floor decay + wake, mint-storm detection (8 fails/5min,
0 successes/3min, 12min cooldown, `pending_ip_block`), CPU governor
ramp/throttle + `/proc/stat` parsing + `resolveCpuGovernorConfig`,
solver backend validation, mint config/protocol validation, refill
plan (need + concurrency). Clock injected (`now_ms`).

Wiring (final gaps, `src/driver.rs` + `src/dispatch.rs`): `PoolDriver`
drives refill/demand/decay/governor mint attempts through
`captcha_happy_rs::CaptchaBackend` — solveBatch waves with stagger,
all-rejected wave break (backoff with the refill interval), solveFresh
retry ladder with duplicate/IP-block classification and
`onCaptchaIpBlock` callbacks, takeToken banked serve + empty-pool race
(losers banked) + grace window, prefill, tokio background refill loop
and governor `/proc/stat` sampling loop, shared-lease serialization
for in-process solves. Worker dispatch: request/response session
state machine (id/deadline/settle-once/exit/error classification),
mode announcer, entry-resolution cache, and a `WorkerSpawner` seam —
`UnsupportedWorkerSpawner` reports entry-unavailable, dispatch degrades
in-process exactly as the original does without the worker asset.

NOT ported / explicit unsupported: actually solving. With
`ShimBackend` every mint returns the shim's explicit unsupported error
(no JS engine/Chromium — Bob's captcha-backend decision pending): no
tickets are banked, takes fail explicitly, and the mint-storm guard is
what fires. Real worker-thread spawning likewise needs a backend.
`backend-rs` admin_zai still holds only a ticket list; adopting
`PoolDriver` there is the coordinator's cutover step.
`parse_certify_id` extracts the field textually (flat Aliyun blob)
rather than full JSON. Documented divergences: prefill zero-progress
break (original loops forever when every solve fails), race-timeout
banking of late successes, governor sampling `/proc/stat`-only
(`tick_governor_cpu` is the host seam elsewhere).

Tests: `cargo test` — state machine + dispatch unit tests and
`tests/driver.rs` wiring tests (shim no-fake-tickets, storm, wave
break, race loser banking, governor throttle, idle/deep-idle decay +
wake, dispatch fallback, background loop, lease serialization).
