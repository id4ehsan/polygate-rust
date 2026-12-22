# captcha-happy-rs — Rust captcha solver (ADR-016 + chromiumoxide backend)

Unit: `original/vendor/captcha-mint/captcha-happy.ts` (2,471 lines).
See `ANALYSIS.md` for the happy-dom surface analysis and fidelity gaps.

## Production backend (Bob decision 2026-12-19)

`src/chromium/` is the production solve backend: chromiumoxide 0.7
(CDP) driving a pinned Chrome-for-Testing `chrome-headless-shell`
(**159.0.8154.112**, win64 + linux64), promoted from
`rust/spikes/chromiumoxide/` (turbo-dom spike verdict: no-go primary).

**Licence:** Chrome-for-Testing has no redistribution grant, so
Chromium is **not bundled** with Polygate. It is downloaded at runtime
by the user's machine directly from Google
(`storage.googleapis.com/chrome-for-testing-public`) when the install
action is triggered (`POST /admin/zai/captcha/install`), verified
against SHA-256 pins in `src/chromium/acquire.rs`, and cached under
`<state>/captcha-chromium/<version>/` (override:
`POLYGATE_CAPTCHA_CHROMIUM_DIR`; explicit exe override:
`POLYGATE_CAPTCHA_CHROMIUM_EXE`). No system-browser/PATH fallback ever.
The extracted tree contains Google's `LICENSE.headless_shell`.

Design: CDP Fetch funnel (`src/chromium/funnel.rs`) pauses every
http(s) solver-page request and applies the original header/cookie/
CDN-cache shaping; egress is the original explicit route
(`ZAI_CAPTCHA_PROXY`, empty = direct, SOCKS/invalid fails closed;
ambient env proxies ignored unless `POLYGATE_CAPTCHA_USE_ENV_PROXY=1`).
Acquisition download, by contrast, honours env proxies (reqwest
default). Fingerprint is re-pinned to the actual Chromium version;
residual headless-shell diffs are documented in `src/chromium/mod.rs`.
Live solve is **unproven** until run on real egress (Bob's Windows
machine); spike proved build + offline Aliyun SDK execution.

## Pure/logic port + shim

The crate root ports the original's pure/logic surface (fingerprint,
headers, CDN cache, stall/cookie/reuse state machines, interceptor
decisions, priming sequence, orchestration over `CaptchaBackend` with
deadline + lease), plus `cookies.rs` (`captcha-cookies.ts`) and
`sync_worker.rs` (`captcha-sync-worker.ts`). `ShimBackend` remains the
explicit cannot-solve backend for tests; production mint uses
`ChromiumBackend` (wired in `backend-rs/src/admin_zai.rs`).

- Tests: `tests/happy.rs` (recorded cases + logic surface) and
  `tests/chromium.rs` (acquisition vs local server, hash rejection,
  funnel shaping/egress, fingerprint probe + offline mock-SDK solve
  when a Chromium is cached, missing-Chromium explicit error).
- Bench: `cargo run --release --example bench` (Rust-only).
