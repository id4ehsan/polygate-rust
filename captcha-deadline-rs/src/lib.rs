//! Native Rust port of `vendor/captcha-mint/captcha-deadline.ts` (75 lines).
//!
//! The rust-anything bridge refused this unit (sole export is a class with
//! public fields and async callback methods); per ADR-016 it is ported
//! natively, in-process, for the captcha-happy replacement. There is no napi
//! binding and nothing is wired into the live path.
//!
//! Contract reproduced from the TS original:
//! - `timeoutMs` defaults to `Number(process.env.CAPTCHA_SOLVE_TIMEOUT_MS ||
//!   20_000)` with JS `Number(...)` parsing semantics (see
//!   [`parse_js_number`]); non-finite or `<= 0` timeout, or a non-finite
//!   explicit `at`, throws `Error("invalid captcha deadline")`.
//! - `at = min(at ?? Infinity, Date.now() + timeoutMs)` — an explicit earlier
//!   `at` caps the budget; a past `at` is accepted at construction.
//! - A timer fires `dispose()` at `at`; `dispose()` is idempotent and also
//!   the manual abort path (the TS `controller.abort()`).
//! - `remaining()` throws `Error("captcha deadline exceeded")` when the
//!   budget is exhausted **or** the deadline was disposed, even with time
//!   left.
//! - `run(op)` checks `remaining()` before and after racing `op` against
//!   abort; a value produced after the deadline is discarded; op errors
//!   propagate unchanged.
//! - `fetch(...)` runs the transport inside `run`, checks `remaining()`
//!   after the response arrives and before consuming it, and cancels the
//!   body on abort / after consume, swallowing cancellation errors.
//!
//! Divergences (deliberate, recorded):
//! - `remaining()` is computed from a monotonic `tokio::time::Instant`
//!   instead of repeated `Date.now()` wall-clock reads, so wall-clock jumps
//!   do not extend/shrink the budget mid-solve. `at` is still epoch ms for
//!   `deadlineAt` interop with existing callers.
//! - The timer task is spawned on the current tokio runtime. Constructing a
//!   deadline outside a runtime still works for `remaining()`/`dispose()`
//!   (monotonic clock), but the auto-abort timer only arms once a runtime is
//!   present at construction. TS `setTimeout` has no such requirement; all
//!   Rust callers are async, so this is not expected to matter at cutover.
//! - Body cancellation is dropping the consume/transport future (and, with
//!   the `http` feature, dropping the reqwest response/body stream), which
//!   is the Rust equivalent of `response.body.cancel()`; there is no
//!   separate cancel promise whose rejection must be swallowed.
//! - `route` carries only the proxy URL string. The undici
//!   `Agent`/`ProxyAgent` dispatcher from `captcha-transport.ts` has no
//!   equivalent here; the HTTP client (with proxy) is built by the caller /
//!   transport cutover. Proxy validation mirrors
//!   `validateCaptchaProxy`'s error strings for the common cases but is not
//!   a full WHATWG URL parser (see [`validate_captcha_proxy`]).

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Error type carrying the exact TS `Error.message` strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptchaError(pub String);

impl CaptchaError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
    pub fn invalid_deadline() -> Self {
        Self("invalid captcha deadline".to_string())
    }
    pub fn exceeded() -> Self {
        Self("captcha deadline exceeded".to_string())
    }
}

impl std::fmt::Display for CaptchaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CaptchaError {}

pub type Result<T> = std::result::Result<T, CaptchaError>;

/// JS `Number(string)` for the shapes an env var can take.
///
/// Reproduces: surrounding whitespace trimmed, empty -> 0, `Infinity` /
/// `+Infinity` / `-Infinity`, `0x`/`0o`/`0b` integer literals, decimal and
/// exponent forms; anything else -> NaN. (JS also accepts things like
/// `" 0x10 "`; handled by the trim. Underscore separators are *not* accepted
/// by `Number()`, and Rust's parser rejects them too.)
pub fn parse_js_number(raw: &str) -> f64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0.0;
    }
    match s {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let lower = s.to_ascii_lowercase();
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(digits) = lower.strip_prefix(prefix) {
            if digits.is_empty() {
                return f64::NAN;
            }
            return i64::from_str_radix(digits, radix)
                .map(|v| v as f64)
                .unwrap_or(f64::NAN);
        }
    }
    // Rust accepts "inf"/"infinity" case-insensitively; JS Number() does not.
    if lower.contains("inf") || lower.contains("nan") {
        return f64::NAN;
    }
    s.parse::<f64>().unwrap_or(f64::NAN)
}

/// `Number(process.env.CAPTCHA_SOLVE_TIMEOUT_MS || 20_000)`: unset **or empty**
/// env falls back to 20_000 (empty string is falsy in JS); `"0"` parses to 0
/// and is then rejected by the constructor, exactly as in TS.
pub fn default_timeout_ms() -> f64 {
    match std::env::var("CAPTCHA_SOLVE_TIMEOUT_MS") {
        Ok(v) if !v.is_empty() => parse_js_number(&v),
        _ => 20_000.0,
    }
}

/// Mirror of `validateCaptchaProxy` from `captcha-transport.ts` (error strings
/// preserved). Not a full WHATWG URL parser: it checks scheme, host presence,
/// and that there is no query/fragment/non-root path. Percent-encoding and
/// IDNA normalisation that `new URL()` performs are *not* reproduced; the
/// transport cutover should validate with a real URL parser and pass the
/// normalised href in.
pub fn validate_captcha_proxy(value: &str) -> Result<String> {
    let raw = value.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(CaptchaError::new("invalid ZAI_CAPTCHA_PROXY URL"));
    };
    if scheme != "http" && scheme != "https" {
        return Err(CaptchaError::new(
            "unsupported ZAI_CAPTCHA_PROXY scheme: only HTTP/HTTPS proxies are supported; SOCKS cannot fall back to direct",
        ));
    }
    // Split authority from path/query/fragment.
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let hostport = authority.rsplit('@').next().unwrap_or("");
    let host = hostport
        .strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or_else(|| hostport.split(':').next().unwrap_or(""));
    if host.is_empty()
        || tail.contains('?')
        || tail.contains('#')
        || !(tail.is_empty() || tail == "/")
    {
        return Err(CaptchaError::new(
            "invalid ZAI_CAPTCHA_PROXY: expected an HTTP/HTTPS proxy origin",
        ));
    }
    // `new URL(raw).href` always ends the origin with `/`.
    Ok(format!("{scheme}://{authority}/"))
}

/// The route snapshot a deadline carries (TS `CaptchaRoute`, minus the undici
/// dispatcher — see crate docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptchaRoute {
    pub proxy_url: String,
}

impl CaptchaRoute {
    pub fn new(proxy: &str) -> Result<Self> {
        Ok(Self {
            proxy_url: validate_captcha_proxy(proxy)?,
        })
    }
    /// `bootstrapCaptchaRoute()`: snapshot `ZAI_CAPTCHA_PROXY` (default "").
    /// Unlike TS this does not cache process-wide; callers that need the
    /// snapshot-once semantics hold the `Arc<CaptchaRoute>` themselves.
    pub fn bootstrap() -> Result<Self> {
        Self::new(&std::env::var("ZAI_CAPTCHA_PROXY").unwrap_or_default())
    }
}

/// Cancellation handle shared with consumers — the Rust stand-in for
/// `deadline.controller.signal`. Cloneable, `Send + Sync`.
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<TokenInner>,
}

struct TokenInner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancellationToken {
    fn new() -> Self {
        Self {
            inner: Arc::new(TokenInner {
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }
    fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            self.inner.notify.notify_waiters();
        }
    }
    /// Resolves when cancelled (immediately if already cancelled) — the
    /// `signal.addEventListener("abort", ...)` equivalent.
    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            // Register before re-checking so a cancel racing us is not lost.
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

fn now_epoch_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

/// One absolute budget, including setup, response bodies and SDK readiness.
/// (TS doc comment, preserved.)
pub struct CaptchaDeadline {
    /// Epoch ms deadline, for `deadlineAt` interop (TS `deadline.at`).
    pub at: f64,
    /// Cancellation handle (TS `deadline.controller.signal`).
    pub token: CancellationToken,
    pub route: Arc<CaptchaRoute>,
    deadline_instant: Instant,
    timer: Mutex<Option<JoinHandle<()>>>,
}

impl CaptchaDeadline {
    /// TS `new CaptchaDeadline()` — env timeout, no explicit `at`, bootstrap
    /// route.
    pub fn new() -> Result<Self> {
        Self::with_options(
            default_timeout_ms(),
            None,
            Arc::new(CaptchaRoute::bootstrap()?),
        )
    }

    /// TS `new CaptchaDeadline(timeoutMs, at?)` with bootstrap route.
    pub fn with_timeout(timeout_ms: f64, at: Option<f64>) -> Result<Self> {
        Self::with_options(timeout_ms, at, Arc::new(CaptchaRoute::bootstrap()?))
    }

    pub fn with_options(
        timeout_ms: f64,
        at: Option<f64>,
        route: Arc<CaptchaRoute>,
    ) -> Result<Self> {
        if !timeout_ms.is_finite() || timeout_ms <= 0.0 || at.is_some_and(|a| !a.is_finite()) {
            return Err(CaptchaError::invalid_deadline());
        }
        let now_ms = now_epoch_ms();
        let at = at.unwrap_or(f64::INFINITY).min(now_ms + timeout_ms);
        let budget_ms = (at - now_ms).max(0.0);
        let deadline_instant = Instant::now() + Duration::from_secs_f64(budget_ms / 1000.0);
        let token = CancellationToken::new();
        // Arm the auto-dispose timer (TS setTimeout(() => dispose(), ...)).
        let timer = if tokio::runtime::Handle::try_current().is_ok() {
            let token = token.clone();
            Some(tokio::spawn(async move {
                tokio::time::sleep_until(deadline_instant).await;
                token.cancel();
            }))
        } else {
            None
        };
        Ok(Self {
            at,
            token,
            route,
            deadline_instant,
            timer: Mutex::new(timer),
        })
    }

    pub fn is_aborted(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Milliseconds left; throws when exhausted **or** disposed (TS
    /// `remaining()`).
    pub fn remaining(&self) -> Result<f64> {
        let now = Instant::now();
        if self.token.is_cancelled() || now >= self.deadline_instant {
            return Err(CaptchaError::exceeded());
        }
        Ok((self.deadline_instant - now).as_secs_f64() * 1000.0)
    }

    /// Race `operation` against abort, with pre/post `remaining()` checks
    /// (TS `run`). Operation errors propagate unchanged, so this is generic
    /// over the error type; the deadline's own error is converted via
    /// `From<CaptchaError>`.
    pub async fn run<T, E, F>(&self, operation: F) -> std::result::Result<T, E>
    where
        E: From<CaptchaError>,
        F: Future<Output = std::result::Result<T, E>>,
    {
        self.remaining().map_err(E::from)?;
        let value = tokio::select! {
            // Biased: if the operation is already ready when abort fires,
            // it wins the race and the post-check below decides — mirroring
            // Promise.race([operation(), aborted]) subscription order.
            biased;
            result = operation => result?,
            _ = self.token.cancelled() => return Err(E::from(CaptchaError::exceeded())),
        };
        self.remaining().map_err(E::from)?;
        Ok(value)
    }

    /// TS `fetch(url, init, consume)`, transport-agnostic: `transport`
    /// produces the response, `consume` reads it. `remaining()` is checked
    /// after the response arrives, before `consume`. On abort (or after
    /// consume returns) the in-flight future / response is dropped — the
    /// body-cancel equivalent; cancellation errors cannot surface, matching
    /// the TS swallow-everything `cancel()`.
    pub async fn fetch_with<R, T, E, TF, CF, C>(
        &self,
        transport: TF,
        consume: C,
    ) -> std::result::Result<T, E>
    where
        E: From<CaptchaError>,
        TF: Future<Output = std::result::Result<R, E>>,
        C: FnOnce(R) -> CF,
        CF: Future<Output = std::result::Result<T, E>>,
    {
        self.run(async {
            let response = transport.await?;
            self.remaining().map_err(E::from)?;
            consume(response).await
            // `response` was moved into consume; if consume borrowed the
            // body, dropping its future on abort cancels the read. The TS
            // inner/outer finally cancel() calls map to these drops.
        })
        .await
    }

    /// Real HTTP version (feature `http`): sends `request` with `client`
    /// (caller builds the client with the route's proxy — the undici
    /// dispatcher replacement), then consumes the response under the same
    /// race. The deadline signal overrides any per-request timeout the
    /// caller set, as TS overrides `init.signal`.
    #[cfg(feature = "http")]
    pub async fn fetch<T, E, CF, C>(
        &self,
        client: &reqwest::Client,
        request: reqwest::RequestBuilder,
        consume: C,
    ) -> std::result::Result<T, E>
    where
        E: From<CaptchaError> + From<reqwest::Error>,
        C: FnOnce(reqwest::Response) -> CF,
        CF: Future<Output = std::result::Result<T, E>>,
    {
        let send = async { request.send().await.map_err(E::from) };
        let _ = client; // client is embodied in the RequestBuilder
        self.fetch_with(send, consume).await
    }

    /// TS `dispose()`: clear the timer + abort. Idempotent.
    pub fn dispose(&self) {
        if let Ok(mut timer) = self.timer.lock() {
            if let Some(handle) = timer.take() {
                handle.abort();
            }
        }
        self.token.cancel();
    }
}

// No Drop impl: TS has no drop semantics. If a deadline is dropped without
// dispose(), the timer task still fires at `at` and cancels cloned tokens —
// exactly what the TS setTimeout does if dispose() is never called. The task
// is bounded by the timeout, so this cannot leak indefinitely.

impl std::fmt::Debug for CaptchaDeadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptchaDeadline")
            .field("at", &self.at)
            .field("aborted", &self.is_aborted())
            .field("route", &self.route)
            .finish()
    }
}
