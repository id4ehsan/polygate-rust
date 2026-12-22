//! JS bindings for `original/src/mini-logic.ts`: generated from the signatures in `port.rs` by rust-anything.
//! Regenerate with `rust-anything refresh` after changing them.

use napi_derive::napi;

pub mod js;
pub mod port;
pub mod wire;

#[allow(unused_imports)]
use serde_json::Value;

/// mimalloc: faster than the system allocator per call, and batches on all cores do not
/// serialize on it.
#[cfg(feature = "global-allocator")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub mod utf16;

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".into())
}

#[allow(dead_code)]
fn run<T>(f: impl FnOnce() -> Result<T, String>) -> napi::Result<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(result) => result.map_err(napi::Error::from_reason),
        Err(payload) => Err(napi::Error::from_reason(format!(
            "Rust panic: {}",
            panic_message(&*payload)
        ))),
    }
}

/// `warpLabel`.
#[napi(js_name = "warpLabel")]
pub fn warp_label(state: String, busy: bool) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::warp_label(state, busy)?;
        Ok(out)
    })
}

/// `exitGroupLabel`.
#[napi(js_name = "exitGroupLabel")]
pub fn exit_group_label(info: String, working: bool) -> napi::Result<String> {
    crate::run(move || {
        let info = crate::js::from_json(&info)?;
        let out = port::exit_group_label(info, working)?;
        Ok(out)
    })
}

/// `activeManagedExit`.
#[napi(js_name = "activeManagedExit")]
pub fn active_managed_exit(
    route_id: String,
    routes: String,
    cfg: String,
) -> napi::Result<Option<String>> {
    crate::run(move || {
        let routes = crate::js::from_json(&routes)?;
        let cfg = crate::js::from_json(&cfg)?;
        let out = port::active_managed_exit(route_id, routes, cfg)?;
        Ok(out)
    })
}

/// `zaiQuotaSummary`.
#[napi(js_name = "zaiQuotaSummary")]
pub fn zai_quota_summary(avail: String) -> napi::Result<String> {
    crate::run(move || {
        let avail = crate::js::from_json(&avail)?;
        let out = port::zai_quota_summary(avail)?;
        crate::js::to_json(&out)
    })
}

/// `formatTokensCompact`.
#[napi(js_name = "formatTokensCompact")]
pub fn format_tokens_compact(n: f64) -> napi::Result<String> {
    crate::run(move || {
        let out = port::format_tokens_compact(n)?;
        Ok(out)
    })
}

/// `formatTheosCompact`.
#[napi(js_name = "formatTheosCompact")]
pub fn format_theos_compact(n: f64) -> napi::Result<String> {
    crate::run(move || {
        let out = port::format_theos_compact(n)?;
        Ok(out)
    })
}

/// `formatLatencyCompact`.
#[napi(js_name = "formatLatencyCompact")]
pub fn format_latency_compact(ms_val: f64) -> napi::Result<String> {
    crate::run(move || {
        let out = port::format_latency_compact(ms_val)?;
        Ok(out)
    })
}

/// `issueTargetPage`.
#[napi(js_name = "issueTargetPage")]
pub fn issue_target_page(page: Option<String>) -> napi::Result<String> {
    crate::run(move || {
        let out = port::issue_target_page(page)?;
        Ok(out)
    })
}

/// `filterMiniLogs`.
#[napi(js_name = "filterMiniLogs")]
pub fn filter_mini_logs(
    logs: String,
    only_errors: bool,
    limit: Option<f64>,
) -> napi::Result<String> {
    crate::run(move || {
        let logs = crate::js::from_json(&logs)?;
        let out = port::filter_mini_logs(logs, only_errors, limit)?;
        crate::js::to_json(&out)
    })
}

/// `firstSentence`.
#[napi(js_name = "firstSentence")]
pub fn first_sentence(text: String, max: Option<f64>) -> napi::Result<String> {
    crate::run(move || {
        let out = port::first_sentence(text, max)?;
        crate::js::to_json(&out)
    })
}

/// `routeOptionLabel`.
#[napi(js_name = "routeOptionLabel")]
pub fn route_option_label(name: String, info: String) -> napi::Result<String> {
    crate::run(move || {
        let info = crate::js::from_json(&info)?;
        let out = port::route_option_label(name, info)?;
        Ok(out)
    })
}

/// `clock`.
#[napi(js_name = "clock")]
pub fn clock(ms: f64) -> napi::Result<String> {
    crate::run(move || {
        let out = port::clock(ms)?;
        Ok(out)
    })
}

// ---- the binary wire ------------------------------------------------------------------------

type WireBuffers = (
    napi::bindgen_prelude::Uint8Array,
    napi::bindgen_prelude::Uint8Array,
    napi::bindgen_prelude::Uint32Array,
);

thread_local! {
    static WIRE: std::cell::RefCell<Option<WireBuffers>> = const { std::cell::RefCell::new(None) };
    static PENDING: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Registers the argument, result and argument-length buffers `index.cjs` uses.
#[napi(js_name = "rustAnythingWireInit")]
pub fn rust_anything_wire_init(
    input: napi::bindgen_prelude::Uint8Array,
    output: napi::bindgen_prelude::Uint8Array,
    mut len: napi::bindgen_prelude::Uint32Array,
) {
    WIRE.with(|w| {
        let mut w = w.borrow_mut();
        if let Some((_, _, old)) = w.as_mut() {
            // SAFETY: the call is synchronous; JS does not touch `wLen` until it returns.
            let old = unsafe { old.as_mut() };
            if let Some(owner) = old.get_mut(1) {
                *owner = 0;
            }
        }
        // SAFETY: the call is synchronous; JS does not touch `wLen` until it returns.
        if let Some(owner) = unsafe { len.as_mut() }.get_mut(1) {
            *owner = 1;
        }
        *w = Some((input, output, len));
    });
}

/// Copies a result that did not fit into the (now larger) result buffer.
#[napi(js_name = "rustAnythingWireFlush")]
pub fn rust_anything_wire_flush() -> f64 {
    let bytes = PENDING.with(|p| std::mem::take(&mut *p.borrow_mut()));
    WIRE.with(|w| {
        let mut w = w.borrow_mut();
        let Some((_, output, _)) = w.as_mut() else {
            return -1.0;
        };
        // SAFETY: the call is synchronous; JS does not touch `output` until it returns.
        let out = unsafe { output.as_mut() };
        let n = bytes.len().min(out.len());
        out[..n].copy_from_slice(&bytes[..n]);
        n as f64
    })
}

/// Reads the argument bytes (`wLen[0]` of them), runs `f`, and writes its result; a negative
/// return is the size of a result that did not fit, kept for `rustAnythingWireFlush`.
fn wire_io(
    f: impl FnOnce(&mut wire::Reader, &mut wire::Writer) -> Result<(), String>,
) -> napi::Result<f64> {
    WIRE.with(|cell| {
        let mut guard = cell.borrow_mut();
        let Some((input, output, len)) = guard.as_mut() else {
            return Err(napi::Error::from_reason(
                "rust-anything: the wire buffers are not registered",
            ));
        };
        let len = (len.first().copied().unwrap_or(0) as usize).min(input.len());
        let mut w = wire::Writer(SCRATCH.with(|s| std::mem::take(&mut *s.borrow_mut())));
        w.0.clear();
        let result = run(|| f(&mut wire::Reader::new(&input[..len]), &mut w));
        let keep = |w: wire::Writer| SCRATCH.with(|s| *s.borrow_mut() = w.0);
        match result {
            // A result of another shape than the TS type: JS runs the call through JSON.
            Err(e) if e.reason.starts_with(wire::MISMATCH) => {
                keep(w);
                return Ok(f64::NAN);
            }
            Err(e) => {
                keep(w);
                let mut m = wire::Writer::default();
                m.string16(&e.reason);
                // SAFETY: the call is synchronous; JS does not touch `output` until it returns.
                let out = unsafe { output.as_mut() };
                if m.0.len() > out.len() {
                    return Err(e);
                }
                out[..m.0.len()].copy_from_slice(&m.0);
                return Ok(f64::INFINITY);
            }
            Ok(()) => {}
        }
        // SAFETY: the call is synchronous; JS does not touch `output` until it returns.
        let out = unsafe { output.as_mut() };
        let n = w.0.len();
        if n > out.len() {
            PENDING.with(|p| *p.borrow_mut() = w.0);
            return Ok(-(n as f64));
        }
        out[..n].copy_from_slice(&w.0);
        keep(w);
        Ok(n as f64)
    })
}

static S_WARP_LABEL_0: wire::Schema = wire::Schema::Dyn;

/// `warpLabel` over the binary wire.
#[napi(js_name = "warpLabelWire")]
pub fn warp_label_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_WARP_LABEL_0)?;
        let busy: bool = r.bool()?;
        let out = &port::warp_label(state, busy)?;
        w.string16(out);
        Ok(())
    })
}

static S_EXIT_GROUP_LABEL_0: wire::Schema = wire::Schema::Dyn;

/// `exitGroupLabel` over the binary wire.
#[napi(js_name = "exitGroupLabelWire")]
pub fn exit_group_label_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let info: serde_json::Value = wire::read_value(r, &S_EXIT_GROUP_LABEL_0)?;
        let working: bool = r.bool()?;
        let out = &port::exit_group_label(info, working)?;
        w.string16(out);
        Ok(())
    })
}

static S_ACTIVE_MANAGED_EXIT_1: wire::Schema = wire::Schema::Dyn;

/// `activeManagedExit` over the binary wire.
#[napi(js_name = "activeManagedExitWire")]
pub fn active_managed_exit_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let route_id: String = r.string16()?;
        let routes: serde_json::Value = wire::read_value(r, &S_ACTIVE_MANAGED_EXIT_1)?;
        let cfg: Option<serde_json::Value> = wire::read_dyn_opt(r)?;
        let out = &port::active_managed_exit(route_id, routes, cfg)?;
        match out {
            Some(x0) => {
                w.tag(1);
                w.string16(x0);
            }
            None => w.tag(2),
        }
        Ok(())
    })
}

static S_ZAI_QUOTA_SUMMARY_OUT: wire::Schema = wire::Schema::Obj(&[
    ("ready", wire::Schema::Num),
    ("total", wire::Schema::Num),
    ("glm54Rem", wire::Schema::Num),
    ("glm54Tot", wire::Schema::Num),
    ("flashRem", wire::Schema::Num),
    ("flashTot", wire::Schema::Num),
    ("hasQuota", wire::Schema::Bool),
]);

/// `zaiQuotaSummary` over the binary wire.
#[napi(js_name = "zaiQuotaSummaryWire")]
pub fn zai_quota_summary_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let avail: Option<serde_json::Value> = wire::read_dyn_opt(r)?;
        let out = &port::zai_quota_summary(avail)?;
        wire::write_value(w, out, &S_ZAI_QUOTA_SUMMARY_OUT)?;
        Ok(())
    })
}

/// `formatTokensCompact` over the binary wire.
#[napi(js_name = "formatTokensCompactWire")]
pub fn format_tokens_compact_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let n: f64 = r.f64()?;
        let out = &port::format_tokens_compact(n)?;
        w.string16(out);
        Ok(())
    })
}

/// `formatTheosCompact` over the binary wire.
#[napi(js_name = "formatTheosCompactWire")]
pub fn format_theos_compact_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let n: f64 = r.f64()?;
        let out = &port::format_theos_compact(n)?;
        w.string16(out);
        Ok(())
    })
}

/// `formatLatencyCompact` over the binary wire.
#[napi(js_name = "formatLatencyCompactWire")]
pub fn format_latency_compact_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let ms_val: f64 = r.f64()?;
        let out = &port::format_latency_compact(ms_val)?;
        w.string16(out);
        Ok(())
    })
}

/// `issueTargetPage` over the binary wire.
#[napi(js_name = "issueTargetPageWire")]
pub fn issue_target_page_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let page: Option<String> = r.opt_js(|r| r.string16())?;
        let out = &port::issue_target_page(page)?;
        w.string16(out);
        Ok(())
    })
}

static S_FILTER_MINI_LOGS_0: wire::Schema = wire::Schema::Dyn;
static S_FILTER_MINI_LOGS_OUT: wire::Schema =
    wire::Schema::List(&wire::Schema::Obj(&[("status", wire::Schema::Num)]));

/// `filterMiniLogs` over the binary wire.
#[napi(js_name = "filterMiniLogsWire")]
pub fn filter_mini_logs_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let logs: serde_json::Value = wire::read_value(r, &S_FILTER_MINI_LOGS_0)?;
        let only_errors: bool = r.bool()?;
        let limit: Option<f64> = r.opt_js(|r| r.f64())?;
        let out = &port::filter_mini_logs(logs, only_errors, limit)?;
        wire::write_value(w, out, &S_FILTER_MINI_LOGS_OUT)?;
        Ok(())
    })
}

static S_FIRST_SENTENCE_OUT: wire::Schema = wire::Schema::Str16;

/// `firstSentence` over the binary wire.
#[napi(js_name = "firstSentenceWire")]
pub fn first_sentence_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let text: String = r.string16()?;
        let max: Option<f64> = r.opt_js(|r| r.f64())?;
        let out = &port::first_sentence(text, max)?;
        wire::write_value(w, out, &S_FIRST_SENTENCE_OUT)?;
        Ok(())
    })
}

/// `routeOptionLabel` over the binary wire.
#[napi(js_name = "routeOptionLabelWire")]
pub fn route_option_label_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let name: String = r.string16()?;
        let info: Option<serde_json::Value> = wire::read_dyn_opt(r)?;
        let out = &port::route_option_label(name, info)?;
        w.string16(out);
        Ok(())
    })
}

/// `clock` over the binary wire.
#[napi(js_name = "clockWire")]
pub fn clock_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let ms: f64 = r.f64()?;
        let out = &port::clock(ms)?;
        w.string16(out);
        Ok(())
    })
}
