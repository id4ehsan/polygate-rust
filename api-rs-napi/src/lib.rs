//! JS bindings for `adapter/api.ts`: generated from the signatures in `port.rs` by rust-anything.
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

/// `initFromLocation`.
#[napi(js_name = "initFromLocation")]
pub fn init_from_location(
    hash: String,
    href: String,
    pathname: String,
    search: String,
) -> napi::Result<String> {
    crate::run(move || {
        let out = port::init_from_location(hash, href, pathname, search)?;
        crate::js::to_json(&out)
    })
}

/// `atPath`.
#[napi(js_name = "atPath")]
pub fn at_path(base: String, path: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::at_path(base, path)?;
        crate::js::to_json(&out)
    })
}

/// `hasTokenValue`.
#[napi(js_name = "hasTokenValue")]
pub fn has_token_value(token: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::has_token_value(token)?;
        crate::js::to_json(&out)
    })
}

/// `authHeaders`.
#[napi(js_name = "authHeaders")]
pub fn auth_headers(token: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::auth_headers(token)?;
        crate::js::to_json(&out)
    })
}

/// `planRequest`.
#[napi(js_name = "planRequest")]
pub fn plan_request(
    base: String,
    token: String,
    path: String,
    body: String,
) -> napi::Result<String> {
    crate::run(move || {
        let body = crate::js::from_json(&body)?;
        let out = port::plan_request(base, token, path, body)?;
        crate::js::to_json(&out)
    })
}

/// `interpretResponse`.
#[napi(js_name = "interpretResponse")]
pub fn interpret_response(status: f64, ok: bool, text: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::interpret_response(status, ok, text)?;
        crate::js::to_json(&out)
    })
}

/// `cancelledError`.
#[napi(js_name = "cancelledError")]
pub fn cancelled_error() -> napi::Result<String> {
    crate::run(move || {
        let out = port::cancelled_error()?;
        crate::js::to_json(&out)
    })
}

/// `isCancelledStatus`.
#[napi(js_name = "isCancelledStatus")]
pub fn is_cancelled_status(status: String) -> napi::Result<String> {
    crate::run(move || {
        let status = crate::js::from_json(&status)?;
        let out = port::is_cancelled_status(status)?;
        crate::js::to_json(&out)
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

static S_INIT_FROM_LOCATION_OUT: wire::Schema = wire::Schema::Dyn;

/// `initFromLocation` over the binary wire.
#[napi(js_name = "initFromLocationWire")]
pub fn init_from_location_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let hash: String = r.string16()?;
        let href: String = r.string16()?;
        let pathname: String = r.string16()?;
        let search: String = r.string16()?;
        let out = &port::init_from_location(hash, href, pathname, search)?;
        wire::write_value(w, out, &S_INIT_FROM_LOCATION_OUT)?;
        Ok(())
    })
}

static S_AT_PATH_OUT: wire::Schema = wire::Schema::Dyn;

/// `atPath` over the binary wire.
#[napi(js_name = "atPathWire")]
pub fn at_path_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let base: String = r.string16()?;
        let path: String = r.string16()?;
        let out = &port::at_path(base, path)?;
        wire::write_value(w, out, &S_AT_PATH_OUT)?;
        Ok(())
    })
}

static S_HAS_TOKEN_VALUE_OUT: wire::Schema = wire::Schema::Dyn;

/// `hasTokenValue` over the binary wire.
#[napi(js_name = "hasTokenValueWire")]
pub fn has_token_value_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let token: String = r.string16()?;
        let out = &port::has_token_value(token)?;
        wire::write_value(w, out, &S_HAS_TOKEN_VALUE_OUT)?;
        Ok(())
    })
}

static S_AUTH_HEADERS_OUT: wire::Schema = wire::Schema::Map16(&wire::Schema::Str16);

/// `authHeaders` over the binary wire.
#[napi(js_name = "authHeadersWire")]
pub fn auth_headers_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let token: String = r.string16()?;
        let out = &port::auth_headers(token)?;
        wire::write_value(w, out, &S_AUTH_HEADERS_OUT)?;
        Ok(())
    })
}

static S_PLAN_REQUEST_3: wire::Schema = wire::Schema::Dyn;
static S_PLAN_REQUEST_OUT: wire::Schema = wire::Schema::Dyn;

/// `planRequest` over the binary wire.
#[napi(js_name = "planRequestWire")]
pub fn plan_request_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let base: String = r.string16()?;
        let token: String = r.string16()?;
        let path: String = r.string16()?;
        let body: serde_json::Value = wire::read_value(r, &S_PLAN_REQUEST_3)?;
        let out = &port::plan_request(base, token, path, body)?;
        wire::write_value(w, out, &S_PLAN_REQUEST_OUT)?;
        Ok(())
    })
}

static S_INTERPRET_RESPONSE_OUT: wire::Schema = wire::Schema::Dyn;

/// `interpretResponse` over the binary wire.
#[napi(js_name = "interpretResponseWire")]
pub fn interpret_response_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let status: f64 = r.f64()?;
        let ok: bool = r.bool()?;
        let text: String = r.string16()?;
        let out = &port::interpret_response(status, ok, text)?;
        wire::write_value(w, out, &S_INTERPRET_RESPONSE_OUT)?;
        Ok(())
    })
}

static S_CANCELLED_ERROR_OUT: wire::Schema = wire::Schema::Dyn;

/// `cancelledError` over the binary wire.
#[napi(js_name = "cancelledErrorWire")]
pub fn cancelled_error_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::cancelled_error()?;
        wire::write_value(w, out, &S_CANCELLED_ERROR_OUT)?;
        Ok(())
    })
}

static S_IS_CANCELLED_STATUS_0: wire::Schema = wire::Schema::Dyn;
static S_IS_CANCELLED_STATUS_OUT: wire::Schema = wire::Schema::Dyn;

/// `isCancelledStatus` over the binary wire.
#[napi(js_name = "isCancelledStatusWire")]
pub fn is_cancelled_status_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let status: serde_json::Value = wire::read_value(r, &S_IS_CANCELLED_STATUS_0)?;
        let out = &port::is_cancelled_status(status)?;
        wire::write_value(w, out, &S_IS_CANCELLED_STATUS_OUT)?;
        Ok(())
    })
}
