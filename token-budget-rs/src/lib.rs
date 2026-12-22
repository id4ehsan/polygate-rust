//! JS bindings for `original/vendor/bridge/token-budget.js`: generated from the signatures in `port.rs` by rust-anything.
//! Regenerate with `rust-anything refresh` after changing them.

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

#[cfg(feature = "napi")]
#[allow(dead_code)] // napi registration is the use; nothing calls these from Rust.
mod napi_bindings {
    use super::{js, port, wire};
    use napi_derive::napi;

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

    /// `isReasoningModel`.
    #[napi(js_name = "isReasoningModel")]
    pub fn is_reasoning_model(model_id: String) -> napi::Result<String> {
        run(move || {
            let model_id = js::from_json(&model_id)?;
            let out = port::is_reasoning_model(model_id)?;
            js::to_json(&out)
        })
    }

    /// `isReasoningRequest`.
    #[napi(js_name = "isReasoningRequest")]
    pub fn is_reasoning_request(body: String, model_id: String) -> napi::Result<String> {
        run(move || {
            let body = js::from_json(&body)?;
            let model_id = js::from_json(&model_id)?;
            let out = port::is_reasoning_request(body, model_id)?;
            js::to_json(&out)
        })
    }

    /// `effectiveMaxTokens`.
    #[napi(js_name = "effectiveMaxTokens")]
    pub fn effective_max_tokens(
        requested: String,
        model_id: String,
        body: String,
    ) -> napi::Result<String> {
        run(move || {
            let requested = js::from_json(&requested)?;
            let model_id = js::from_json(&model_id)?;
            let body = js::from_json(&body)?;
            let out = port::effective_max_tokens(requested, model_id, body)?;
            js::to_json(&out)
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

    static S_IS_REASONING_MODEL_0: wire::Schema = wire::Schema::Dyn;
    static S_IS_REASONING_MODEL_OUT: wire::Schema = wire::Schema::Dyn;

    /// `isReasoningModel` over the binary wire.
    #[napi(js_name = "isReasoningModelWire")]
    pub fn is_reasoning_model_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let model_id: serde_json::Value = wire::read_value(r, &S_IS_REASONING_MODEL_0)?;
            let out = &port::is_reasoning_model(model_id)?;
            wire::write_value(w, out, &S_IS_REASONING_MODEL_OUT)?;
            Ok(())
        })
    }

    static S_IS_REASONING_REQUEST_0: wire::Schema = wire::Schema::Dyn;
    static S_IS_REASONING_REQUEST_1: wire::Schema = wire::Schema::Dyn;
    static S_IS_REASONING_REQUEST_OUT: wire::Schema = wire::Schema::Dyn;

    /// `isReasoningRequest` over the binary wire.
    #[napi(js_name = "isReasoningRequestWire")]
    pub fn is_reasoning_request_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let body: serde_json::Value = wire::read_value(r, &S_IS_REASONING_REQUEST_0)?;
            let model_id: serde_json::Value = wire::read_value(r, &S_IS_REASONING_REQUEST_1)?;
            let out = &port::is_reasoning_request(body, model_id)?;
            wire::write_value(w, out, &S_IS_REASONING_REQUEST_OUT)?;
            Ok(())
        })
    }

    static S_EFFECTIVE_MAX_TOKENS_0: wire::Schema = wire::Schema::Dyn;
    static S_EFFECTIVE_MAX_TOKENS_1: wire::Schema = wire::Schema::Dyn;
    static S_EFFECTIVE_MAX_TOKENS_2: wire::Schema = wire::Schema::Dyn;
    static S_EFFECTIVE_MAX_TOKENS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `effectiveMaxTokens` over the binary wire.
    #[napi(js_name = "effectiveMaxTokensWire")]
    pub fn effective_max_tokens_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let requested: serde_json::Value = wire::read_value(r, &S_EFFECTIVE_MAX_TOKENS_0)?;
            let model_id: serde_json::Value = wire::read_value(r, &S_EFFECTIVE_MAX_TOKENS_1)?;
            let body: serde_json::Value = wire::read_value(r, &S_EFFECTIVE_MAX_TOKENS_2)?;
            let out = &port::effective_max_tokens(requested, model_id, body)?;
            wire::write_value(w, out, &S_EFFECTIVE_MAX_TOKENS_OUT)?;
            Ok(())
        })
    }
}
