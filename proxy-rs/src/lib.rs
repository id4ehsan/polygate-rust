//! JS bindings for `original/vendor/bridge/proxy.js`: generated from the signatures in `port.rs` by rust-anything.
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

    #[allow(dead_code)]
    async fn run_async<T>(
        f: impl std::future::Future<Output = Result<T, String>>,
    ) -> napi::Result<T> {
        use futures::FutureExt as _;
        match std::panic::AssertUnwindSafe(f).catch_unwind().await {
            Ok(result) => result.map_err(napi::Error::from_reason),
            Err(payload) => Err(napi::Error::from_reason(format!(
                "Rust panic: {}",
                panic_message(&*payload)
            ))),
        }
    }

    /// `configFile`.
    #[napi(js_name = "configFile")]
    pub fn config_file() -> napi::Result<String> {
        run(move || {
            let out = port::config_file()?;
            js::to_json(&out)
        })
    }

    /// `parseProxyUrl`.
    #[napi(js_name = "parseProxyUrl")]
    pub fn parse_proxy_url(raw: String) -> napi::Result<String> {
        run(move || {
            let raw = js::from_json(&raw)?;
            let out = port::parse_proxy_url(raw)?;
            js::to_json(&out)
        })
    }

    /// `displayHost`.
    #[napi(js_name = "displayHost")]
    pub fn display_host(url: String) -> napi::Result<String> {
        run(move || {
            let url = js::from_json(&url)?;
            let out = port::display_host(url)?;
            js::to_json(&out)
        })
    }

    /// `getProxyUrl`.
    #[napi(js_name = "getProxyUrl")]
    pub fn get_proxy_url() -> napi::Result<String> {
        run(move || {
            let out = port::get_proxy_url()?;
            js::to_json(&out)
        })
    }

    /// `describe`.
    #[napi(js_name = "describe")]
    pub fn describe() -> napi::Result<String> {
        run(move || {
            let out = port::describe()?;
            js::to_json(&out)
        })
    }

    /// `setProxyUrl`.
    #[napi(js_name = "setProxyUrl")]
    pub fn set_proxy_url(raw: String) -> napi::Result<String> {
        run(move || {
            let raw = js::from_json(&raw)?;
            let out = port::set_proxy_url(raw)?;
            js::to_json(&out)
        })
    }

    /// `withProxy`.
    #[napi(js_name = "withProxy")]
    pub fn with_proxy(init: String) -> napi::Result<String> {
        run(move || {
            let init = js::from_json(&init)?;
            let out = port::with_proxy(init)?;
            js::to_json(&out)
        })
    }

    /// `netFetch`.
    #[napi(js_name = "netFetch")]
    pub fn net_fetch(url: String, init: String) -> napi::Result<String> {
        run(move || {
            let url = js::from_json(&url)?;
            let init = js::from_json(&init)?;
            let out = port::net_fetch(url, init)?;
            js::to_json(&out)
        })
    }

    /// `testProxy`.
    #[napi(js_name = "testProxy")]
    pub async fn test_proxy(url: String, arg1: String) -> napi::Result<String> {
        run_async(async move {
            let url = js::from_json(&url)?;
            let arg1 = js::from_json(&arg1)?;
            let out = port::test_proxy(url, arg1).await?;
            js::to_json(&out)
        })
        .await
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

    static S_CONFIG_FILE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `configFile` over the binary wire.
    #[napi(js_name = "configFileWire")]
    pub fn config_file_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::config_file()?;
            wire::write_value(w, out, &S_CONFIG_FILE_OUT)?;
            Ok(())
        })
    }

    static S_PARSE_PROXY_URL_0: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_PROXY_URL_OUT: wire::Schema = wire::Schema::Dyn;

    /// `parseProxyUrl` over the binary wire.
    #[napi(js_name = "parseProxyUrlWire")]
    pub fn parse_proxy_url_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let raw: serde_json::Value = wire::read_value(r, &S_PARSE_PROXY_URL_0)?;
            let out = &port::parse_proxy_url(raw)?;
            wire::write_value(w, out, &S_PARSE_PROXY_URL_OUT)?;
            Ok(())
        })
    }

    static S_DISPLAY_HOST_0: wire::Schema = wire::Schema::Dyn;
    static S_DISPLAY_HOST_OUT: wire::Schema = wire::Schema::Dyn;

    /// `displayHost` over the binary wire.
    #[napi(js_name = "displayHostWire")]
    pub fn display_host_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let url: serde_json::Value = wire::read_value(r, &S_DISPLAY_HOST_0)?;
            let out = &port::display_host(url)?;
            wire::write_value(w, out, &S_DISPLAY_HOST_OUT)?;
            Ok(())
        })
    }

    static S_GET_PROXY_URL_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getProxyUrl` over the binary wire.
    #[napi(js_name = "getProxyUrlWire")]
    pub fn get_proxy_url_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_proxy_url()?;
            wire::write_value(w, out, &S_GET_PROXY_URL_OUT)?;
            Ok(())
        })
    }

    static S_DESCRIBE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `describe` over the binary wire.
    #[napi(js_name = "describeWire")]
    pub fn describe_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::describe()?;
            wire::write_value(w, out, &S_DESCRIBE_OUT)?;
            Ok(())
        })
    }

    static S_SET_PROXY_URL_0: wire::Schema = wire::Schema::Dyn;
    static S_SET_PROXY_URL_OUT: wire::Schema = wire::Schema::Dyn;

    /// `setProxyUrl` over the binary wire.
    #[napi(js_name = "setProxyUrlWire")]
    pub fn set_proxy_url_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let raw: serde_json::Value = wire::read_value(r, &S_SET_PROXY_URL_0)?;
            let out = &port::set_proxy_url(raw)?;
            wire::write_value(w, out, &S_SET_PROXY_URL_OUT)?;
            Ok(())
        })
    }

    static S_WITH_PROXY_0: wire::Schema = wire::Schema::Dyn;
    static S_WITH_PROXY_OUT: wire::Schema = wire::Schema::Dyn;

    /// `withProxy` over the binary wire.
    #[napi(js_name = "withProxyWire")]
    pub fn with_proxy_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let init: serde_json::Value = wire::read_value(r, &S_WITH_PROXY_0)?;
            let out = &port::with_proxy(init)?;
            wire::write_value(w, out, &S_WITH_PROXY_OUT)?;
            Ok(())
        })
    }

    static S_NET_FETCH_0: wire::Schema = wire::Schema::Dyn;
    static S_NET_FETCH_1: wire::Schema = wire::Schema::Dyn;
    static S_NET_FETCH_OUT: wire::Schema = wire::Schema::Dyn;

    /// `netFetch` over the binary wire.
    #[napi(js_name = "netFetchWire")]
    pub fn net_fetch_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let url: serde_json::Value = wire::read_value(r, &S_NET_FETCH_0)?;
            let init: serde_json::Value = wire::read_value(r, &S_NET_FETCH_1)?;
            let out = &port::net_fetch(url, init)?;
            wire::write_value(w, out, &S_NET_FETCH_OUT)?;
            Ok(())
        })
    }
}
