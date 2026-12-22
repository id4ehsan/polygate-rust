//! Rust port of `original/vendor/bridge/identity.js`: the logic lives in
//! [`port`] (30 recorded exports + the 15 native cutover exports in
//! `port::cutover`). The napi JS bindings below were generated from the
//! signatures in `port.rs` by rust-anything; regenerate with
//! `rust-anything refresh` after changing them, then re-apply the
//! `napi_bindings` cfg module wrapper. The bindings are behind the
//! default `napi` feature: library consumers in the same process build
//! with `default-features = false` so the napi registration and the
//! mimalloc global allocator do not collide with the host crate's.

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

    /// `parseVersions`.
    #[napi(js_name = "parseVersions")]
    pub fn parse_versions(text: String) -> napi::Result<String> {
        run(move || {
            let text = js::from_json(&text)?;
            let out = port::parse_versions(text)?;
            js::to_json(&out)
        })
    }

    /// `sortVersions`.
    #[napi(js_name = "sortVersions")]
    pub fn sort_versions(list: String) -> napi::Result<String> {
        run(move || {
            let list = js::from_json(&list)?;
            let out = port::sort_versions(list)?;
            js::to_json(&out)
        })
    }

    /// `compareVersions`.
    #[napi(js_name = "compareVersions")]
    pub fn compare_versions(a: String, b: String) -> napi::Result<String> {
        run(move || {
            let a = js::from_json(&a)?;
            let b = js::from_json(&b)?;
            let out = port::compare_versions(a, b)?;
            js::to_json(&out)
        })
    }

    /// `parseVersionFloor`.
    #[napi(js_name = "parseVersionFloor")]
    pub fn parse_version_floor(message: String) -> napi::Result<String> {
        run(move || {
            let message = js::from_json(&message)?;
            let out = port::parse_version_floor(message)?;
            js::to_json(&out)
        })
    }

    /// `parseCatalogData`.
    #[napi(js_name = "parseCatalogData")]
    pub fn parse_catalog_data(json: String) -> napi::Result<String> {
        run(move || {
            let json = js::from_json(&json)?;
            let out = port::parse_catalog_data(json)?;
            js::to_json(&out)
        })
    }

    /// `readCachedSource`.
    #[napi(js_name = "readCachedSource")]
    pub fn read_cached_source(expected_ref: String) -> napi::Result<String> {
        run(move || {
            let expected_ref = js::from_json(&expected_ref)?;
            let out = port::read_cached_source(expected_ref)?;
            js::to_json(&out)
        })
    }

    /// `isIpAbuseRejection`.
    #[napi(js_name = "isIpAbuseRejection")]
    pub fn is_ip_abuse_rejection(status: String, err_msg: String) -> napi::Result<String> {
        run(move || {
            let status = js::from_json(&status)?;
            let err_msg = js::from_json(&err_msg)?;
            let out = port::is_ip_abuse_rejection(status, err_msg)?;
            js::to_json(&out)
        })
    }

    /// `extractToolFromSource`.
    #[napi(js_name = "extractToolFromSource")]
    pub fn extract_tool_from_source(source: String, fallback_name: String) -> napi::Result<String> {
        run(move || {
            let source = js::from_json(&source)?;
            let fallback_name = js::from_json(&fallback_name)?;
            let out = port::extract_tool_from_source(source, fallback_name)?;
            js::to_json(&out)
        })
    }

    /// `parseSchemaExpr`.
    #[napi(js_name = "parseSchemaExpr")]
    pub fn parse_schema_expr(expr: String, source: String) -> napi::Result<String> {
        run(move || {
            let expr = js::from_json(&expr)?;
            let source = js::from_json(&source)?;
            let out = port::parse_schema_expr(expr, source)?;
            js::to_json(&out)
        })
    }

    /// `parseFieldSchema`.
    #[napi(js_name = "parseFieldSchema")]
    pub fn parse_field_schema(
        expr: String,
        source: String,
        vars: String,
        depth: Option<f64>,
    ) -> napi::Result<String> {
        run(move || {
            let expr = js::from_json(&expr)?;
            let source = js::from_json(&source)?;
            let vars = js::from_json(&vars)?;
            let out = port::parse_field_schema(expr, source, vars, depth)?;
            js::to_json(&out)
        })
    }

    /// `extractToolNames`.
    #[napi(js_name = "extractToolNames")]
    pub fn extract_tool_names(files: String) -> napi::Result<String> {
        run(move || {
            let files = js::from_json(&files)?;
            let out = port::extract_tool_names(files)?;
            js::to_json(&out)
        })
    }

    /// `extractToolOverrides`.
    #[napi(js_name = "extractToolOverrides")]
    pub fn extract_tool_overrides(files: String) -> napi::Result<String> {
        run(move || {
            let files = js::from_json(&files)?;
            let out = port::extract_tool_overrides(files)?;
            js::to_json(&out)
        })
    }

    /// `extractRecipe`.
    #[napi(js_name = "extractRecipe")]
    pub fn extract_recipe(files: String) -> napi::Result<String> {
        run(move || {
            let files = js::from_json(&files)?;
            let out = port::extract_recipe(files)?;
            js::to_json(&out)
        })
    }

    /// `buildUserAgent`.
    #[napi(js_name = "buildUserAgent")]
    pub fn build_user_agent(next: String) -> napi::Result<String> {
        run(move || {
            let next = js::from_json(&next)?;
            let out = port::build_user_agent(next)?;
            js::to_json(&out)
        })
    }

    /// `applyRecipe`.
    #[napi(js_name = "applyRecipe")]
    pub fn apply_recipe(update: String, tag: String, arg2: String) -> napi::Result<String> {
        run(move || {
            let update = js::from_json(&update)?;
            let tag = js::from_json(&tag)?;
            let arg2 = js::from_json(&arg2)?;
            let out = port::apply_recipe(update, tag, arg2)?;
            js::to_json(&out)
        })
    }

    /// `getUserAgent`.
    #[napi(js_name = "getUserAgent")]
    pub fn get_user_agent() -> napi::Result<String> {
        run(move || {
            let out = port::get_user_agent()?;
            js::to_json(&out)
        })
    }

    /// `getRecipe`.
    #[napi(js_name = "getRecipe")]
    pub fn get_recipe() -> napi::Result<String> {
        run(move || {
            let out = port::get_recipe()?;
            js::to_json(&out)
        })
    }

    /// `getTools`.
    #[napi(js_name = "getTools")]
    pub fn get_tools() -> napi::Result<String> {
        run(move || {
            let out = port::get_tools()?;
            js::to_json(&out)
        })
    }

    /// `getHeaderNames`.
    #[napi(js_name = "getHeaderNames")]
    pub fn get_header_names() -> napi::Result<String> {
        run(move || {
            let out = port::get_header_names()?;
            js::to_json(&out)
        })
    }

    /// `getUnsentHeaders`.
    #[napi(js_name = "getUnsentHeaders")]
    pub fn get_unsent_headers() -> napi::Result<String> {
        run(move || {
            let out = port::get_unsent_headers()?;
            js::to_json(&out)
        })
    }

    /// `getToolNames`.
    #[napi(js_name = "getToolNames")]
    pub fn get_tool_names() -> napi::Result<String> {
        run(move || {
            let out = port::get_tool_names()?;
            js::to_json(&out)
        })
    }

    /// `getFreeModels`.
    #[napi(js_name = "getFreeModels")]
    pub fn get_free_models() -> napi::Result<String> {
        run(move || {
            let out = port::get_free_models()?;
            js::to_json(&out)
        })
    }

    /// `getCatalogVerdict`.
    #[napi(js_name = "getCatalogVerdict")]
    pub fn get_catalog_verdict(model_id: String) -> napi::Result<String> {
        run(move || {
            let model_id = js::from_json(&model_id)?;
            let out = port::get_catalog_verdict(model_id)?;
            js::to_json(&out)
        })
    }

    /// `getModelFacts`.
    #[napi(js_name = "getModelFacts")]
    pub fn get_model_facts(model_id: String) -> napi::Result<String> {
        run(move || {
            let model_id = js::from_json(&model_id)?;
            let out = port::get_model_facts(model_id)?;
            js::to_json(&out)
        })
    }

    /// `applyToolOverrides`.
    #[napi(js_name = "applyToolOverrides")]
    pub fn apply_tool_overrides(names: String, model_id: String) -> napi::Result<String> {
        run(move || {
            let names = js::from_json(&names)?;
            let model_id = js::from_json(&model_id)?;
            let out = port::apply_tool_overrides(names, model_id)?;
            js::to_json(&out)
        })
    }

    /// `resolveModelAlias`.
    #[napi(js_name = "resolveModelAlias")]
    pub fn resolve_model_alias(name: String) -> napi::Result<String> {
        run(move || {
            let name = js::from_json(&name)?;
            let out = port::resolve_model_alias(name)?;
            js::to_json(&out)
        })
    }

    /// `getEndpoints`.
    #[napi(js_name = "getEndpoints")]
    pub fn get_endpoints(model_id: String) -> napi::Result<String> {
        run(move || {
            let model_id = js::from_json(&model_id)?;
            let out = port::get_endpoints(model_id)?;
            js::to_json(&out)
        })
    }

    /// `buildGateHeaders`.
    #[napi(js_name = "buildGateHeaders")]
    pub fn build_gate_headers(ctx: String) -> napi::Result<String> {
        run(move || {
            let ctx = js::from_json(&ctx)?;
            let out = port::build_gate_headers(ctx)?;
            js::to_json(&out)
        })
    }

    /// `getSessionPrefix`.
    #[napi(js_name = "getSessionPrefix")]
    pub fn get_session_prefix() -> napi::Result<String> {
        run(move || {
            let out = port::get_session_prefix()?;
            js::to_json(&out)
        })
    }

    /// `getState`.
    #[napi(js_name = "getState")]
    pub fn get_state() -> napi::Result<String> {
        run(move || {
            let out = port::get_state()?;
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

    static S_PARSE_VERSIONS_0: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_VERSIONS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `parseVersions` over the binary wire.
    #[napi(js_name = "parseVersionsWire")]
    pub fn parse_versions_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let text: serde_json::Value = wire::read_value(r, &S_PARSE_VERSIONS_0)?;
            let out = &port::parse_versions(text)?;
            wire::write_value(w, out, &S_PARSE_VERSIONS_OUT)?;
            Ok(())
        })
    }

    static S_SORT_VERSIONS_0: wire::Schema = wire::Schema::Dyn;
    static S_SORT_VERSIONS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `sortVersions` over the binary wire.
    #[napi(js_name = "sortVersionsWire")]
    pub fn sort_versions_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let list: serde_json::Value = wire::read_value(r, &S_SORT_VERSIONS_0)?;
            let out = &port::sort_versions(list)?;
            wire::write_value(w, out, &S_SORT_VERSIONS_OUT)?;
            Ok(())
        })
    }

    static S_COMPARE_VERSIONS_0: wire::Schema = wire::Schema::Dyn;
    static S_COMPARE_VERSIONS_1: wire::Schema = wire::Schema::Dyn;
    static S_COMPARE_VERSIONS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `compareVersions` over the binary wire.
    #[napi(js_name = "compareVersionsWire")]
    pub fn compare_versions_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let a: serde_json::Value = wire::read_value(r, &S_COMPARE_VERSIONS_0)?;
            let b: serde_json::Value = wire::read_value(r, &S_COMPARE_VERSIONS_1)?;
            let out = &port::compare_versions(a, b)?;
            wire::write_value(w, out, &S_COMPARE_VERSIONS_OUT)?;
            Ok(())
        })
    }

    static S_PARSE_VERSION_FLOOR_0: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_VERSION_FLOOR_OUT: wire::Schema = wire::Schema::Dyn;

    /// `parseVersionFloor` over the binary wire.
    #[napi(js_name = "parseVersionFloorWire")]
    pub fn parse_version_floor_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let message: serde_json::Value = wire::read_value(r, &S_PARSE_VERSION_FLOOR_0)?;
            let out = &port::parse_version_floor(message)?;
            wire::write_value(w, out, &S_PARSE_VERSION_FLOOR_OUT)?;
            Ok(())
        })
    }

    static S_PARSE_CATALOG_DATA_0: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_CATALOG_DATA_OUT: wire::Schema = wire::Schema::Dyn;

    /// `parseCatalogData` over the binary wire.
    #[napi(js_name = "parseCatalogDataWire")]
    pub fn parse_catalog_data_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let json: serde_json::Value = wire::read_value(r, &S_PARSE_CATALOG_DATA_0)?;
            let out = &port::parse_catalog_data(json)?;
            wire::write_value(w, out, &S_PARSE_CATALOG_DATA_OUT)?;
            Ok(())
        })
    }

    static S_READ_CACHED_SOURCE_0: wire::Schema = wire::Schema::Dyn;
    static S_READ_CACHED_SOURCE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `readCachedSource` over the binary wire.
    #[napi(js_name = "readCachedSourceWire")]
    pub fn read_cached_source_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let expected_ref: serde_json::Value = wire::read_value(r, &S_READ_CACHED_SOURCE_0)?;
            let out = &port::read_cached_source(expected_ref)?;
            wire::write_value(w, out, &S_READ_CACHED_SOURCE_OUT)?;
            Ok(())
        })
    }

    static S_IS_IP_ABUSE_REJECTION_0: wire::Schema = wire::Schema::Dyn;
    static S_IS_IP_ABUSE_REJECTION_1: wire::Schema = wire::Schema::Dyn;
    static S_IS_IP_ABUSE_REJECTION_OUT: wire::Schema = wire::Schema::Dyn;

    /// `isIpAbuseRejection` over the binary wire.
    #[napi(js_name = "isIpAbuseRejectionWire")]
    pub fn is_ip_abuse_rejection_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let status: serde_json::Value = wire::read_value(r, &S_IS_IP_ABUSE_REJECTION_0)?;
            let err_msg: serde_json::Value = wire::read_value(r, &S_IS_IP_ABUSE_REJECTION_1)?;
            let out = &port::is_ip_abuse_rejection(status, err_msg)?;
            wire::write_value(w, out, &S_IS_IP_ABUSE_REJECTION_OUT)?;
            Ok(())
        })
    }

    static S_EXTRACT_TOOL_FROM_SOURCE_0: wire::Schema = wire::Schema::Dyn;
    static S_EXTRACT_TOOL_FROM_SOURCE_1: wire::Schema = wire::Schema::Dyn;
    static S_EXTRACT_TOOL_FROM_SOURCE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `extractToolFromSource` over the binary wire.
    #[napi(js_name = "extractToolFromSourceWire")]
    pub fn extract_tool_from_source_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let source: serde_json::Value = wire::read_value(r, &S_EXTRACT_TOOL_FROM_SOURCE_0)?;
            let fallback_name: serde_json::Value =
                wire::read_value(r, &S_EXTRACT_TOOL_FROM_SOURCE_1)?;
            let out = &port::extract_tool_from_source(source, fallback_name)?;
            wire::write_value(w, out, &S_EXTRACT_TOOL_FROM_SOURCE_OUT)?;
            Ok(())
        })
    }

    static S_PARSE_SCHEMA_EXPR_0: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_SCHEMA_EXPR_1: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_SCHEMA_EXPR_OUT: wire::Schema = wire::Schema::Dyn;

    /// `parseSchemaExpr` over the binary wire.
    #[napi(js_name = "parseSchemaExprWire")]
    pub fn parse_schema_expr_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let expr: serde_json::Value = wire::read_value(r, &S_PARSE_SCHEMA_EXPR_0)?;
            let source: serde_json::Value = wire::read_value(r, &S_PARSE_SCHEMA_EXPR_1)?;
            let out = &port::parse_schema_expr(expr, source)?;
            wire::write_value(w, out, &S_PARSE_SCHEMA_EXPR_OUT)?;
            Ok(())
        })
    }

    static S_PARSE_FIELD_SCHEMA_0: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_FIELD_SCHEMA_1: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_FIELD_SCHEMA_2: wire::Schema = wire::Schema::Dyn;
    static S_PARSE_FIELD_SCHEMA_OUT: wire::Schema = wire::Schema::Dyn;

    /// `parseFieldSchema` over the binary wire.
    #[napi(js_name = "parseFieldSchemaWire")]
    pub fn parse_field_schema_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let expr: serde_json::Value = wire::read_value(r, &S_PARSE_FIELD_SCHEMA_0)?;
            let source: serde_json::Value = wire::read_value(r, &S_PARSE_FIELD_SCHEMA_1)?;
            let vars: serde_json::Value = wire::read_value(r, &S_PARSE_FIELD_SCHEMA_2)?;
            let depth: Option<f64> = r.opt_js(|r| r.f64())?;
            let out = &port::parse_field_schema(expr, source, vars, depth)?;
            wire::write_value(w, out, &S_PARSE_FIELD_SCHEMA_OUT)?;
            Ok(())
        })
    }

    static S_EXTRACT_TOOL_NAMES_0: wire::Schema = wire::Schema::Dyn;
    static S_EXTRACT_TOOL_NAMES_OUT: wire::Schema = wire::Schema::Dyn;

    /// `extractToolNames` over the binary wire.
    #[napi(js_name = "extractToolNamesWire")]
    pub fn extract_tool_names_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let files: serde_json::Value = wire::read_value(r, &S_EXTRACT_TOOL_NAMES_0)?;
            let out = &port::extract_tool_names(files)?;
            wire::write_value(w, out, &S_EXTRACT_TOOL_NAMES_OUT)?;
            Ok(())
        })
    }

    static S_EXTRACT_TOOL_OVERRIDES_0: wire::Schema = wire::Schema::Dyn;
    static S_EXTRACT_TOOL_OVERRIDES_OUT: wire::Schema = wire::Schema::Dyn;

    /// `extractToolOverrides` over the binary wire.
    #[napi(js_name = "extractToolOverridesWire")]
    pub fn extract_tool_overrides_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let files: serde_json::Value = wire::read_value(r, &S_EXTRACT_TOOL_OVERRIDES_0)?;
            let out = &port::extract_tool_overrides(files)?;
            wire::write_value(w, out, &S_EXTRACT_TOOL_OVERRIDES_OUT)?;
            Ok(())
        })
    }

    static S_EXTRACT_RECIPE_0: wire::Schema = wire::Schema::Dyn;
    static S_EXTRACT_RECIPE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `extractRecipe` over the binary wire.
    #[napi(js_name = "extractRecipeWire")]
    pub fn extract_recipe_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let files: serde_json::Value = wire::read_value(r, &S_EXTRACT_RECIPE_0)?;
            let out = &port::extract_recipe(files)?;
            wire::write_value(w, out, &S_EXTRACT_RECIPE_OUT)?;
            Ok(())
        })
    }

    static S_BUILD_USER_AGENT_0: wire::Schema = wire::Schema::Dyn;
    static S_BUILD_USER_AGENT_OUT: wire::Schema = wire::Schema::Dyn;

    /// `buildUserAgent` over the binary wire.
    #[napi(js_name = "buildUserAgentWire")]
    pub fn build_user_agent_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let next: serde_json::Value = wire::read_value(r, &S_BUILD_USER_AGENT_0)?;
            let out = &port::build_user_agent(next)?;
            wire::write_value(w, out, &S_BUILD_USER_AGENT_OUT)?;
            Ok(())
        })
    }

    static S_APPLY_RECIPE_0: wire::Schema = wire::Schema::Dyn;
    static S_APPLY_RECIPE_1: wire::Schema = wire::Schema::Dyn;
    static S_APPLY_RECIPE_2: wire::Schema = wire::Schema::Dyn;
    static S_APPLY_RECIPE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `applyRecipe` over the binary wire.
    #[napi(js_name = "applyRecipeWire")]
    pub fn apply_recipe_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let update: serde_json::Value = wire::read_value(r, &S_APPLY_RECIPE_0)?;
            let tag: serde_json::Value = wire::read_value(r, &S_APPLY_RECIPE_1)?;
            let arg2: serde_json::Value = wire::read_value(r, &S_APPLY_RECIPE_2)?;
            let out = &port::apply_recipe(update, tag, arg2)?;
            wire::write_value(w, out, &S_APPLY_RECIPE_OUT)?;
            Ok(())
        })
    }

    static S_GET_USER_AGENT_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getUserAgent` over the binary wire.
    #[napi(js_name = "getUserAgentWire")]
    pub fn get_user_agent_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_user_agent()?;
            wire::write_value(w, out, &S_GET_USER_AGENT_OUT)?;
            Ok(())
        })
    }

    static S_GET_RECIPE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getRecipe` over the binary wire.
    #[napi(js_name = "getRecipeWire")]
    pub fn get_recipe_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_recipe()?;
            wire::write_value(w, out, &S_GET_RECIPE_OUT)?;
            Ok(())
        })
    }

    static S_GET_TOOLS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getTools` over the binary wire.
    #[napi(js_name = "getToolsWire")]
    pub fn get_tools_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_tools()?;
            wire::write_value(w, out, &S_GET_TOOLS_OUT)?;
            Ok(())
        })
    }

    static S_GET_HEADER_NAMES_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getHeaderNames` over the binary wire.
    #[napi(js_name = "getHeaderNamesWire")]
    pub fn get_header_names_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_header_names()?;
            wire::write_value(w, out, &S_GET_HEADER_NAMES_OUT)?;
            Ok(())
        })
    }

    static S_GET_UNSENT_HEADERS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getUnsentHeaders` over the binary wire.
    #[napi(js_name = "getUnsentHeadersWire")]
    pub fn get_unsent_headers_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_unsent_headers()?;
            wire::write_value(w, out, &S_GET_UNSENT_HEADERS_OUT)?;
            Ok(())
        })
    }

    static S_GET_TOOL_NAMES_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getToolNames` over the binary wire.
    #[napi(js_name = "getToolNamesWire")]
    pub fn get_tool_names_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_tool_names()?;
            wire::write_value(w, out, &S_GET_TOOL_NAMES_OUT)?;
            Ok(())
        })
    }

    static S_GET_FREE_MODELS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getFreeModels` over the binary wire.
    #[napi(js_name = "getFreeModelsWire")]
    pub fn get_free_models_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_free_models()?;
            wire::write_value(w, out, &S_GET_FREE_MODELS_OUT)?;
            Ok(())
        })
    }

    static S_GET_CATALOG_VERDICT_0: wire::Schema = wire::Schema::Dyn;
    static S_GET_CATALOG_VERDICT_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getCatalogVerdict` over the binary wire.
    #[napi(js_name = "getCatalogVerdictWire")]
    pub fn get_catalog_verdict_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let model_id: serde_json::Value = wire::read_value(r, &S_GET_CATALOG_VERDICT_0)?;
            let out = &port::get_catalog_verdict(model_id)?;
            wire::write_value(w, out, &S_GET_CATALOG_VERDICT_OUT)?;
            Ok(())
        })
    }

    static S_GET_MODEL_FACTS_0: wire::Schema = wire::Schema::Dyn;
    static S_GET_MODEL_FACTS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getModelFacts` over the binary wire.
    #[napi(js_name = "getModelFactsWire")]
    pub fn get_model_facts_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let model_id: serde_json::Value = wire::read_value(r, &S_GET_MODEL_FACTS_0)?;
            let out = &port::get_model_facts(model_id)?;
            wire::write_value(w, out, &S_GET_MODEL_FACTS_OUT)?;
            Ok(())
        })
    }

    static S_APPLY_TOOL_OVERRIDES_0: wire::Schema = wire::Schema::Dyn;
    static S_APPLY_TOOL_OVERRIDES_1: wire::Schema = wire::Schema::Dyn;
    static S_APPLY_TOOL_OVERRIDES_OUT: wire::Schema = wire::Schema::Dyn;

    /// `applyToolOverrides` over the binary wire.
    #[napi(js_name = "applyToolOverridesWire")]
    pub fn apply_tool_overrides_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let names: serde_json::Value = wire::read_value(r, &S_APPLY_TOOL_OVERRIDES_0)?;
            let model_id: serde_json::Value = wire::read_value(r, &S_APPLY_TOOL_OVERRIDES_1)?;
            let out = &port::apply_tool_overrides(names, model_id)?;
            wire::write_value(w, out, &S_APPLY_TOOL_OVERRIDES_OUT)?;
            Ok(())
        })
    }

    static S_RESOLVE_MODEL_ALIAS_0: wire::Schema = wire::Schema::Dyn;
    static S_RESOLVE_MODEL_ALIAS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `resolveModelAlias` over the binary wire.
    #[napi(js_name = "resolveModelAliasWire")]
    pub fn resolve_model_alias_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let name: serde_json::Value = wire::read_value(r, &S_RESOLVE_MODEL_ALIAS_0)?;
            let out = &port::resolve_model_alias(name)?;
            wire::write_value(w, out, &S_RESOLVE_MODEL_ALIAS_OUT)?;
            Ok(())
        })
    }

    static S_GET_ENDPOINTS_0: wire::Schema = wire::Schema::Dyn;
    static S_GET_ENDPOINTS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getEndpoints` over the binary wire.
    #[napi(js_name = "getEndpointsWire")]
    pub fn get_endpoints_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let model_id: serde_json::Value = wire::read_value(r, &S_GET_ENDPOINTS_0)?;
            let out = &port::get_endpoints(model_id)?;
            wire::write_value(w, out, &S_GET_ENDPOINTS_OUT)?;
            Ok(())
        })
    }

    static S_BUILD_GATE_HEADERS_0: wire::Schema = wire::Schema::Dyn;
    static S_BUILD_GATE_HEADERS_OUT: wire::Schema = wire::Schema::Dyn;

    /// `buildGateHeaders` over the binary wire.
    #[napi(js_name = "buildGateHeadersWire")]
    pub fn build_gate_headers_wire() -> napi::Result<f64> {
        wire_io(|r, w| {
            let ctx: serde_json::Value = wire::read_value(r, &S_BUILD_GATE_HEADERS_0)?;
            let out = &port::build_gate_headers(ctx)?;
            wire::write_value(w, out, &S_BUILD_GATE_HEADERS_OUT)?;
            Ok(())
        })
    }

    static S_GET_SESSION_PREFIX_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getSessionPrefix` over the binary wire.
    #[napi(js_name = "getSessionPrefixWire")]
    pub fn get_session_prefix_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_session_prefix()?;
            wire::write_value(w, out, &S_GET_SESSION_PREFIX_OUT)?;
            Ok(())
        })
    }

    static S_GET_STATE_OUT: wire::Schema = wire::Schema::Dyn;

    /// `getState` over the binary wire.
    #[napi(js_name = "getStateWire")]
    pub fn get_state_wire() -> napi::Result<f64> {
        wire_io(|_r, w| {
            let out = &port::get_state()?;
            wire::write_value(w, out, &S_GET_STATE_OUT)?;
            Ok(())
        })
    }
}
