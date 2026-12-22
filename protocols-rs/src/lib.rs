//! JS bindings for `original/vendor/protocols/adapters.mjs`: generated from the signatures in `port.rs` by rust-anything.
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

/// `loadConfig`.
#[napi(js_name = "loadConfig")]
pub fn load_config() -> napi::Result<String> {
    crate::run(move || {
        let out = port::load_config()?;
        crate::js::to_json(&out)
    })
}

/// `loadShippedModels`.
#[napi(js_name = "loadShippedModels")]
pub fn load_shipped_models() -> napi::Result<String> {
    crate::run(move || {
        let out = port::load_shipped_models()?;
        crate::js::to_json(&out)
    })
}

/// `isFallbackModelsPinned`.
#[napi(js_name = "isFallbackModelsPinned")]
pub fn is_fallback_models_pinned() -> napi::Result<String> {
    crate::run(move || {
        let out = port::is_fallback_models_pinned()?;
        crate::js::to_json(&out)
    })
}

/// `loadAgentTools`.
#[napi(js_name = "loadAgentTools")]
pub fn load_agent_tools() -> napi::Result<String> {
    crate::run(move || {
        let out = port::load_agent_tools()?;
        crate::js::to_json(&out)
    })
}

/// `maskKey`.
#[napi(js_name = "maskKey")]
pub fn mask_key(k: String) -> napi::Result<String> {
    crate::run(move || {
        let k = crate::js::from_json(&k)?;
        let out = port::mask_key(k)?;
        crate::js::to_json(&out)
    })
}

/// `sanitize`.
#[napi(js_name = "sanitize")]
pub fn sanitize(cfg: String) -> napi::Result<String> {
    crate::run(move || {
        let cfg = crate::js::from_json(&cfg)?;
        let out = port::sanitize(cfg)?;
        crate::js::to_json(&out)
    })
}

/// `effectiveDefault`.
#[napi(js_name = "effectiveDefault")]
pub fn effective_default() -> napi::Result<String> {
    crate::run(move || {
        let out = port::effective_default()?;
        crate::js::to_json(&out)
    })
}

/// `resolveModel`.
#[napi(js_name = "resolveModel")]
pub fn resolve_model(requested: String) -> napi::Result<String> {
    crate::run(move || {
        let requested = crate::js::from_json(&requested)?;
        let out = port::resolve_model(requested)?;
        crate::js::to_json(&out)
    })
}

/// `modelFormat`.
#[napi(js_name = "modelFormat")]
pub fn model_format(id: String) -> napi::Result<String> {
    crate::run(move || {
        let id = crate::js::from_json(&id)?;
        let out = port::model_format(id)?;
        crate::js::to_json(&out)
    })
}

/// `rateLimitFor`.
#[napi(js_name = "rateLimitFor")]
pub fn rate_limit_for(_req: String) -> napi::Result<String> {
    crate::run(move || {
        let _req = crate::js::from_json(&_req)?;
        let out = port::rate_limit_for(_req)?;
        crate::js::to_json(&out)
    })
}

/// `probeAuthHeader`.
#[napi(js_name = "probeAuthHeader")]
pub fn probe_auth_header() -> napi::Result<String> {
    crate::run(move || {
        let out = port::probe_auth_header()?;
        crate::js::to_json(&out)
    })
}

/// `authForUpstream`.
#[napi(js_name = "authForUpstream")]
pub fn auth_for_upstream(req: String) -> napi::Result<String> {
    crate::run(move || {
        let req = crate::js::from_json(&req)?;
        let out = port::auth_for_upstream(req)?;
        crate::js::to_json(&out)
    })
}

/// `clientIp`.
#[napi(js_name = "clientIp")]
pub fn client_ip(req: String) -> napi::Result<String> {
    crate::run(move || {
        let req = crate::js::from_json(&req)?;
        let out = port::client_ip(req)?;
        crate::js::to_json(&out)
    })
}

/// `ipOmit`.
#[napi(js_name = "ipOmit")]
pub fn ip_omit(ip: String) -> napi::Result<String> {
    crate::run(move || {
        let ip = crate::js::from_json(&ip)?;
        let out = port::ip_omit(ip)?;
        crate::js::to_json(&out)
    })
}

/// `maxBodyBytes`.
#[napi(js_name = "maxBodyBytes")]
pub fn max_body_bytes() -> napi::Result<String> {
    crate::run(move || {
        let out = port::max_body_bytes()?;
        crate::js::to_json(&out)
    })
}

/// `toBool`.
#[napi(js_name = "toBool")]
pub fn to_bool(v: String, dflt: String) -> napi::Result<String> {
    crate::run(move || {
        let v = crate::js::from_json(&v)?;
        let dflt = crate::js::from_json(&dflt)?;
        let out = port::to_bool(v, dflt)?;
        crate::js::to_json(&out)
    })
}

/// `parseRetryAfter`.
#[napi(js_name = "parseRetryAfter")]
pub fn parse_retry_after(v: String) -> napi::Result<String> {
    crate::run(move || {
        let v = crate::js::from_json(&v)?;
        let out = port::parse_retry_after(v)?;
        crate::js::to_json(&out)
    })
}

/// `retryableUpstream`.
#[napi(js_name = "retryableUpstream")]
pub fn retryable_upstream(status: String, body: String) -> napi::Result<String> {
    crate::run(move || {
        let status = crate::js::from_json(&status)?;
        let body = crate::js::from_json(&body)?;
        let out = port::retryable_upstream(status, body)?;
        crate::js::to_json(&out)
    })
}

/// `transientUpstream`.
#[napi(js_name = "transientUpstream")]
pub fn transient_upstream(status: String, body: String) -> napi::Result<String> {
    crate::run(move || {
        let status = crate::js::from_json(&status)?;
        let body = crate::js::from_json(&body)?;
        let out = port::transient_upstream(status, body)?;
        crate::js::to_json(&out)
    })
}

/// `anthropicToChatMessages`.
#[napi(js_name = "anthropicToChatMessages")]
pub fn anthropic_to_chat_messages(system: String, messages: String) -> napi::Result<String> {
    crate::run(move || {
        let system = crate::js::from_json(&system)?;
        let messages = crate::js::from_json(&messages)?;
        let out = port::anthropic_to_chat_messages(system, messages)?;
        crate::js::to_json(&out)
    })
}

/// `anthropicToolsToChat`.
#[napi(js_name = "anthropicToolsToChat")]
pub fn anthropic_tools_to_chat(tools: String) -> napi::Result<String> {
    crate::run(move || {
        let tools = crate::js::from_json(&tools)?;
        let out = port::anthropic_tools_to_chat(tools)?;
        crate::js::to_json(&out)
    })
}

/// `anthropicToChatBody`.
#[napi(js_name = "anthropicToChatBody")]
pub fn anthropic_to_chat_body(body: String, model: String) -> napi::Result<String> {
    crate::run(move || {
        let body = crate::js::from_json(&body)?;
        let model = crate::js::from_json(&model)?;
        let out = port::anthropic_to_chat_body(body, model)?;
        crate::js::to_json(&out)
    })
}

/// `remapAgentTool`.
#[napi(js_name = "remapAgentTool")]
pub fn remap_agent_tool(name: String, raw_args: String) -> napi::Result<String> {
    crate::run(move || {
        let name = crate::js::from_json(&name)?;
        let raw_args = crate::js::from_json(&raw_args)?;
        let out = port::remap_agent_tool(name, raw_args)?;
        crate::js::to_json(&out)
    })
}

/// `chatToAnthropic`.
#[napi(js_name = "chatToAnthropic")]
pub fn chat_to_anthropic(
    content: String,
    requested: String,
    served_by: String,
    pin: String,
) -> napi::Result<String> {
    crate::run(move || {
        let content = crate::js::from_json(&content)?;
        let requested = crate::js::from_json(&requested)?;
        let served_by = crate::js::from_json(&served_by)?;
        let pin = crate::js::from_json(&pin)?;
        let out = port::chat_to_anthropic(content, requested, served_by, pin)?;
        crate::js::to_json(&out)
    })
}

/// `anthropicError`.
#[napi(js_name = "anthropicError")]
pub fn anthropic_error(status: String, err: String) -> napi::Result<String> {
    crate::run(move || {
        let status = crate::js::from_json(&status)?;
        let err = crate::js::from_json(&err)?;
        let out = port::anthropic_error(status, err)?;
        crate::js::to_json(&out)
    })
}

/// `chatMessagesToInput`.
#[napi(js_name = "chatMessagesToInput")]
pub fn chat_messages_to_input(messages: String) -> napi::Result<String> {
    crate::run(move || {
        let messages = crate::js::from_json(&messages)?;
        let out = port::chat_messages_to_input(messages)?;
        crate::js::to_json(&out)
    })
}

/// `chatToolsToResponses`.
#[napi(js_name = "chatToolsToResponses")]
pub fn chat_tools_to_responses(tools: String) -> napi::Result<String> {
    crate::run(move || {
        let tools = crate::js::from_json(&tools)?;
        let out = port::chat_tools_to_responses(tools)?;
        crate::js::to_json(&out)
    })
}

/// `usageToChat`.
#[napi(js_name = "usageToChat")]
pub fn usage_to_chat(u: String) -> napi::Result<String> {
    crate::run(move || {
        let u = crate::js::from_json(&u)?;
        let out = port::usage_to_chat(u)?;
        crate::js::to_json(&out)
    })
}

/// `responsesToChat`.
#[napi(js_name = "responsesToChat")]
pub fn responses_to_chat(
    data: String,
    requested: String,
    served_by: String,
) -> napi::Result<String> {
    crate::run(move || {
        let data = crate::js::from_json(&data)?;
        let requested = crate::js::from_json(&requested)?;
        let served_by = crate::js::from_json(&served_by)?;
        let out = port::responses_to_chat(data, requested, served_by)?;
        crate::js::to_json(&out)
    })
}

/// `responsesInputToMessages`.
#[napi(js_name = "responsesInputToMessages")]
pub fn responses_input_to_messages(input: String) -> napi::Result<String> {
    crate::run(move || {
        let input = crate::js::from_json(&input)?;
        let out = port::responses_input_to_messages(input)?;
        crate::js::to_json(&out)
    })
}

/// `responsesInputToChatBody`.
#[napi(js_name = "responsesInputToChatBody")]
pub fn responses_input_to_chat_body(body: String) -> napi::Result<String> {
    crate::run(move || {
        let body = crate::js::from_json(&body)?;
        let out = port::responses_input_to_chat_body(body)?;
        crate::js::to_json(&out)
    })
}

/// `chatToResponses`.
#[napi(js_name = "chatToResponses")]
pub fn chat_to_responses(
    content: String,
    requested: String,
    served_by: String,
) -> napi::Result<String> {
    crate::run(move || {
        let content = crate::js::from_json(&content)?;
        let requested = crate::js::from_json(&requested)?;
        let served_by = crate::js::from_json(&served_by)?;
        let out = port::chat_to_responses(content, requested, served_by)?;
        crate::js::to_json(&out)
    })
}

/// `responsesEventToDeltas`.
#[napi(js_name = "responsesEventToDeltas")]
pub fn responses_event_to_deltas(
    event: String,
    data: String,
    state: String,
) -> napi::Result<String> {
    crate::run(move || {
        let event = crate::js::from_json(&event)?;
        let data = crate::js::from_json(&data)?;
        let mut state = crate::js::from_json(&state)?;
        let (ret, error): (serde_json::Value, Option<String>) =
            match port::responses_event_to_deltas(event, data, &mut state) {
                Ok(out) => (serde_json::to_value(&out).map_err(|e| e.to_string())?, None),
                Err(e) => (crate::js::undefined(), Some(e)),
            };
        let mut after = serde_json::Map::new();
        after.insert(
            "2".to_string(),
            serde_json::to_value(&state).map_err(|e| e.to_string())?,
        );
        crate::js::to_json(
            &serde_json::json!({ "ret": ret, "after": after, "error": error, "stdout": String::new() }),
        )
    })
}

/// `responsesRequest`.
#[napi(js_name = "responsesRequest")]
pub fn responses_request(body: String, model: String, is_stream: String) -> napi::Result<String> {
    crate::run(move || {
        let body = crate::js::from_json(&body)?;
        let model = crate::js::from_json(&model)?;
        let is_stream = crate::js::from_json(&is_stream)?;
        let out = port::responses_request(body, model, is_stream)?;
        crate::js::to_json(&out)
    })
}

/// `rewriteSSE`.
#[napi(js_name = "rewriteSSE")]
pub fn rewrite_sse(
    block: String,
    requested: String,
    strip: String,
    pin_state: String,
) -> napi::Result<String> {
    crate::run(move || {
        let block = crate::js::from_json(&block)?;
        let requested = crate::js::from_json(&requested)?;
        let strip = crate::js::from_json(&strip)?;
        let pin_state = crate::js::from_json(&pin_state)?;
        let out = port::rewrite_sse(block, requested, strip, pin_state)?;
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

static S_LOAD_CONFIG_OUT: wire::Schema = wire::Schema::Dyn;

/// `loadConfig` over the binary wire.
#[napi(js_name = "loadConfigWire")]
pub fn load_config_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::load_config()?;
        wire::write_value(w, out, &S_LOAD_CONFIG_OUT)?;
        Ok(())
    })
}

static S_LOAD_SHIPPED_MODELS_OUT: wire::Schema = wire::Schema::Dyn;

/// `loadShippedModels` over the binary wire.
#[napi(js_name = "loadShippedModelsWire")]
pub fn load_shipped_models_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::load_shipped_models()?;
        wire::write_value(w, out, &S_LOAD_SHIPPED_MODELS_OUT)?;
        Ok(())
    })
}

static S_IS_FALLBACK_MODELS_PINNED_OUT: wire::Schema = wire::Schema::Dyn;

/// `isFallbackModelsPinned` over the binary wire.
#[napi(js_name = "isFallbackModelsPinnedWire")]
pub fn is_fallback_models_pinned_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::is_fallback_models_pinned()?;
        wire::write_value(w, out, &S_IS_FALLBACK_MODELS_PINNED_OUT)?;
        Ok(())
    })
}

static S_LOAD_AGENT_TOOLS_OUT: wire::Schema = wire::Schema::Dyn;

/// `loadAgentTools` over the binary wire.
#[napi(js_name = "loadAgentToolsWire")]
pub fn load_agent_tools_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::load_agent_tools()?;
        wire::write_value(w, out, &S_LOAD_AGENT_TOOLS_OUT)?;
        Ok(())
    })
}

static S_MASK_KEY_0: wire::Schema = wire::Schema::Dyn;
static S_MASK_KEY_OUT: wire::Schema = wire::Schema::Dyn;

/// `maskKey` over the binary wire.
#[napi(js_name = "maskKeyWire")]
pub fn mask_key_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let k: serde_json::Value = wire::read_value(r, &S_MASK_KEY_0)?;
        let out = &port::mask_key(k)?;
        wire::write_value(w, out, &S_MASK_KEY_OUT)?;
        Ok(())
    })
}

static S_SANITIZE_0: wire::Schema = wire::Schema::Dyn;
static S_SANITIZE_OUT: wire::Schema = wire::Schema::Dyn;

/// `sanitize` over the binary wire.
#[napi(js_name = "sanitizeWire")]
pub fn sanitize_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let cfg: serde_json::Value = wire::read_value(r, &S_SANITIZE_0)?;
        let out = &port::sanitize(cfg)?;
        wire::write_value(w, out, &S_SANITIZE_OUT)?;
        Ok(())
    })
}

static S_EFFECTIVE_DEFAULT_OUT: wire::Schema = wire::Schema::Dyn;

/// `effectiveDefault` over the binary wire.
#[napi(js_name = "effectiveDefaultWire")]
pub fn effective_default_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::effective_default()?;
        wire::write_value(w, out, &S_EFFECTIVE_DEFAULT_OUT)?;
        Ok(())
    })
}

static S_RESOLVE_MODEL_0: wire::Schema = wire::Schema::Dyn;
static S_RESOLVE_MODEL_OUT: wire::Schema = wire::Schema::Dyn;

/// `resolveModel` over the binary wire.
#[napi(js_name = "resolveModelWire")]
pub fn resolve_model_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let requested: serde_json::Value = wire::read_value(r, &S_RESOLVE_MODEL_0)?;
        let out = &port::resolve_model(requested)?;
        wire::write_value(w, out, &S_RESOLVE_MODEL_OUT)?;
        Ok(())
    })
}

static S_MODEL_FORMAT_0: wire::Schema = wire::Schema::Dyn;
static S_MODEL_FORMAT_OUT: wire::Schema = wire::Schema::Dyn;

/// `modelFormat` over the binary wire.
#[napi(js_name = "modelFormatWire")]
pub fn model_format_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let id: serde_json::Value = wire::read_value(r, &S_MODEL_FORMAT_0)?;
        let out = &port::model_format(id)?;
        wire::write_value(w, out, &S_MODEL_FORMAT_OUT)?;
        Ok(())
    })
}

static S_RATE_LIMIT_FOR_0: wire::Schema = wire::Schema::Dyn;
static S_RATE_LIMIT_FOR_OUT: wire::Schema = wire::Schema::Dyn;

/// `rateLimitFor` over the binary wire.
#[napi(js_name = "rateLimitForWire")]
pub fn rate_limit_for_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let _req: serde_json::Value = wire::read_value(r, &S_RATE_LIMIT_FOR_0)?;
        let out = &port::rate_limit_for(_req)?;
        wire::write_value(w, out, &S_RATE_LIMIT_FOR_OUT)?;
        Ok(())
    })
}

static S_PROBE_AUTH_HEADER_OUT: wire::Schema = wire::Schema::Dyn;

/// `probeAuthHeader` over the binary wire.
#[napi(js_name = "probeAuthHeaderWire")]
pub fn probe_auth_header_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::probe_auth_header()?;
        wire::write_value(w, out, &S_PROBE_AUTH_HEADER_OUT)?;
        Ok(())
    })
}

static S_AUTH_FOR_UPSTREAM_0: wire::Schema = wire::Schema::Dyn;
static S_AUTH_FOR_UPSTREAM_OUT: wire::Schema = wire::Schema::Dyn;

/// `authForUpstream` over the binary wire.
#[napi(js_name = "authForUpstreamWire")]
pub fn auth_for_upstream_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let req: serde_json::Value = wire::read_value(r, &S_AUTH_FOR_UPSTREAM_0)?;
        let out = &port::auth_for_upstream(req)?;
        wire::write_value(w, out, &S_AUTH_FOR_UPSTREAM_OUT)?;
        Ok(())
    })
}

static S_CLIENT_IP_0: wire::Schema = wire::Schema::Dyn;
static S_CLIENT_IP_OUT: wire::Schema = wire::Schema::Dyn;

/// `clientIp` over the binary wire.
#[napi(js_name = "clientIpWire")]
pub fn client_ip_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let req: serde_json::Value = wire::read_value(r, &S_CLIENT_IP_0)?;
        let out = &port::client_ip(req)?;
        wire::write_value(w, out, &S_CLIENT_IP_OUT)?;
        Ok(())
    })
}

static S_IP_OMIT_0: wire::Schema = wire::Schema::Dyn;
static S_IP_OMIT_OUT: wire::Schema = wire::Schema::Dyn;

/// `ipOmit` over the binary wire.
#[napi(js_name = "ipOmitWire")]
pub fn ip_omit_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let ip: serde_json::Value = wire::read_value(r, &S_IP_OMIT_0)?;
        let out = &port::ip_omit(ip)?;
        wire::write_value(w, out, &S_IP_OMIT_OUT)?;
        Ok(())
    })
}

static S_MAX_BODY_BYTES_OUT: wire::Schema = wire::Schema::Dyn;

/// `maxBodyBytes` over the binary wire.
#[napi(js_name = "maxBodyBytesWire")]
pub fn max_body_bytes_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::max_body_bytes()?;
        wire::write_value(w, out, &S_MAX_BODY_BYTES_OUT)?;
        Ok(())
    })
}

static S_TO_BOOL_0: wire::Schema = wire::Schema::Dyn;
static S_TO_BOOL_1: wire::Schema = wire::Schema::Dyn;
static S_TO_BOOL_OUT: wire::Schema = wire::Schema::Dyn;

/// `toBool` over the binary wire.
#[napi(js_name = "toBoolWire")]
pub fn to_bool_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let v: serde_json::Value = wire::read_value(r, &S_TO_BOOL_0)?;
        let dflt: serde_json::Value = wire::read_value(r, &S_TO_BOOL_1)?;
        let out = &port::to_bool(v, dflt)?;
        wire::write_value(w, out, &S_TO_BOOL_OUT)?;
        Ok(())
    })
}

static S_PARSE_RETRY_AFTER_0: wire::Schema = wire::Schema::Dyn;
static S_PARSE_RETRY_AFTER_OUT: wire::Schema = wire::Schema::Dyn;

/// `parseRetryAfter` over the binary wire.
#[napi(js_name = "parseRetryAfterWire")]
pub fn parse_retry_after_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let v: serde_json::Value = wire::read_value(r, &S_PARSE_RETRY_AFTER_0)?;
        let out = &port::parse_retry_after(v)?;
        wire::write_value(w, out, &S_PARSE_RETRY_AFTER_OUT)?;
        Ok(())
    })
}

static S_RETRYABLE_UPSTREAM_0: wire::Schema = wire::Schema::Dyn;
static S_RETRYABLE_UPSTREAM_1: wire::Schema = wire::Schema::Dyn;
static S_RETRYABLE_UPSTREAM_OUT: wire::Schema = wire::Schema::Dyn;

/// `retryableUpstream` over the binary wire.
#[napi(js_name = "retryableUpstreamWire")]
pub fn retryable_upstream_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let status: serde_json::Value = wire::read_value(r, &S_RETRYABLE_UPSTREAM_0)?;
        let body: serde_json::Value = wire::read_value(r, &S_RETRYABLE_UPSTREAM_1)?;
        let out = &port::retryable_upstream(status, body)?;
        wire::write_value(w, out, &S_RETRYABLE_UPSTREAM_OUT)?;
        Ok(())
    })
}

static S_TRANSIENT_UPSTREAM_0: wire::Schema = wire::Schema::Dyn;
static S_TRANSIENT_UPSTREAM_1: wire::Schema = wire::Schema::Dyn;
static S_TRANSIENT_UPSTREAM_OUT: wire::Schema = wire::Schema::Dyn;

/// `transientUpstream` over the binary wire.
#[napi(js_name = "transientUpstreamWire")]
pub fn transient_upstream_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let status: serde_json::Value = wire::read_value(r, &S_TRANSIENT_UPSTREAM_0)?;
        let body: serde_json::Value = wire::read_value(r, &S_TRANSIENT_UPSTREAM_1)?;
        let out = &port::transient_upstream(status, body)?;
        wire::write_value(w, out, &S_TRANSIENT_UPSTREAM_OUT)?;
        Ok(())
    })
}

static S_ANTHROPIC_TO_CHAT_MESSAGES_0: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_TO_CHAT_MESSAGES_1: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_TO_CHAT_MESSAGES_OUT: wire::Schema = wire::Schema::Dyn;

/// `anthropicToChatMessages` over the binary wire.
#[napi(js_name = "anthropicToChatMessagesWire")]
pub fn anthropic_to_chat_messages_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let system: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_TO_CHAT_MESSAGES_0)?;
        let messages: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_TO_CHAT_MESSAGES_1)?;
        let out = &port::anthropic_to_chat_messages(system, messages)?;
        wire::write_value(w, out, &S_ANTHROPIC_TO_CHAT_MESSAGES_OUT)?;
        Ok(())
    })
}

static S_ANTHROPIC_TOOLS_TO_CHAT_0: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_TOOLS_TO_CHAT_OUT: wire::Schema = wire::Schema::Dyn;

/// `anthropicToolsToChat` over the binary wire.
#[napi(js_name = "anthropicToolsToChatWire")]
pub fn anthropic_tools_to_chat_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_TOOLS_TO_CHAT_0)?;
        let out = &port::anthropic_tools_to_chat(tools)?;
        wire::write_value(w, out, &S_ANTHROPIC_TOOLS_TO_CHAT_OUT)?;
        Ok(())
    })
}

static S_ANTHROPIC_TO_CHAT_BODY_0: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_TO_CHAT_BODY_1: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_TO_CHAT_BODY_OUT: wire::Schema = wire::Schema::Dyn;

/// `anthropicToChatBody` over the binary wire.
#[napi(js_name = "anthropicToChatBodyWire")]
pub fn anthropic_to_chat_body_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let body: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_TO_CHAT_BODY_0)?;
        let model: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_TO_CHAT_BODY_1)?;
        let out = &port::anthropic_to_chat_body(body, model)?;
        wire::write_value(w, out, &S_ANTHROPIC_TO_CHAT_BODY_OUT)?;
        Ok(())
    })
}

static S_REMAP_AGENT_TOOL_0: wire::Schema = wire::Schema::Dyn;
static S_REMAP_AGENT_TOOL_1: wire::Schema = wire::Schema::Dyn;
static S_REMAP_AGENT_TOOL_OUT: wire::Schema = wire::Schema::Dyn;

/// `remapAgentTool` over the binary wire.
#[napi(js_name = "remapAgentToolWire")]
pub fn remap_agent_tool_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let name: serde_json::Value = wire::read_value(r, &S_REMAP_AGENT_TOOL_0)?;
        let raw_args: serde_json::Value = wire::read_value(r, &S_REMAP_AGENT_TOOL_1)?;
        let out = &port::remap_agent_tool(name, raw_args)?;
        wire::write_value(w, out, &S_REMAP_AGENT_TOOL_OUT)?;
        Ok(())
    })
}

static S_CHAT_TO_ANTHROPIC_0: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_ANTHROPIC_1: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_ANTHROPIC_2: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_ANTHROPIC_3: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_ANTHROPIC_OUT: wire::Schema = wire::Schema::Dyn;

/// `chatToAnthropic` over the binary wire.
#[napi(js_name = "chatToAnthropicWire")]
pub fn chat_to_anthropic_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let content: serde_json::Value = wire::read_value(r, &S_CHAT_TO_ANTHROPIC_0)?;
        let requested: serde_json::Value = wire::read_value(r, &S_CHAT_TO_ANTHROPIC_1)?;
        let served_by: serde_json::Value = wire::read_value(r, &S_CHAT_TO_ANTHROPIC_2)?;
        let pin: serde_json::Value = wire::read_value(r, &S_CHAT_TO_ANTHROPIC_3)?;
        let out = &port::chat_to_anthropic(content, requested, served_by, pin)?;
        wire::write_value(w, out, &S_CHAT_TO_ANTHROPIC_OUT)?;
        Ok(())
    })
}

static S_ANTHROPIC_ERROR_0: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_ERROR_1: wire::Schema = wire::Schema::Dyn;
static S_ANTHROPIC_ERROR_OUT: wire::Schema = wire::Schema::Dyn;

/// `anthropicError` over the binary wire.
#[napi(js_name = "anthropicErrorWire")]
pub fn anthropic_error_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let status: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_ERROR_0)?;
        let err: serde_json::Value = wire::read_value(r, &S_ANTHROPIC_ERROR_1)?;
        let out = &port::anthropic_error(status, err)?;
        wire::write_value(w, out, &S_ANTHROPIC_ERROR_OUT)?;
        Ok(())
    })
}

static S_CHAT_MESSAGES_TO_INPUT_0: wire::Schema = wire::Schema::Dyn;
static S_CHAT_MESSAGES_TO_INPUT_OUT: wire::Schema = wire::Schema::Dyn;

/// `chatMessagesToInput` over the binary wire.
#[napi(js_name = "chatMessagesToInputWire")]
pub fn chat_messages_to_input_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let messages: serde_json::Value = wire::read_value(r, &S_CHAT_MESSAGES_TO_INPUT_0)?;
        let out = &port::chat_messages_to_input(messages)?;
        wire::write_value(w, out, &S_CHAT_MESSAGES_TO_INPUT_OUT)?;
        Ok(())
    })
}

static S_CHAT_TOOLS_TO_RESPONSES_0: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TOOLS_TO_RESPONSES_OUT: wire::Schema = wire::Schema::Dyn;

/// `chatToolsToResponses` over the binary wire.
#[napi(js_name = "chatToolsToResponsesWire")]
pub fn chat_tools_to_responses_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_CHAT_TOOLS_TO_RESPONSES_0)?;
        let out = &port::chat_tools_to_responses(tools)?;
        wire::write_value(w, out, &S_CHAT_TOOLS_TO_RESPONSES_OUT)?;
        Ok(())
    })
}

static S_USAGE_TO_CHAT_0: wire::Schema = wire::Schema::Dyn;
static S_USAGE_TO_CHAT_OUT: wire::Schema = wire::Schema::Dyn;

/// `usageToChat` over the binary wire.
#[napi(js_name = "usageToChatWire")]
pub fn usage_to_chat_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let u: serde_json::Value = wire::read_value(r, &S_USAGE_TO_CHAT_0)?;
        let out = &port::usage_to_chat(u)?;
        wire::write_value(w, out, &S_USAGE_TO_CHAT_OUT)?;
        Ok(())
    })
}

static S_RESPONSES_TO_CHAT_0: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_TO_CHAT_1: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_TO_CHAT_2: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_TO_CHAT_OUT: wire::Schema = wire::Schema::Dyn;

/// `responsesToChat` over the binary wire.
#[napi(js_name = "responsesToChatWire")]
pub fn responses_to_chat_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let data: serde_json::Value = wire::read_value(r, &S_RESPONSES_TO_CHAT_0)?;
        let requested: serde_json::Value = wire::read_value(r, &S_RESPONSES_TO_CHAT_1)?;
        let served_by: serde_json::Value = wire::read_value(r, &S_RESPONSES_TO_CHAT_2)?;
        let out = &port::responses_to_chat(data, requested, served_by)?;
        wire::write_value(w, out, &S_RESPONSES_TO_CHAT_OUT)?;
        Ok(())
    })
}

static S_RESPONSES_INPUT_TO_MESSAGES_0: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_INPUT_TO_MESSAGES_OUT: wire::Schema = wire::Schema::Dyn;

/// `responsesInputToMessages` over the binary wire.
#[napi(js_name = "responsesInputToMessagesWire")]
pub fn responses_input_to_messages_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let input: serde_json::Value = wire::read_value(r, &S_RESPONSES_INPUT_TO_MESSAGES_0)?;
        let out = &port::responses_input_to_messages(input)?;
        wire::write_value(w, out, &S_RESPONSES_INPUT_TO_MESSAGES_OUT)?;
        Ok(())
    })
}

static S_RESPONSES_INPUT_TO_CHAT_BODY_0: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_INPUT_TO_CHAT_BODY_OUT: wire::Schema = wire::Schema::Dyn;

/// `responsesInputToChatBody` over the binary wire.
#[napi(js_name = "responsesInputToChatBodyWire")]
pub fn responses_input_to_chat_body_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let body: serde_json::Value = wire::read_value(r, &S_RESPONSES_INPUT_TO_CHAT_BODY_0)?;
        let out = &port::responses_input_to_chat_body(body)?;
        wire::write_value(w, out, &S_RESPONSES_INPUT_TO_CHAT_BODY_OUT)?;
        Ok(())
    })
}

static S_CHAT_TO_RESPONSES_0: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_RESPONSES_1: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_RESPONSES_2: wire::Schema = wire::Schema::Dyn;
static S_CHAT_TO_RESPONSES_OUT: wire::Schema = wire::Schema::Dyn;

/// `chatToResponses` over the binary wire.
#[napi(js_name = "chatToResponsesWire")]
pub fn chat_to_responses_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let content: serde_json::Value = wire::read_value(r, &S_CHAT_TO_RESPONSES_0)?;
        let requested: serde_json::Value = wire::read_value(r, &S_CHAT_TO_RESPONSES_1)?;
        let served_by: serde_json::Value = wire::read_value(r, &S_CHAT_TO_RESPONSES_2)?;
        let out = &port::chat_to_responses(content, requested, served_by)?;
        wire::write_value(w, out, &S_CHAT_TO_RESPONSES_OUT)?;
        Ok(())
    })
}

static S_RESPONSES_REQUEST_0: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_REQUEST_1: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_REQUEST_2: wire::Schema = wire::Schema::Dyn;
static S_RESPONSES_REQUEST_OUT: wire::Schema = wire::Schema::Dyn;

/// `responsesRequest` over the binary wire.
#[napi(js_name = "responsesRequestWire")]
pub fn responses_request_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let body: serde_json::Value = wire::read_value(r, &S_RESPONSES_REQUEST_0)?;
        let model: serde_json::Value = wire::read_value(r, &S_RESPONSES_REQUEST_1)?;
        let is_stream: serde_json::Value = wire::read_value(r, &S_RESPONSES_REQUEST_2)?;
        let out = &port::responses_request(body, model, is_stream)?;
        wire::write_value(w, out, &S_RESPONSES_REQUEST_OUT)?;
        Ok(())
    })
}

static S_REWRITE_SSE_0: wire::Schema = wire::Schema::Dyn;
static S_REWRITE_SSE_1: wire::Schema = wire::Schema::Dyn;
static S_REWRITE_SSE_2: wire::Schema = wire::Schema::Dyn;
static S_REWRITE_SSE_3: wire::Schema = wire::Schema::Dyn;
static S_REWRITE_SSE_OUT: wire::Schema = wire::Schema::Dyn;

/// `rewriteSSE` over the binary wire.
#[napi(js_name = "rewriteSSEWire")]
pub fn rewrite_sse_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let block: serde_json::Value = wire::read_value(r, &S_REWRITE_SSE_0)?;
        let requested: serde_json::Value = wire::read_value(r, &S_REWRITE_SSE_1)?;
        let strip: serde_json::Value = wire::read_value(r, &S_REWRITE_SSE_2)?;
        let pin_state: serde_json::Value = wire::read_value(r, &S_REWRITE_SSE_3)?;
        let out = &port::rewrite_sse(block, requested, strip, pin_state)?;
        wire::write_value(w, out, &S_REWRITE_SSE_OUT)?;
        Ok(())
    })
}
