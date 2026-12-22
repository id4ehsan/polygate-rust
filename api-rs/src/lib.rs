//! JS bindings for `adapter/api.ts`: generated from the signatures in `port.rs` by rust-anything.
//! Regenerate with `rust-anything refresh` after changing them.

use wasm_bindgen::prelude::*;

pub mod js;
pub mod port;
pub mod wire;

#[allow(unused_imports)]
use serde_json::Value;
pub mod utf16;

/// `initFromLocation`.
fn init_from_location_inner(
    hash: String,
    href: String,
    pathname: String,
    search: String,
) -> Result<String, String> {
    let out = port::init_from_location(hash, href, pathname, search)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "initFromLocation")]
pub fn init_from_location(
    hash: String,
    href: String,
    pathname: String,
    search: String,
) -> Result<String, JsError> {
    crate::init_from_location_inner(hash, href, pathname, search).map_err(|e| JsError::new(&e))
}

/// `atPath`.
fn at_path_inner(base: String, path: String) -> Result<String, String> {
    let out = port::at_path(base, path)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "atPath")]
pub fn at_path(base: String, path: String) -> Result<String, JsError> {
    crate::at_path_inner(base, path).map_err(|e| JsError::new(&e))
}

/// `hasTokenValue`.
fn has_token_value_inner(token: String) -> Result<String, String> {
    let out = port::has_token_value(token)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "hasTokenValue")]
pub fn has_token_value(token: String) -> Result<String, JsError> {
    crate::has_token_value_inner(token).map_err(|e| JsError::new(&e))
}

/// `authHeaders`.
fn auth_headers_inner(token: String) -> Result<String, String> {
    let out = port::auth_headers(token)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "authHeaders")]
pub fn auth_headers(token: String) -> Result<String, JsError> {
    crate::auth_headers_inner(token).map_err(|e| JsError::new(&e))
}

/// `planRequest`.
fn plan_request_inner(
    base: String,
    token: String,
    path: String,
    body: String,
) -> Result<String, String> {
    let body = crate::js::from_json(&body)?;
    let out = port::plan_request(base, token, path, body)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "planRequest")]
pub fn plan_request(
    base: String,
    token: String,
    path: String,
    body: String,
) -> Result<String, JsError> {
    crate::plan_request_inner(base, token, path, body).map_err(|e| JsError::new(&e))
}

/// `interpretResponse`.
fn interpret_response_inner(status: f64, ok: bool, text: String) -> Result<String, String> {
    let out = port::interpret_response(status, ok, text)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "interpretResponse")]
pub fn interpret_response(status: f64, ok: bool, text: String) -> Result<String, JsError> {
    crate::interpret_response_inner(status, ok, text).map_err(|e| JsError::new(&e))
}

/// `cancelledError`.
fn cancelled_error_inner() -> Result<String, String> {
    let out = port::cancelled_error()?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "cancelledError")]
pub fn cancelled_error() -> Result<String, JsError> {
    crate::cancelled_error_inner().map_err(|e| JsError::new(&e))
}

/// `isCancelledStatus`.
fn is_cancelled_status_inner(status: String) -> Result<String, String> {
    let status = crate::js::from_json(&status)?;
    let out = port::is_cancelled_status(status)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "isCancelledStatus")]
pub fn is_cancelled_status(status: String) -> Result<String, JsError> {
    crate::is_cancelled_status_inner(status).map_err(|e| JsError::new(&e))
}

// ---- the binary wire ------------------------------------------------------------------------

thread_local! {
    static WIRE_IN: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static WIRE_OUT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// This module's memory, where `index.cjs` reads and writes the wire buffers.
#[wasm_bindgen(js_name = "rustAnythingWireMemory")]
pub fn rust_anything_wire_memory() -> JsValue {
    wasm_bindgen::memory()
}

/// The address of an argument buffer of `len` bytes.
#[wasm_bindgen(js_name = "rustAnythingWireIn")]
pub fn rust_anything_wire_in(len: u32) -> u32 {
    WIRE_IN.with(|b| {
        let mut b = b.borrow_mut();
        b.resize(len as usize, 0);
        b.as_mut_ptr() as usize as u32
    })
}

/// The address of the last result.
#[wasm_bindgen(js_name = "rustAnythingWireOut")]
pub fn rust_anything_wire_out() -> u32 {
    WIRE_OUT.with(|b| b.borrow().as_ptr() as usize as u32)
}

/// Reads `len` argument bytes, runs `f`, and keeps its result for `rustAnythingWireOut`.
fn wire_io(
    len: u32,
    f: impl FnOnce(&mut wire::Reader, &mut wire::Writer) -> Result<(), String>,
) -> Result<u32, JsError> {
    let input = WIRE_IN.with(|b| std::mem::take(&mut *b.borrow_mut()));
    let mut w = wire::Writer::default();
    let result = f(
        &mut wire::Reader::new(&input[..(len as usize).min(input.len())]),
        &mut w,
    );
    WIRE_IN.with(|b| *b.borrow_mut() = input);
    match result {
        // A result of another shape than the TS type: JS runs the call through JSON.
        Err(e) if e.starts_with(wire::MISMATCH) => return Ok(u32::MAX),
        other => other.map_err(|e| JsError::new(&e))?,
    }
    let n = w.0.len();
    WIRE_OUT.with(|b| *b.borrow_mut() = w.0);
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

static S_INIT_FROM_LOCATION_OUT: wire::Schema = wire::Schema::Dyn;

/// `initFromLocation` over the binary wire.
#[wasm_bindgen(js_name = "initFromLocationWire")]
pub fn init_from_location_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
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
#[wasm_bindgen(js_name = "atPathWire")]
pub fn at_path_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let base: String = r.string16()?;
        let path: String = r.string16()?;
        let out = &port::at_path(base, path)?;
        wire::write_value(w, out, &S_AT_PATH_OUT)?;
        Ok(())
    })
}

static S_HAS_TOKEN_VALUE_OUT: wire::Schema = wire::Schema::Dyn;

/// `hasTokenValue` over the binary wire.
#[wasm_bindgen(js_name = "hasTokenValueWire")]
pub fn has_token_value_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let token: String = r.string16()?;
        let out = &port::has_token_value(token)?;
        wire::write_value(w, out, &S_HAS_TOKEN_VALUE_OUT)?;
        Ok(())
    })
}

static S_AUTH_HEADERS_OUT: wire::Schema = wire::Schema::Map16(&wire::Schema::Str16);

/// `authHeaders` over the binary wire.
#[wasm_bindgen(js_name = "authHeadersWire")]
pub fn auth_headers_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let token: String = r.string16()?;
        let out = &port::auth_headers(token)?;
        wire::write_value(w, out, &S_AUTH_HEADERS_OUT)?;
        Ok(())
    })
}

static S_PLAN_REQUEST_3: wire::Schema = wire::Schema::Dyn;
static S_PLAN_REQUEST_OUT: wire::Schema = wire::Schema::Dyn;

/// `planRequest` over the binary wire.
#[wasm_bindgen(js_name = "planRequestWire")]
pub fn plan_request_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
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
#[wasm_bindgen(js_name = "interpretResponseWire")]
pub fn interpret_response_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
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
#[wasm_bindgen(js_name = "cancelledErrorWire")]
pub fn cancelled_error_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |_r, w| {
        let out = &port::cancelled_error()?;
        wire::write_value(w, out, &S_CANCELLED_ERROR_OUT)?;
        Ok(())
    })
}

static S_IS_CANCELLED_STATUS_0: wire::Schema = wire::Schema::Dyn;
static S_IS_CANCELLED_STATUS_OUT: wire::Schema = wire::Schema::Dyn;

/// `isCancelledStatus` over the binary wire.
#[wasm_bindgen(js_name = "isCancelledStatusWire")]
pub fn is_cancelled_status_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let status: serde_json::Value = wire::read_value(r, &S_IS_CANCELLED_STATUS_0)?;
        let out = &port::is_cancelled_status(status)?;
        wire::write_value(w, out, &S_IS_CANCELLED_STATUS_OUT)?;
        Ok(())
    })
}
