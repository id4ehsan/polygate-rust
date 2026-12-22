//! JS bindings for `adapter/agent-logic.ts`: generated from the signatures in `port.rs` by rust-anything.
//! Regenerate with `rust-anything refresh` after changing them.

use wasm_bindgen::prelude::*;

pub mod js;
pub mod port;
pub mod wire;

#[allow(unused_imports)]
use serde_json::Value;
pub mod utf16;

/// `plainError`.
fn plain_error_inner(raw: String) -> Result<String, String> {
    let raw = crate::js::from_json(&raw)?;
    let out = port::plain_error(raw)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "plainError")]
pub fn plain_error(raw: String) -> Result<String, JsError> {
    crate::plain_error_inner(raw).map_err(|e| JsError::new(&e))
}

/// `fromEngineFiles`.
fn from_engine_files_inner(value: String) -> Result<String, String> {
    let value = crate::js::from_json(&value)?;
    let out = port::from_engine_files(value)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "fromEngineFiles")]
pub fn from_engine_files(value: String) -> Result<String, JsError> {
    crate::from_engine_files_inner(value).map_err(|e| JsError::new(&e))
}

/// `modes`.
fn modes_inner() -> Result<String, String> {
    let out = port::modes()?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "modes")]
pub fn modes() -> Result<String, JsError> {
    crate::modes_inner().map_err(|e| JsError::new(&e))
}

/// `modeLabel`.
fn mode_label_inner(id: String) -> Result<String, String> {
    let out = port::mode_label(id)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "modeLabel")]
pub fn mode_label(id: String) -> Result<String, JsError> {
    crate::mode_label_inner(id).map_err(|e| JsError::new(&e))
}

/// `withChanges`.
fn with_changes_inner(items: String, turns: String) -> Result<String, String> {
    let items = crate::js::from_json(&items)?;
    let turns = crate::js::from_json(&turns)?;
    let out = port::with_changes(items, turns)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "withChanges")]
pub fn with_changes(items: String, turns: String) -> Result<String, JsError> {
    crate::with_changes_inner(items, turns).map_err(|e| JsError::new(&e))
}

/// `fromHistory`.
fn from_history_inner(messages: String) -> Result<String, String> {
    let messages = crate::js::from_json(&messages)?;
    let out = port::from_history(messages)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "fromHistory")]
pub fn from_history(messages: String) -> Result<String, JsError> {
    crate::from_history_inner(messages).map_err(|e| JsError::new(&e))
}

/// `fromInbox`.
fn from_inbox_inner(list: String) -> Result<String, String> {
    let list = crate::js::from_json(&list)?;
    let out = port::from_inbox(list)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "fromInbox")]
pub fn from_inbox(list: String) -> Result<String, JsError> {
    crate::from_inbox_inner(list).map_err(|e| JsError::new(&e))
}

/// `isQueued`.
fn is_queued_inner(i: String) -> Result<bool, String> {
    let i = crate::js::from_json(&i)?;
    let out = port::is_queued(i)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "isQueued")]
pub fn is_queued(i: String) -> Result<bool, JsError> {
    crate::is_queued_inner(i).map_err(|e| JsError::new(&e))
}

/// `clearSubmitted`.
fn clear_submitted_inner(
    current: String,
    submitted: String,
    empty: String,
    revision: f64,
    submitted_revision: f64,
    same: Option<bool>,
) -> Result<String, String> {
    let current = crate::js::from_json(&current)?;
    let submitted = crate::js::from_json(&submitted)?;
    let empty = crate::js::from_json(&empty)?;
    let out = port::clear_submitted(
        current,
        submitted,
        empty,
        revision,
        submitted_revision,
        same,
    )?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "clearSubmitted")]
pub fn clear_submitted(
    current: String,
    submitted: String,
    empty: String,
    revision: f64,
    submitted_revision: f64,
    same: Option<bool>,
) -> Result<String, JsError> {
    crate::clear_submitted_inner(
        current,
        submitted,
        empty,
        revision,
        submitted_revision,
        same,
    )
    .map_err(|e| JsError::new(&e))
}

/// `currentTrustReport`.
fn current_trust_report_inner(
    report: String,
    request: f64,
    current: f64,
) -> Result<String, String> {
    let report = crate::js::from_json(&report)?;
    let out = port::current_trust_report(report, request, current)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "currentTrustReport")]
pub fn current_trust_report(report: String, request: f64, current: f64) -> Result<String, JsError> {
    crate::current_trust_report_inner(report, request, current).map_err(|e| JsError::new(&e))
}

/// `snapshotEvents`.
fn snapshot_events_inner(snapshot: String, events: String) -> Result<String, String> {
    let snapshot = crate::js::from_json(&snapshot)?;
    let events = crate::js::from_json(&events)?;
    let out = port::snapshot_events(snapshot, events)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "snapshotEvents")]
pub fn snapshot_events(snapshot: String, events: String) -> Result<String, JsError> {
    crate::snapshot_events_inner(snapshot, events).map_err(|e| JsError::new(&e))
}

/// `reconnectNew`.
fn reconnect_new_inner() -> Result<String, String> {
    let out = port::reconnect_new()?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "reconnectNew")]
pub fn reconnect_new() -> Result<String, JsError> {
    crate::reconnect_new_inner().map_err(|e| JsError::new(&e))
}

/// `reconnectBegin`.
fn reconnect_begin_inner(state: String) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::reconnect_begin(state)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "reconnectBegin")]
pub fn reconnect_begin(state: String) -> Result<String, JsError> {
    crate::reconnect_begin_inner(state).map_err(|e| JsError::new(&e))
}

/// `reconnectInvalidate`.
fn reconnect_invalidate_inner(state: String, clear: Option<bool>) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::reconnect_invalidate(state, clear)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "reconnectInvalidate")]
pub fn reconnect_invalidate(state: String, clear: Option<bool>) -> Result<String, JsError> {
    crate::reconnect_invalidate_inner(state, clear).map_err(|e| JsError::new(&e))
}

/// `reconnectReceive`.
fn reconnect_receive_inner(state: String, event: String) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let event = crate::js::from_json(&event)?;
    let out = port::reconnect_receive(state, event)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "reconnectReceive")]
pub fn reconnect_receive(state: String, event: String) -> Result<String, JsError> {
    crate::reconnect_receive_inner(state, event).map_err(|e| JsError::new(&e))
}

/// `reconnectInstall`.
fn reconnect_install_inner(
    state: String,
    request: f64,
    snapshot: String,
    boundary: String,
) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let snapshot = crate::js::from_json(&snapshot)?;
    let boundary = crate::js::from_json(&boundary)?;
    let out = port::reconnect_install(state, request, snapshot, boundary)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "reconnectInstall")]
pub fn reconnect_install(
    state: String,
    request: f64,
    snapshot: String,
    boundary: String,
) -> Result<String, JsError> {
    crate::reconnect_install_inner(state, request, snapshot, boundary).map_err(|e| JsError::new(&e))
}

/// `repairNew`.
fn repair_new_inner() -> Result<String, String> {
    let out = port::repair_new()?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairNew")]
pub fn repair_new() -> Result<String, JsError> {
    crate::repair_new_inner().map_err(|e| JsError::new(&e))
}

/// `repairDelta`.
fn repair_delta_inner(state: String, now: f64) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_delta(state, now)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairDelta")]
pub fn repair_delta(state: String, now: f64) -> Result<String, JsError> {
    crate::repair_delta_inner(state, now).map_err(|e| JsError::new(&e))
}

/// `repairRequest`.
fn repair_request_inner(state: String, immediate: bool, now: f64) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_request(state, immediate, now)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairRequest")]
pub fn repair_request(state: String, immediate: bool, now: f64) -> Result<String, JsError> {
    crate::repair_request_inner(state, immediate, now).map_err(|e| JsError::new(&e))
}

/// `repairBegin`.
fn repair_begin_inner(state: String) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_begin(state)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairBegin")]
pub fn repair_begin(state: String) -> Result<String, JsError> {
    crate::repair_begin_inner(state).map_err(|e| JsError::new(&e))
}

/// `repairComplete`.
fn repair_complete_inner(state: String, ambiguous: bool, now: f64) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_complete(state, ambiguous, now)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairComplete")]
pub fn repair_complete(state: String, ambiguous: bool, now: f64) -> Result<String, JsError> {
    crate::repair_complete_inner(state, ambiguous, now).map_err(|e| JsError::new(&e))
}

/// `repairFailed`.
fn repair_failed_inner(state: String, now: f64) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_failed(state, now)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairFailed")]
pub fn repair_failed(state: String, now: f64) -> Result<String, JsError> {
    crate::repair_failed_inner(state, now).map_err(|e| JsError::new(&e))
}

/// `repairDispose`.
fn repair_dispose_inner(state: String) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_dispose(state)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairDispose")]
pub fn repair_dispose(state: String) -> Result<String, JsError> {
    crate::repair_dispose_inner(state).map_err(|e| JsError::new(&e))
}

/// `repairFire`.
fn repair_fire_inner(state: String) -> Result<String, String> {
    let state = crate::js::from_json(&state)?;
    let out = port::repair_fire(state)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "repairFire")]
pub fn repair_fire(state: String) -> Result<String, JsError> {
    crate::repair_fire_inner(state).map_err(|e| JsError::new(&e))
}

/// `applyEvent`.
fn apply_event_inner(items: String, e: String) -> Result<String, String> {
    let items = crate::js::from_json(&items)?;
    let e = crate::js::from_json(&e)?;
    let out = port::apply_event(items, e)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "applyEvent")]
pub fn apply_event(items: String, e: String) -> Result<String, JsError> {
    crate::apply_event_inner(items, e).map_err(|e| JsError::new(&e))
}

/// `approvalTitle`.
fn approval_title_inner(action: String) -> Result<String, String> {
    let out = port::approval_title(action)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "approvalTitle")]
pub fn approval_title(action: String) -> Result<String, JsError> {
    crate::approval_title_inner(action).map_err(|e| JsError::new(&e))
}

/// `toolSubject`.
fn tool_subject_inner(
    _name: String,
    input: String,
    folder: Option<String>,
) -> Result<String, String> {
    let input = crate::js::from_json(&input)?;
    let out = port::tool_subject(_name, input, folder)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "toolSubject")]
pub fn tool_subject(
    _name: String,
    input: String,
    folder: Option<String>,
) -> Result<String, JsError> {
    crate::tool_subject_inner(_name, input, folder).map_err(|e| JsError::new(&e))
}

/// `undoBlocked`.
fn undo_blocked_inner(items: String) -> Result<String, String> {
    let items = crate::js::from_json(&items)?;
    let out = port::undo_blocked(items)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "undoBlocked")]
pub fn undo_blocked(items: String) -> Result<String, JsError> {
    crate::undo_blocked_inner(items).map_err(|e| JsError::new(&e))
}

/// `modelProviders`.
fn model_providers_inner(models: String) -> Result<String, String> {
    let models = crate::js::from_json(&models)?;
    let out = port::model_providers(models)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "modelProviders")]
pub fn model_providers(models: String) -> Result<String, JsError> {
    crate::model_providers_inner(models).map_err(|e| JsError::new(&e))
}

/// `matchModels`.
fn match_models_inner(models: String, provider: String, query: String) -> Result<String, String> {
    let models = crate::js::from_json(&models)?;
    let out = port::match_models(models, provider, query)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "matchModels")]
pub fn match_models(models: String, provider: String, query: String) -> Result<String, JsError> {
    crate::match_models_inner(models, provider, query).map_err(|e| JsError::new(&e))
}

/// `folderName`.
fn folder_name_inner(folder: String) -> Result<String, String> {
    let out = port::folder_name(folder)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "folderName")]
pub fn folder_name(folder: String) -> Result<String, JsError> {
    crate::folder_name_inner(folder).map_err(|e| JsError::new(&e))
}

/// `blocks`.
fn blocks_inner(items: String) -> Result<String, String> {
    let items = crate::js::from_json(&items)?;
    let out = port::blocks(items)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "blocks")]
pub fn blocks(items: String) -> Result<String, JsError> {
    crate::blocks_inner(items).map_err(|e| JsError::new(&e))
}

/// `stepKind`.
fn step_kind_inner(name: String) -> Result<String, String> {
    let out = port::step_kind(name)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "stepKind")]
pub fn step_kind(name: String) -> Result<String, JsError> {
    crate::step_kind_inner(name).map_err(|e| JsError::new(&e))
}

/// `stepsParts`.
fn steps_parts_inner(tools: String) -> Result<String, String> {
    let tools = crate::js::from_json(&tools)?;
    let out = port::steps_parts(tools)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "stepsParts")]
pub fn steps_parts(tools: String) -> Result<String, JsError> {
    crate::steps_parts_inner(tools).map_err(|e| JsError::new(&e))
}

/// `failedNote`.
fn failed_note_inner(tools: String) -> Result<String, String> {
    let tools = crate::js::from_json(&tools)?;
    let out = port::failed_note(tools)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "failedNote")]
pub fn failed_note(tools: String) -> Result<String, JsError> {
    crate::failed_note_inner(tools).map_err(|e| JsError::new(&e))
}

/// `stepsSummary`.
fn steps_summary_inner(tools: String) -> Result<String, String> {
    let tools = crate::js::from_json(&tools)?;
    let out = port::steps_summary(tools)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "stepsSummary")]
pub fn steps_summary(tools: String) -> Result<String, JsError> {
    crate::steps_summary_inner(tools).map_err(|e| JsError::new(&e))
}

/// `latestTodos`.
fn latest_todos_inner(items: String) -> Result<String, String> {
    let items = crate::js::from_json(&items)?;
    let out = port::latest_todos(items)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "latestTodos")]
pub fn latest_todos(items: String) -> Result<String, JsError> {
    crate::latest_todos_inner(items).map_err(|e| JsError::new(&e))
}

/// `parseSkillFile`.
fn parse_skill_file_inner(text: String, file: String) -> Result<String, String> {
    let out = port::parse_skill_file(text, file)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "parseSkillFile")]
pub fn parse_skill_file(text: String, file: String) -> Result<String, JsError> {
    crate::parse_skill_file_inner(text, file).map_err(|e| JsError::new(&e))
}

/// `slashQuery`.
fn slash_query_inner(value: String) -> Result<String, String> {
    let out = port::slash_query(value)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "slashQuery")]
pub fn slash_query(value: String) -> Result<String, JsError> {
    crate::slash_query_inner(value).map_err(|e| JsError::new(&e))
}

/// `menuEntries`.
fn menu_entries_inner(offer: String, query: String, picked: String) -> Result<String, String> {
    let offer = crate::js::from_json(&offer)?;
    let picked = crate::js::from_json(&picked)?;
    let out = port::menu_entries(offer, query, picked)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "menuEntries")]
pub fn menu_entries(offer: String, query: String, picked: String) -> Result<String, JsError> {
    crate::menu_entries_inner(offer, query, picked).map_err(|e| JsError::new(&e))
}

/// `formChoice`.
fn form_choice_inner(field: String, value: String, option: String) -> Result<String, String> {
    let field = crate::js::from_json(&field)?;
    let value = crate::js::from_json(&value)?;
    let out = port::form_choice(field, value, option)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "formChoice")]
pub fn form_choice(field: String, value: String, option: String) -> Result<String, JsError> {
    crate::form_choice_inner(field, value, option).map_err(|e| JsError::new(&e))
}

/// `formActive`.
fn form_active_inner(f: String, values: String) -> Result<bool, String> {
    let f = crate::js::from_json(&f)?;
    let values = crate::js::from_json(&values)?;
    let out = port::form_active(f, values)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "formActive")]
pub fn form_active(f: String, values: String) -> Result<bool, JsError> {
    crate::form_active_inner(f, values).map_err(|e| JsError::new(&e))
}

/// `formAnswer`.
fn form_answer_inner(fields: String, values: String) -> Result<String, String> {
    let fields = crate::js::from_json(&fields)?;
    let values = crate::js::from_json(&values)?;
    let out = port::form_answer(fields, values)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "formAnswer")]
pub fn form_answer(fields: String, values: String) -> Result<String, JsError> {
    crate::form_answer_inner(fields, values).map_err(|e| JsError::new(&e))
}

/// `formReady`.
fn form_ready_inner(fields: String, values: String) -> Result<bool, String> {
    let fields = crate::js::from_json(&fields)?;
    let values = crate::js::from_json(&values)?;
    let out = port::form_ready(fields, values)?;
    Ok(out)
}

#[wasm_bindgen(js_name = "formReady")]
pub fn form_ready(fields: String, values: String) -> Result<bool, JsError> {
    crate::form_ready_inner(fields, values).map_err(|e| JsError::new(&e))
}

/// `splitRecommended`.
fn split_recommended_inner(label: String) -> Result<String, String> {
    let out = port::split_recommended(label)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "splitRecommended")]
pub fn split_recommended(label: String) -> Result<String, JsError> {
    crate::split_recommended_inner(label).map_err(|e| JsError::new(&e))
}

/// `agentFonts`.
fn agent_fonts_inner() -> Result<String, String> {
    let out = port::agent_fonts()?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "agentFonts")]
pub fn agent_fonts() -> Result<String, JsError> {
    crate::agent_fonts_inner().map_err(|e| JsError::new(&e))
}

/// `agentFontVars`.
fn agent_font_vars_inner(id: String) -> Result<String, String> {
    let out = port::agent_font_vars(id)?;
    crate::js::to_json(&out)
}

#[wasm_bindgen(js_name = "agentFontVars")]
pub fn agent_font_vars(id: String) -> Result<String, JsError> {
    crate::agent_font_vars_inner(id).map_err(|e| JsError::new(&e))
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

static S_PLAIN_ERROR_0: wire::Schema = wire::Schema::Dyn;

/// `plainError` over the binary wire.
#[wasm_bindgen(js_name = "plainErrorWire")]
pub fn plain_error_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let raw: serde_json::Value = wire::read_value(r, &S_PLAIN_ERROR_0)?;
        let out = &port::plain_error(raw)?;
        w.string16(out);
        Ok(())
    })
}

static S_FROM_ENGINE_FILES_0: wire::Schema = wire::Schema::Dyn;
static S_FROM_ENGINE_FILES_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Obj(&[
    ("name", wire::Schema::Str16),
    ("mime", wire::Schema::Str16),
    ("data", wire::Schema::Str16),
    (
        "source",
        wire::Schema::Obj(&[("type", wire::Schema::Str16)]),
    ),
]));

/// `fromEngineFiles` over the binary wire.
#[wasm_bindgen(js_name = "fromEngineFilesWire")]
pub fn from_engine_files_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let value: serde_json::Value = wire::read_value(r, &S_FROM_ENGINE_FILES_0)?;
        let out = &port::from_engine_files(value)?;
        wire::write_value(w, out, &S_FROM_ENGINE_FILES_OUT)?;
        Ok(())
    })
}

static S_MODES_OUT: wire::Schema = wire::Schema::Dyn;

/// `modes` over the binary wire.
#[wasm_bindgen(js_name = "modesWire")]
pub fn modes_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |_r, w| {
        let out = &port::modes()?;
        wire::write_value(w, out, &S_MODES_OUT)?;
        Ok(())
    })
}

static S_WITH_CHANGES_0: wire::Schema = wire::Schema::Dyn;
static S_WITH_CHANGES_1: wire::Schema = wire::Schema::Dyn;
static S_WITH_CHANGES_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `withChanges` over the binary wire.
#[wasm_bindgen(js_name = "withChangesWire")]
pub fn with_changes_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_WITH_CHANGES_0)?;
        let turns: serde_json::Value = wire::read_value(r, &S_WITH_CHANGES_1)?;
        let out = &port::with_changes(items, turns)?;
        wire::write_value(w, out, &S_WITH_CHANGES_OUT)?;
        Ok(())
    })
}

static S_FROM_HISTORY_0: wire::Schema = wire::Schema::Dyn;
static S_FROM_HISTORY_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `fromHistory` over the binary wire.
#[wasm_bindgen(js_name = "fromHistoryWire")]
pub fn from_history_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let messages: serde_json::Value = wire::read_value(r, &S_FROM_HISTORY_0)?;
        let out = &port::from_history(messages)?;
        wire::write_value(w, out, &S_FROM_HISTORY_OUT)?;
        Ok(())
    })
}

static S_FROM_INBOX_0: wire::Schema = wire::Schema::Dyn;
static S_FROM_INBOX_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `fromInbox` over the binary wire.
#[wasm_bindgen(js_name = "fromInboxWire")]
pub fn from_inbox_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let list: serde_json::Value = wire::read_value(r, &S_FROM_INBOX_0)?;
        let out = &port::from_inbox(list)?;
        wire::write_value(w, out, &S_FROM_INBOX_OUT)?;
        Ok(())
    })
}

static S_IS_QUEUED_0: wire::Schema = wire::Schema::Dyn;

/// `isQueued` over the binary wire.
#[wasm_bindgen(js_name = "isQueuedWire")]
pub fn is_queued_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let i: serde_json::Value = wire::read_value(r, &S_IS_QUEUED_0)?;
        let out = &port::is_queued(i)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_CLEAR_SUBMITTED_0: wire::Schema = wire::Schema::Dyn;
static S_CLEAR_SUBMITTED_1: wire::Schema = wire::Schema::Dyn;
static S_CLEAR_SUBMITTED_2: wire::Schema = wire::Schema::Dyn;
static S_CLEAR_SUBMITTED_OUT: wire::Schema = wire::Schema::Dyn;

/// `clearSubmitted` over the binary wire.
#[wasm_bindgen(js_name = "clearSubmittedWire")]
pub fn clear_submitted_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let current: serde_json::Value = wire::read_value(r, &S_CLEAR_SUBMITTED_0)?;
        let submitted: serde_json::Value = wire::read_value(r, &S_CLEAR_SUBMITTED_1)?;
        let empty: serde_json::Value = wire::read_value(r, &S_CLEAR_SUBMITTED_2)?;
        let revision: f64 = r.f64()?;
        let submitted_revision: f64 = r.f64()?;
        let same: Option<bool> = r.opt_js(|r| r.bool())?;
        let out = &port::clear_submitted(
            current,
            submitted,
            empty,
            revision,
            submitted_revision,
            same,
        )?;
        wire::write_value(w, out, &S_CLEAR_SUBMITTED_OUT)?;
        Ok(())
    })
}

static S_CURRENT_TRUST_REPORT_0: wire::Schema = wire::Schema::Dyn;
static S_CURRENT_TRUST_REPORT_OUT: wire::Schema = wire::Schema::Dyn;

/// `currentTrustReport` over the binary wire.
#[wasm_bindgen(js_name = "currentTrustReportWire")]
pub fn current_trust_report_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let report: serde_json::Value = wire::read_value(r, &S_CURRENT_TRUST_REPORT_0)?;
        let request: f64 = r.f64()?;
        let current: f64 = r.f64()?;
        let out = &port::current_trust_report(report, request, current)?;
        wire::write_value(w, out, &S_CURRENT_TRUST_REPORT_OUT)?;
        Ok(())
    })
}

static S_SNAPSHOT_EVENTS_0: wire::Schema = wire::Schema::Dyn;
static S_SNAPSHOT_EVENTS_1: wire::Schema = wire::Schema::Dyn;
static S_SNAPSHOT_EVENTS_OUT: wire::Schema = wire::Schema::Obj(&[
    ("events", wire::Schema::List(&wire::Schema::Dyn)),
    ("refresh", wire::Schema::Bool),
]);

/// `snapshotEvents` over the binary wire.
#[wasm_bindgen(js_name = "snapshotEventsWire")]
pub fn snapshot_events_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let snapshot: serde_json::Value = wire::read_value(r, &S_SNAPSHOT_EVENTS_0)?;
        let events: serde_json::Value = wire::read_value(r, &S_SNAPSHOT_EVENTS_1)?;
        let out = &port::snapshot_events(snapshot, events)?;
        wire::write_value(w, out, &S_SNAPSHOT_EVENTS_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_NEW_OUT: wire::Schema = wire::Schema::Obj(&[
    ("generation", wire::Schema::Num),
    ("epoch", wire::Schema::Str16),
    ("seq", wire::Schema::Num),
    ("syncing", wire::Schema::Bool),
    ("buffered", wire::Schema::List(&wire::Schema::Dyn)),
    ("parts", wire::Schema::List(&wire::Schema::Str16)),
    ("fresh", wire::Schema::List(&wire::Schema::Str16)),
    ("overflow", wire::Schema::Bool),
    ("authoritative", wire::Schema::List(&wire::Schema::Dyn)),
]);

/// `reconnectNew` over the binary wire.
#[wasm_bindgen(js_name = "reconnectNewWire")]
pub fn reconnect_new_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |_r, w| {
        let out = &port::reconnect_new()?;
        wire::write_value(w, out, &S_RECONNECT_NEW_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_BEGIN_0: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_BEGIN_OUT: wire::Schema = wire::Schema::Dyn;

/// `reconnectBegin` over the binary wire.
#[wasm_bindgen(js_name = "reconnectBeginWire")]
pub fn reconnect_begin_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_RECONNECT_BEGIN_0)?;
        let out = &port::reconnect_begin(state)?;
        wire::write_value(w, out, &S_RECONNECT_BEGIN_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_INVALIDATE_0: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_INVALIDATE_OUT: wire::Schema = wire::Schema::Dyn;

/// `reconnectInvalidate` over the binary wire.
#[wasm_bindgen(js_name = "reconnectInvalidateWire")]
pub fn reconnect_invalidate_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_RECONNECT_INVALIDATE_0)?;
        let clear: Option<bool> = r.opt_js(|r| r.bool())?;
        let out = &port::reconnect_invalidate(state, clear)?;
        wire::write_value(w, out, &S_RECONNECT_INVALIDATE_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_RECEIVE_0: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_RECEIVE_1: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_RECEIVE_OUT: wire::Schema = wire::Schema::Dyn;

/// `reconnectReceive` over the binary wire.
#[wasm_bindgen(js_name = "reconnectReceiveWire")]
pub fn reconnect_receive_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_RECONNECT_RECEIVE_0)?;
        let event: serde_json::Value = wire::read_value(r, &S_RECONNECT_RECEIVE_1)?;
        let out = &port::reconnect_receive(state, event)?;
        wire::write_value(w, out, &S_RECONNECT_RECEIVE_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_INSTALL_0: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_INSTALL_2: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_INSTALL_3: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_INSTALL_OUT: wire::Schema = wire::Schema::Dyn;

/// `reconnectInstall` over the binary wire.
#[wasm_bindgen(js_name = "reconnectInstallWire")]
pub fn reconnect_install_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_RECONNECT_INSTALL_0)?;
        let request: f64 = r.f64()?;
        let snapshot: serde_json::Value = wire::read_value(r, &S_RECONNECT_INSTALL_2)?;
        let boundary: serde_json::Value = wire::read_value(r, &S_RECONNECT_INSTALL_3)?;
        let out = &port::reconnect_install(state, request, snapshot, boundary)?;
        wire::write_value(w, out, &S_RECONNECT_INSTALL_OUT)?;
        Ok(())
    })
}

static S_REPAIR_NEW_OUT: wire::Schema = wire::Schema::Obj(&[
    ("pending", wire::Schema::Bool),
    ("running", wire::Schema::Bool),
    ("closed", wire::Schema::Bool),
    ("ended", wire::Schema::Bool),
    ("lastDelta", wire::Schema::OptJs(&wire::Schema::Num)),
    ("retryAt", wire::Schema::Num),
    ("failures", wire::Schema::Num),
]);

/// `repairNew` over the binary wire.
#[wasm_bindgen(js_name = "repairNewWire")]
pub fn repair_new_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |_r, w| {
        let out = &port::repair_new()?;
        wire::write_value(w, out, &S_REPAIR_NEW_OUT)?;
        Ok(())
    })
}

static S_REPAIR_DELTA_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_DELTA_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairDelta` over the binary wire.
#[wasm_bindgen(js_name = "repairDeltaWire")]
pub fn repair_delta_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_DELTA_0)?;
        let now: f64 = r.f64()?;
        let out = &port::repair_delta(state, now)?;
        wire::write_value(w, out, &S_REPAIR_DELTA_OUT)?;
        Ok(())
    })
}

static S_REPAIR_REQUEST_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_REQUEST_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairRequest` over the binary wire.
#[wasm_bindgen(js_name = "repairRequestWire")]
pub fn repair_request_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_REQUEST_0)?;
        let immediate: bool = r.bool()?;
        let now: f64 = r.f64()?;
        let out = &port::repair_request(state, immediate, now)?;
        wire::write_value(w, out, &S_REPAIR_REQUEST_OUT)?;
        Ok(())
    })
}

static S_REPAIR_BEGIN_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_BEGIN_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairBegin` over the binary wire.
#[wasm_bindgen(js_name = "repairBeginWire")]
pub fn repair_begin_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_BEGIN_0)?;
        let out = &port::repair_begin(state)?;
        wire::write_value(w, out, &S_REPAIR_BEGIN_OUT)?;
        Ok(())
    })
}

static S_REPAIR_COMPLETE_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_COMPLETE_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairComplete` over the binary wire.
#[wasm_bindgen(js_name = "repairCompleteWire")]
pub fn repair_complete_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_COMPLETE_0)?;
        let ambiguous: bool = r.bool()?;
        let now: f64 = r.f64()?;
        let out = &port::repair_complete(state, ambiguous, now)?;
        wire::write_value(w, out, &S_REPAIR_COMPLETE_OUT)?;
        Ok(())
    })
}

static S_REPAIR_FAILED_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_FAILED_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairFailed` over the binary wire.
#[wasm_bindgen(js_name = "repairFailedWire")]
pub fn repair_failed_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_FAILED_0)?;
        let now: f64 = r.f64()?;
        let out = &port::repair_failed(state, now)?;
        wire::write_value(w, out, &S_REPAIR_FAILED_OUT)?;
        Ok(())
    })
}

static S_REPAIR_DISPOSE_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_DISPOSE_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairDispose` over the binary wire.
#[wasm_bindgen(js_name = "repairDisposeWire")]
pub fn repair_dispose_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_DISPOSE_0)?;
        let out = &port::repair_dispose(state)?;
        wire::write_value(w, out, &S_REPAIR_DISPOSE_OUT)?;
        Ok(())
    })
}

static S_REPAIR_FIRE_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_FIRE_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairFire` over the binary wire.
#[wasm_bindgen(js_name = "repairFireWire")]
pub fn repair_fire_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_FIRE_0)?;
        let out = &port::repair_fire(state)?;
        wire::write_value(w, out, &S_REPAIR_FIRE_OUT)?;
        Ok(())
    })
}

static S_APPLY_EVENT_0: wire::Schema = wire::Schema::Dyn;
static S_APPLY_EVENT_1: wire::Schema = wire::Schema::Dyn;
static S_APPLY_EVENT_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `applyEvent` over the binary wire.
#[wasm_bindgen(js_name = "applyEventWire")]
pub fn apply_event_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_APPLY_EVENT_0)?;
        let e: serde_json::Value = wire::read_value(r, &S_APPLY_EVENT_1)?;
        let out = &port::apply_event(items, e)?;
        wire::write_value(w, out, &S_APPLY_EVENT_OUT)?;
        Ok(())
    })
}

static S_TOOL_SUBJECT_1: wire::Schema = wire::Schema::Dyn;
static S_TOOL_SUBJECT_OUT: wire::Schema = wire::Schema::Dyn;

/// `toolSubject` over the binary wire.
#[wasm_bindgen(js_name = "toolSubjectWire")]
pub fn tool_subject_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let _name: String = r.string16()?;
        let input: serde_json::Value = wire::read_value(r, &S_TOOL_SUBJECT_1)?;
        let folder: Option<String> = r.opt_js(|r| r.string16())?;
        let out = &port::tool_subject(_name, input, folder)?;
        wire::write_value(w, out, &S_TOOL_SUBJECT_OUT)?;
        Ok(())
    })
}

static S_UNDO_BLOCKED_0: wire::Schema = wire::Schema::Dyn;
static S_UNDO_BLOCKED_OUT: wire::Schema = wire::Schema::Dyn;

/// `undoBlocked` over the binary wire.
#[wasm_bindgen(js_name = "undoBlockedWire")]
pub fn undo_blocked_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_UNDO_BLOCKED_0)?;
        let out = &port::undo_blocked(items)?;
        wire::write_value(w, out, &S_UNDO_BLOCKED_OUT)?;
        Ok(())
    })
}

static S_MODEL_PROVIDERS_0: wire::Schema = wire::Schema::Dyn;
static S_MODEL_PROVIDERS_OUT: wire::Schema = wire::Schema::Dyn;

/// `modelProviders` over the binary wire.
#[wasm_bindgen(js_name = "modelProvidersWire")]
pub fn model_providers_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let models: serde_json::Value = wire::read_value(r, &S_MODEL_PROVIDERS_0)?;
        let out = &port::model_providers(models)?;
        wire::write_value(w, out, &S_MODEL_PROVIDERS_OUT)?;
        Ok(())
    })
}

static S_MATCH_MODELS_0: wire::Schema = wire::Schema::Dyn;
static S_MATCH_MODELS_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Obj(&[
    ("id", wire::Schema::Str16),
    ("name", wire::Schema::Str16),
    ("provider", wire::Schema::Str16),
    ("usable", wire::Schema::Bool),
]));

/// `matchModels` over the binary wire.
#[wasm_bindgen(js_name = "matchModelsWire")]
pub fn match_models_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let models: serde_json::Value = wire::read_value(r, &S_MATCH_MODELS_0)?;
        let provider: String = r.string16()?;
        let query: String = r.string16()?;
        let out = &port::match_models(models, provider, query)?;
        wire::write_value(w, out, &S_MATCH_MODELS_OUT)?;
        Ok(())
    })
}

static S_BLOCKS_0: wire::Schema = wire::Schema::Dyn;
static S_BLOCKS_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `blocks` over the binary wire.
#[wasm_bindgen(js_name = "blocksWire")]
pub fn blocks_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_BLOCKS_0)?;
        let out = &port::blocks(items)?;
        wire::write_value(w, out, &S_BLOCKS_OUT)?;
        Ok(())
    })
}

static S_STEPS_PARTS_0: wire::Schema = wire::Schema::Dyn;
static S_STEPS_PARTS_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Obj(&[
    ("kind", wire::Schema::Str16),
    ("text", wire::Schema::Str16),
]));

/// `stepsParts` over the binary wire.
#[wasm_bindgen(js_name = "stepsPartsWire")]
pub fn steps_parts_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_STEPS_PARTS_0)?;
        let out = &port::steps_parts(tools)?;
        wire::write_value(w, out, &S_STEPS_PARTS_OUT)?;
        Ok(())
    })
}

static S_FAILED_NOTE_0: wire::Schema = wire::Schema::Dyn;

/// `failedNote` over the binary wire.
#[wasm_bindgen(js_name = "failedNoteWire")]
pub fn failed_note_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_FAILED_NOTE_0)?;
        let out = &port::failed_note(tools)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_STEPS_SUMMARY_0: wire::Schema = wire::Schema::Dyn;

/// `stepsSummary` over the binary wire.
#[wasm_bindgen(js_name = "stepsSummaryWire")]
pub fn steps_summary_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_STEPS_SUMMARY_0)?;
        let out = &port::steps_summary(tools)?;
        w.string16(out);
        Ok(())
    })
}

static S_LATEST_TODOS_0: wire::Schema = wire::Schema::Dyn;
static S_LATEST_TODOS_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Obj(&[
    ("content", wire::Schema::Str16),
    ("status", wire::Schema::Str16),
]));

/// `latestTodos` over the binary wire.
#[wasm_bindgen(js_name = "latestTodosWire")]
pub fn latest_todos_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_LATEST_TODOS_0)?;
        let out = &port::latest_todos(items)?;
        wire::write_value(w, out, &S_LATEST_TODOS_OUT)?;
        Ok(())
    })
}

static S_PARSE_SKILL_FILE_OUT: wire::Schema = wire::Schema::Dyn;

/// `parseSkillFile` over the binary wire.
#[wasm_bindgen(js_name = "parseSkillFileWire")]
pub fn parse_skill_file_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let text: String = r.string16()?;
        let file: String = r.string16()?;
        let out = &port::parse_skill_file(text, file)?;
        wire::write_value(w, out, &S_PARSE_SKILL_FILE_OUT)?;
        Ok(())
    })
}

static S_SLASH_QUERY_OUT: wire::Schema = wire::Schema::Dyn;

/// `slashQuery` over the binary wire.
#[wasm_bindgen(js_name = "slashQueryWire")]
pub fn slash_query_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let value: String = r.string16()?;
        let out = &port::slash_query(value)?;
        wire::write_value(w, out, &S_SLASH_QUERY_OUT)?;
        Ok(())
    })
}

static S_MENU_ENTRIES_0: wire::Schema = wire::Schema::Dyn;
static S_MENU_ENTRIES_2: wire::Schema = wire::Schema::Dyn;
static S_MENU_ENTRIES_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Obj(&[
    ("key", wire::Schema::Str16),
    ("title", wire::Schema::Str16),
    ("detail", wire::Schema::Str16),
    ("tag", wire::Schema::Str16),
    ("choice", wire::Schema::Dyn),
]));

/// `menuEntries` over the binary wire.
#[wasm_bindgen(js_name = "menuEntriesWire")]
pub fn menu_entries_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let offer: serde_json::Value = wire::read_value(r, &S_MENU_ENTRIES_0)?;
        let query: String = r.string16()?;
        let picked: serde_json::Value = wire::read_value(r, &S_MENU_ENTRIES_2)?;
        let out = &port::menu_entries(offer, query, picked)?;
        wire::write_value(w, out, &S_MENU_ENTRIES_OUT)?;
        Ok(())
    })
}

static S_FORM_CHOICE_0: wire::Schema = wire::Schema::Dyn;
static S_FORM_CHOICE_1: wire::Schema = wire::Schema::Dyn;
static S_FORM_CHOICE_OUT: wire::Schema = wire::Schema::Dyn;

/// `formChoice` over the binary wire.
#[wasm_bindgen(js_name = "formChoiceWire")]
pub fn form_choice_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let field: serde_json::Value = wire::read_value(r, &S_FORM_CHOICE_0)?;
        let value: serde_json::Value = wire::read_value(r, &S_FORM_CHOICE_1)?;
        let option: String = r.string16()?;
        let out = &port::form_choice(field, value, option)?;
        wire::write_value(w, out, &S_FORM_CHOICE_OUT)?;
        Ok(())
    })
}

static S_FORM_ACTIVE_0: wire::Schema = wire::Schema::Dyn;
static S_FORM_ACTIVE_1: wire::Schema = wire::Schema::Dyn;

/// `formActive` over the binary wire.
#[wasm_bindgen(js_name = "formActiveWire")]
pub fn form_active_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let f: serde_json::Value = wire::read_value(r, &S_FORM_ACTIVE_0)?;
        let values: serde_json::Value = wire::read_value(r, &S_FORM_ACTIVE_1)?;
        let out = &port::form_active(f, values)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_FORM_ANSWER_0: wire::Schema = wire::Schema::Dyn;
static S_FORM_ANSWER_1: wire::Schema = wire::Schema::Dyn;
static S_FORM_ANSWER_OUT: wire::Schema = wire::Schema::Dyn;

/// `formAnswer` over the binary wire.
#[wasm_bindgen(js_name = "formAnswerWire")]
pub fn form_answer_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let fields: serde_json::Value = wire::read_value(r, &S_FORM_ANSWER_0)?;
        let values: serde_json::Value = wire::read_value(r, &S_FORM_ANSWER_1)?;
        let out = &port::form_answer(fields, values)?;
        wire::write_value(w, out, &S_FORM_ANSWER_OUT)?;
        Ok(())
    })
}

static S_FORM_READY_0: wire::Schema = wire::Schema::Dyn;
static S_FORM_READY_1: wire::Schema = wire::Schema::Dyn;

/// `formReady` over the binary wire.
#[wasm_bindgen(js_name = "formReadyWire")]
pub fn form_ready_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let fields: serde_json::Value = wire::read_value(r, &S_FORM_READY_0)?;
        let values: serde_json::Value = wire::read_value(r, &S_FORM_READY_1)?;
        let out = &port::form_ready(fields, values)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_SPLIT_RECOMMENDED_OUT: wire::Schema = wire::Schema::Dyn;

/// `splitRecommended` over the binary wire.
#[wasm_bindgen(js_name = "splitRecommendedWire")]
pub fn split_recommended_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let label: String = r.string16()?;
        let out = &port::split_recommended(label)?;
        wire::write_value(w, out, &S_SPLIT_RECOMMENDED_OUT)?;
        Ok(())
    })
}

static S_AGENT_FONTS_OUT: wire::Schema = wire::Schema::Dyn;

/// `agentFonts` over the binary wire.
#[wasm_bindgen(js_name = "agentFontsWire")]
pub fn agent_fonts_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |_r, w| {
        let out = &port::agent_fonts()?;
        wire::write_value(w, out, &S_AGENT_FONTS_OUT)?;
        Ok(())
    })
}

static S_AGENT_FONT_VARS_OUT: wire::Schema = wire::Schema::Map16(&wire::Schema::Str16);

/// `agentFontVars` over the binary wire.
#[wasm_bindgen(js_name = "agentFontVarsWire")]
pub fn agent_font_vars_wire(len: u32) -> Result<u32, JsError> {
    wire_io(len, |r, w| {
        let id: String = r.string16()?;
        let out = &port::agent_font_vars(id)?;
        wire::write_value(w, out, &S_AGENT_FONT_VARS_OUT)?;
        Ok(())
    })
}
