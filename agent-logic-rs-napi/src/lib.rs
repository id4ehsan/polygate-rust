//! JS bindings for `adapter/agent-logic.ts`: generated from the signatures in `port.rs` by rust-anything.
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

/// `plainError`.
#[napi(js_name = "plainError")]
pub fn plain_error(raw: String) -> napi::Result<String> {
    crate::run(move || {
        let raw = crate::js::from_json(&raw)?;
        let out = port::plain_error(raw)?;
        Ok(out)
    })
}

/// `fromEngineFiles`.
#[napi(js_name = "fromEngineFiles")]
pub fn from_engine_files(value: String) -> napi::Result<String> {
    crate::run(move || {
        let value = crate::js::from_json(&value)?;
        let out = port::from_engine_files(value)?;
        crate::js::to_json(&out)
    })
}

/// `modes`.
#[napi(js_name = "modes")]
pub fn modes() -> napi::Result<String> {
    crate::run(move || {
        let out = port::modes()?;
        crate::js::to_json(&out)
    })
}

/// `modeLabel`.
#[napi(js_name = "modeLabel")]
pub fn mode_label(id: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::mode_label(id)?;
        Ok(out)
    })
}

/// `withChanges`.
#[napi(js_name = "withChanges")]
pub fn with_changes(items: String, turns: String) -> napi::Result<String> {
    crate::run(move || {
        let items = crate::js::from_json(&items)?;
        let turns = crate::js::from_json(&turns)?;
        let out = port::with_changes(items, turns)?;
        crate::js::to_json(&out)
    })
}

/// `fromHistory`.
#[napi(js_name = "fromHistory")]
pub fn from_history(messages: String) -> napi::Result<String> {
    crate::run(move || {
        let messages = crate::js::from_json(&messages)?;
        let out = port::from_history(messages)?;
        crate::js::to_json(&out)
    })
}

/// `fromInbox`.
#[napi(js_name = "fromInbox")]
pub fn from_inbox(list: String) -> napi::Result<String> {
    crate::run(move || {
        let list = crate::js::from_json(&list)?;
        let out = port::from_inbox(list)?;
        crate::js::to_json(&out)
    })
}

/// `isQueued`.
#[napi(js_name = "isQueued")]
pub fn is_queued(i: String) -> napi::Result<bool> {
    crate::run(move || {
        let i = crate::js::from_json(&i)?;
        let out = port::is_queued(i)?;
        Ok(out)
    })
}

/// `clearSubmitted`.
#[napi(js_name = "clearSubmitted")]
pub fn clear_submitted(
    current: String,
    submitted: String,
    empty: String,
    revision: f64,
    submitted_revision: f64,
    same: Option<bool>,
) -> napi::Result<String> {
    crate::run(move || {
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
    })
}

/// `currentTrustReport`.
#[napi(js_name = "currentTrustReport")]
pub fn current_trust_report(report: String, request: f64, current: f64) -> napi::Result<String> {
    crate::run(move || {
        let report = crate::js::from_json(&report)?;
        let out = port::current_trust_report(report, request, current)?;
        crate::js::to_json(&out)
    })
}

/// `snapshotEvents`.
#[napi(js_name = "snapshotEvents")]
pub fn snapshot_events(snapshot: String, events: String) -> napi::Result<String> {
    crate::run(move || {
        let snapshot = crate::js::from_json(&snapshot)?;
        let events = crate::js::from_json(&events)?;
        let out = port::snapshot_events(snapshot, events)?;
        crate::js::to_json(&out)
    })
}

/// `reconnectNew`.
#[napi(js_name = "reconnectNew")]
pub fn reconnect_new() -> napi::Result<String> {
    crate::run(move || {
        let out = port::reconnect_new()?;
        crate::js::to_json(&out)
    })
}

/// `reconnectBegin`.
#[napi(js_name = "reconnectBegin")]
pub fn reconnect_begin(state: String) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::reconnect_begin(state)?;
        crate::js::to_json(&out)
    })
}

/// `reconnectInvalidate`.
#[napi(js_name = "reconnectInvalidate")]
pub fn reconnect_invalidate(state: String, clear: Option<bool>) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::reconnect_invalidate(state, clear)?;
        crate::js::to_json(&out)
    })
}

/// `reconnectReceive`.
#[napi(js_name = "reconnectReceive")]
pub fn reconnect_receive(state: String, event: String) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let event = crate::js::from_json(&event)?;
        let out = port::reconnect_receive(state, event)?;
        crate::js::to_json(&out)
    })
}

/// `reconnectInstall`.
#[napi(js_name = "reconnectInstall")]
pub fn reconnect_install(
    state: String,
    request: f64,
    snapshot: String,
    boundary: String,
) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let snapshot = crate::js::from_json(&snapshot)?;
        let boundary = crate::js::from_json(&boundary)?;
        let out = port::reconnect_install(state, request, snapshot, boundary)?;
        crate::js::to_json(&out)
    })
}

/// `repairNew`.
#[napi(js_name = "repairNew")]
pub fn repair_new() -> napi::Result<String> {
    crate::run(move || {
        let out = port::repair_new()?;
        crate::js::to_json(&out)
    })
}

/// `repairDelta`.
#[napi(js_name = "repairDelta")]
pub fn repair_delta(state: String, now: f64) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_delta(state, now)?;
        crate::js::to_json(&out)
    })
}

/// `repairRequest`.
#[napi(js_name = "repairRequest")]
pub fn repair_request(state: String, immediate: bool, now: f64) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_request(state, immediate, now)?;
        crate::js::to_json(&out)
    })
}

/// `repairBegin`.
#[napi(js_name = "repairBegin")]
pub fn repair_begin(state: String) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_begin(state)?;
        crate::js::to_json(&out)
    })
}

/// `repairComplete`.
#[napi(js_name = "repairComplete")]
pub fn repair_complete(state: String, ambiguous: bool, now: f64) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_complete(state, ambiguous, now)?;
        crate::js::to_json(&out)
    })
}

/// `repairFailed`.
#[napi(js_name = "repairFailed")]
pub fn repair_failed(state: String, now: f64) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_failed(state, now)?;
        crate::js::to_json(&out)
    })
}

/// `repairDispose`.
#[napi(js_name = "repairDispose")]
pub fn repair_dispose(state: String) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_dispose(state)?;
        crate::js::to_json(&out)
    })
}

/// `repairFire`.
#[napi(js_name = "repairFire")]
pub fn repair_fire(state: String) -> napi::Result<String> {
    crate::run(move || {
        let state = crate::js::from_json(&state)?;
        let out = port::repair_fire(state)?;
        crate::js::to_json(&out)
    })
}

/// `applyEvent`.
#[napi(js_name = "applyEvent")]
pub fn apply_event(items: String, e: String) -> napi::Result<String> {
    crate::run(move || {
        let items = crate::js::from_json(&items)?;
        let e = crate::js::from_json(&e)?;
        let out = port::apply_event(items, e)?;
        crate::js::to_json(&out)
    })
}

/// `approvalTitle`.
#[napi(js_name = "approvalTitle")]
pub fn approval_title(action: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::approval_title(action)?;
        Ok(out)
    })
}

/// `toolSubject`.
#[napi(js_name = "toolSubject")]
pub fn tool_subject(_name: String, input: String, folder: Option<String>) -> napi::Result<String> {
    crate::run(move || {
        let input = crate::js::from_json(&input)?;
        let out = port::tool_subject(_name, input, folder)?;
        crate::js::to_json(&out)
    })
}

/// `undoBlocked`.
#[napi(js_name = "undoBlocked")]
pub fn undo_blocked(items: String) -> napi::Result<String> {
    crate::run(move || {
        let items = crate::js::from_json(&items)?;
        let out = port::undo_blocked(items)?;
        crate::js::to_json(&out)
    })
}

/// `modelProviders`.
#[napi(js_name = "modelProviders")]
pub fn model_providers(models: String) -> napi::Result<String> {
    crate::run(move || {
        let models = crate::js::from_json(&models)?;
        let out = port::model_providers(models)?;
        crate::js::to_json(&out)
    })
}

/// `matchModels`.
#[napi(js_name = "matchModels")]
pub fn match_models(models: String, provider: String, query: String) -> napi::Result<String> {
    crate::run(move || {
        let models = crate::js::from_json(&models)?;
        let out = port::match_models(models, provider, query)?;
        crate::js::to_json(&out)
    })
}

/// `folderName`.
#[napi(js_name = "folderName")]
pub fn folder_name(folder: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::folder_name(folder)?;
        Ok(out)
    })
}

/// `blocks`.
#[napi(js_name = "blocks")]
pub fn blocks(items: String) -> napi::Result<String> {
    crate::run(move || {
        let items = crate::js::from_json(&items)?;
        let out = port::blocks(items)?;
        crate::js::to_json(&out)
    })
}

/// `stepKind`.
#[napi(js_name = "stepKind")]
pub fn step_kind(name: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::step_kind(name)?;
        Ok(out)
    })
}

/// `stepsParts`.
#[napi(js_name = "stepsParts")]
pub fn steps_parts(tools: String) -> napi::Result<String> {
    crate::run(move || {
        let tools = crate::js::from_json(&tools)?;
        let out = port::steps_parts(tools)?;
        crate::js::to_json(&out)
    })
}

/// `failedNote`.
#[napi(js_name = "failedNote")]
pub fn failed_note(tools: String) -> napi::Result<String> {
    crate::run(move || {
        let tools = crate::js::from_json(&tools)?;
        let out = port::failed_note(tools)?;
        Ok(out)
    })
}

/// `stepsSummary`.
#[napi(js_name = "stepsSummary")]
pub fn steps_summary(tools: String) -> napi::Result<String> {
    crate::run(move || {
        let tools = crate::js::from_json(&tools)?;
        let out = port::steps_summary(tools)?;
        Ok(out)
    })
}

/// `latestTodos`.
#[napi(js_name = "latestTodos")]
pub fn latest_todos(items: String) -> napi::Result<String> {
    crate::run(move || {
        let items = crate::js::from_json(&items)?;
        let out = port::latest_todos(items)?;
        crate::js::to_json(&out)
    })
}

/// `parseSkillFile`.
#[napi(js_name = "parseSkillFile")]
pub fn parse_skill_file(text: String, file: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::parse_skill_file(text, file)?;
        crate::js::to_json(&out)
    })
}

/// `slashQuery`.
#[napi(js_name = "slashQuery")]
pub fn slash_query(value: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::slash_query(value)?;
        crate::js::to_json(&out)
    })
}

/// `menuEntries`.
#[napi(js_name = "menuEntries")]
pub fn menu_entries(offer: String, query: String, picked: String) -> napi::Result<String> {
    crate::run(move || {
        let offer = crate::js::from_json(&offer)?;
        let picked = crate::js::from_json(&picked)?;
        let out = port::menu_entries(offer, query, picked)?;
        crate::js::to_json(&out)
    })
}

/// `formChoice`.
#[napi(js_name = "formChoice")]
pub fn form_choice(field: String, value: String, option: String) -> napi::Result<String> {
    crate::run(move || {
        let field = crate::js::from_json(&field)?;
        let value = crate::js::from_json(&value)?;
        let out = port::form_choice(field, value, option)?;
        crate::js::to_json(&out)
    })
}

/// `formActive`.
#[napi(js_name = "formActive")]
pub fn form_active(f: String, values: String) -> napi::Result<bool> {
    crate::run(move || {
        let f = crate::js::from_json(&f)?;
        let values = crate::js::from_json(&values)?;
        let out = port::form_active(f, values)?;
        Ok(out)
    })
}

/// `formAnswer`.
#[napi(js_name = "formAnswer")]
pub fn form_answer(fields: String, values: String) -> napi::Result<String> {
    crate::run(move || {
        let fields = crate::js::from_json(&fields)?;
        let values = crate::js::from_json(&values)?;
        let out = port::form_answer(fields, values)?;
        crate::js::to_json(&out)
    })
}

/// `formReady`.
#[napi(js_name = "formReady")]
pub fn form_ready(fields: String, values: String) -> napi::Result<bool> {
    crate::run(move || {
        let fields = crate::js::from_json(&fields)?;
        let values = crate::js::from_json(&values)?;
        let out = port::form_ready(fields, values)?;
        Ok(out)
    })
}

/// `splitRecommended`.
#[napi(js_name = "splitRecommended")]
pub fn split_recommended(label: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::split_recommended(label)?;
        crate::js::to_json(&out)
    })
}

/// `agentFonts`.
#[napi(js_name = "agentFonts")]
pub fn agent_fonts() -> napi::Result<String> {
    crate::run(move || {
        let out = port::agent_fonts()?;
        crate::js::to_json(&out)
    })
}

/// `agentFontVars`.
#[napi(js_name = "agentFontVars")]
pub fn agent_font_vars(id: String) -> napi::Result<String> {
    crate::run(move || {
        let out = port::agent_font_vars(id)?;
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

static S_PLAIN_ERROR_0: wire::Schema = wire::Schema::Dyn;

/// `plainError` over the binary wire.
#[napi(js_name = "plainErrorWire")]
pub fn plain_error_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "fromEngineFilesWire")]
pub fn from_engine_files_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let value: serde_json::Value = wire::read_value(r, &S_FROM_ENGINE_FILES_0)?;
        let out = &port::from_engine_files(value)?;
        wire::write_value(w, out, &S_FROM_ENGINE_FILES_OUT)?;
        Ok(())
    })
}

static S_MODES_OUT: wire::Schema = wire::Schema::Dyn;

/// `modes` over the binary wire.
#[napi(js_name = "modesWire")]
pub fn modes_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::modes()?;
        wire::write_value(w, out, &S_MODES_OUT)?;
        Ok(())
    })
}

/// `modeLabel` over the binary wire.
#[napi(js_name = "modeLabelWire")]
pub fn mode_label_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let id: String = r.string16()?;
        let out = &port::mode_label(id)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_WITH_CHANGES_0: wire::Schema = wire::Schema::Dyn;
static S_WITH_CHANGES_1: wire::Schema = wire::Schema::Dyn;
static S_WITH_CHANGES_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `withChanges` over the binary wire.
#[napi(js_name = "withChangesWire")]
pub fn with_changes_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "fromHistoryWire")]
pub fn from_history_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let messages: serde_json::Value = wire::read_value(r, &S_FROM_HISTORY_0)?;
        let out = &port::from_history(messages)?;
        wire::write_value(w, out, &S_FROM_HISTORY_OUT)?;
        Ok(())
    })
}

static S_FROM_INBOX_0: wire::Schema = wire::Schema::Dyn;
static S_FROM_INBOX_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `fromInbox` over the binary wire.
#[napi(js_name = "fromInboxWire")]
pub fn from_inbox_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let list: serde_json::Value = wire::read_value(r, &S_FROM_INBOX_0)?;
        let out = &port::from_inbox(list)?;
        wire::write_value(w, out, &S_FROM_INBOX_OUT)?;
        Ok(())
    })
}

static S_IS_QUEUED_0: wire::Schema = wire::Schema::Dyn;

/// `isQueued` over the binary wire.
#[napi(js_name = "isQueuedWire")]
pub fn is_queued_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "clearSubmittedWire")]
pub fn clear_submitted_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "currentTrustReportWire")]
pub fn current_trust_report_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "snapshotEventsWire")]
pub fn snapshot_events_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "reconnectNewWire")]
pub fn reconnect_new_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::reconnect_new()?;
        wire::write_value(w, out, &S_RECONNECT_NEW_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_BEGIN_0: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_BEGIN_OUT: wire::Schema = wire::Schema::Dyn;

/// `reconnectBegin` over the binary wire.
#[napi(js_name = "reconnectBeginWire")]
pub fn reconnect_begin_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_RECONNECT_BEGIN_0)?;
        let out = &port::reconnect_begin(state)?;
        wire::write_value(w, out, &S_RECONNECT_BEGIN_OUT)?;
        Ok(())
    })
}

static S_RECONNECT_INVALIDATE_0: wire::Schema = wire::Schema::Dyn;
static S_RECONNECT_INVALIDATE_OUT: wire::Schema = wire::Schema::Dyn;

/// `reconnectInvalidate` over the binary wire.
#[napi(js_name = "reconnectInvalidateWire")]
pub fn reconnect_invalidate_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "reconnectReceiveWire")]
pub fn reconnect_receive_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "reconnectInstallWire")]
pub fn reconnect_install_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "repairNewWire")]
pub fn repair_new_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::repair_new()?;
        wire::write_value(w, out, &S_REPAIR_NEW_OUT)?;
        Ok(())
    })
}

static S_REPAIR_DELTA_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_DELTA_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairDelta` over the binary wire.
#[napi(js_name = "repairDeltaWire")]
pub fn repair_delta_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "repairRequestWire")]
pub fn repair_request_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "repairBeginWire")]
pub fn repair_begin_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_BEGIN_0)?;
        let out = &port::repair_begin(state)?;
        wire::write_value(w, out, &S_REPAIR_BEGIN_OUT)?;
        Ok(())
    })
}

static S_REPAIR_COMPLETE_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_COMPLETE_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairComplete` over the binary wire.
#[napi(js_name = "repairCompleteWire")]
pub fn repair_complete_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "repairFailedWire")]
pub fn repair_failed_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "repairDisposeWire")]
pub fn repair_dispose_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let state: serde_json::Value = wire::read_value(r, &S_REPAIR_DISPOSE_0)?;
        let out = &port::repair_dispose(state)?;
        wire::write_value(w, out, &S_REPAIR_DISPOSE_OUT)?;
        Ok(())
    })
}

static S_REPAIR_FIRE_0: wire::Schema = wire::Schema::Dyn;
static S_REPAIR_FIRE_OUT: wire::Schema = wire::Schema::Dyn;

/// `repairFire` over the binary wire.
#[napi(js_name = "repairFireWire")]
pub fn repair_fire_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "applyEventWire")]
pub fn apply_event_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_APPLY_EVENT_0)?;
        let e: serde_json::Value = wire::read_value(r, &S_APPLY_EVENT_1)?;
        let out = &port::apply_event(items, e)?;
        wire::write_value(w, out, &S_APPLY_EVENT_OUT)?;
        Ok(())
    })
}

/// `approvalTitle` over the binary wire.
#[napi(js_name = "approvalTitleWire")]
pub fn approval_title_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let action: String = r.string16()?;
        let out = &port::approval_title(action)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_TOOL_SUBJECT_1: wire::Schema = wire::Schema::Dyn;
static S_TOOL_SUBJECT_OUT: wire::Schema = wire::Schema::Dyn;

/// `toolSubject` over the binary wire.
#[napi(js_name = "toolSubjectWire")]
pub fn tool_subject_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "undoBlockedWire")]
pub fn undo_blocked_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_UNDO_BLOCKED_0)?;
        let out = &port::undo_blocked(items)?;
        wire::write_value(w, out, &S_UNDO_BLOCKED_OUT)?;
        Ok(())
    })
}

static S_MODEL_PROVIDERS_0: wire::Schema = wire::Schema::Dyn;
static S_MODEL_PROVIDERS_OUT: wire::Schema = wire::Schema::Dyn;

/// `modelProviders` over the binary wire.
#[napi(js_name = "modelProvidersWire")]
pub fn model_providers_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "matchModelsWire")]
pub fn match_models_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let models: serde_json::Value = wire::read_value(r, &S_MATCH_MODELS_0)?;
        let provider: String = r.string16()?;
        let query: String = r.string16()?;
        let out = &port::match_models(models, provider, query)?;
        wire::write_value(w, out, &S_MATCH_MODELS_OUT)?;
        Ok(())
    })
}

/// `folderName` over the binary wire.
#[napi(js_name = "folderNameWire")]
pub fn folder_name_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let folder: String = r.string16()?;
        let out = &port::folder_name(folder)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_BLOCKS_0: wire::Schema = wire::Schema::Dyn;
static S_BLOCKS_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Dyn);

/// `blocks` over the binary wire.
#[napi(js_name = "blocksWire")]
pub fn blocks_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_BLOCKS_0)?;
        let out = &port::blocks(items)?;
        wire::write_value(w, out, &S_BLOCKS_OUT)?;
        Ok(())
    })
}

/// `stepKind` over the binary wire.
#[napi(js_name = "stepKindWire")]
pub fn step_kind_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let name: String = r.string16()?;
        let out = &port::step_kind(name)?;
        w.string16(out);
        Ok(())
    })
}

static S_STEPS_PARTS_0: wire::Schema = wire::Schema::Dyn;
static S_STEPS_PARTS_OUT: wire::Schema = wire::Schema::List(&wire::Schema::Obj(&[
    ("kind", wire::Schema::Str16),
    ("text", wire::Schema::Str16),
]));

/// `stepsParts` over the binary wire.
#[napi(js_name = "stepsPartsWire")]
pub fn steps_parts_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_STEPS_PARTS_0)?;
        let out = &port::steps_parts(tools)?;
        wire::write_value(w, out, &S_STEPS_PARTS_OUT)?;
        Ok(())
    })
}

static S_FAILED_NOTE_0: wire::Schema = wire::Schema::Dyn;

/// `failedNote` over the binary wire.
#[napi(js_name = "failedNoteWire")]
pub fn failed_note_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let tools: serde_json::Value = wire::read_value(r, &S_FAILED_NOTE_0)?;
        let out = &port::failed_note(tools)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_STEPS_SUMMARY_0: wire::Schema = wire::Schema::Dyn;

/// `stepsSummary` over the binary wire.
#[napi(js_name = "stepsSummaryWire")]
pub fn steps_summary_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "latestTodosWire")]
pub fn latest_todos_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let items: serde_json::Value = wire::read_value(r, &S_LATEST_TODOS_0)?;
        let out = &port::latest_todos(items)?;
        wire::write_value(w, out, &S_LATEST_TODOS_OUT)?;
        Ok(())
    })
}

static S_PARSE_SKILL_FILE_OUT: wire::Schema = wire::Schema::Dyn;

/// `parseSkillFile` over the binary wire.
#[napi(js_name = "parseSkillFileWire")]
pub fn parse_skill_file_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let text: String = r.string16()?;
        let file: String = r.string16()?;
        let out = &port::parse_skill_file(text, file)?;
        wire::write_value(w, out, &S_PARSE_SKILL_FILE_OUT)?;
        Ok(())
    })
}

static S_SLASH_QUERY_OUT: wire::Schema = wire::Schema::Dyn;

/// `slashQuery` over the binary wire.
#[napi(js_name = "slashQueryWire")]
pub fn slash_query_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "menuEntriesWire")]
pub fn menu_entries_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "formChoiceWire")]
pub fn form_choice_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "formActiveWire")]
pub fn form_active_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "formAnswerWire")]
pub fn form_answer_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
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
#[napi(js_name = "formReadyWire")]
pub fn form_ready_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let fields: serde_json::Value = wire::read_value(r, &S_FORM_READY_0)?;
        let values: serde_json::Value = wire::read_value(r, &S_FORM_READY_1)?;
        let out = &port::form_ready(fields, values)?;
        wire::write_dyn(w, &serde_json::to_value(out).map_err(|e| e.to_string())?);
        Ok(())
    })
}

static S_SPLIT_RECOMMENDED_OUT: wire::Schema = wire::Schema::Dyn;

/// `splitRecommended` over the binary wire.
#[napi(js_name = "splitRecommendedWire")]
pub fn split_recommended_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let label: String = r.string16()?;
        let out = &port::split_recommended(label)?;
        wire::write_value(w, out, &S_SPLIT_RECOMMENDED_OUT)?;
        Ok(())
    })
}

static S_AGENT_FONTS_OUT: wire::Schema = wire::Schema::Dyn;

/// `agentFonts` over the binary wire.
#[napi(js_name = "agentFontsWire")]
pub fn agent_fonts_wire() -> napi::Result<f64> {
    wire_io(|_r, w| {
        let out = &port::agent_fonts()?;
        wire::write_value(w, out, &S_AGENT_FONTS_OUT)?;
        Ok(())
    })
}

static S_AGENT_FONT_VARS_OUT: wire::Schema = wire::Schema::Map16(&wire::Schema::Str16);

/// `agentFontVars` over the binary wire.
#[napi(js_name = "agentFontVarsWire")]
pub fn agent_font_vars_wire() -> napi::Result<f64> {
    wire_io(|r, w| {
        let id: String = r.string16()?;
        let out = &port::agent_font_vars(id)?;
        wire::write_value(w, out, &S_AGENT_FONT_VARS_OUT)?;
        Ok(())
    })
}
