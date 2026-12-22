//! The Rust port of `original/vendor/bridge/identity.js` (45 of 45 exports).
//!
//! Slices: `versions` (versions/catalog/cache), `schema` (source schema +
//! tool extraction), `recipe` (extract/apply/accessors/state), and
//! `cutover` (the 15 env/clock/network/CSPRNG/void exports that stayed in
//! JS under the napi scaffold, now native in-process over injectable
//! env/clock/fetcher/RNG traits). The napi bindings in `lib.rs` still
//! expose only the original 30 recorded exports, so the recorded
//! diff/gate evidence is unchanged; the 15 are Rust-library API
//! (`port::cutover`, re-exported below), not napi exports. Module state
//! mirrors the JS module-level `let`s, initialised to the shipped
//! defaults; the boot cache warm-start runs once via
//! `cutover::boot_warm_start` (auto-invoked by the cutover exports, as
//! JS runs it at import). With `OPENCODE_CACHE_DIR=off` it is a no-op,
//! which is the recorded environment.

#![forbid(unsafe_code)]

pub mod cutover;
pub(crate) mod recipe;
pub(crate) mod schema;
pub(crate) mod versions;

pub use cutover::{
    __reset, __set_last_check_time, __set_session_prefix, __set_tool_profile, Clock, Csprng, Deps,
    Env, FetchResponse, Fetcher, ReqwestFetcher, Rng, SystemClock, SystemEnv, boot_warm_start,
    boot_warm_start_with, create_id, create_id_with, create_session_id, create_session_id_with,
    ensure_fresh, ensure_fresh_with, extract_catalog, extract_catalog_with, get_tool_list,
    get_tool_list_with, on_gate_rejection, on_gate_rejection_with, refresh, refresh_with,
    resolve_release, resolve_release_with, select_version, select_version_with, source_ref,
    source_ref_with, write_cached_source, write_cached_source_with,
};

use serde_json::{Map, Value};
use std::sync::Mutex;

// Exported signatures live here (rust-anything refresh binds these);
// implementations are in the slice modules.
pub fn parse_versions(text: Value) -> Result<Value, String> {
    versions::parse_versions(text)
}
pub fn sort_versions(list: Value) -> Result<Value, String> {
    versions::sort_versions(list)
}
pub fn compare_versions(a: Value, b: Value) -> Result<Value, String> {
    versions::compare_versions(a, b)
}
pub fn parse_version_floor(message: Value) -> Result<Value, String> {
    versions::parse_version_floor(message)
}
pub fn parse_catalog_data(json: Value) -> Result<Value, String> {
    versions::parse_catalog_data(json)
}
pub fn read_cached_source(expected_ref: Value) -> Result<Value, String> {
    versions::read_cached_source(expected_ref)
}
pub fn is_ip_abuse_rejection(status: Value, err_msg: Value) -> Result<Value, String> {
    versions::is_ip_abuse_rejection(status, err_msg)
}
pub fn extract_tool_from_source(source: Value, fallback_name: Value) -> Result<Value, String> {
    schema::extract_tool_from_source(source, fallback_name)
}
pub fn parse_schema_expr(expr: Value, source: Value) -> Result<Value, String> {
    schema::parse_schema_expr(expr, source)
}
pub fn parse_field_schema(
    expr: Value,
    source: Value,
    vars: Value,
    depth: Option<f64>,
) -> Result<Value, String> {
    schema::parse_field_schema(expr, source, vars, depth)
}
pub fn extract_tool_names(files: Value) -> Result<Value, String> {
    recipe::extract_tool_names(files)
}
pub fn extract_tool_overrides(files: Value) -> Result<Value, String> {
    recipe::extract_tool_overrides(files)
}
pub fn extract_recipe(files: Value) -> Result<Value, String> {
    recipe::extract_recipe(files)
}
pub fn build_user_agent(next: Value) -> Result<Value, String> {
    recipe::build_user_agent(next)
}
pub fn apply_recipe(update: Value, tag: Value, arg2: Value) -> Result<Value, String> {
    recipe::apply_recipe(update, tag, arg2)
}
pub fn get_user_agent() -> Result<Value, String> {
    recipe::get_user_agent()
}
pub fn get_recipe() -> Result<Value, String> {
    recipe::get_recipe()
}
pub fn get_tools() -> Result<Value, String> {
    recipe::get_tools()
}
pub fn get_header_names() -> Result<Value, String> {
    recipe::get_header_names()
}
pub fn get_unsent_headers() -> Result<Value, String> {
    recipe::get_unsent_headers()
}
pub fn get_tool_names() -> Result<Value, String> {
    recipe::get_tool_names()
}
pub fn get_free_models() -> Result<Value, String> {
    recipe::get_free_models()
}
pub fn get_catalog_verdict(model_id: Value) -> Result<Value, String> {
    recipe::get_catalog_verdict(model_id)
}
pub fn get_model_facts(model_id: Value) -> Result<Value, String> {
    recipe::get_model_facts(model_id)
}
pub fn apply_tool_overrides(names: Value, model_id: Value) -> Result<Value, String> {
    recipe::apply_tool_overrides(names, model_id)
}
pub fn resolve_model_alias(name: Value) -> Result<Value, String> {
    recipe::resolve_model_alias(name)
}
pub fn get_endpoints(model_id: Value) -> Result<Value, String> {
    recipe::get_endpoints(model_id)
}
pub fn build_gate_headers(ctx: Value) -> Result<Value, String> {
    recipe::build_gate_headers(ctx)
}
pub fn get_session_prefix() -> Result<Value, String> {
    recipe::get_session_prefix()
}
pub fn get_state() -> Result<Value, String> {
    recipe::get_state()
}

pub(crate) const DEFAULT_RECIPE_JSON: &str = r##"{"channel": "latest", "version": "2.6.3", "client": "cli", "sessionPrefix": "ses_", "sessionCharset": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "sessionLength": 26, "sessionMultiplier": 4096, "userAgentTemplate": "opencode/${app.channel}/${app.version}/${app.name}", "chatUrl": "https://opencode.ai/inference/openai/v1/chat/completions", "responsesUrl": "https://opencode.ai/inference/openai/v1/responses", "modelsUrl": "https://opencode.ai/inference/openai/v1/models", "catalogBase": "https://opencode.ai", "headers": ["x-opencode-session-id", "x-session-affinity", "X-Session-Id", "User-Agent", "x-opencode-project", "x-opencode-session", "x-opencode-client"]}"##;
pub(crate) const DEFAULT_TOOLS_JSON: &str = r##"{"read": {"description": "Read the contents of a file or directory. Supports text files, images, and PDFs. Each text line is prefixed by its 1-based line number as <line>: <content>. The prefix is for reference and is not part of the file content. Directory entries are returned one per line. Use offset and limit to read large files or directories in sections. Prefer one larger read over many small slices, and use grep to find specific content in large files.", "parameters": {"type": "object", "properties": {"path": {"type": "string", "description": "File or directory to read"}, "offset": {"type": "integer", "description": "The line or directory entry to start reading from (1-based)"}, "limit": {"type": "integer", "minimum": 0, "description": "The maximum number of lines or directory entries to read (defaults to and capped at 2000)"}}, "required": ["path"], "additionalProperties": false}}, "shell": {"description": "Execute a shell command and return its output. Commands run on Linux using bash. Quote file paths containing spaces or special characters. Prefer dedicated tools over shell commands when possible. When output is large, the full result is saved to a file and a truncated preview is returned. Rely on automatic truncation unless filtering the output is more useful. Commands still running after their timeout move to the background. Background commands return immediately, and you will be notified when they complete. The current session ID is available in the OPENCODE_SESSION_ID environment variable.", "parameters": {"type": "object", "properties": {"command": {"type": "string", "description": "Shell command string to execute"}, "workdir": {"type": "string", "description": "Working directory to execute the command in. Defaults to the current working directory. When possible, avoid changing directories in the command and set the working directory here instead."}, "timeout": {"type": "integer", "minimum": 0, "description": "Optional timeout in milliseconds. The foreground wait defaults to 120000 and is capped at 600000 (10 minutes). After that, the command moves to the background and you will be notified when it finishes. With background: true, an explicit timeout stops the command."}, "background": {"type": "boolean", "description": "Run the command in the background and return immediately (useful for dev servers and long-running builds). You do not need to use '&' at the end of the command when using this parameter. You will be notified when it completes. DO NOT poll for completion."}}, "required": ["command"], "additionalProperties": false}}}"##;

/// Bridge 2.6.3 catalog endpoints (identity.js `CATALOG_URL` /
/// `CATALOG_FALLBACK_URL`): the v2.0 catalog is primary; the legacy
/// catalog is fetched only when the v2.0 URL answers 404/410 and no
/// `OPENCODE_CATALOG_URL` override is set (see cutover::fetch_catalog_json).
pub const DEFAULT_CATALOG_URL: &str = "https://models.opencode.ai/experimental/v2.0/api.json?type=chat,decision,image,video,realtime,embedding,transcription,speech&include=openai-codex,openai-chatgpt";
pub const CATALOG_FALLBACK_URL: &str = "https://models.opencode.ai/api.json";

/// `CATALOG_URL`: `OPENCODE_CATALOG_URL` (empty is falsy) or the v2.0 default.
pub fn catalog_url() -> String {
    match std::env::var("OPENCODE_CATALOG_URL") {
        Ok(v) if !v.is_empty() => v,
        _ => DEFAULT_CATALOG_URL.to_string(),
    }
}

pub(crate) fn default_recipe() -> Value {
    serde_json::from_str(DEFAULT_RECIPE_JSON).unwrap_or(Value::Null)
}
pub(crate) fn default_tools() -> Value {
    serde_json::from_str(DEFAULT_TOOLS_JSON).unwrap_or(Value::Null)
}

/// JS module-level state (identity.js:274-329, 546-551).
pub(crate) struct State {
    pub recipe: Value,
    pub tool_profile: Value, // null until applied
    pub tool_profile_source: String,
    pub tool_profile_version: Value,
    pub tool_profile_ref: Value,
    pub tool_names: Vec<Value>,
    pub model_endpoints: Map<String, Value>,
    pub free_models: Vec<Value>,
    pub catalog_verdicts: Map<String, Value>,
    pub model_families: Map<String, Value>,
    pub model_facts: Map<String, Value>,
    pub tool_overrides: Value,
    pub dynamic_descriptions: Value,
    pub optional_headers: Vec<Value>,
    pub last_source_tag: Value,
    pub state_epoch: i64,
    pub last_check_time: Value,
    pub last_forced_refresh_time: Value,
    pub version_floor: Value,
    pub last_refresh_error: Value,
    pub last_release: Value,
    pub last_available: Value,
    pub schema_corpus: Option<String>,
    pub schema_vars: Option<Value>,
    pub schema_modules: Option<Vec<(String, String)>>,
    // --- cutover state (identity.js:300-328, 2248-2251) ---
    pub known_plugins: Vec<String>,
    pub refresh_in_flight: bool,
    pub refresh_in_flight_forced: bool,
    pub refresh_gen: i64,
    pub last_synced_source: Option<SyncedSource>,
    pub last_timestamp: Value,
    pub counter: i64,
    pub rand_pool: Vec<u8>,
    pub rand_pool_offset: usize,
    pub boot_done: bool,
}

/// `lastSyncedSource` (identity.js:328): the extracted recipe for a ref,
/// remembered with the fetch implementation that produced it. JS compares
/// `fetchRef === global.fetch`; here `fetch_id` is the identity of the
/// injected [`cutover::Fetcher`] (the production `Deps` is cached, so its
/// id is stable across calls).
pub(crate) struct SyncedSource {
    pub ref_: String,
    pub extracted: Value,
    pub fetch_id: usize,
}

/// Tool plugin basenames seeded at module load (identity.js:300-315).
pub(crate) const KNOWN_PLUGINS: [&str; 14] = [
    "edit",
    "glob",
    "grep",
    "mcp-resource",
    "opencode",
    "patch",
    "question",
    "read",
    "shell",
    "skill",
    "subagent",
    "webfetch",
    "websearch",
    "write",
];

/// `RAND_POOL_SIZE` (identity.js:2250): 14 random chars per id, 256 ids.
pub(crate) const RAND_POOL_SIZE: usize = 14 * 256;

impl State {
    fn new() -> Self {
        let recipe = default_recipe();
        let version = get(&recipe, "version");
        State {
            recipe,
            tool_profile: Value::Null,
            tool_profile_source: "default".to_string(),
            tool_profile_version: version,
            tool_profile_ref: Value::Null,
            tool_names: Vec::new(),
            model_endpoints: Map::new(),
            free_models: Vec::new(),
            catalog_verdicts: Map::new(),
            model_families: Map::new(),
            model_facts: Map::new(),
            tool_overrides: Value::Null,
            dynamic_descriptions: Value::Null,
            optional_headers: Vec::new(),
            last_source_tag: Value::Null,
            state_epoch: 0,
            last_check_time: Value::from(0),
            last_forced_refresh_time: Value::from(0),
            version_floor: Value::Null,
            last_refresh_error: Value::Null,
            last_release: Value::Null,
            last_available: Value::Null,
            schema_corpus: None,
            schema_vars: None,
            schema_modules: None,
            known_plugins: KNOWN_PLUGINS.iter().map(|s| s.to_string()).collect(),
            refresh_in_flight: false,
            refresh_in_flight_forced: false,
            refresh_gen: 0,
            last_synced_source: None,
            last_timestamp: Value::from(0),
            counter: 0,
            rand_pool: vec![0u8; RAND_POOL_SIZE],
            rand_pool_offset: RAND_POOL_SIZE,
            boot_done: false,
        }
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// Serializes tests that mutate module state across slices (schema
/// corpus vs cutover refresh extraction, etc.).
#[cfg(test)]
pub(crate) static STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard.get_or_insert_with(State::new);
    f(state)
}

// --- JS value helpers -------------------------------------------------------

pub(crate) fn is_undefined(v: &Value) -> bool {
    crate::js::is_undefined(v)
}
pub(crate) fn undefined() -> Value {
    crate::js::undefined()
}

/// JS truthiness.
pub(crate) fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(0.0);
            f != 0.0 && !f.is_nan()
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(_) => !is_undefined(v) && !is_num_marker(v, "NaN"),
    }
}

pub(crate) fn is_num_marker(v: &Value, kind: &str) -> bool {
    v.as_object()
        .and_then(|o| o.get("$num"))
        .and_then(Value::as_str)
        == Some(kind)
}

/// Numeric value incl. `$num` markers; None if not a JS number.
pub(crate) fn as_f64(v: &Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return Some(n);
    }
    match v.as_object()?.get("$num")?.as_str()? {
        "NaN" => Some(f64::NAN),
        "Infinity" => Some(f64::INFINITY),
        "-Infinity" => Some(f64::NEG_INFINITY),
        "-0" => Some(-0.0),
        _ => None,
    }
}

/// `obj[key]` for plain data; undefined when absent / not an object.
/// Callers that must throw on null/undefined check before calling.
pub(crate) fn get(v: &Value, key: &str) -> Value {
    match v {
        Value::Object(o) => o.get(key).cloned().unwrap_or_else(undefined),
        Value::Array(a) => {
            if key == "length" {
                Value::from(a.len())
            } else if let Ok(i) = key.parse::<usize>() {
                a.get(i).cloned().unwrap_or_else(undefined)
            } else {
                undefined()
            }
        }
        Value::String(s) => {
            if key == "length" {
                Value::from(s.encode_utf16().count())
            } else {
                undefined()
            }
        }
        _ => undefined(),
    }
}

/// JS `String(v)`.
pub(crate) fn js_string(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => crate::js::number_to_string(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(|e| {
                if e.is_null() || is_undefined(e) {
                    String::new()
                } else {
                    js_string(e)
                }
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => {
            if is_undefined(v) {
                "undefined".to_string()
            } else if let Some(f) = as_f64(v) {
                crate::js::number_to_string(f)
            } else {
                "[object Object]".to_string()
            }
        }
    }
}

/// JS `Number(v)`.
pub(crate) fn js_number(v: &Value) -> f64 {
    match v {
        Value::Null => 0.0,
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => parse_js_number_str(s),
        Value::Array(a) => {
            if a.is_empty() {
                0.0
            } else if a.len() == 1 {
                js_number(&a[0])
            } else {
                f64::NAN
            }
        }
        Value::Object(_) => as_f64(v).unwrap_or(f64::NAN),
    }
}

pub(crate) fn parse_js_number_str(s: &str) -> f64 {
    let t = s.trim();
    if t.is_empty() {
        return 0.0;
    }
    if t == "Infinity" || t == "+Infinity" {
        return f64::INFINITY;
    }
    if t == "-Infinity" {
        return f64::NEG_INFINITY;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16)
            .map(|n| n as f64)
            .unwrap_or(f64::NAN);
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// JS `typeof` for plain data ("object" for null/arrays).
pub(crate) fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "object",
        Value::Object(_) => {
            if is_undefined(v) {
                "undefined"
            } else if as_f64(v).is_some() {
                "number"
            } else {
                "object"
            }
        }
    }
}

pub(crate) fn is_plain_object(v: &Value) -> bool {
    matches!(v, Value::Object(_)) && !is_undefined(v) && as_f64(v).is_none()
}

/// `Object.entries` order: integer-like keys ascending first, then insertion.
pub(crate) fn js_entries(o: &Map<String, Value>) -> Vec<(String, Value)> {
    let mut ints: Vec<(u64, String, Value)> = Vec::new();
    let mut rest: Vec<(String, Value)> = Vec::new();
    for (k, v) in o {
        if let Ok(n) = k.parse::<u64>()
            && n.to_string() == *k
            && n < 4_294_967_295
        {
            ints.push((n, k.clone(), v.clone()));
            continue;
        }
        rest.push((k.clone(), v.clone()));
    }
    ints.sort_by_key(|(n, _, _)| *n);
    ints.into_iter()
        .map(|(_, k, v)| (k, v))
        .chain(rest)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn js_keys(v: &Value) -> Vec<String> {
    match v {
        Value::Object(o) => js_entries(o).into_iter().map(|(k, _)| k).collect(),
        Value::Array(a) => (0..a.len()).map(|i| i.to_string()).collect(),
        Value::String(s) => (0..s.encode_utf16().count())
            .map(|i| i.to_string())
            .collect(),
        _ => Vec::new(),
    }
}

/// `JSON.stringify(v)`; None where JS returns undefined.
pub(crate) fn json_stringify(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("null".to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if f.is_finite() {
                Some(crate::js::number_to_string(f))
            } else {
                Some("null".to_string())
            }
        }
        Value::String(s) => Some(serde_json::to_string(s).unwrap_or_default()),
        Value::Array(a) => {
            let parts: Vec<String> = a
                .iter()
                .map(|e| json_stringify(e).unwrap_or_else(|| "null".to_string()))
                .collect();
            Some(format!("[{}]", parts.join(",")))
        }
        Value::Object(o) => {
            if is_undefined(v) {
                return None;
            }
            if let Some(f) = as_f64(v) {
                return if f.is_finite() {
                    Some(crate::js::number_to_string(f))
                } else {
                    Some("null".to_string())
                };
            }
            let parts: Vec<String> = js_entries(o)
                .into_iter()
                .filter_map(|(k, val)| {
                    json_stringify(&val)
                        .map(|s| format!("{}:{}", serde_json::to_string(&k).unwrap_or_default(), s))
                })
                .collect();
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// identity.js `stableStringify` (330-335), bug-for-bug: JSON.stringify of
/// undefined is JS-undefined, which string-concatenates as "undefined".
pub(crate) fn stable_stringify(v: &Value) -> String {
    if !truthy(v) || type_of(v) != "object" {
        return json_stringify(v).unwrap_or_else(|| "undefined".to_string());
    }
    match v {
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(stable_stringify).collect::<Vec<_>>().join(",")
        ),
        Value::Object(o) => {
            let mut keys: Vec<String> = js_entries(o).into_iter().map(|(k, _)| k).collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        stable_stringify(&get(v, k))
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        _ => json_stringify(v).unwrap_or_else(|| "undefined".to_string()),
    }
}

/// identity.js `clampString` (337-339): length is UTF-16 units.
pub(crate) fn clamp_string(v: &Value, max: usize) -> Option<String> {
    let s = v.as_str()?;
    let len = s.encode_utf16().count();
    if len > 0 && len <= max {
        Some(s.to_string())
    } else {
        None
    }
}

pub(crate) fn num_value(f: f64) -> Value {
    crate::js::number(f)
}

/// Error for reading a property of null/undefined, V8 wording.
pub(crate) fn null_prop_error(v: &Value, prop: &str) -> Option<String> {
    if v.is_null() {
        Some(format!(
            "TypeError: Cannot read properties of null (reading '{prop}')"
        ))
    } else if is_undefined(v) {
        Some(format!(
            "TypeError: Cannot read properties of undefined (reading '{prop}')"
        ))
    } else {
        None
    }
}
