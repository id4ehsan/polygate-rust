//! The built-in tools (7 gateway + native Files/browser presets) (original `BUILTIN`). Definitions are ported
//! verbatim; execution needs gateway state (models/routes/logbook), so it
//! sits behind [`BuiltinProvider`] for the coordinator to implement over
//! backend-rs. No provider = tool error, never fabricated data.

use crate::types::McpTool;
use async_trait::async_trait;
use serde_json::{json, Value};

fn object(properties: Value, required: Option<&[&str]>) -> Value {
    let mut v = json!({"type": "object", "properties": properties});
    if let Some(r) = required {
        v["required"] = json!(r);
    }
    v
}

fn def(name: &str, title: &str, description: &str, schema: Value, annotations: Value) -> McpTool {
    McpTool {
        name: name.into(),
        title: Some(title.into()),
        description: Some(description.into()),
        input_schema: Some(schema),
        output_schema: None,
        annotations: Some(annotations),
        extra: Default::default(),
    }
}

pub fn builtin_defs() -> Vec<McpTool> {
    vec![
        def("gateway_status", "Gateway status",
            "Polygate at a glance: version, whether it can serve a request right now, the queue, and how many models, routes and MCP servers are usable.",
            object(json!({}), None), json!({"readOnlyHint": true})),
        def("list_models", "List models",
            "The models Polygate knows, best first, with their health. Filter by state or provider.",
            object(json!({
                "state": {"type": "string", "enum": ["available", "cooldown", "unchecked", "unavailable"], "description": "Only models in this state"},
                "provider": {"type": "string", "description": "Only this provider, for example opencode or kilo"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "At most this many (default 100)"}
            }), None), json!({"readOnlyHint": true})),
        def("list_routes", "List network routes",
            "The network routes requests can take (direct, proxies, proxy pool, WARP, relays) and their health.",
            object(json!({}), None), json!({"readOnlyHint": true})),
        def("test_route", "Test a route",
            "Sends a real test request through one network route and reports whether it reached the provider and how fast.",
            object(json!({
                "route": {"type": "string", "description": "Route id or name, as list_routes shows"},
                "provider": {"type": "string", "description": "Provider to test against (default: the first that route serves)"}
            }), Some(&["route"])), json!({"readOnlyHint": false, "openWorldHint": true})),
        def("recent_errors", "Recent errors",
            "Warnings and errors from the Polygate log, newest first: refused requests, models resting, routes failing, MCP servers disconnecting.",
            object(json!({
                "minutes": {"type": "integer", "minimum": 1, "maximum": 10080, "description": "How far back (default 60)"},
                "source": {"type": "string", "description": "Only this part, for example requests, models, routes, warp, mcp"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100}
            }), None), json!({"readOnlyHint": true})),
        def("read_logs", "Read the log",
            "Searches the Polygate log (the same entries as the Logs page).",
            object(json!({
                "search": {"type": "string", "description": "Text to look for"},
                "level": {"type": "string", "enum": ["info", "warn", "error"]},
                "source": {"type": "string"},
                "minutes": {"type": "integer", "minimum": 1, "maximum": 10080, "description": "How far back (default 60)"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100}
            }), None), json!({"readOnlyHint": true})),
        def("list_mcp_servers", "List MCP servers",
            "The MCP servers this hub connects to, whether each is connected, and its tools.",
            object(json!({}), None), json!({"readOnlyHint": true})),
        // Native Rust Files preset (server-filesystem tool names),
        // sandboxed to POLYGATE_MCP_FILES_ROOT.
        def("list_allowed_directories", "List allowed directories", "Directories the native Files tools may access.", object(json!({}), None), json!({"readOnlyHint": true})),
        def("list_directory", "List directory", "List entries in a directory inside the Files root.", object(json!({"path": {"type": "string"}}), Some(&["path"])), json!({"readOnlyHint": true})),
        def("read_file", "Read file", "Read a text file inside the Files root.", object(json!({"path": {"type": "string"}}), Some(&["path"])), json!({"readOnlyHint": true})),
        def("write_file", "Write file", "Write a text file inside the Files root.", object(json!({"path": {"type": "string"}, "content": {"type": "string"}}), Some(&["path", "content"])), json!({"readOnlyHint": false})),
        def("create_directory", "Create directory", "Create a directory inside the Files root.", object(json!({"path": {"type": "string"}}), Some(&["path"])), json!({"readOnlyHint": false})),
        def("move_file", "Move file", "Move a file inside the Files root.", object(json!({"source": {"type": "string"}, "destination": {"type": "string"}}), Some(&["source", "destination"])), json!({"readOnlyHint": false})),
        def("get_file_info", "File info", "Metadata for a path inside the Files root.", object(json!({"path": {"type": "string"}}), Some(&["path"])), json!({"readOnlyHint": true})),
        def("search_files", "Search files", "Find files by name substring inside the Files root.", object(json!({"path": {"type": "string"}, "pattern": {"type": "string"}}), Some(&["path", "pattern"])), json!({"readOnlyHint": true})),
        // Native Rust browser preset (Playwright MCP tool names,
        // chromiumoxide core subset; target is a CSS selector).
        def("browser_navigate", "Navigate", "Navigate the native browser to a URL.", object(json!({"url": {"type": "string"}}), Some(&["url"])), json!({"readOnlyHint": false, "openWorldHint": true})),
        def("browser_navigate_back", "Navigate back", "Go back in browser history.", object(json!({}), None), json!({"readOnlyHint": false})),
        def("browser_snapshot", "Snapshot", "Visible text and interactive elements with selector hints.", object(json!({}), None), json!({"readOnlyHint": true})),
        def("browser_click", "Click", "Click element matching CSS selector target.", object(json!({"target": {"type": "string"}, "element": {"type": "string"}}), Some(&["target"])), json!({"readOnlyHint": false})),
        def("browser_type", "Type", "Type text into element matching CSS selector target.", object(json!({"target": {"type": "string"}, "text": {"type": "string"}, "submit": {"type": "boolean"}, "element": {"type": "string"}}), Some(&["target", "text"])), json!({"readOnlyHint": false})),
        def("browser_press_key", "Press key", "Press a key in the browser.", object(json!({"key": {"type": "string"}}), Some(&["key"])), json!({"readOnlyHint": false})),
        def("browser_evaluate", "Evaluate", "Evaluate JavaScript in the page.", object(json!({"function": {"type": "string"}}), Some(&["function"])), json!({"readOnlyHint": false})),
        def("browser_take_screenshot", "Screenshot", "PNG screenshot of the current page (base64).", object(json!({}), None), json!({"readOnlyHint": true})),
        def("browser_wait_for", "Wait", "Wait for text or a number of seconds.", object(json!({"text": {"type": "string"}, "time": {"type": "number"}}), None), json!({"readOnlyHint": true})),
        def("browser_close", "Close browser", "Close the native browser.", object(json!({}), None), json!({"readOnlyHint": false})),
    ]
}

/// Implemented by the coordinator over gateway state. `Err(message)` is
/// reported to the model as a tool error (`isError: true`), as in the
/// original.
#[async_trait]
pub trait BuiltinProvider: Send + Sync {
    async fn call(&self, name: &str, args: &Value) -> Result<Value, String>;
}

/// Default until wired: explicit error, no invented gateway data.
pub struct UnwiredBuiltins;
#[async_trait]
impl BuiltinProvider for UnwiredBuiltins {
    async fn call(&self, name: &str, _args: &Value) -> Result<Value, String> {
        Err(format!(
            "Built-in tool {name} is not wired to the gateway yet"
        ))
    }
}

/// Original `asResult`: text rendering + structuredContent (object form;
/// non-objects wrapped as `{items: …}` for pre-2026-07-28 peers).
pub fn as_result(data: Value) -> Value {
    let structured = if data.is_object() {
        data.clone()
    } else {
        json!({"items": data})
    };
    json!({
        "content": [{"type": "text", "text": serde_json::to_string_pretty(&data).unwrap_or_default()}],
        "structuredContent": structured,
    })
}

pub fn tool_error(message: &str) -> Value {
    json!({"content": [{"type": "text", "text": message}], "isError": true})
}
