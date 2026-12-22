//! Tool fingerprint merge + upstream payload construction
//! (server.js:811-1028, 1443-1528).

use crate::pure::*;
use crate::{IdentityProvider, TokenBudget, get, truthy};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub struct PreparedTools {
    pub tools: Vec<Value>,
    pub appended: Vec<String>,
    pub placeholder_note: String,
    pub alias_to_original: BTreeMap<String, String>,
    pub original_to_alias: BTreeMap<String, String>,
    /// wire name -> client name, insertion ordered.
    pub allowed_tools: Vec<(String, String)>,
}
impl PreparedTools {
    pub fn allowed_contains(&self, wire: &str) -> bool {
        self.allowed_tools.iter().any(|(w, _)| w == wire)
    }
    pub fn allowed_get(&self, wire: &str) -> Option<&str> {
        self.allowed_tools
            .iter()
            .find(|(w, _)| w == wire)
            .map(|(_, c)| c.as_str())
    }
}

fn is_exact_fingerprint_def(tool: &Value, key: &str, identity: &dyn IdentityProvider) -> bool {
    let tools = identity.tools();
    let Some(want) = get(&tools, key) else {
        return false;
    };
    if !tool.is_object() {
        return false;
    }
    let def = match get(tool, "function") {
        Some(f) if f.is_object() => f,
        _ => tool,
    };
    without_platform(get(def, "description").unwrap_or(&Value::Null))
        == without_platform(get(want, "description").unwrap_or(&Value::Null))
        && stable_stringify(get(def, "parameters").unwrap_or(&Value::Null))
            == stable_stringify(get(want, "parameters").unwrap_or(&Value::Null))
}

pub fn prepare_tools_with_fingerprint(
    client_tools: &Value,
    flat: bool,
    scope: Option<&str>,
    model_id: Option<&str>,
    identity: &dyn IdentityProvider,
) -> PreparedTools {
    let canonical = identity.tool_list(flat, scope, model_id);
    let fingerprint_names: Vec<String> = canonical
        .iter()
        .map(|t| {
            if flat {
                get(t, "name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into()
            } else {
                get(t, "function")
                    .and_then(|f| get(f, "name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .into()
            }
        })
        .collect();
    let empty = Vec::new();
    let client = client_tools.as_array().unwrap_or(&empty);
    if client.is_empty() {
        return PreparedTools {
            tools: canonical,
            placeholder_note: build_placeholder_note(&fingerprint_names),
            appended: fingerprint_names,
            alias_to_original: BTreeMap::new(),
            original_to_alias: BTreeMap::new(),
            allowed_tools: Vec::new(),
        };
    }
    let mut alias_to_original = BTreeMap::new();
    let mut original_to_alias = BTreeMap::new();
    let mut allowed_tools: Vec<(String, String)> = Vec::new();
    let mut normalized: Vec<Value> = Vec::new();
    let mut taken: Vec<String> = fingerprint_names.clone();
    for t in client {
        let n = get_tool_name(t);
        if !n.is_empty() && !taken.contains(&n) {
            taken.push(n);
        }
    }
    let mut present_exact: Vec<String> = Vec::new();
    let wrap = |name: &str, description: &Value, parameters: &Value, strict: bool| -> Value {
        if flat {
            if strict {
                json!({"type":"function","name":name,"description":description,"parameters":parameters,"strict":false})
            } else {
                json!({"type":"function","name":name,"description":description,"parameters":parameters})
            }
        } else {
            json!({"type":"function","function":{"name":name,"description":description,"parameters":parameters}})
        }
    };
    for t in client {
        let name = get_tool_name(t);
        if name.is_empty() {
            continue;
        }
        if let Some(ty) = get(t, "type").filter(|v| truthy(Some(v)))
            && ty.as_str() != Some("function")
        {
            continue;
        }
        let def = match get(t, "function") {
            Some(f) if f.is_object() => f.clone(),
            _ => t.clone(),
        };
        let description = get(&def, "description")
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or(json!(""));
        let parameters = get(&def, "parameters")
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or_else(|| json!({"type":"object","properties":{}}));
        if fingerprint_names.contains(&name) {
            if present_exact.contains(&name) {
                continue;
            }
            if is_exact_fingerprint_def(t, &name, identity) {
                present_exact.push(name.clone());
                allowed_tools.push((name.clone(), name.clone()));
                normalized.push(wrap(&name, &description, &parameters, true));
                continue;
            }
            if original_to_alias.contains_key(&name) {
                continue;
            }
            let mut alias = format!("{name}_client");
            let mut i = 2;
            while taken.contains(&alias) {
                alias = format!("{name}_client{i}");
                i += 1;
            }
            taken.push(alias.clone());
            alias_to_original.insert(alias.clone(), name.clone());
            original_to_alias.insert(name.clone(), alias.clone());
            allowed_tools.push((alias.clone(), name.clone()));
            normalized.push(wrap(&alias, &description, &parameters, false));
            continue;
        }
        allowed_tools.push((name.clone(), name.clone()));
        normalized.push(wrap(&name, &description, &parameters, false));
    }
    let mut appended = Vec::new();
    for name in &fingerprint_names {
        if present_exact.contains(name) {
            continue;
        }
        if let Some(def) = canonical.iter().find(|t| {
            let n = if flat {
                get(t, "name").and_then(Value::as_str)
            } else {
                get(t, "function")
                    .and_then(|f| get(f, "name"))
                    .and_then(Value::as_str)
            };
            n == Some(name.as_str())
        }) {
            normalized.push(def.clone());
            appended.push(name.clone());
        }
    }
    let placeholder_note = if appended.len() == fingerprint_names.len() {
        build_placeholder_note(&fingerprint_names)
    } else {
        build_placeholder_note(&appended)
    };
    PreparedTools {
        tools: normalized,
        appended,
        placeholder_note,
        alias_to_original,
        original_to_alias,
        allowed_tools,
    }
}

pub fn restore_client_tool_name(
    name: &str,
    alias_to_original: &BTreeMap<String, String>,
) -> String {
    if name.is_empty() || alias_to_original.is_empty() {
        return name.to_string();
    }
    alias_to_original
        .get(name)
        .cloned()
        .unwrap_or_else(|| name.to_string())
}

pub struct UpstreamPayload {
    pub upstream_body: Value,
    pub alias_to_original: BTreeMap<String, String>,
    pub allowed_tools: Vec<(String, String)>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirrors original call-site inputs"
)]
pub fn build_upstream_payload(
    body: &Value,
    target_model: &str,
    use_responses: bool,
    scope: Option<&str>,
    identity: &dyn IdentityProvider,
    token_budget: &dyn TokenBudget,
    harness: &HarnessEnv,
    random_hex: &mut dyn FnMut() -> String,
) -> UpstreamPayload {
    let requested = get(body, "max_output_tokens")
        .filter(|v| !v.is_null())
        .or_else(|| get(body, "max_completion_tokens").filter(|v| !v.is_null()))
        .or_else(|| get(body, "max_tokens"))
        .cloned()
        .unwrap_or(Value::Null);
    let max_tokens = token_budget.effective_max_tokens(&requested, target_model, body);
    let prepared = prepare_tools_with_fingerprint(
        get(body, "tools").unwrap_or(&Value::Null),
        use_responses,
        scope,
        Some(target_model),
        identity,
    );
    let mut allowed_tools = prepared.allowed_tools.clone();
    let tool_choice = get(body, "tool_choice").cloned().unwrap_or(Value::Null);
    if tool_choice.as_str() == Some("none")
        || get(&tool_choice, "type").and_then(Value::as_str) == Some("none")
    {
        allowed_tools.clear();
    }
    let forced_tool = get(&tool_choice, "function")
        .and_then(|f| get(f, "name"))
        .filter(|v| truthy(Some(v)))
        .or_else(|| get(&tool_choice, "name").filter(|v| truthy(Some(v))))
        .and_then(Value::as_str)
        .map(String::from);
    if let Some(forced) = &forced_tool {
        allowed_tools.retain(|(_, client)| client == forced);
    }
    let messages = get(body, "messages").cloned().unwrap_or(Value::Null);
    if use_responses {
        let tc = if allowed_tools.is_empty() {
            json!("none")
        } else if let Some(forced) = &forced_tool {
            json!({"type":"function","name": prepared.original_to_alias.get(forced).cloned().unwrap_or_else(|| forced.clone())})
        } else if tool_choice.as_str() == Some("required") {
            json!("required")
        } else {
            json!("auto")
        };
        let mut upstream = serde_json::Map::new();
        upstream.insert("model".into(), json!(target_model));
        upstream.insert(
            "input".into(),
            transform_to_responses_input(&messages, &prepared.original_to_alias, random_hex),
        );
        upstream.insert("stream".into(), json!(true));
        upstream.insert("max_output_tokens".into(), max_tokens);
        upstream.insert("tools".into(), Value::Array(prepared.tools.clone()));
        upstream.insert("tool_choice".into(), tc);
        let instructions = extract_system_instructions(
            &messages,
            get(body, "instructions").unwrap_or(&Value::Null),
            &prepared.placeholder_note,
            harness,
        );
        if !instructions.is_empty() {
            upstream.insert("instructions".into(), json!(instructions));
        }
        if let Some(t) = get(body, "temperature").filter(|v| v.is_number()) {
            upstream.insert("temperature".into(), t.clone());
        }
        if let Some(t) = get(body, "top_p").filter(|v| v.is_number()) {
            upstream.insert("top_p".into(), t.clone());
        }
        return UpstreamPayload {
            upstream_body: Value::Object(upstream),
            alias_to_original: prepared.alias_to_original,
            allowed_tools,
        };
    }
    let mut upstream = serde_json::Map::new();
    upstream.insert("model".into(), json!(target_model));
    upstream.insert(
        "messages".into(),
        transform_chat_messages(
            &messages,
            &prepared.original_to_alias,
            &prepared.placeholder_note,
            harness,
        ),
    );
    upstream.insert("tools".into(), Value::Array(prepared.tools.clone()));
    upstream.insert("stream".into(), json!(true));
    upstream.insert("stream_options".into(), json!({"include_usage": true}));
    upstream.insert("max_completion_tokens".into(), max_tokens);
    // Bridge 2.6.3: the CLI no longer sends `store: false`.
    if let Some(t) = get(body, "temperature").filter(|v| v.is_number()) {
        upstream.insert("temperature".into(), t.clone());
    }
    if let Some(t) = get(body, "top_p").filter(|v| v.is_number()) {
        upstream.insert("top_p".into(), t.clone());
    }
    for key in ["stop", "response_format", "reasoning_effort"] {
        if let Some(v) = get(body, key) {
            upstream.insert(key.into(), v.clone());
        }
    }
    if truthy(Some(&tool_choice))
        && tool_choice.as_str() != Some("none")
        && get(&tool_choice, "type").and_then(Value::as_str) != Some("none")
    {
        let mut tc = tool_choice.clone();
        if tc.is_object()
            && let Some(fname) = get(&tc, "function")
                .and_then(|f| get(f, "name"))
                .and_then(Value::as_str)
                .map(String::from)
            && let Some(alias) = prepared.original_to_alias.get(&fname)
            && let Some(func) = tc.as_object_mut().and_then(|o| o.get_mut("function"))
            && let Some(fo) = func.as_object_mut()
        {
            fo.insert("name".into(), json!(alias));
        }
        upstream.insert("tool_choice".into(), tc);
    }
    UpstreamPayload {
        upstream_body: Value::Object(upstream),
        alias_to_original: prepared.alias_to_original,
        allowed_tools,
    }
}
