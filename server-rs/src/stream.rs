//! SSE processing: chatToolGuard (server.js:1061-1146), parseStreamData,
//! Responses tool binding, and the four stream consumers in handleRequest
//! (streaming/non-streaming x chat/responses), over buffered SSE text.

use crate::pure::*;
use crate::{get, js_string, truthy};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct ContractError {
    pub kind: &'static str, // upstream_tool_error | upstream_stream_error
    pub message: String,
}
pub fn tool_contract_error() -> ContractError {
    ContractError {
        kind: "upstream_tool_error",
        message: "Upstream returned a tool call not permitted by the client's offered tools or tool_choice".into(),
    }
}
pub fn stream_contract_error(message: &str) -> ContractError {
    ContractError {
        kind: "upstream_stream_error",
        message: message.into(),
    }
}

pub fn parse_stream_data(raw: &str) -> Result<Value, ContractError> {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(stream_contract_error("Upstream sent malformed SSE data")),
    }
}

fn empty_value(v: &Value) -> bool {
    v.is_null() || v.as_str() == Some("") || v.as_array().is_some_and(|a| a.is_empty())
}
pub fn empty_delta(delta: &Value) -> bool {
    if delta.is_null() {
        return true;
    }
    match delta.as_object() {
        Some(m) => m.iter().all(|(k, v)| k == "role" || empty_value(v)),
        None => false,
    }
}

#[derive(Default)]
struct PendingCall {
    id: Option<Value>,
    name: String,
    arguments: String,
}

pub struct ChatToolGuard {
    allowed: Vec<(String, String)>,
    max_bytes: i64,
    max_calls: usize,
    pending: BTreeMap<String, BTreeMap<String, PendingCall>>,
    open: Vec<String>,
    closed: Vec<String>,
    done: bool,
    buffered_bytes: i64,
    call_count: usize,
}
impl ChatToolGuard {
    pub fn new(allowed: Vec<(String, String)>, max_bytes: i64) -> Self {
        ChatToolGuard {
            allowed,
            max_bytes,
            max_calls: 128,
            pending: BTreeMap::new(),
            open: Vec::new(),
            closed: Vec::new(),
            done: false,
            buffered_bytes: 0,
            call_count: 0,
        }
    }
    pub fn terminal(&self) -> bool {
        self.done || (!self.closed.is_empty() && self.open.is_empty())
    }
    pub fn done(&self) -> bool {
        self.done
    }
    fn release(&mut self, index: &str) -> Result<Vec<Value>, ContractError> {
        let Some(calls) = self.pending.remove(index) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (i, call) in calls {
            let Some((_, client)) = self.allowed.iter().find(|(w, _)| *w == call.name) else {
                return Err(tool_contract_error());
            };
            let mut obj = serde_json::Map::new();
            // JS index may be numeric; recorded chunks use numbers.
            obj.insert(
                "index".into(),
                i.parse::<i64>()
                    .map(Value::from)
                    .unwrap_or_else(|_| json!(i)),
            );
            if let Some(id) = call.id {
                obj.insert("id".into(), id);
            }
            obj.insert("type".into(), json!("function"));
            obj.insert(
                "function".into(),
                json!({"name": client, "arguments": call.arguments}),
            );
            out.push(Value::Object(obj));
        }
        Ok(out)
    }
    pub fn feed(&mut self, chunk: Value) -> Result<Option<Value>, ContractError> {
        if truthy(get(&chunk, "error")) {
            return Ok(Some(chunk));
        }
        let Some(choices) = get(&chunk, "choices").and_then(Value::as_array).cloned() else {
            return Ok(Some(chunk));
        };
        let mut chunk = chunk;
        let mut kept: Vec<Value> = Vec::new();
        for mut choice in choices {
            // delete null/empty tool_calls & function_call from delta
            if let Some(delta) = choice.as_object_mut().and_then(|o| o.get_mut("delta"))
                && let Some(d) = delta.as_object_mut()
            {
                if d.get("tool_calls")
                    .is_some_and(|v| v.is_null() || v.as_array().is_some_and(|a| a.is_empty()))
                {
                    d.remove("tool_calls");
                }
                if d.get("function_call").is_some_and(|v| v.is_null()) {
                    d.remove("function_call");
                }
            }
            let delta = get(&choice, "delta").cloned().unwrap_or(Value::Null);
            if truthy(get(&delta, "function_call"))
                || truthy(get(&choice, "message").and_then(|m| get(m, "function_call")))
                || get(&choice, "message")
                    .and_then(|m| get(m, "tool_calls"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            {
                return Err(tool_contract_error());
            }
            let index = match get(&choice, "index") {
                Some(v) if !v.is_null() => js_string(v),
                _ => "0".into(),
            };
            if self.done || self.closed.contains(&index) {
                if self.closed.contains(&index)
                    && get(&choice, "message").is_none_or(|v| v.is_null())
                    && empty_delta(&delta)
                {
                    continue;
                }
                return Err(stream_contract_error(
                    "Upstream sent choice data after its terminal event",
                ));
            }
            let incoming = get(&delta, "tool_calls").cloned();
            if let Some(incoming) = &incoming {
                let Some(incoming) = incoming.as_array() else {
                    return Err(tool_contract_error());
                };
                if !incoming.is_empty() && self.allowed.is_empty() {
                    return Err(tool_contract_error());
                }
                if !incoming.is_empty() {
                    self.pending.entry(index.clone()).or_default();
                }
                for tc in incoming {
                    if !truthy(Some(tc))
                        || get(tc, "type")
                            .filter(|v| truthy(Some(v)))
                            .is_some_and(|t| t.as_str() != Some("function"))
                    {
                        return Err(tool_contract_error());
                    }
                    let func = get(tc, "function").cloned().unwrap_or(Value::Null);
                    let name_v = get(&func, "name").cloned();
                    let args_v = get(&func, "arguments").cloned();
                    if name_v
                        .as_ref()
                        .is_some_and(|v| !v.is_null() && !v.is_string())
                        || args_v.as_ref().is_some_and(|v| !v.is_string())
                    {
                        return Err(tool_contract_error());
                    }
                    let i = match get(tc, "index") {
                        Some(v) if !v.is_null() => js_string(v),
                        _ => "0".into(),
                    };
                    let calls = self.pending.entry(index.clone()).or_default();
                    if !calls.contains_key(&i) {
                        self.call_count += 1;
                        if self.call_count > self.max_calls {
                            return Err(stream_contract_error(
                                "Upstream exceeded the buffered tool-call count limit",
                            ));
                        }
                    }
                    self.buffered_bytes += name_v
                        .as_ref()
                        .and_then(Value::as_str)
                        .map(|s| s.len() as i64)
                        .unwrap_or(0)
                        + args_v
                            .as_ref()
                            .and_then(Value::as_str)
                            .map(|s| s.len() as i64)
                            .unwrap_or(0)
                        + get(tc, "id")
                            .filter(|v| truthy(Some(v)))
                            .map(|v| js_string(v).len() as i64)
                            .unwrap_or(0);
                    if self.buffered_bytes > self.max_bytes {
                        return Err(stream_contract_error(
                            "Upstream exceeded the buffered tool-call byte limit",
                        ));
                    }
                    let call = calls.entry(i).or_default();
                    if let Some(id) = get(tc, "id").filter(|v| truthy(Some(v))) {
                        if let Some(existing) = &call.id
                            && existing != id
                        {
                            return Err(tool_contract_error());
                        }
                        call.id = Some(id.clone());
                    }
                    if let Some(n) = name_v
                        .as_ref()
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        call.name.push_str(n);
                    }
                    if !call.name.is_empty()
                        && !self.allowed.iter().any(|(w, _)| w.starts_with(&call.name))
                    {
                        return Err(tool_contract_error());
                    }
                    if let Some(a) = args_v
                        .as_ref()
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        call.arguments.push_str(a);
                    }
                }
                if let Some(d) = choice
                    .as_object_mut()
                    .and_then(|o| o.get_mut("delta"))
                    .and_then(Value::as_object_mut)
                {
                    d.remove("tool_calls");
                }
            }
            let finish = get(&choice, "finish_reason").cloned();
            if truthy(finish.as_ref()) {
                let calls = self.release(&index)?;
                if !calls.is_empty() {
                    let obj = choice.as_object_mut().ok_or_else(tool_contract_error)?;
                    let delta = obj.entry("delta").or_insert_with(|| json!({}));
                    if !delta.is_object() {
                        *delta = json!({});
                    }
                    delta
                        .as_object_mut()
                        .unwrap()
                        .insert("tool_calls".into(), Value::Array(calls));
                } else if matches!(
                    finish.as_ref().and_then(Value::as_str),
                    Some("tool_calls" | "function_call")
                ) {
                    return Err(tool_contract_error());
                }
                self.open.retain(|x| x != &index);
                if !self.closed.contains(&index) {
                    self.closed.push(index.clone());
                }
            } else if !self.open.contains(&index) {
                self.open.push(index.clone());
            }
            let delta_len = get(&choice, "delta")
                .and_then(Value::as_object)
                .map(|m| m.len())
                .unwrap_or(0);
            if incoming.is_none() || truthy(finish.as_ref()) || delta_len > 0 {
                kept.push(choice);
            }
        }
        if let Some(o) = chunk.as_object_mut() {
            o.insert("choices".into(), Value::Array(kept.clone()));
        }
        if !kept.is_empty() || truthy(get(&chunk, "usage")) {
            Ok(Some(chunk))
        } else {
            Ok(None)
        }
    }
    pub fn finish(&mut self) -> Result<Option<Value>, ContractError> {
        if self.done {
            return Ok(None);
        }
        let indexes: Vec<String> = self.pending.keys().cloned().collect();
        let mut choices = Vec::new();
        for index in indexes {
            let calls = self.release(&index)?;
            choices.push(json!({
                "index": index.parse::<i64>().map(Value::from).unwrap_or_else(|_| json!(index)),
                "delta": {"tool_calls": calls},
                "finish_reason": "tool_calls",
            }));
        }
        for i in self.open.drain(..) {
            if !self.closed.contains(&i) {
                self.closed.push(i);
            }
        }
        self.done = true;
        Ok(if choices.is_empty() {
            None
        } else {
            Some(json!({"choices": choices}))
        })
    }
}

// --- Responses tool binding (checkResponseTools) ---
#[derive(Default, Clone)]
pub struct ToolRecord {
    pub name: String,
    pub output_index: Option<String>,
    pub item_id: Option<String>,
    pub call_id: Option<String>,
    pub sent_id: Option<String>,
}
#[derive(Default)]
pub struct ResponseTools {
    pub records: Vec<ToolRecord>,
}
impl ResponseTools {
    fn bind(
        &mut self,
        selectors: [(&str, Option<String>); 3],
        name: Option<&str>,
        added: bool,
        allowed: &[(String, String)],
    ) -> Result<Option<usize>, ContractError> {
        let supplied: Vec<(&str, String)> = selectors
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect();
        if supplied.is_empty() {
            return Err(tool_contract_error());
        }
        let found: Vec<usize> = self
            .records
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                supplied.iter().any(|(k, v)| {
                    let field = match *k {
                        "output_index" => &r.output_index,
                        "item_id" => &r.item_id,
                        _ => &r.call_id,
                    };
                    field.as_deref() == Some(v.as_str())
                })
            })
            .map(|(i, _)| i)
            .collect();
        if found.len() > 1 {
            return Err(tool_contract_error());
        }
        let idx = if added {
            if !found.is_empty() {
                return Err(tool_contract_error());
            }
            self.records.push(ToolRecord {
                name: name.unwrap_or_default().into(),
                ..Default::default()
            });
            self.records.len() - 1
        } else {
            let Some(&i) = found.first() else {
                return Err(tool_contract_error());
            };
            i
        };
        if let Some(n) = name
            && (self.records[idx].name != n || !allowed.iter().any(|(w, _)| w == n))
        {
            return Err(tool_contract_error());
        }
        for (k, v) in supplied {
            let field = match k {
                "output_index" => &mut self.records[idx].output_index,
                "item_id" => &mut self.records[idx].item_id,
                _ => &mut self.records[idx].call_id,
            };
            if field.as_deref().is_some_and(|f| f != v) {
                return Err(tool_contract_error());
            }
            *field = Some(v);
        }
        Ok(Some(idx))
    }
    pub fn check(
        &mut self,
        ev: &Value,
        allowed: &[(String, String)],
    ) -> Result<Option<usize>, ContractError> {
        let mut record = None;
        let sel = |v: Option<&Value>| v.filter(|v| !v.is_null()).map(js_string);
        if get(ev, "item")
            .and_then(|i| get(i, "type"))
            .and_then(Value::as_str)
            == Some("function_call")
        {
            let item = get(ev, "item").unwrap();
            let name = get(item, "name").and_then(Value::as_str).unwrap_or("");
            if !allowed.iter().any(|(w, _)| w == name) {
                return Err(tool_contract_error());
            }
            if let (Some(a), Some(b)) = (get(ev, "item_id"), get(item, "id"))
                && a != b
            {
                return Err(tool_contract_error());
            }
            if let (Some(a), Some(b)) = (get(ev, "call_id"), get(item, "call_id"))
                && a != b
            {
                return Err(tool_contract_error());
            }
            record = self.bind(
                [
                    ("output_index", sel(get(ev, "output_index"))),
                    (
                        "item_id",
                        sel(get(item, "id").or_else(|| get(ev, "item_id"))),
                    ),
                    (
                        "call_id",
                        sel(get(item, "call_id").or_else(|| get(ev, "call_id"))),
                    ),
                ],
                Some(name),
                get(ev, "type").and_then(Value::as_str) == Some("response.output_item.added"),
                allowed,
            )?;
        }
        if matches!(
            get(ev, "type").and_then(Value::as_str),
            Some(
                "response.function_call_arguments.delta" | "response.function_call_arguments.done"
            )
        ) {
            record = self.bind(
                [
                    ("output_index", sel(get(ev, "output_index"))),
                    ("item_id", sel(get(ev, "item_id"))),
                    ("call_id", sel(get(ev, "call_id"))),
                ],
                get(ev, "name").and_then(Value::as_str),
                false,
                allowed,
            )?;
        }
        if let Some(output) = get(ev, "response")
            .and_then(|r| get(r, "output"))
            .and_then(Value::as_array)
            .cloned()
        {
            for (index, item) in output.iter().enumerate() {
                if get(item, "type").and_then(Value::as_str) == Some("function_call") {
                    let name = get(item, "name").and_then(Value::as_str).unwrap_or("");
                    if !allowed.iter().any(|(w, _)| w == name) {
                        return Err(tool_contract_error());
                    }
                    self.bind(
                        [
                            ("output_index", Some(index.to_string())),
                            ("item_id", sel(get(item, "id"))),
                            ("call_id", sel(get(item, "call_id"))),
                        ],
                        Some(name),
                        false,
                        allowed,
                    )?;
                }
            }
        }
        Ok(record)
    }
}

// --- Stream consumers ---
pub struct StreamOutcome {
    /// SSE payloads to write (streaming) in order.
    pub chunks: Vec<String>,
    pub stream_error: Option<(String, String)>, // message, type
    pub headers_sent: bool,
}
pub struct NonStreamOutcome {
    pub assistant_text: String,
    pub reasoning_text: String,
    pub tool_calls: Vec<Value>,
    pub usage: Value,
    pub finish_reason: Option<String>,
    pub stream_error: Option<String>,
}

fn sse_data(v: &Value) -> String {
    format!("data: {v}\n\n")
}
fn chunk_json(id: &str, created: i64, model: &str, delta: Value, finish: Value) -> Value {
    json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
           "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
}

pub fn consume_chat_stream(
    body: &str,
    allowed: Vec<(String, String)>,
    max_body: i64,
) -> Result<StreamOutcome, ContractError> {
    let mut guard = ChatToolGuard::new(allowed, max_body);
    let mut chunks = Vec::new();
    let mut aborted = false;
    let mut stream_error = None;
    for line in sse_lines(body) {
        if aborted {
            break;
        }
        let Some(raw) = line.strip_prefix("data:") else {
            continue;
        };
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        if raw == "[DONE]" {
            if guard.done() {
                continue;
            }
            if let Some(final_chunk) = guard.finish()? {
                chunks.push(sse_data(&final_chunk));
            }
            continue;
        }
        if raw.contains("\"error\"")
            && let Ok(maybe) = serde_json::from_str::<Value>(raw)
            && let Some(err) = extract_stream_error(&maybe)
        {
            aborted = true;
            let ty = get(&maybe, "error")
                .and_then(|e| get(e, "type"))
                .and_then(Value::as_str)
                .unwrap_or("upstream_error")
                .to_string();
            stream_error = Some((err, ty));
            break;
        }
        let ev = parse_stream_data(raw)?;
        if let Some(mut chunk) = guard.feed(ev)? {
            if let Some(choices) = chunk
                .as_object_mut()
                .and_then(|o| o.get_mut("choices"))
                .and_then(Value::as_array_mut)
            {
                for choice in choices {
                    if let Some(delta) = choice
                        .as_object_mut()
                        .and_then(|o| o.get_mut("delta"))
                        .and_then(Value::as_object_mut)
                        && delta.get("reasoning").is_some_and(|v| truthy(Some(v)))
                        && !delta
                            .get("reasoning_content")
                            .is_some_and(|v| truthy(Some(v)))
                    {
                        let r = delta["reasoning"].clone();
                        delta.insert("reasoning_content".into(), r);
                    }
                }
            }
            chunks.push(sse_data(&chunk));
        }
    }
    if !aborted && !guard.terminal() {
        stream_error = Some((
            "Upstream chat stream ended without a terminal event".into(),
            "upstream_error".into(),
        ));
    }
    let headers_sent = !chunks.is_empty();
    if stream_error.is_none() && guard.done() {
        chunks.push("data: [DONE]\n\n".into());
    }
    Ok(StreamOutcome {
        chunks,
        stream_error,
        headers_sent,
    })
}

pub fn consume_responses_stream(
    body: &str,
    allowed: Vec<(String, String)>,
    completion_id: &str,
    created: i64,
    model: &str,
    include_usage: bool,
) -> Result<StreamOutcome, ContractError> {
    let mut tools = ResponseTools::default();
    let mut tool_index: BTreeMap<usize, usize> = BTreeMap::new();
    let mut next_index = 0usize;
    let mut has_tool_calls = false;
    let mut finish_reason: Option<String> = None;
    let mut usage: Option<Value> = None;
    let mut chunks = Vec::new();
    let mut aborted = false;
    let mut stream_error = None;
    for line in sse_lines(body) {
        if aborted {
            break;
        }
        let Some(raw) = line.strip_prefix("data:") else {
            continue;
        };
        let raw = raw.trim();
        if raw.is_empty() || raw == "[DONE]" {
            continue;
        }
        let ev = parse_stream_data(raw)?;
        let record = tools.check(&ev, &allowed)?;
        for (rec_idx, index) in tool_index.clone() {
            let rec = &mut tools.records[rec_idx];
            if let Some(call_id) = rec.call_id.clone()
                && rec.sent_id.is_none()
            {
                chunks.push(sse_data(&chunk_json(
                    completion_id,
                    created,
                    model,
                    json!({"tool_calls": [{"index": index, "id": call_id}]}),
                    Value::Null,
                )));
                rec.sent_id = Some(call_id);
            }
        }
        if let Some(err) = extract_stream_error(&ev) {
            aborted = true;
            let ty = get(&ev, "error")
                .and_then(|e| get(e, "type"))
                .and_then(Value::as_str)
                .unwrap_or("upstream_error")
                .to_string();
            stream_error = Some((err, ty));
            break;
        }
        let ty = get(&ev, "type").and_then(Value::as_str).unwrap_or("");
        let delta = get(&ev, "delta").filter(|v| truthy(Some(v))).cloned();
        match ty {
            "response.output_text.delta" if delta.is_some() => {
                chunks.push(sse_data(&chunk_json(
                    completion_id,
                    created,
                    model,
                    json!({"content": delta.unwrap()}),
                    Value::Null,
                )));
            }
            "response.reasoning_summary_text.delta"
            | "response.reasoning_text.delta"
            | "response.reasoning.delta"
                if delta.is_some() =>
            {
                chunks.push(sse_data(&chunk_json(
                    completion_id,
                    created,
                    model,
                    json!({"reasoning_content": delta.unwrap()}),
                    Value::Null,
                )));
            }
            "response.output_item.added"
                if get(&ev, "item")
                    .and_then(|i| get(i, "type"))
                    .and_then(Value::as_str)
                    == Some("function_call") =>
            {
                has_tool_calls = true;
                let rec_idx = record.ok_or_else(tool_contract_error)?;
                let tool_idx = *tool_index.entry(rec_idx).or_insert_with(|| {
                    let i = next_index;
                    next_index += 1;
                    i
                });
                let item = get(&ev, "item").unwrap();
                let restored = allowed
                    .iter()
                    .find(|(w, _)| Some(w.as_str()) == get(item, "name").and_then(Value::as_str))
                    .map(|(_, c)| c.clone())
                    .unwrap_or_default();
                let rec = &mut tools.records[rec_idx];
                rec.sent_id = rec.call_id.clone();
                let mut tc = serde_json::Map::new();
                tc.insert("index".into(), json!(tool_idx));
                if let Some(id) = &rec.sent_id {
                    tc.insert("id".into(), json!(id));
                }
                tc.insert("type".into(), json!("function"));
                tc.insert(
                    "function".into(),
                    json!({"name": restored, "arguments": ""}),
                );
                chunks.push(sse_data(&chunk_json(
                    completion_id,
                    created,
                    model,
                    json!({"tool_calls": [Value::Object(tc)]}),
                    Value::Null,
                )));
            }
            "response.function_call_arguments.delta" if delta.is_some() => {
                let rec_idx = record.ok_or_else(tool_contract_error)?;
                let Some(&tool_idx) = tool_index.get(&rec_idx) else {
                    return Err(tool_contract_error());
                };
                chunks.push(sse_data(&chunk_json(
                    completion_id, created, model,
                    json!({"tool_calls": [{"index": tool_idx, "function": {"arguments": delta.unwrap()}}]}),
                    Value::Null,
                )));
            }
            "response.completed" | "response.incomplete" => {
                finish_reason = Some(extract_responses_finish_reason(&ev, has_tool_calls));
                if let Some(u) = get(&ev, "response").and_then(|r| get(r, "usage")) {
                    usage = Some(json!({
                        "prompt_tokens": get(u, "input_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                        "completion_tokens": get(u, "output_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                        "total_tokens": get(u, "total_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                    }));
                }
            }
            _ => {}
        }
    }
    if aborted {
        return Ok(StreamOutcome {
            headers_sent: !chunks.is_empty(),
            chunks,
            stream_error,
        });
    }
    let Some(finish) = finish_reason else {
        return Ok(StreamOutcome {
            headers_sent: !chunks.is_empty(),
            chunks,
            stream_error: Some((
                "Upstream Responses stream ended without a terminal event".into(),
                "upstream_error".into(),
            )),
        });
    };
    for (rec_idx, index) in tool_index.clone() {
        let rec = &mut tools.records[rec_idx];
        if rec.sent_id.is_some() {
            continue;
        }
        let id = rec
            .call_id
            .clone()
            .or_else(|| rec.item_id.clone())
            .unwrap_or_else(|| format!("call_{index}"));
        rec.sent_id = Some(id.clone());
        chunks.push(sse_data(&chunk_json(
            completion_id,
            created,
            model,
            json!({"tool_calls": [{"index": index, "id": id}]}),
            Value::Null,
        )));
    }
    chunks.push(sse_data(&chunk_json(
        completion_id,
        created,
        model,
        json!({}),
        json!(finish),
    )));
    if include_usage && let Some(u) = usage {
        chunks.push(sse_data(&json!({
            "id": completion_id, "object": "chat.completion.chunk", "created": created,
            "model": model, "choices": [], "usage": u,
        })));
    }
    chunks.push("data: [DONE]\n\n".into());
    Ok(StreamOutcome {
        chunks,
        stream_error: None,
        headers_sent: true,
    })
}

pub fn consume_non_stream(
    body: &str,
    use_responses: bool,
    allowed: Vec<(String, String)>,
    max_body: i64,
) -> Result<NonStreamOutcome, ContractError> {
    let mut guard = ChatToolGuard::new(allowed.clone(), max_body);
    let mut tools = ResponseTools::default();
    let mut assistant = String::new();
    let mut reasoning = String::new();
    let mut tool_calls: Vec<Option<Value>> = Vec::new();
    let mut record_to_tc: BTreeMap<usize, usize> = BTreeMap::new();
    let mut usage = json!({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0});
    let mut finish_reason: Option<String> = None;
    let mut stream_error: Option<String> = None;
    for line in sse_lines(body) {
        if stream_error.is_some() {
            break;
        }
        let Some(raw) = line.strip_prefix("data:") else {
            continue;
        };
        let raw = raw.trim();
        if raw.is_empty() || (use_responses && raw == "[DONE]") {
            continue;
        }
        let mut ev = if raw == "[DONE]" {
            match guard.finish()? {
                Some(v) => v,
                None => continue,
            }
        } else {
            parse_stream_data(raw)?
        };
        let record = if use_responses {
            tools.check(&ev, &allowed)?
        } else {
            None
        };
        if use_responses {
            for (rec_idx, tc_idx) in record_to_tc.clone() {
                if let Some(call_id) = tools.records[rec_idx].call_id.clone()
                    && let Some(Some(tc)) = tool_calls.get_mut(tc_idx)
                    && let Some(o) = tc.as_object_mut()
                {
                    o.insert("id".into(), json!(call_id));
                }
            }
        } else if raw != "[DONE]" {
            match guard.feed(ev)? {
                Some(v) => ev = v,
                None => continue,
            }
        }
        if let Some(err) = extract_stream_error(&ev) {
            stream_error = Some(err);
            break;
        }
        if use_responses {
            let ty = get(&ev, "type").and_then(Value::as_str).unwrap_or("");
            let delta = get(&ev, "delta").and_then(Value::as_str).unwrap_or("");
            match ty {
                "response.output_text.delta" if !delta.is_empty() => assistant.push_str(delta),
                "response.reasoning_summary_text.delta"
                | "response.reasoning_text.delta"
                | "response.reasoning.delta"
                    if !delta.is_empty() =>
                {
                    reasoning.push_str(delta)
                }
                "response.output_item.added"
                    if get(&ev, "item")
                        .and_then(|i| get(i, "type"))
                        .and_then(Value::as_str)
                        == Some("function_call") =>
                {
                    let item = get(&ev, "item").unwrap();
                    let restored = allowed
                        .iter()
                        .find(|(w, _)| {
                            Some(w.as_str()) == get(item, "name").and_then(Value::as_str)
                        })
                        .map(|(_, c)| c.clone());
                    let tc = json!({
                        "id": get(item, "call_id").filter(|v| truthy(Some(v)))
                            .or_else(|| get(item, "id").filter(|v| truthy(Some(v))))
                            .cloned().unwrap_or_else(|| json!(format!("call_{}", tool_calls.len()))),
                        "type": "function",
                        "function": {"name": restored, "arguments": ""},
                    });
                    tool_calls.push(Some(tc));
                    if let Some(rec_idx) = record {
                        record_to_tc.insert(rec_idx, tool_calls.len() - 1);
                    }
                }
                "response.function_call_arguments.delta" if !delta.is_empty() => {
                    let Some(tc_idx) = record.and_then(|r| record_to_tc.get(&r).copied()) else {
                        return Err(tool_contract_error());
                    };
                    if let Some(Some(tc)) = tool_calls.get_mut(tc_idx)
                        && let Some(args) = tc
                            .as_object_mut()
                            .and_then(|o| o.get_mut("function"))
                            .and_then(Value::as_object_mut)
                            .and_then(|f| f.get_mut("arguments"))
                        && let Some(s) = args.as_str().map(String::from)
                    {
                        *args = json!(format!("{s}{delta}"));
                    }
                }
                "response.completed" | "response.incomplete" => {
                    let count = tool_calls.iter().filter(|t| t.is_some()).count();
                    finish_reason = Some(extract_responses_finish_reason(&ev, count > 0));
                    if let Some(u) = get(&ev, "response").and_then(|r| get(r, "usage")) {
                        usage = json!({
                            "prompt_tokens": get(u, "input_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                            "completion_tokens": get(u, "output_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                            "total_tokens": get(u, "total_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                        });
                    }
                }
                _ => {}
            }
        } else {
            let choice = get(&ev, "choices")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or(Value::Null);
            if let Some(fr) = get(&choice, "finish_reason").filter(|v| truthy(Some(v))) {
                finish_reason = Some(js_string(fr));
            }
            let delta = get(&choice, "delta").cloned().unwrap_or(Value::Null);
            if let Some(c) = get(&delta, "content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                assistant.push_str(c);
            }
            if let Some(r) = get(&delta, "reasoning")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                reasoning.push_str(r);
            } else if let Some(r) = get(&delta, "reasoning_content")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                reasoning.push_str(r);
            }
            if let Some(tcs) = get(&delta, "tool_calls").and_then(Value::as_array) {
                for tc in tcs {
                    let idx = get(tc, "index")
                        .and_then(Value::as_u64)
                        .map(|i| i as usize)
                        .unwrap_or(tool_calls.len());
                    if tool_calls.len() <= idx {
                        tool_calls.resize_with(idx + 1, || None);
                    }
                    if tool_calls[idx].is_none() {
                        tool_calls[idx] = Some(json!({
                            "id": get(tc, "id").filter(|v| truthy(Some(v))).cloned()
                                .unwrap_or_else(|| json!(format!("call_{idx}"))),
                            "type": "function",
                            "function": {
                                "name": get(tc, "function").and_then(|f| get(f, "name"))
                                    .filter(|v| truthy(Some(v))).cloned().unwrap_or(json!("")),
                                "arguments": "",
                            },
                        }));
                    } else if let Some(existing) = tool_calls[idx].as_mut() {
                        if let Some(id) = get(tc, "id").filter(|v| truthy(Some(v)))
                            && get(existing, "id")
                                .and_then(Value::as_str)
                                .is_some_and(|s| s.starts_with("call_"))
                            && let Some(o) = existing.as_object_mut()
                        {
                            o.insert("id".into(), id.clone());
                        }
                        if let Some(name) = get(tc, "function")
                            .and_then(|f| get(f, "name"))
                            .filter(|v| truthy(Some(v)))
                            && get(existing, "function")
                                .and_then(|f| get(f, "name"))
                                .and_then(Value::as_str)
                                .is_some_and(|s| s.is_empty())
                            && let Some(f) = existing
                                .as_object_mut()
                                .and_then(|o| o.get_mut("function"))
                                .and_then(Value::as_object_mut)
                        {
                            f.insert("name".into(), name.clone());
                        }
                    }
                    if let Some(args) = get(tc, "function")
                        .and_then(|f| get(f, "arguments"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        && let Some(existing) = tool_calls[idx].as_mut()
                        && let Some(a) = existing
                            .as_object_mut()
                            .and_then(|o| o.get_mut("function"))
                            .and_then(Value::as_object_mut)
                            .and_then(|f| f.get_mut("arguments"))
                        && let Some(s) = a.as_str().map(String::from)
                    {
                        *a = json!(format!("{s}{args}"));
                    }
                }
            }
            if let Some(u) = get(&ev, "usage").filter(|v| v.is_object()) {
                usage = json!({
                    "prompt_tokens": get(u, "prompt_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                    "completion_tokens": get(u, "completion_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                    "total_tokens": get(u, "total_tokens").filter(|v| truthy(Some(v))).cloned().unwrap_or(json!(0)),
                });
            }
        }
    }
    let terminal = if use_responses {
        finish_reason.is_some()
    } else {
        guard.terminal()
    };
    if !terminal && stream_error.is_none() {
        stream_error = Some("Upstream stream ended without a terminal event".into());
    }
    Ok(NonStreamOutcome {
        assistant_text: assistant,
        reasoning_text: reasoning,
        tool_calls: tool_calls.into_iter().flatten().collect(),
        usage,
        finish_reason,
        stream_error,
    })
}
