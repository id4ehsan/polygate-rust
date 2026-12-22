//! Settings merge / masking (state.ts: built-ins, initialSettings,
//! noLimitDefaults, publicSettings, redactUrl/maskMcp/redactError).
//! Settings stay a raw `serde_json::Value` (preserve_order) so unknown
//! fields round-trip; these helpers mirror the JS object-spread semantics
//! (existing keys keep their position, new keys append).

use serde_json::{json, Map, Value};

pub const KILO_ID: &str = "kilo";
pub const KILO_BASE: &str = "https://api.kilo.ai/api/gateway";
pub const ZAI_ID: &str = "zai";
pub const ZAI_BASE: &str = "https://zcode.z.ai/api/v1";
pub const DEEPAI_ID: &str = "deepai";
pub const DEEPAI_BASE: &str = "https://api.deepai.org";
pub const NEXAMODEL_ID: &str = "nexamodel";
pub const NEXAMODEL_BASE: &str = "https://api.nexamodel.app/v1";
pub const QWEN_BASE: &str = "https://gateway.qwenwork.ai";
pub const WORKBUDDY_BASE: &str = "https://www.codebuddy.ai";
pub const FREEBUFF_ID: &str = "freebuff";
pub const FREEBUFF_BASE: &str = "https://freebuff.com";
pub const MASK: &str = "••••••••";

fn provider(id: &str, name: &str, kind: &str, enabled: bool, base: &str) -> Value {
    json!({ "id": id, "name": name, "kind": kind, "enabled": enabled,
            "baseUrl": base, "apiKey": "", "models": [], "routeId": "" })
}
pub fn kilo_provider() -> Value {
    provider(KILO_ID, "Kilo Free", "kilo", true, KILO_BASE)
}
pub fn zai_provider() -> Value {
    provider(ZAI_ID, "Z.ai (ZCode)", "zai", false, ZAI_BASE)
}
pub fn deepai_provider() -> Value {
    provider(DEEPAI_ID, "DeepAI Code", "deepai", false, DEEPAI_BASE)
}
/// QwenWork/WorkBuddy keep a custom provider's prefix: when the plain
/// id is taken by another provider the built-in takes `qwenwork-2`,
/// `workbuddy-2`, ... (state.ts qwenProvider/workbuddyProvider).
fn prefixed_provider(
    existing: &[Value],
    base_id: &str,
    name: &str,
    kind: &str,
    base: &str,
) -> Value {
    let mut id = base_id.to_string();
    let mut n = 2;
    while existing
        .iter()
        .any(|p| p.get("id").and_then(Value::as_str) == Some(id.as_str()))
    {
        id = format!("{base_id}-{n}");
        n += 1;
    }
    provider(&id, name, kind, false, base)
}
pub fn qwen_provider(existing: &[Value]) -> Value {
    prefixed_provider(existing, "qwenwork", "QwenWork", "qwenwork", QWEN_BASE)
}
pub fn workbuddy_provider(existing: &[Value]) -> Value {
    prefixed_provider(
        existing,
        "workbuddy",
        "WorkBuddy",
        "workbuddy",
        WORKBUDDY_BASE,
    )
}
pub fn freebuff_provider() -> Value {
    provider(FREEBUFF_ID, "Freebuff", "freebuff", false, FREEBUFF_BASE)
}
pub fn nexamodel_provider() -> Value {
    provider(
        NEXAMODEL_ID,
        "NexaModel (Sponsored)",
        "openai",
        false,
        NEXAMODEL_BASE,
    )
}

/// `initialSettings()` with caller-supplied key id/value (CSPRNG in the
/// binary, fixed in tests). Field order matches state.ts exactly.
pub fn initial_settings_with_key(key_id: &str, key_value: &str) -> Value {
    json!({
        "enabled": true, "maxConcurrent": 0, "noLimitDefaults": true,
        "maxQueue": 32, "timeoutMs": 120000, "retries": 1, "fallback": true,
        "strategy": "single", "rotate": false, "routeId": "direct",
        "refreshMinutes": 60, "autoProbe": false, "warpProxyPort": 40000,
        "providers": [
            provider("opencode", "OpenCode Free", "free", true, ""),
            kilo_provider(), zai_provider(), deepai_provider(), nexamodel_provider(),
            workbuddy_provider(&[]), qwen_provider(&[]), freebuff_provider()
        ],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct",
                     "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": key_id, "name": "Local client", "value": key_value,
                   "enabled": true, "limit": 0 }]
    })
}

/// `initialSettings()` with a fresh UUID + `pg_<48 hex>` client key.
pub fn initial_settings() -> Value {
    initial_settings_with_key(&new_uuid(), &format!("pg_{}", random_hex(24)))
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("CSPRNG failure");
    crate::vault::to_hex(&buf)
}

/// RFC 4122 v4 UUID from CSPRNG (crypto.randomUUID()).
pub fn new_uuid() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("CSPRNG failure");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        crate::vault::to_hex(&b[0..4]),
        crate::vault::to_hex(&b[4..6]),
        crate::vault::to_hex(&b[6..8]),
        crate::vault::to_hex(&b[8..10]),
        crate::vault::to_hex(&b[10..16])
    )
}

fn built_in_rank(p: &Value) -> i64 {
    if p.get("id").and_then(Value::as_str) == Some(NEXAMODEL_ID) {
        return 4;
    }
    match p.get("kind").and_then(Value::as_str) {
        Some("free") => 0,
        Some("kilo") => 1,
        Some("zai") => 2,
        Some("deepai") => 3,
        Some("workbuddy") => 5,
        Some("qwenwork") => 6,
        Some("freebuff") => 7,
        _ => i64::MAX,
    }
}

/// `withBuiltIns()`: add missing built-ins, stable-sort built-ins first
/// (OpenCode, Kilo, Z.ai, DeepAI, NexaModel, WorkBuddy, QwenWork,
/// Freebuff), then user providers in order. A pre-0.8 `workbuddy`
/// connector entry (saved key or a non-CodeBuddy base URL) is retired:
/// disabled, key/models/selection cleared, base reset — a panel key is
/// never sent to WorkBuddy.
/// A settings value without a providers array is returned unchanged here;
/// callers merge over `initial_settings()` first, as load() does.
pub fn with_built_ins(mut s: Value) -> Value {
    let Some(providers) = s.get("providers").and_then(Value::as_array).cloned() else {
        return s;
    };
    let has = |id: &str| {
        providers
            .iter()
            .any(|p| p.get("id").and_then(Value::as_str) == Some(id))
    };
    let has_kind = |kind: &str| {
        providers
            .iter()
            .any(|p| p.get("kind").and_then(Value::as_str) == Some(kind))
    };
    let mut missing = Vec::new();
    if !has(KILO_ID) {
        missing.push(kilo_provider());
    }
    if !has(ZAI_ID) {
        missing.push(zai_provider());
    }
    if !has(DEEPAI_ID) {
        missing.push(deepai_provider());
    }
    if !has_kind("qwenwork") {
        missing.push(qwen_provider(&providers));
    }
    if !has_kind("workbuddy") {
        missing.push(workbuddy_provider(&providers));
    }
    if !has(NEXAMODEL_ID) {
        missing.push(nexamodel_provider());
    }
    if !has(FREEBUFF_ID) {
        missing.push(freebuff_provider());
    }
    let providers: Vec<Value> = providers
        .into_iter()
        .map(|mut p| {
            let retire = p.get("kind").and_then(Value::as_str) == Some("workbuddy")
                && (is_truthy(p.get("apiKey"))
                    || p.get("baseUrl").and_then(Value::as_str) != Some(WORKBUDDY_BASE));
            if retire {
                if let Some(obj) = p.as_object_mut() {
                    obj.insert("enabled".into(), Value::Bool(false));
                    obj.insert("baseUrl".into(), Value::String(WORKBUDDY_BASE.into()));
                    obj.insert("apiKey".into(), Value::String(String::new()));
                    obj.insert("selected".into(), json!([]));
                    obj.insert("models".into(), json!([]));
                }
            }
            p
        })
        .collect();
    let mut indexed: Vec<(usize, Value)> =
        providers.into_iter().chain(missing).enumerate().collect();
    indexed.sort_by(|a, b| {
        built_in_rank(&a.1)
            .cmp(&built_in_rank(&b.1))
            .then(a.0.cmp(&b.0))
    });
    if let Some(obj) = s.as_object_mut() {
        obj.insert(
            "providers".into(),
            Value::Array(indexed.into_iter().map(|(_, p)| p).collect()),
        );
    }
    s
}

/// `noLimitDefaults()`: one-time migration of the old default 4 to
/// no-limit (0), for the gateway and each key; hand-chosen values kept.
pub fn no_limit_defaults(mut s: Value) -> Value {
    let Some(obj) = s.as_object_mut() else {
        return s;
    };
    if obj
        .get("noLimitDefaults")
        .map(|v| !v.is_null() && v != &Value::Bool(false))
        .unwrap_or(false)
    {
        return s;
    }
    // JS: {...s, noLimitDefaults:true, ...(maxConcurrent===4?{0}:{})}
    obj.insert("noLimitDefaults".into(), Value::Bool(true));
    if obj.get("maxConcurrent").and_then(Value::as_i64) == Some(4) {
        obj.insert("maxConcurrent".into(), json!(0));
    }
    if let Some(keys) = obj.get_mut("keys").and_then(Value::as_array_mut) {
        for k in keys.iter_mut() {
            if k.get("limit").and_then(Value::as_i64) == Some(4) {
                if let Some(ko) = k.as_object_mut() {
                    ko.insert("limit".into(), json!(0));
                }
            }
        }
    }
    s
}

/// load() merge: `{...initialSettings(), ...noLimitDefaults(parsed)}`
/// then `withBuiltIns`. `initial` is supplied so the fresh-install key
/// generation stays with the caller.
pub fn merge_loaded(initial: Value, parsed: Value) -> Value {
    let parsed = no_limit_defaults(parsed);
    let mut out = match initial {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    if let Value::Object(p) = parsed {
        for (k, v) in p {
            out.insert(k, v);
        }
    }
    // load(): ephemeral signup exits never survive a restart; a routes
    // value that is not a list falls back to the initial routes.
    match out.get("routes").and_then(Value::as_array).cloned() {
        Some(routes) => {
            out.insert(
                "routes".into(),
                Value::Array(routes.into_iter().filter(|r| !is_ephemeral(r)).collect()),
            );
        }
        None => {
            out.insert(
                "routes".into(),
                initial_settings_with_key("", "")
                    .get("routes")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
        }
    }
    with_built_ins(Value::Object(out))
}

/// A temporary exit reserved for one provider signup (types.ts
/// `Route.ephemeral`): hidden from the dashboard, never a backup/
/// spread/failover candidate, removed when the signup ends.
pub fn is_ephemeral(route: &Value) -> bool {
    route.get("ephemeral").and_then(Value::as_bool) == Some(true)
}

/// Drop ephemeral routes in place (backup export/restore, load).
pub fn strip_ephemeral_routes(settings: &mut Value) {
    if let Some(routes) = settings.get_mut("routes").and_then(Value::as_array_mut) {
        routes.retain(|r| !is_ephemeral(r));
    }
}

// --- masking (publicSettings and friends) -----------------------------------

fn is_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(false),
        Some(_) => true,
    }
}

/// `redactUrl()`: userinfo becomes redacted:redacted; unparseable input
/// is returned as-is. (URL normalisation is approximated: scheme/host are
/// lower-cased and a bare origin gains no trailing slash here, where the
/// WHATWG URL in JS appends `/` — see README gaps.)
pub fn redact_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return raw.to_string();
    }
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return raw.to_string();
    }
    let hostport = match authority.rsplit_once('@') {
        Some((_, hp)) => format!("redacted:redacted@{hp}"),
        None => authority.to_string(),
    };
    // Lower-case host part only (after any userinfo, before :port).
    let (userinfo, host) = match hostport.rsplit_once('@') {
        Some((u, h)) => (format!("{u}@"), h.to_string()),
        None => (String::new(), hostport),
    };
    format!(
        "{}://{}{}{}",
        scheme.to_ascii_lowercase(),
        userinfo,
        host.to_ascii_lowercase(),
        tail
    )
}

fn secret_param(name: &str) -> bool {
    // /key|token|secret|auth|pass|sig|credential/i
    let n = name.to_ascii_lowercase();
    [
        "key",
        "token",
        "secret",
        "auth",
        "pass",
        "sig",
        "credential",
    ]
    .iter()
    .any(|p| n.contains(p))
}

fn query_pairs(raw: &str) -> Vec<(String, String)> {
    let Some(q) = raw.split('?').nth(1) else {
        return Vec::new();
    };
    let q = q.split('#').next().unwrap_or("");
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(p), String::new()),
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match u8::from_str_radix(&s[i + 1..i + 3], 16) {
                Ok(b) => {
                    out.push(b);
                    i += 3;
                }
                Err(_) => {
                    out.push(bytes[i]);
                    i += 1;
                }
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `secretParams()`: values of secret-looking query params.
pub fn secret_params(raw: &str) -> Vec<String> {
    query_pairs(raw)
        .into_iter()
        .filter(|(k, v)| secret_param(k) && !v.is_empty())
        .map(|(_, v)| v)
        .collect()
}

/// `maskUrl()`: redactUrl + secret query values masked.
pub fn mask_url(raw: &str) -> String {
    let redacted = redact_url(raw);
    let Some(qpos) = redacted.find('?') else {
        return redacted;
    };
    let (head, rest) = redacted.split_at(qpos + 1);
    let (query, frag) = match rest.find('#') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let masked: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if secret_param(&percent_decode(k)) && !v.is_empty() => {
                format!("{k}={MASK}")
            }
            _ => pair.to_string(),
        })
        .collect();
    format!("{head}{}{frag}", masked.join("&"))
}

fn mask_values(v: Option<&Value>) -> Value {
    match v.and_then(Value::as_object) {
        Some(obj) => Value::Object(
            obj.keys()
                .map(|k| (k.clone(), Value::String(MASK.into())))
                .collect(),
        ),
        None => Value::Null,
    }
}

/// `maskMcp()`.
pub fn mask_mcp(server: &Value) -> Value {
    let mut out = server.clone();
    if let Some(obj) = out.as_object_mut() {
        if let Some(url) = obj.get("url").and_then(Value::as_str).map(str::to_string) {
            if !url.is_empty() {
                obj.insert("url".into(), Value::String(mask_url(&url)));
            }
        }
        // JS sets headers/env to maskValues(...) or undefined (dropped).
        for field in ["headers", "env"] {
            let masked = mask_values(obj.get(field));
            if masked.is_null() {
                obj.remove(field);
            } else {
                obj.insert(field.into(), masked);
            }
        }
    }
    out
}

/// `publicSettings()`: what the dashboard may see. admin/zai/workbuddy/
/// qwenwork/deepai/freebuff/surfshark removed, ephemeral routes hidden; deploy tokens, webhook, provider keys, route
/// tokens/URLs and MCP secrets masked. Undefined fields are dropped
/// (JSON.stringify semantics), matching the original response body.
pub fn public_settings(settings: &Value) -> Value {
    let Some(src) = settings.as_object() else {
        return json!({});
    };
    let mut out = Map::new();
    for (k, v) in src {
        if matches!(
            k.as_str(),
            "admin" | "zai" | "workbuddy" | "qwenwork" | "deepai" | "freebuff" | "surfshark"
        ) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    // deployTokens: only truthy entries, masked; absent when unset.
    match src.get("deployTokens").and_then(Value::as_object) {
        Some(tokens) => {
            let masked: Map<String, Value> = tokens
                .iter()
                .filter(|(_, v)| is_truthy(Some(v)))
                .map(|(k, _)| (k.clone(), Value::String(MASK.into())))
                .collect();
            out.insert("deployTokens".into(), Value::Object(masked));
        }
        None => {
            out.remove("deployTokens");
        }
    }
    match src.get("notify") {
        Some(notify) if notify.is_object() => {
            let mut n = notify.clone();
            let has = is_truthy(notify.get("webhookUrl"));
            if let Some(obj) = n.as_object_mut() {
                obj.insert(
                    "webhookUrl".into(),
                    Value::String(if has { MASK.into() } else { String::new() }),
                );
            }
            out.insert("notify".into(), n);
        }
        _ => {
            out.remove("notify");
        }
    }
    if let Some(providers) = src.get("providers").and_then(Value::as_array) {
        let masked: Vec<Value> = providers
            .iter()
            .map(|p| {
                let mut p = p.clone();
                if let Some(obj) = p.as_object_mut() {
                    let has = is_truthy(obj.get("apiKey"));
                    obj.insert(
                        "apiKey".into(),
                        Value::String(if has { MASK.into() } else { String::new() }),
                    );
                }
                p
            })
            .collect();
        out.insert("providers".into(), Value::Array(masked));
    }
    if let Some(routes) = src.get("routes").and_then(Value::as_array) {
        let masked: Vec<Value> = routes
            .iter()
            .filter(|r| !is_ephemeral(r))
            .map(|r| {
                let mut r = r.clone();
                if let Some(obj) = r.as_object_mut() {
                    let has = is_truthy(obj.get("token"));
                    obj.insert(
                        "token".into(),
                        Value::String(if has { MASK.into() } else { String::new() }),
                    );
                    let url = obj
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    obj.insert("url".into(), Value::String(redact_url(&url)));
                }
                r
            })
            .collect();
        out.insert("routes".into(), Value::Array(masked));
    }
    match src.get("mcp") {
        Some(mcp) if mcp.is_object() => {
            let mut m = mcp.clone();
            if let Some(servers) = mcp.get("servers").and_then(Value::as_array) {
                let masked: Vec<Value> = servers.iter().map(mask_mcp).collect();
                if let Some(obj) = m.as_object_mut() {
                    obj.insert("servers".into(), Value::Array(masked));
                }
            }
            out.insert("mcp".into(), m);
        }
        _ => {
            out.remove("mcp");
        }
    }
    Value::Object(out)
}

/// Every secret string `redactError()` scrubs, in the original's order.
fn secret_values(settings: &Value) -> Vec<String> {
    fn push(out: &mut Vec<String>, v: Option<&Value>) {
        if let Some(s) = v.and_then(Value::as_str) {
            out.push(s.to_string());
        }
    }
    let arr = |v: Option<&Value>| -> Vec<Value> {
        v.and_then(Value::as_array).cloned().unwrap_or_default()
    };
    let mut out: Vec<String> = Vec::new();
    for a in arr(settings.pointer("/qwenwork/accounts")) {
        push(&mut out, a.get("token"));
        push(&mut out, a.get("refresh"));
        push(&mut out, a.pointer("/session/access"));
    }
    for a in arr(settings.pointer("/workbuddy/accounts")) {
        push(&mut out, a.get("token"));
        push(&mut out, a.get("refresh"));
    }
    for a in arr(settings.pointer("/freebuff/accounts")) {
        push(&mut out, a.get("token"));
        push(&mut out, a.get("fingerprintHash"));
    }
    push(&mut out, settings.pointer("/freebuff/workspace/cookie"));
    push(
        &mut out,
        settings.pointer("/freebuff/deviceWorker/bearerToken"),
    );
    for p in arr(settings.get("providers")) {
        push(&mut out, p.get("apiKey"));
    }
    for r in arr(settings.get("routes")) {
        push(&mut out, r.get("token"));
        push(&mut out, r.get("url"));
    }
    for k in arr(settings.get("keys")) {
        push(&mut out, k.get("value"));
    }
    if let Some(tokens) = settings.get("deployTokens").and_then(Value::as_object) {
        for v in tokens.values() {
            push(&mut out, Some(v));
        }
    }
    for m in arr(settings.pointer("/mcp/servers")) {
        for field in ["headers", "env"] {
            if let Some(obj) = m.get(field).and_then(Value::as_object) {
                for v in obj.values() {
                    push(&mut out, Some(v));
                }
            }
        }
        if let Some(url) = m.get("url").and_then(Value::as_str) {
            out.extend(secret_params(url));
        }
    }
    for a in arr(settings.pointer("/zai/accounts")) {
        for f in [
            "token",
            "refreshToken",
            "refreshCookie",
            "chatToken",
            "password",
        ] {
            push(&mut out, a.get(f));
        }
    }
    for a in arr(settings.pointer("/deepai/accounts")) {
        push(&mut out, a.get("apiKey"));
    }
    for path in [
        "/zai/mail/cfApiToken",
        "/zai/mail/cfGlobalKey",
        "/zai/mail/inboxSecret",
        "/qwenwork/mail/cfApiToken",
        "/qwenwork/mail/cfGlobalKey",
        "/qwenwork/mail/inboxSecret",
        "/qwenwork/tempmailLol/apiKey",
        "/zai/generator/aiJudge/apiKey",
        "/zai/mail/inboxSecret",
    ] {
        push(&mut out, settings.pointer(path));
    }
    for r in arr(settings.get("routes")) {
        if is_ephemeral(&r) {
            push(&mut out, r.get("url"));
        }
    }
    for path in [
        "/notify/webhookUrl",
        "/surfshark/privateKey",
        "/surfshark/publicKey",
    ] {
        push(&mut out, settings.pointer(path));
    }
    out
}

/// `redactError(raw, max)`: scrub known secrets + Bearer tokens, truncate
/// to `max` UTF-16-ish units (chars here; astral chars differ by one).
pub fn redact_error(settings: &Value, raw: &str, max: usize) -> String {
    let mut s = raw.to_string();
    for v in secret_values(settings) {
        if v.chars().count() > 5 {
            s = s.replace(&v, "[redacted]");
        }
    }
    // /(Bearer\s+)[^\s"']+/gi
    let mut out = String::with_capacity(s.len());
    let lower = s.to_ascii_lowercase();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < s.len() {
        if lower[i..].starts_with("bearer")
            && bytes
                .get(i + 6)
                .map(|b| b.is_ascii_whitespace())
                .unwrap_or(false)
        {
            let mut j = i + 6;
            while j < s.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let mut k = j;
            while k < s.len()
                && !bytes[k].is_ascii_whitespace()
                && bytes[k] != b'"'
                && bytes[k] != b'\''
            {
                k += 1;
            }
            if k > j {
                out.push_str(&s[i..j]);
                out.push_str("[redacted]");
                i = k;
                continue;
            }
        }
        let ch_len = s[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out.chars().take(max).collect()
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    fn kinds(s: &Value) -> Vec<String> {
        s["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["kind"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn vault_072_gains_builtins_in_order_and_keeps_user_providers() {
        // A 0.7.2 vault: built-ins of that era + one user provider that
        // squats the plain `workbuddy`/`qwenwork` prefixes.
        let parsed = json!({
            "enabled": true, "routeId": "direct",
            "providers": [
                {"id":"workbuddy","name":"Mine","kind":"openai","enabled":true,"baseUrl":"https://example.com/v1","apiKey":"sk-mine","models":[],"routeId":""},
                {"id":"opencode","name":"OpenCode Free","kind":"free","enabled":true,"baseUrl":"","apiKey":"","models":[],"routeId":""},
                {"id":"kilo","name":"Kilo Free","kind":"kilo","enabled":true,"baseUrl":KILO_BASE,"apiKey":"","models":[],"routeId":""},
                {"id":"zai","name":"Z.ai (ZCode)","kind":"zai","enabled":false,"baseUrl":ZAI_BASE,"apiKey":"","models":[],"routeId":""},
                {"id":"deepai","name":"DeepAI Code","kind":"deepai","enabled":false,"baseUrl":DEEPAI_BASE,"apiKey":"","models":[],"routeId":""},
                {"id":"nexamodel","name":"NexaModel (Sponsored)","kind":"openai","enabled":false,"baseUrl":NEXAMODEL_BASE,"apiKey":"","models":[],"routeId":""}
            ],
            "routes": [
                {"id":"direct","name":"Direct","kind":"direct","url":"","enabled":true,"models":[]},
                {"id":"signup-1","name":"Signup exit","kind":"proxy","url":"http://127.0.0.1:9","enabled":true,"models":[],"ephemeral":true}
            ],
            "keys": []
        });
        let merged = merge_loaded(initial_settings_with_key("k", "pg_x"), parsed);
        assert_eq!(
            kinds(&merged),
            [
                "free",
                "kilo",
                "zai",
                "deepai",
                "openai",
                "workbuddy",
                "qwenwork",
                "freebuff",
                "openai"
            ]
        );
        let providers = merged["providers"].as_array().unwrap();
        // NexaModel (openai kind, rank 4) sits before WorkBuddy; the
        // user's openai provider keeps its place after the built-ins.
        assert_eq!(providers[4]["id"], "nexamodel");
        assert_eq!(providers[5]["id"], "workbuddy-2");
        assert_eq!(providers[5]["enabled"], false);
        assert_eq!(providers[6]["id"], "qwenwork");
        assert_eq!(providers[7]["id"], "freebuff");
        assert_eq!(providers[8]["id"], "workbuddy");
        assert_eq!(providers[8]["apiKey"], "sk-mine");
        // Ephemeral signup exit filtered on load.
        let routes = merged["routes"].as_array().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0]["id"], "direct");
        // Idempotent: a second pass changes nothing.
        assert_eq!(with_built_ins(merged.clone()), merged);
    }

    #[test]
    fn workbuddy_connector_is_retired_without_sending_its_key() {
        let parsed = json!({
            "providers": [
                {"id":"workbuddy","name":"WorkBuddy","kind":"workbuddy","enabled":true,
                 "baseUrl":"http://localhost:7863/v1","apiKey":"legacy-panel-key",
                 "models":["m1"],"selected":["m1"],"routeId":""}
            ],
            "routes": [], "keys": []
        });
        let merged = merge_loaded(initial_settings_with_key("k", "pg_x"), parsed);
        let wb = merged["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["kind"] == "workbuddy")
            .unwrap()
            .clone();
        assert_eq!(wb["enabled"], false);
        assert_eq!(wb["baseUrl"], WORKBUDDY_BASE);
        assert_eq!(wb["apiKey"], "");
        assert_eq!(wb["models"], json!([]));
        assert_eq!(wb["selected"], json!([]));
    }

    #[test]
    fn public_settings_hides_pools_and_ephemeral_routes() {
        let settings = json!({
            "providers": [], "keys": [],
            "workbuddy": {"accounts": [{"uid": "global:1", "token": "wb-secret-token"}]},
            "qwenwork": {"accounts": [{"uid": "q1", "token": "qw-secret-token"}]},
            "freebuff": {"accounts": [{"id": "f1", "token": "fb-secret-token"}]},
            "routes": [
                {"id":"direct","kind":"direct","url":"","enabled":true,"models":[]},
                {"id":"eph","kind":"proxy","url":"http://user:pass@127.0.0.1:9","enabled":true,"models":[],"ephemeral":true}
            ]
        });
        let public = public_settings(&settings);
        let text = public.to_string();
        for secret in [
            "wb-secret-token",
            "qw-secret-token",
            "fb-secret-token",
            "eph",
        ] {
            assert!(!text.contains(secret), "leaked {secret}");
        }
        assert_eq!(public["routes"].as_array().unwrap().len(), 1);
        // redactError scrubs the new pools' tokens and ephemeral URLs.
        let redacted = redact_error(
            &settings,
            "wb-secret-token qw-secret-token fb-secret-token http://user:pass@127.0.0.1:9",
            800,
        );
        assert_eq!(redacted, "[redacted] [redacted] [redacted] [redacted]");
    }

    #[test]
    fn initial_settings_order_matches_080() {
        let s = initial_settings_with_key("k", "pg_x");
        assert_eq!(
            kinds(&s),
            [
                "free",
                "kilo",
                "zai",
                "deepai",
                "openai",
                "workbuddy",
                "qwenwork",
                "freebuff"
            ]
        );
    }
}
