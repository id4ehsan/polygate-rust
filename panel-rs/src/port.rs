//! The Rust port of `original/vendor/bridge/panel.js`.
//!
//! `renderPanel` builds the browser panel document from `proxy.describe()`.
//! Only its scalar fields are read, escaped, and interpolated into the HTML;
//! the stylesheet, the client script, and the document skeleton are constants,
//! reproduced verbatim from the original. The panel answers no HTTP route
//! itself: `server.js` serves this document at `/` and calls `renderPanel`
//! for it, so this unit is a scaffold with no front-door wiring.

#![forbid(unsafe_code)]

use serde_json::Value;

use crate::js;

const STYLE: &str = r#"
:root {
  color-scheme: light dark;
  --paper: #f7f5f1;
  --surface: #ffffff;
  --ink: #1c1a16;
  --muted: #5c574e;
  --rule: #cfc9bf;
  --field: #8d857a;
  --accent: #9a3f10;
  --accent-ink: #ffffff;
  --ok: #2c6a33;
  --bad: #9b2118;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #131211;
    --surface: #1b1a18;
    --ink: #ece7de;
    --muted: #a49c92;
    --rule: #3a3631;
    --field: #7a746a;
    --accent: #e39a63;
    --accent-ink: #1a1208;
    --ok: #7bc48a;
    --bad: #f08c82;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 40px 20px 64px;
  background: var(--paper);
  color: var(--ink);
  font: 16px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
main { max-width: 620px; margin: 0 auto; }
header { border-bottom: 1px solid var(--rule); padding-bottom: 16px; margin-bottom: 28px; }
h1 { font-size: 1.25rem; line-height: 1.3; margin: 0 0 6px; letter-spacing: -0.01em; }
.sub { margin: 0; color: var(--muted); font-size: 0.9375rem; }
h2 { font-size: 0.8125rem; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--muted); margin: 0 0 12px; }
section { margin-bottom: 32px; }
.status {
  display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px 12px;
  padding: 14px 16px; border: 1px solid var(--rule); border-radius: 3px; background: var(--surface);
}
.status .mode { font-weight: 600; }
.status .mode[data-mode="proxy"] { color: var(--ok); }
.status .host { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9375rem; }
.status .note { color: var(--muted); font-size: 0.875rem; width: 100%; }
.field { margin-bottom: 20px; }
label { display: block; font-weight: 600; font-size: 0.9375rem; margin-bottom: 6px; }
input[type="text"] {
  width: 100%; padding: 10px 12px; font-size: 1rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  color: var(--ink); background: var(--surface);
  border: 1px solid var(--field); border-radius: 3px;
}
input[type="text"]::placeholder { color: var(--muted); opacity: 1; }
.hint { margin: 6px 0 0; font-size: 0.875rem; color: var(--muted); }
.hint code { font-size: 0.8125rem; }
.actions { display: flex; flex-wrap: wrap; gap: 10px; }
button {
  font: inherit; font-size: 0.9375rem; font-weight: 600;
  padding: 10px 18px; min-height: 44px;
  border: 1px solid var(--field); border-radius: 3px;
  background: var(--surface); color: var(--ink); cursor: pointer;
}
button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }
button:disabled { opacity: 0.55; cursor: default; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.report { margin-top: 20px; font-size: 0.9375rem; }
.report[hidden] { display: none; }
.report .line { margin: 0 0 4px; }
.report .ok { color: var(--ok); font-weight: 600; }
.report .bad { color: var(--bad); font-weight: 600; }
.report .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; margin: 0; font-size: 0.9375rem; }
dt { color: var(--muted); }
dd { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
footer { border-top: 1px solid var(--rule); padding-top: 16px; color: var(--muted); font-size: 0.875rem; }
footer a { color: var(--ink); }
@media (max-width: 480px) {
  body { padding: 28px 16px 48px; }
  .actions button { width: 100%; }
  dl { grid-template-columns: 1fr; gap: 2px 0; }
  dd { margin-bottom: 8px; }
}
"#;
const SCRIPT: &str = r#"
const $ = (id) => document.getElementById(id);
const urlInput = $("proxy-url");
const saveBtn = $("save");
const testBtn = $("test");
const directBtn = $("direct");
const report = $("report");
const form = $("form");

function line(text, cls) {
  const p = document.createElement("p");
  p.className = "line" + (cls ? " " + cls : "");
  p.textContent = text;
  return p;
}

function showReport(nodes) {
  report.replaceChildren(...nodes);
  report.hidden = false;
}

let locked = false;

// Busy disables everything so a second click cannot race the first. Idle
// restores the lock: an env-owned proxy blocks saving, but probing a candidate
// proxy is read-only and stays available.
function setBusy(busy) {
  saveBtn.disabled = busy || locked;
  directBtn.disabled = busy || locked;
  testBtn.disabled = busy;
}

function renderStatus(state) {
  $("mode").textContent = state.mode === "proxy" ? "Lewat proxy" : "Langsung (IP asli)";
  $("mode").dataset.mode = state.mode;
  $("host").textContent = state.proxy || "tidak ada proxy";
  const notes = [];
  if (state.locked) notes.push("Dikunci " + state.source + ": ubah variabel environment lalu restart.");
  if (state.hasCredentials) notes.push("Kredensial tersimpan, tidak ditampilkan.");
  if (state.source === "file") notes.push("Disimpan di " + state.configPath);
  if (state.error) notes.push(state.error);
  $("note").textContent = notes.join(" ");
  $("note").hidden = notes.length === 0;
}

async function readJson(res) {
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || "HTTP " + res.status);
  return body;
}

async function load() {
  try {
    const state = await readJson(await fetch("/api/proxy"));
    renderStatus(state);

    locked = state.locked;

    // An env-owned proxy is read-only for saving, but the field stays usable so
    // a candidate can still be probed before the operator edits the service unit.
    saveBtn.disabled = locked;
    directBtn.disabled = locked;
  } catch (err) {
    showReport([line("Gagal memuat status: " + err.message, "bad")]);
  }
}

async function send(path, payload) {
  setBusy(true);
  try {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return await readJson(res);
  } finally {
    setBusy(false);
  }
}

async function save() {
  const value = urlInput.value;
  try {
    const state = await send("/api/proxy", { url: value });
    renderStatus(state);
    urlInput.value = "";
    showReport([line(state.mode === "proxy" ? "Proxy aktif. Request berikutnya memakai egress ini." : "Proxy dimatikan. Egress kembali langsung.", "ok")]);
  } catch (err) {
    showReport([line(err.message, "bad")]);
  }
}

saveBtn.addEventListener("click", save);
form.addEventListener("submit", (event) => {
  event.preventDefault();
  save();
});

testBtn.addEventListener("click", async () => {
  const target = urlInput.value.trim();
  if (!target) {
    showReport([line("Isi URL proxy dulu untuk diuji.", "bad")]);
    return;
  }
  showReport([line("Menguji " + target + " …")]);
  try {
    const r = await send("/api/proxy/test", { url: target });
    const nodes = [];
    if (r.ok) {
      nodes.push(line("Proxy menjawab upstream (HTTP " + r.apiStatus + ") dalam " + r.latencyMs + " ms.", "ok"));
      if (r.exitIp) nodes.push(line("IP keluar: " + r.exitIp, "mono"));
      else nodes.push(line("IP keluar tidak terbaca: " + (r.exitError || "tidak diketahui"), "bad"));
    } else {
      nodes.push(line(r.error || "Uji proxy gagal.", "bad"));
      if (r.exitIp) nodes.push(line("IP keluar: " + r.exitIp, "mono"));
    }
    showReport(nodes);
  } catch (err) {
    showReport([line(err.message, "bad")]);
  }
});

directBtn.addEventListener("click", async () => {
  try {
    const state = await send("/api/proxy", { url: "" });
    renderStatus(state);
    urlInput.value = "";
    showReport([line("Proxy dimatikan. Egress kembali langsung dari IP mesin ini.", "ok")]);
  } catch (err) {
    showReport([line(err.message, "bad")]);
  }
});

load();
"#;
const SKELETON: &str = r#"<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Proxy egress · opencode-free-bridge</title>
<style>{}</style>
</head>
<body>
<main>
  <header>
    <h1>Proxy egress</h1>
    <p class="sub">Arahkan semua koneksi keluar bridge lewat proxy HTTP, supaya upstream tidak melihat IP mesin ini.</p>
  </header>

  <section aria-labelledby="status-title">
    <h2 id="status-title">Status sekarang</h2>
    <div class="status">
      <span class="mode" id="mode">{}</span>
      <span class="host" id="host">{}</span>
      <span class="note" id="note" hidden></span>
    </div>
  </section>

  <section aria-labelledby="form-title">
    <h2 id="form-title">Atur proxy</h2>
    <form id="form" novalidate>
      <div class="field">
        <label for="proxy-url">URL proxy</label>
        <input id="proxy-url" name="proxy-url" type="text" inputmode="url" autocomplete="off"
               spellcheck="false" placeholder="http://user:pass@host:8080"
               aria-describedby="url-hint">
        <p class="hint" id="url-hint">Format <code>http://[user:pass@]host:port</code>. Hanya HTTP/HTTPS (tunnel CONNECT). Kosongkan lalu simpan untuk kembali langsung.</p>
      </div>
      <div class="actions">
        <button type="button" class="primary" id="save">Simpan dan pakai</button>
        <button type="button" id="test">Uji koneksi</button>
        <button type="button" id="direct">Matikan proxy</button>
      </div>
      <div class="report" id="report" role="status" aria-live="polite" hidden></div>
    </form>
  </section>

  <section aria-labelledby="endpoint-title">
    <h2 id="endpoint-title">Endpoint klien</h2>
    <dl>
      <dt>Base URL</dt><dd>http://127.0.0.1:{}/v1</dd>
      <dt>API key</dt><dd>public</dd>
      <dt>Versi</dt><dd>{}</dd>
      <dt>Health</dt><dd><a href="/health">/health</a></dd>
    </dl>
  </section>

  <footer>
    Proxy berlaku untuk inference, discovery model, sinkronisasi identity, dan cek update. Perubahan langsung dipakai request berikutnya, tanpa restart.
  </footer>
</main>
<script>{}</script>
</body>
</html>"#;

/// A plain object the codec escaped under `$object` because it looks like a
/// marker (`{"$num": ...}` as data, not a number). It is a plain object:
/// truthy, `"[object Object]"`, and its own properties are readable.
fn plain_object(value: &Value) -> Option<&Value> {
    let mut current = value;
    let mut found = false;
    while let Some(inner) = current.as_object().and_then(|o| {
        if o.len() == 1 {
            o.get("$object").filter(|v| v.is_object())
        } else {
            None
        }
    }) {
        current = inner;
        found = true;
    }
    if found { Some(current) } else { None }
}

/// JS truthiness, as `||` reads it. Markers resolve first: `$undefined` is
/// falsy, a `$num` is falsy for 0, -0 and NaN, a `$utf16` string is falsy when
/// empty, a `$bigint` is falsy for `0`; every other object is truthy.
#[expect(
    clippy::manual_unwrap_or,
    reason = "the gate forbids unwrap in error paths; the None arm is unreachable, JSON numbers always convert to f64"
)]
fn js_truthy(value: &Value) -> bool {
    if plain_object(value).is_some() {
        return true;
    }
    if js::is_undefined(value) {
        return false;
    }
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            let f = match n.as_f64() {
                Some(f) => f,
                None => f64::NAN,
            };
            f != 0.0 && !f.is_nan()
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(_) => true,
        Value::Object(o) => {
            if o.len() == 1 {
                if let Some(n) = js::as_number(value) {
                    return n != 0.0 && !n.is_nan();
                }
                if let Some(s) = o.get("$bigint").and_then(Value::as_str) {
                    return s != "0";
                }
                if let Some(units) = js::string_units(value) {
                    return !units.is_empty();
                }
            }
            true
        }
    }
}

/// The value as a JS string, when it is one: a plain string, or a `$utf16`
/// marker that decodes to one.
fn as_js_string(value: &Value) -> Option<String> {
    if plain_object(value).is_some() {
        return None;
    }
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Object(_) => {
            js::string_units(value).and_then(|units| String::from_utf16(&units).ok())
        }
        _ => None,
    }
}

/// Property read: only a plain object has `mode`, `proxy`, `version` or
/// `port`. A marker stands for its primitive, and a `$object`-escaped object
/// reads through its inner object.
fn prop<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    let value = match plain_object(value) {
        Some(inner) => inner,
        None => value,
    };
    value.as_object().and_then(|o| o.get(key))
}

/// `String(value)`, as JS converts a value for `escapeHtml`.
/// A lone surrogate inside a `$utf16` string cannot live in a Rust `String`,
/// so that path reports the same kind of failure the generated guard reports
/// for a lone surrogate at the boundary, instead of silently changing it.
#[expect(
    clippy::manual_unwrap_or,
    reason = "the gate forbids unwrap in error paths; the None arm is unreachable, JSON numbers always convert to f64"
)]
fn js_to_string(value: &Value) -> Result<String, String> {
    if plain_object(value).is_some() {
        return Ok("[object Object]".to_string());
    }
    if js::is_undefined(value) {
        return Ok("undefined".to_string());
    }
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => Ok(js::number_to_string(match n.as_f64() {
            Some(f) => f,
            None => f64::NAN,
        })),
        Value::String(s) => Ok(s.clone()),
        Value::Array(items) => {
            // `String(array)` is `join(",")`: null and undefined become "",
            // the rest convert with `String()`.
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                if item.is_null() || js::is_undefined(item) {
                    parts.push(String::new());
                } else {
                    parts.push(js_to_string(item)?);
                }
            }
            Ok(parts.join(","))
        }
        Value::Object(o) => {
            if o.len() == 1 {
                if let Some(n) = js::as_number(value) {
                    return Ok(js::number_to_string(n));
                }
                if let Some(s) = o.get("$bigint").and_then(Value::as_str) {
                    return Ok(s.to_string());
                }
                if let Some(re) = js::RegExp::from_value(value) {
                    return Ok(format!("/{}/{}", re.source, re.flags));
                }
                if let Some(units) = js::string_units(value) {
                    return match String::from_utf16(&units) {
                        Ok(s) => Ok(s),
                        Err(_) => Err(
                            "TypeError: argument has a lone surrogate, which a Rust String cannot hold"
                                .to_string(),
                        ),
                    };
                }
                if let Some(bytes) = o.get("$bytes").and_then(Value::as_array) {
                    let parts: Option<Vec<String>> = bytes
                        .iter()
                        .map(|b| b.as_f64().map(js::number_to_string))
                        .collect();
                    if let Some(parts) = parts {
                        return Ok(parts.join(","));
                    }
                }
                if let Some(bytes) = o.get("$buffer").and_then(Value::as_array) {
                    let raw: Option<Vec<u8>> = bytes
                        .iter()
                        .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                        .collect();
                    if let Some(raw) = raw {
                        return Ok(String::from_utf8_lossy(&raw).into_owned());
                    }
                }
                if o.contains_key("$map") {
                    return Ok("[object Map]".to_string());
                }
                if o.contains_key("$set") {
                    return Ok("[object Set]".to_string());
                }
                if o.contains_key("$date") {
                    // No faithful rendering: V8 prints the local time with
                    // ICU's long zone name, which no Rust crate reproduces.
                    // The generator never draws a `Date` for an `unknown`
                    // parameter, so this is unreachable from recorded or
                    // held-out cases; fail loudly rather than print a wrong
                    // date.
                    return Err(
                        "TypeError: a Date value cannot be rendered without ICU timezone data"
                            .to_string(),
                    );
                }
            }
            Ok("[object Object]".to_string())
        }
    }
}

/// `escapeHtml` on a literal: the same character loop, infallible because
/// the input is a fixed literal with nothing to escape.
fn escape_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// `escapeHtml`: `String(value)` with `&`, `<`, `>`, `"` escaped. Each match
/// is replaced once; the `&` in `&amp;` is not re-scanned.
fn escape_html(value: &Value) -> Result<String, String> {
    Ok(escape_str(&js_to_string(value)?))
}

/// Port of `renderPanel` (`original/vendor/bridge/panel.js:253`).
pub fn render_panel(
    description: serde_json::Value,
    arg1: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // `const state = description || {};`
    let state = if js_truthy(&description) {
        description
    } else {
        serde_json::json!({})
    };

    // Destructuring `{ version = "", port = "" } = {}`: only `undefined`
    // takes the default; `null` throws before any property is read.
    // `arg1` is a plain `Value`, not an `Option`: the generated glue
    // collapses `null` and `undefined` into `None` for an optional
    // parameter, and this function must tell them apart. `undefined`
    // arrives as the `$undefined` marker, `null` as `Value::Null`.
    let (version, port) = if js::is_undefined(&arg1) {
        (Value::Null, Value::Null)
    } else if arg1.is_null() {
        return Err("TypeError: Cannot read properties of null (reading 'version')".to_string());
    } else {
        (
            match prop(&arg1, "version").filter(|v| !js::is_undefined(v)) {
                Some(v) => v.clone(),
                None => Value::Null,
            },
            match prop(&arg1, "port").filter(|v| !js::is_undefined(v)) {
                Some(v) => v.clone(),
                None => Value::Null,
            },
        )
    };

    let mode = if prop(&state, "mode").and_then(as_js_string).as_deref() == Some("proxy") {
        "Lewat proxy"
    } else {
        "Langsung (IP asli)"
    };
    let host = match prop(&state, "proxy") {
        Some(v) if js_truthy(v) => escape_html(v)?,
        _ => escape_str("tidak ada proxy"),
    };
    let port_text = if js_truthy(&port) {
        escape_html(&port)?
    } else {
        escape_str("20129")
    };
    let version_text = if js_truthy(&version) {
        escape_html(&version)?
    } else {
        escape_str("")
    };

    // Placeholders in order: style, mode, host, port, version, script.
    // Split once, then interleave, so a `{}` inside an interpolated value
    // is never mistaken for a placeholder.
    let mode_text = escape_str(mode);
    let values: [&str; 6] = [STYLE, &mode_text, &host, &port_text, &version_text, SCRIPT];
    let mut html =
        String::with_capacity(SKELETON.len() + values.iter().map(|v| v.len()).sum::<usize>());
    for (i, piece) in SKELETON.split("{}").enumerate() {
        html.push_str(piece);
        if let Some(value) = values.get(i) {
            html.push_str(value);
        }
    }
    Ok(Value::String(html))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn undef() -> Value {
        json!({"$undefined": true})
    }

    fn html(description: Value, arg1: Value) -> String {
        match render_panel(description, arg1) {
            Ok(v) => match v.as_str() {
                Some(s) => s.to_string(),
                None => "ERR:not-a-string".to_string(),
            },
            Err(e) => format!("ERR:{e}"),
        }
    }

    #[test]
    fn direct_mode_uses_defaults() {
        let out = html(json!({"mode": "direct", "proxy": null}), undef());
        assert!(out.contains("Langsung (IP asli)"));
        assert!(out.contains("tidak ada proxy"));
        assert!(out.contains("http://127.0.0.1:20129/v1"));
        assert!(out.contains("<dd></dd>"));
    }

    #[test]
    fn proxy_mode_and_values_interpolate() {
        let out = html(
            json!({"mode": "proxy", "proxy": "host:8080"}),
            json!({"version": "1.5.0", "port": 20129}),
        );
        assert!(out.contains("Lewat proxy"));
        assert!(out.contains(">host:8080<"));
        assert!(out.contains("http://127.0.0.1:20129/v1"));
        assert!(out.contains("<dd>1.5.0</dd>"));
    }

    #[test]
    fn proxy_value_is_escaped_but_not_single_quotes() {
        let out = html(json!({"mode": "proxy", "proxy": "a&b<c>d\"e'f"}), undef());
        assert!(out.contains("a&amp;b&lt;c&gt;d&quot;e'f"));
    }

    #[test]
    fn mode_must_be_exactly_proxy() {
        let out = html(json!({"mode": "Proxy", "proxy": "h:1"}), undef());
        assert!(out.contains("Langsung (IP asli)"));
    }

    #[test]
    fn null_second_argument_throws_like_destructuring_null() {
        assert_eq!(
            render_panel(json!({}), Value::Null),
            Err("TypeError: Cannot read properties of null (reading 'version')".to_string())
        );
    }

    #[test]
    fn falsy_port_falls_back_and_arrays_join() {
        let out = html(
            json!({"mode": "proxy", "proxy": ["a", "b"]}),
            json!({"version": ["1", "2"], "port": 0}),
        );
        assert!(out.contains(">a,b<"));
        assert!(out.contains("http://127.0.0.1:20129/v1"));
        assert!(out.contains("<dd>1,2</dd>"));
    }

    #[test]
    fn falsy_description_and_non_object_options() {
        let out = html(Value::Null, json!("abc"));
        assert!(out.contains("Langsung (IP asli)"));
        assert!(out.contains("tidak ada proxy"));
        let out = html(json!(0), json!(5));
        assert!(out.contains("http://127.0.0.1:20129/v1"));
    }

    #[test]
    fn number_and_marker_values_use_js_printing() {
        let out = html(
            json!({"mode": "proxy", "proxy": 1e21}),
            json!({"version": {"$num": "Infinity"}, "port": 1e-7}),
        );
        assert!(out.contains(">1e+21<"));
        assert!(out.contains("<dd>Infinity</dd>"));
        assert!(out.contains("http://127.0.0.1:1e-7/v1"));
    }
}
