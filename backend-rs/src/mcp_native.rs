//! Native Rust replacements for the two npx stdio MCP presets
//! (Files, Playwright), Bob directive 2026-12-21 "port as much as
//! possible to rust and keep it as compatible as possible".
//!
//! - Files: same tool names as @modelcontextprotocol/server-filesystem
//!   for the implemented subset, sandboxed to
//!   `POLYGATE_MCP_FILES_ROOT` (unset = tools error explicitly,
//!   never expose the whole filesystem). Path traversal outside the
//!   root is rejected after canonicalisation.
//! - Browser: Playwright MCP tool names for the core subset, driven
//!   by chromiumoxide over the pinned captcha Chromium (headless,
//!   lazy launch on first tool call, no console window, no npx).
//!   Element targeting is CSS selector (Playwright snapshot refs are
//!   not reproduced; snapshot returns visible text + interactive
//!   elements with selector hints). Remaining Playwright tools
//!   (fill_form, tabs, network/console, storage/vision caps) are not
//!   ported yet — see DECISIONS-QUEUE.

use futures::StreamExt;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

// --- Files -------------------------------------------------------------------

fn files_root() -> Result<PathBuf, String> {
    let raw = std::env::var("POLYGATE_MCP_FILES_ROOT").unwrap_or_default();
    if raw.trim().is_empty() {
        return Err(
            "Files tools are not configured: set POLYGATE_MCP_FILES_ROOT to the folder to expose"
                .into(),
        );
    }
    let root = PathBuf::from(raw.trim());
    root.canonicalize()
        .map_err(|e| format!("POLYGATE_MCP_FILES_ROOT is not accessible: {e}"))
}

fn confined(root: &Path, raw: &str) -> Result<PathBuf, String> {
    let candidate = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        root.join(raw)
    };
    // Canonicalise the nearest existing ancestor, then re-append the
    // rest, so write targets that do not exist yet are still checked.
    let mut existing = candidate.clone();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                rest.push(name.to_os_string());
                existing.pop();
            }
            None => break,
        }
    }
    let mut resolved = existing
        .canonicalize()
        .map_err(|e| format!("path is not accessible: {e}"))?;
    for part in rest.iter().rev() {
        resolved.push(part);
    }
    if resolved != root && !resolved.starts_with(root) {
        return Err("path is outside the allowed Files root".into());
    }
    Ok(resolved)
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{key} is required"))
}

pub fn files_call(name: &str, args: &Value) -> Result<Value, String> {
    let root = files_root()?;
    match name {
        "list_allowed_directories" => Ok(json!({"directories": [root.display().to_string()]})),
        "list_directory" => {
            let dir = confined(&root, arg_str(args, "path")?)?;
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                let kind = if entry.path().is_dir() { "dir" } else { "file" };
                entries.push(json!({"name": entry.file_name().to_string_lossy(), "type": kind}));
            }
            entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            Ok(json!({"entries": entries}))
        }
        "read_file" => {
            let path = confined(&root, arg_str(args, "path")?)?;
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            Ok(json!({"content": text}))
        }
        "write_file" => {
            let path = confined(&root, arg_str(args, "path")?)?;
            let content = args.get("content").and_then(Value::as_str).unwrap_or("");
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&path, content).map_err(|e| e.to_string())?;
            Ok(json!({"written": path.display().to_string(), "bytes": content.len()}))
        }
        "create_directory" => {
            let path = confined(&root, arg_str(args, "path")?)?;
            std::fs::create_dir_all(&path).map_err(|e| e.to_string())?;
            Ok(json!({"created": path.display().to_string()}))
        }
        "move_file" => {
            let from = confined(&root, arg_str(args, "source")?)?;
            let to = confined(&root, arg_str(args, "destination")?)?;
            std::fs::rename(&from, &to).map_err(|e| e.to_string())?;
            Ok(json!({"moved": to.display().to_string()}))
        }
        "get_file_info" => {
            let path = confined(&root, arg_str(args, "path")?)?;
            let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            Ok(json!({
                "path": path.display().to_string(),
                "isDirectory": meta.is_dir(),
                "size": meta.len(),
            }))
        }
        "search_files" => {
            let dir = confined(&root, arg_str(args, "path")?)?;
            let pattern = arg_str(args, "pattern")?.to_lowercase();
            let mut hits = Vec::new();
            fn walk(dir: &Path, pattern: &str, hits: &mut Vec<Value>, depth: usize) {
                if depth > 12 || hits.len() >= 200 {
                    return;
                }
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_lowercase().contains(pattern))
                            .unwrap_or(false)
                        {
                            hits.push(json!(path.display().to_string()));
                        }
                        if path.is_dir() {
                            walk(&path, pattern, hits, depth + 1);
                        }
                    }
                }
            }
            walk(&dir, &pattern, &mut hits, 0);
            Ok(json!({"matches": hits}))
        }
        other => Err(format!("Unknown Files tool {other}")),
    }
}

// --- Browser (chromiumoxide) --------------------------------------------------

struct BrowserState {
    browser: chromiumoxide::Browser,
    page: chromiumoxide::Page,
    _handler: tokio::task::JoinHandle<()>,
}

static BROWSER: Mutex<Option<BrowserState>> = Mutex::new(None);

/// Quit-path teardown for the native browser Chromium: close the
/// browser (kills the Chromium tree), bounded. No-op when never
/// launched. Without this the headless Chromium survived exit.
pub fn shutdown_browser_blocking(timeout: std::time::Duration) {
    let state = BROWSER.lock().unwrap().take();
    let Some(mut state) = state else { return };
    state._handler.abort();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let _ =
            handle.block_on(async { tokio::time::timeout(timeout, state.browser.close()).await });
    }
    // No runtime (desktop quit thread): dropping BrowserState
    // closes the CDP connection; Chromium exits with it.
}

async fn browser_page() -> Result<chromiumoxide::Page, String> {
    // Fast path: reuse the shared page (clone is cheap handle).
    {
        let guard = BROWSER.lock().unwrap();
        if let Some(state) = guard.as_ref() {
            return Ok(state.page.clone());
        }
    }
    let exe = captcha_happy_rs::chromium::ready_exe().map_err(|e| {
        format!("Browser Chromium is not installed ({e}); install it from Doctor / captcha install")
    })?;
    let profile = std::env::temp_dir().join(format!("polygate-mcp-browser-{}", std::process::id()));
    let config = chromiumoxide::BrowserConfig::builder()
        .chrome_executable(&exe)
        .arg("--no-sandbox")
        .arg("--disable-dev-shm-usage")
        .arg("--disable-blink-features=AutomationControlled")
        .arg("--no-first-run")
        .window_size(1280, 720)
        .user_data_dir(&profile)
        .launch_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let (browser, mut handler) = chromiumoxide::Browser::launch(config)
        .await
        .map_err(|e| format!("launch Chromium failed: {e}"))?;
    let handler_task = tokio::spawn(async move { while handler.next().await.is_some() {} });
    let page = browser
        .new_page("about:blank")
        .await
        .map_err(|e| e.to_string())?;
    let clone = page.clone();
    *BROWSER.lock().unwrap() = Some(BrowserState {
        browser,
        page,
        _handler: handler_task,
    });
    Ok(clone)
}

const SNAPSHOT_JS: &str = r#"(() => {
  const els = [...document.querySelectorAll('a,button,input,select,textarea,[role=button]')]
    .slice(0, 200)
    .map(e => {
      const label = (e.innerText || e.value || e.placeholder || e.getAttribute('aria-label') || '').trim().slice(0, 80);
      const sel = e.id ? '#'+e.id : e.tagName.toLowerCase() + (e.className && typeof e.className==='string' ? '.'+e.className.trim().split(/\s+/).join('.') : '');
      return {tag: e.tagName.toLowerCase(), label, selector: sel};
    });
  return {url: location.href, title: document.title,
          text: (document.body ? document.body.innerText : '').slice(0, 20000),
          elements: els};
})()"#;

async fn press_key(page: &chromiumoxide::Page, key: &str) -> Result<(), String> {
    use chromiumoxide::cdp::browser_protocol::input::{
        DispatchKeyEventParams, DispatchKeyEventType,
    };
    for kind in [DispatchKeyEventType::KeyDown, DispatchKeyEventType::KeyUp] {
        let mut params = DispatchKeyEventParams::new(kind);
        params.key = Some(key.to_string());
        page.execute(params).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub async fn browser_call(name: &str, args: &Value) -> Result<Value, String> {
    if name == "browser_close" {
        let state = BROWSER.lock().unwrap().take();
        if let Some(mut state) = state {
            let _ = state.browser.close().await;
        }
        return Ok(json!({"closed": true}));
    }
    let page = browser_page().await?;
    match name {
        "browser_navigate" => {
            let url = arg_str(args, "url")?;
            page.goto(url).await.map_err(|e| e.to_string())?;
            let title = page.get_title().await.ok().flatten().unwrap_or_default();
            Ok(json!({"url": url, "title": title}))
        }
        "browser_navigate_back" => {
            page.evaluate("history.back()")
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({"ok": true}))
        }
        "browser_snapshot" => {
            let value: Value = page
                .evaluate(SNAPSHOT_JS)
                .await
                .map_err(|e| e.to_string())?
                .into_value()
                .map_err(|e| e.to_string())?;
            Ok(value)
        }
        "browser_click" => {
            let target = arg_str(args, "target")?;
            let element = page
                .find_element(target)
                .await
                .map_err(|e| format!("element {target} not found: {e}"))?;
            element.click().await.map_err(|e| e.to_string())?;
            Ok(json!({"clicked": target}))
        }
        "browser_type" => {
            let target = arg_str(args, "target")?;
            let text = args.get("text").and_then(Value::as_str).unwrap_or("");
            let element = page
                .find_element(target)
                .await
                .map_err(|e| format!("element {target} not found: {e}"))?;
            element.click().await.map_err(|e| e.to_string())?;
            element.type_str(text).await.map_err(|e| e.to_string())?;
            if args.get("submit").and_then(Value::as_bool) == Some(true) {
                press_key(&page, "Enter").await?;
            }
            Ok(json!({"typed": target}))
        }
        "browser_press_key" => {
            let key = arg_str(args, "key")?;
            press_key(&page, key).await?;
            Ok(json!({"pressed": key}))
        }
        "browser_evaluate" => {
            let function = arg_str(args, "function")?;
            let value: Value = page
                .evaluate(function)
                .await
                .map_err(|e| e.to_string())?
                .into_value()
                .unwrap_or(Value::Null);
            Ok(json!({"result": value}))
        }
        "browser_take_screenshot" => {
            let bytes = page
                .screenshot(chromiumoxide::page::ScreenshotParams::default())
                .await
                .map_err(|e| e.to_string())?;
            use base64::Engine as _;
            Ok(json!({
                "mimeType": "image/png",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }))
        }
        "browser_wait_for" => {
            if let Some(text) = args.get("text").and_then(Value::as_str) {
                let deadline = std::time::Instant::now() + Duration::from_secs(15);
                loop {
                    let found: bool = page
                        .evaluate(format!(
                            "document.body && document.body.innerText.includes({})",
                            serde_json::to_string(text).unwrap()
                        ))
                        .await
                        .ok()
                        .and_then(|v| v.into_value().ok())
                        .unwrap_or(false);
                    if found {
                        return Ok(json!({"found": text}));
                    }
                    if std::time::Instant::now() >= deadline {
                        return Err(format!("text not found within 15s: {text}"));
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            let secs = args.get("time").and_then(Value::as_f64).unwrap_or(1.0);
            tokio::time::sleep(Duration::from_secs_f64(secs.min(30.0))).await;
            Ok(json!({"waited": secs}))
        }
        other => Err(format!("Unknown browser tool {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confined_rejects_traversal() {
        let root = std::env::temp_dir().canonicalize().unwrap();
        assert!(confined(&root, "../etc/passwd").is_err());
        assert!(confined(&root, "inside.txt").is_ok());
    }
}
