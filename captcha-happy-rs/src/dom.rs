//! Purpose-built DOM/event/timer shim for exactly the surface
//! `captcha-happy.ts` itself touches on the happy-dom window (as opposed to
//! the surface the guest Aliyun/FeiLin SDK touches, which needs a real JS
//! engine + DOM and is *not* provided here — see crate docs / ANALYSIS.md).
//!
//! Host-side surface used by captcha-happy.ts:
//! - `document.write(HTML)` with the fixed `#cap`/`#btn`/script page,
//!   `document.getElementById("cap").replaceChildren()` in destroyDom,
//!   `document.body`, `document.dispatchEvent` (simulateBehavior).
//! - `MouseEvent`/`KeyboardEvent`/`UIEvent` construction + dispatch on
//!   document and body.
//! - Window timer registry (`w.setTimeout` etc.) whose callbacks die with
//!   the window (`happyDOM.close()` clears them).
//! - `window.eval(GUEST_EVAL_PATCH)`, script execution, XHR/fetch — NOT
//!   provided; [`WindowShim::eval`] returns an explicit unsupported error.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use captcha_deadline_rs::{CaptchaError, Result};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Element {
    pub tag: String,
    pub id: Option<String>,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    pub fn new(tag: &str) -> Self {
        Self {
            tag: tag.to_ascii_lowercase(),
            ..Default::default()
        }
    }
    pub fn get_element_by_id(&self, id: &str) -> Option<&Element> {
        if self.id.as_deref() == Some(id) {
            return Some(self);
        }
        self.children.iter().find_map(|c| c.get_element_by_id(id))
    }
    pub fn get_element_by_id_mut(&mut self, id: &str) -> Option<&mut Element> {
        if self.id.as_deref() == Some(id) {
            return Some(self);
        }
        self.children
            .iter_mut()
            .find_map(|c| c.get_element_by_id_mut(id))
    }
    /// `element.replaceChildren()` with no args (destroyDom's use).
    pub fn replace_children(&mut self) {
        self.children.clear();
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Minimal HTML parser sufficient for the fixed solver page and simple
/// fragments: tags, quoted/unquoted attributes, text, void-ish handling for
/// `script` raw text. This is not an HTML5 tree-construction implementation
/// (no foster parenting, no implied end tags beyond a small set, no
/// namespaces) — a fidelity gap recorded in ANALYSIS.md.
pub fn parse_html(html: &str) -> Element {
    let mut root = Element::new("#document");
    let mut stack: Vec<Element> = vec![root];
    let bytes = html.as_bytes();
    let mut i = 0;
    let mut text = String::new();
    let flush_text = |stack: &mut Vec<Element>, text: &mut String| {
        if !text.trim().is_empty() {
            if let Some(top) = stack.last_mut() {
                top.text.push_str(text);
            }
        }
        text.clear();
    };
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if html[i..].starts_with("<!--") {
                if let Some(end) = html[i..].find("-->") {
                    i += end + 3;
                    continue;
                }
                break;
            }
            let Some(gt) = html[i..].find('>') else { break };
            let inside = &html[i + 1..i + gt];
            flush_text(&mut stack, &mut text);
            if let Some(close) = inside.strip_prefix('/') {
                let tag = close.trim().to_ascii_lowercase();
                // Pop to the matching open tag, if present.
                if let Some(pos) = stack.iter().rposition(|e| e.tag == tag) {
                    while stack.len() > pos {
                        let el = stack.pop().unwrap();
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(el);
                        }
                    }
                }
            } else if inside.starts_with('!') || inside.starts_with('?') {
                // doctype / PI: ignored, as for the fixed page
            } else {
                let self_closing = inside.ends_with('/');
                let inside = inside.trim_end_matches('/');
                let mut parts = inside.splitn(2, char::is_whitespace);
                let tag = parts.next().unwrap_or("").to_ascii_lowercase();
                let mut el = Element::new(&tag);
                if let Some(attr_src) = parts.next() {
                    el.attrs = parse_attrs(attr_src);
                    el.id = el.attr("id").map(|s| s.to_string());
                }
                const VOID: &[&str] = &[
                    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
                    "source", "track", "wbr",
                ];
                if self_closing || VOID.contains(&tag.as_str()) {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(el);
                    }
                } else {
                    stack.push(el);
                }
            }
            i += gt + 1;
        } else {
            // Consume one UTF-8 char of text.
            let ch_len = html[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            text.push_str(&html[i..i + ch_len]);
            i += ch_len;
        }
    }
    flush_text(&mut stack, &mut text);
    while stack.len() > 1 {
        let el = stack.pop().unwrap();
        if let Some(parent) = stack.last_mut() {
            parent.children.push(el);
        }
    }
    root = stack.pop().unwrap_or_default();
    root
}

fn parse_attrs(src: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '=' {
            i += 1;
        }
        let name: String = chars[start..i]
            .iter()
            .collect::<String>()
            .to_ascii_lowercase();
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < chars.len() && chars[i] == '=' {
            i += 1;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i < chars.len() && (chars[i] == '"' || chars[i] == '\'') {
                let quote = chars[i];
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != quote {
                    i += 1;
                }
                value = chars[start..i].iter().collect();
                i += 1;
            } else {
                let start = i;
                while i < chars.len() && !chars[i].is_whitespace() {
                    i += 1;
                }
                value = chars[start..i].iter().collect();
            }
        }
        if !name.is_empty() {
            attrs.push((name, value));
        }
    }
    attrs
}

#[derive(Debug, Clone, PartialEq)]
pub struct DomEvent {
    pub event_type: String,
    pub bubbles: bool,
    pub cancelable: bool,
    /// GUEST_EVAL_PATCH forces `Event.prototype.isTrusted === true`.
    pub is_trusted: bool,
    pub client_x: i64,
    pub client_y: i64,
    pub screen_x: i64,
    pub screen_y: i64,
    pub button: i64,
    pub buttons: i64,
    pub key: Option<String>,
    pub code: Option<String>,
    pub key_code: i64,
}

impl DomEvent {
    pub fn new(event_type: &str) -> Self {
        Self {
            event_type: event_type.to_string(),
            bubbles: false,
            cancelable: false,
            is_trusted: true,
            client_x: 0,
            client_y: 0,
            screen_x: 0,
            screen_y: 0,
            button: 0,
            buttons: 0,
            key: None,
            code: None,
            key_code: 0,
        }
    }
}

pub type EventListener = Arc<dyn Fn(&DomEvent) + Send + Sync>;

#[derive(Default)]
pub struct Document {
    pub root: Element,
    listeners: HashMap<String, Vec<EventListener>>,
    body_listeners: HashMap<String, Vec<EventListener>>,
}

impl Document {
    pub fn write(&mut self, html: &str) {
        self.root = parse_html(html);
    }
    pub fn get_element_by_id(&self, id: &str) -> Option<&Element> {
        self.root.get_element_by_id(id)
    }
    pub fn body(&self) -> Option<&Element> {
        fn find<'a>(el: &'a Element, tag: &str) -> Option<&'a Element> {
            if el.tag == tag {
                return Some(el);
            }
            el.children.iter().find_map(|c| find(c, tag))
        }
        find(&self.root, "body")
    }
    pub fn create_element(&self, tag: &str) -> Element {
        Element::new(tag)
    }
    pub fn add_event_listener(&mut self, event_type: &str, listener: EventListener) {
        self.listeners
            .entry(event_type.to_string())
            .or_default()
            .push(listener);
    }
    pub fn add_body_event_listener(&mut self, event_type: &str, listener: EventListener) {
        self.body_listeners
            .entry(event_type.to_string())
            .or_default()
            .push(listener);
    }
    /// Dispatch on document; returns listener invocation count. (No capture
    /// phase / target phase distinction — gap recorded in ANALYSIS.md.)
    pub fn dispatch_event(&self, event: &DomEvent) -> usize {
        let mut count = 0;
        if let Some(list) = self.listeners.get(&event.event_type) {
            for l in list {
                l(event);
                count += 1;
            }
        }
        count
    }
    /// simulateBehavior fires on document then body with the same event.
    pub fn dispatch_on_document_and_body(&self, event: &DomEvent) -> usize {
        let mut count = self.dispatch_event(event);
        if self.body().is_some() {
            if let Some(list) = self.body_listeners.get(&event.event_type) {
                for l in list {
                    l(event);
                    count += 1;
                }
            }
            if event.bubbles {
                count += self.dispatch_event(event);
            }
        }
        count
    }
}

/// Window timer registry: callbacks owned by the window, all cancelled on
/// `close()` (the property installGuestScope exists to guarantee in TS).
#[derive(Clone, Default)]
pub struct TimerRegistry {
    inner: Arc<Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>>,
    next_id: Arc<AtomicU64>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl TimerRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    fn register<F, Fut>(&self, delay: Duration, interval: Option<Duration>, mut make: F) -> u64
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        if self.closed.load(Ordering::SeqCst) {
            return id; // closed window: timer never fires (happyDOM.close())
        }
        let inner = self.inner.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            loop {
                make().await;
                match interval {
                    Some(period) => tokio::time::sleep(period).await,
                    None => break,
                }
            }
            inner.lock().unwrap().remove(&id);
        });
        self.inner.lock().unwrap().insert(id, handle);
        id
    }
    pub fn set_timeout<F, Fut>(&self, delay: Duration, make: F) -> u64
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.register(delay, None, make)
    }
    pub fn set_interval<F, Fut>(&self, period: Duration, make: F) -> u64
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.register(period, Some(period), make)
    }
    pub fn clear(&self, id: u64) {
        if let Some(handle) = self.inner.lock().unwrap().remove(&id) {
            handle.abort();
        }
    }
    /// `happyDOM.close()`: cancel every pending guest timer.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let handles: Vec<_> = self.inner.lock().unwrap().drain().map(|(_, h)| h).collect();
        for h in handles {
            h.abort();
        }
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    pub fn pending(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

/// The shim window: document + timers + fingerprint data. No JS engine.
pub struct WindowShim {
    pub url: String,
    pub document: Document,
    pub timers: TimerRegistry,
    pub closed: bool,
}

impl WindowShim {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            document: Document::default(),
            timers: TimerRegistry::new(),
            closed: false,
        }
    }
    /// Script execution is the core fidelity gap: the shim has no JS engine,
    /// so guest SDK code cannot run here. This always errors, explicitly —
    /// it must never silently pretend a solve happened.
    pub fn eval(&self, _code: &str) -> Result<serde_json::Value> {
        Err(CaptchaError::new(
            "captcha-happy shim: JavaScript execution is not available (no JS engine); \
             solve requires a Chromium/CDP backend or the happy-dom sidecar",
        ))
    }
    /// destroyDom equivalent: clear #cap, close timers.
    pub fn destroy(&mut self) {
        if let Some(cap) = self.document.root.get_element_by_id_mut("cap") {
            cap.replace_children();
        }
        self.timers.close();
        self.closed = true;
    }
}
