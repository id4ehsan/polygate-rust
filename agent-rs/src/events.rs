//! Agent event journal + SSE framing (original `publish`/`eventJournal`
//! and the `/admin/agent/events` replay logic).
//!
//! Polygate's own event types (engine events pass through opencode-rs
//! `events.rs`): `agent.stream`, `agent.paused`, `agent.approval.blocked`,
//! `agent.approval.auto`, `agent.mode`, `agent.changes`, `agent.undone`,
//! `agent.deleted`, plus the connect-time `agent.replay` / `agent.state`.

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

pub const MAX_ENTRIES: usize = 2048;
pub const MAX_BYTES: usize = 1024 * 1024;
pub const PING_FRAME: &str = ": ping\n\n";

#[derive(Default)]
struct Journal {
    seq: u64,
    entries: VecDeque<(u64, String)>,
    bytes: usize,
}

/// Per-session journals under one epoch (process lifetime, as original).
pub struct EventJournals {
    epoch: String,
    published: Mutex<u64>,
    journals: Mutex<HashMap<String, Journal>>,
}

impl EventJournals {
    pub fn new(epoch: String) -> Self {
        Self {
            epoch,
            published: Mutex::new(0),
            journals: Mutex::new(HashMap::new()),
        }
    }
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// Original `publish`: assign seq, frame as SSE with
    /// `id: <epoch>:<seq>`, inject `pg_<n>` id + controller stamp, retain
    /// last 2048 entries / 1 MiB. Returns the frame for live listeners.
    pub fn publish(&self, session_id: &str, mut event: Value) -> String {
        let mut journals = self.journals.lock().unwrap();
        let journal = journals.entry(session_id.to_string()).or_default();
        journal.seq += 1;
        let seq = journal.seq;
        if event.is_object() && event.get("id").is_none() {
            let mut published = self.published.lock().unwrap();
            *published += 1;
            let id = format!("pg_{}", *published);
            let mut with_id = json!({"id": id});
            if let (Some(dst), Some(src)) = (with_id.as_object_mut(), event.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            event = with_id;
        }
        if let Some(obj) = event.as_object_mut() {
            obj.insert(
                "controller".into(),
                json!({"epoch": self.epoch, "seq": seq}),
            );
        }
        let text = format!(
            "id: {}:{seq}\ndata: {}\n\n",
            self.epoch,
            serde_json::to_string(&event).unwrap_or_default()
        );
        journal.bytes += text.len();
        journal.entries.push_back((seq, text.clone()));
        while journal.entries.len() > MAX_ENTRIES || journal.bytes > MAX_BYTES {
            match journal.entries.pop_front() {
                Some((_, old)) => journal.bytes -= old.len(),
                None => break,
            }
        }
        text
    }

    pub fn current_seq(&self, session_id: &str) -> u64 {
        self.journals
            .lock()
            .unwrap()
            .get(session_id)
            .map(|j| j.seq)
            .unwrap_or(0)
    }

    /// Replay decision for `Last-Event-ID: <epoch>:<seq>` (original):
    /// replay retained frames after `seq` iff epoch matches and seq is
    /// within the retained window; otherwise the caller sends
    /// `agent.replay {reset:true}`.
    pub fn replay(&self, session_id: &str, last_event_id: Option<&str>) -> Option<Vec<String>> {
        let last = last_event_id.filter(|l| !l.is_empty())?;
        let (epoch, seq) = last.rsplit_once(':')?;
        if epoch != self.epoch {
            return None;
        }
        let seq: u64 = seq.parse().ok()?;
        let journals = self.journals.lock().unwrap();
        let journal = journals.get(session_id);
        let (current, first) = match journal {
            Some(j) => (j.seq, j.entries.front().map(|(s, _)| *s)),
            None => (0, None),
        };
        if seq > current {
            return None;
        }
        if let Some(first) = first {
            if seq < first.saturating_sub(1) {
                return None;
            }
        }
        Some(
            journal
                .map(|j| {
                    j.entries
                        .iter()
                        .filter(|(s, _)| *s > seq)
                        .map(|(_, text)| text.clone())
                        .collect()
                })
                .unwrap_or_default(),
        )
    }

    pub fn replay_reset_frame(&self, session_id: &str) -> String {
        format!(
            "data: {}\n\n",
            json!({"type": "agent.replay", "data": {
                "reset": true, "epoch": self.epoch, "seq": self.current_seq(session_id)}})
        )
    }

    pub fn state_frame(session_id: &str, pending: &Value, paused: &str, busy: bool) -> String {
        format!(
            "data: {}\n\n",
            json!({"type": "agent.state", "data": {
                "sessionID": session_id, "pending": pending, "paused": paused, "busy": busy}})
        )
    }
}
