//! Polygate's OpenCode subset interface (ADR-016 sidecar step).
//!
//! This crate models exactly the slice of the pinned OpenCode 2.6.6 engine
//! that Polygate calls from `backend/agent.ts` and `backend/agent-engine.ts`:
//! request/response shaping for the `/api/...` surface, SSE event parsing,
//! the configuration/environment Polygate writes, download verification
//! (SHA-512 + tar picking), and process supervision state.
//!
//! It is **not** an agent. The execution core (model loop, tools, session
//! persistence, compaction, subagents, Code Mode) does not exist here:
//! [`unsupported::NativeAgentCore`] returns an explicit
//! [`unsupported::Unsupported`] error for every execution operation and
//! never fabricates an agent response. See `README.md` for scope and gaps,
//! and `rust/research/opencode.md` for the feasibility analysis.

pub mod api;
pub mod config;
pub mod engine;
pub mod events;
pub mod install;
pub mod unsupported;

pub use unsupported::{NativeAgentCore, Unsupported};
