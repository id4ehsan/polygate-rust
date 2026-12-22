//! Polygate agent interface, shaped from `backend/agent.ts` (1111 lines)
//! against opencode-rs.
//!
//! This crate is the interface: route table, desktop gate, event
//! journal/SSE framing, modes/consent notes, and the [`service::AgentService`]
//! operation surface. Execution is NOT here: the pinned OpenCode sidecar
//! (via opencode-rs) is the only engine today, and
//! [`service::NativeAgentService`] returns explicit `501
//! agent_unsupported` for everything — no fake agent responses. A native
//! core is Bob's pending funding decision (4–8 months to parity,
//! research/opencode.md).
//!
//! Integration (coordinator): implement `AgentService` over the sidecar
//! transport + agent-* modules, merge [`http::router`] behind the admin
//! gate. See README.md.

pub mod events;
pub mod http;
pub mod routes;
pub mod service;

pub use service::{AgentError, AgentService, NativeAgentService};
