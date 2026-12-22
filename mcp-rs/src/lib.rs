//! Polygate MCP hub, ported from `backend/mcp.ts` (588 lines).
//!
//! Tools-only hub: `initialize`, `ping`, `tools/list`, `tools/call`;
//! 7 built-in tools; downstream stdio / Streamable HTTP / legacy HTTP+SSE
//! servers, renamed `<server>__<tool>`, gated per API key and per agent
//! fingerprint consent. No resources, prompts, sampling or elicitation.
//!
//! Integration (coordinator): build [`hub::Hub`] with [`hub::HubDeps`]
//! (directory/access/builtins/routed-HTTP seams), merge [`http::router`]
//! into the gateway router, call `hub.sync(settings.mcp)` on settings
//! change and `hub.stop()` on shutdown. See README.md.

pub mod builtin;
pub mod channel;
pub mod http;
pub mod hub;
pub mod naming;
pub mod rmcp_glue;
pub mod types;

pub use hub::{AccessControl, Hub, HubDeps, Principal};
pub use types::{McpServer, McpSettings, McpTool, TransportKind};
