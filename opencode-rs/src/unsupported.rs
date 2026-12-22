//! The agent execution core: explicitly not implemented.
//!
//! Every operation that would require actually running the agent returns
//! [`Unsupported`]. Nothing here invents a session, a message, a tool
//! result, or an event. The pinned OpenCode sidecar remains the only
//! execution engine until a native core is built and validated
//! (see `rust/research/opencode.md`).

use std::fmt;

/// Why an execution operation cannot be served by this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported {
    /// The operation that was asked for, e.g. `"prompt"`.
    pub feature: &'static str,
    /// What is missing.
    pub reason: &'static str,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unsupported: {} — {} (no native OpenCode execution core; the pinned sidecar is still required)",
            self.feature, self.reason
        )
    }
}

impl std::error::Error for Unsupported {}

const NO_CORE: &str = "the model/tool execution loop is not implemented in Rust";

/// Placeholder for a future native agent core. All execution entry points
/// fail explicitly; interface-only work lives in the other modules.
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeAgentCore;

impl NativeAgentCore {
    pub fn new() -> Self {
        Self
    }

    /// Whether this core can execute agent work. Always `false` today;
    /// callers must keep using the pinned sidecar.
    pub fn can_execute(&self) -> bool {
        false
    }

    pub fn create_session(&self) -> Result<(), Unsupported> {
        Err(Unsupported {
            feature: "create_session",
            reason: NO_CORE,
        })
    }

    pub fn prompt(&self) -> Result<(), Unsupported> {
        Err(Unsupported {
            feature: "prompt",
            reason: NO_CORE,
        })
    }

    pub fn run_tool(&self, _tool: &str) -> Result<(), Unsupported> {
        Err(Unsupported {
            feature: "run_tool",
            reason: NO_CORE,
        })
    }

    pub fn compact(&self) -> Result<(), Unsupported> {
        Err(Unsupported {
            feature: "compact",
            reason: NO_CORE,
        })
    }

    pub fn subagent(&self) -> Result<(), Unsupported> {
        Err(Unsupported {
            feature: "subagent",
            reason: NO_CORE,
        })
    }

    pub fn code_mode_execute(&self) -> Result<(), Unsupported> {
        Err(Unsupported {
            feature: "code_mode_execute",
            reason: "Code Mode needs a JavaScript runtime with the tool catalog; none is embedded",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_never_fakes_execution() {
        let core = NativeAgentCore::new();
        assert!(!core.can_execute());
        for err in [
            core.create_session().unwrap_err(),
            core.prompt().unwrap_err(),
            core.run_tool("shell").unwrap_err(),
            core.compact().unwrap_err(),
            core.subagent().unwrap_err(),
            core.code_mode_execute().unwrap_err(),
        ] {
            assert!(err.to_string().starts_with("unsupported: "));
        }
    }
}
