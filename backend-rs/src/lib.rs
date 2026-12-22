//! Polygate backend core — backend core.
//!
//! - [`vault`]: settings.vault / vault.key / backup v1 / admin scrypt hash /
//!   session HMAC, byte-for-byte with the original Bun build (ADR-005).
//! - [`activity`]: activity.sqlite schema/WAL/migrations/record rollups.
//! - [`config`]: POLYGATE_* env parsing.
//! - [`gateway`]: axum gateway for the recorded HTTP surface, providers
//!   and the admin surface (501 after gates for unported subsystems).
//! - [`integration`]: mcp-rs hub (`/mcp`, `/admin/mcp/*`), agent-rs
//!   interface (`/admin/agent/*`, execution 501), acme-rs HTTPS
//!   (`/admin/https/*`, challenge/renewal seams, rebind unwired).
//! - [`transport`]: non-direct route selection/health, relay shaping,
//!   proxy/SOCKS exit plans + CONNECT bridge (fail-closed exits).
//! - [`engines`]: WARP/Psiphon/Surfshark/pool/proxy/probe/relay engines.
//! - [`sse`]: raw-streaming-Body SSE proxy primitive with truncated-stream
//!   and disconnect-abort semantics.

pub mod activity;
pub mod admin;
pub mod admin_deepai;
pub mod admin_freebuff;
pub mod admin_providers;
pub mod admin_qwenwork;
pub mod admin_workbuddy;
pub mod admin_zai;
pub mod agent_engine;
pub mod agent_lifecycle;
pub mod agent_local;
pub mod agent_service;
pub mod background;
pub mod browser_identity;
pub mod builtins;
pub mod config;
pub mod engines;
pub mod gateway;
pub mod integration;
pub mod mcp_native;
pub mod metrics;
pub mod providers;
pub mod providers_deepai;
pub mod providers_free;
pub mod providers_freebuff;
pub mod providers_opencode;
pub mod providers_qwenwork;
pub mod providers_workbuddy;
pub mod providers_zai;
pub mod providers_zai_harness;
pub mod relays;
pub mod settings;
pub mod sidecars;
pub mod sse;
pub mod streaming;
pub mod tempmail;
pub mod tor;
pub mod transport;
pub mod vault;
pub mod warp_aether;

/// Windows: spawn console-subsystem helpers (python.exe, taskkill,
/// cmd.exe, git, sidecars) without allocating a visible console
/// window. The desktop shell is a GUI-subsystem process with no
/// console of its own, so a child spawned without
/// CREATE_NO_WINDOW gets a brand-new console window on screen —
/// e.g. the Doctor page's Python/Playwright probe flashing a
/// "playwright" console on startup. The original passes
/// `windowsHide: true` on every spawn (Node's equivalent); this is
/// the Rust parity helper. No-op off Windows.
pub fn hide_console_std(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

/// Tokio variant of [`hide_console_std`].
pub fn hide_console_tokio(cmd: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

#[cfg(test)]
mod hide_console_tests {
    #[test]
    fn helpers_are_callable_on_this_platform() {
        let mut std_cmd = std::process::Command::new("true");
        super::hide_console_std(&mut std_cmd);
        let mut tokio_cmd = tokio::process::Command::new("true");
        super::hide_console_tokio(&mut tokio_cmd);
    }
}
