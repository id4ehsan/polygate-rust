//! Writes a state dir with the Rust vault code so the ORIGINAL Bun build can
//! be asked to open it (reverse-direction fixture check):
//!   cargo run --example write_fixture_state -- $HOME/workspace/.cache/polygate-backend-rust-state
//!   POLYGATE_STATE=... bun rust/backend-rs/fixtures/verify-rust-vault.ts
use backend_rs::vault::Vault;
use serde_json::json;
use std::path::PathBuf;

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("state dir argument"));
    let vault = Vault::open(dir, false).unwrap();
    let settings = json!({
        "enabled": true,
        "timeoutMs": 45000,
        "fixtureMarker": "written-by-rust-✓",
        "providers": [{ "id": "opencode", "name": "OpenCode Free", "kind": "free", "enabled": true, "baseUrl": "", "apiKey": "", "models": [], "routeId": "" }],
        "routes": [{ "id": "direct", "name": "Direct connection", "kind": "direct", "url": "", "enabled": true, "models": [] }],
        "keys": [{ "id": "rust-key", "name": "Local client", "value": "pg_rust_fixture", "enabled": true, "limit": 0 }]
    });
    vault.write_settings(&settings).unwrap();
    println!("rust vault written");
}
