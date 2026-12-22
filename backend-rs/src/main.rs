//! backend-rs binary: opens the vault + activity DB, merges settings
//! (initialSettings/noLimitDefaults/withBuiltIns, as state.ts load()),
//! and serves the gateway with the MCP hub, agent interface and
//! HTTPS/ACME admin integrated (see `integration.rs`). The Tauri shell
//! embeds the same `AppState` in-process (ADR-002).

use backend_rs::activity::Activity;
use backend_rs::config::Config;
use backend_rs::gateway::{now_ms, router, AppState};
use backend_rs::integration::parse_https_settings;
use backend_rs::settings::{initial_settings, merge_loaded};
use backend_rs::vault::Vault;
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env();
    let desktop = config.desktop;
    let vault = Vault::open(config.state_dir.clone(), config.read_only_state)?;
    let settings = match vault.load_settings()? {
        Some(parsed) => merge_loaded(initial_settings(), parsed),
        None => initial_settings(),
    };
    if !config.read_only_state {
        // persist() at startup, as state.ts does.
        vault.write_settings(&settings)?;
    }
    let db_path = config.state_dir.join("activity.sqlite");
    let activity = if config.read_only_state {
        Activity::open_read_only_snapshot(&db_path, now_ms())?
    } else {
        Activity::open(&db_path, now_ms())?.0
    };
    let admin_token = match &config.admin_token {
        Some(t) => t.clone(),
        None => {
            let mut buf = [0u8; 32];
            getrandom::fill(&mut buf).expect("CSPRNG failure");
            let token = backend_rs::vault::to_hex(&buf);
            let path = config.state_dir.join("admin-token");
            let mut f = std::fs::File::create(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            f.write_all(token.as_bytes())?;
            token
        }
    };
    let host = config.host.clone();
    let port = config.port;
    let master = vault.master;
    // POST /admin/shutdown closes the gateway gracefully (original
    // main.ts), alongside Ctrl-C.
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown_tx = Arc::new(Mutex::new(Some(shutdown_tx)));
    let state = AppState::new(config, master, admin_token, settings)
        .with_vault(vault)
        .with_activity(activity)
        .with_shutdown_hook(Arc::new(move || {
            if let Some(tx) = shutdown_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }));
    state.start_background();
    // The gateway listener is owned by the acme-rs ListenerController
    // so /admin/https apply/disable can rebind plain<->TLS with
    // rollback (original applyListener).
    let factory_state = state.clone();
    let factory: acme_rs::listener::RouterFactory = Arc::new(move || router(factory_state.clone()));
    let actual = state
        .integration
        .listener
        .serve_initial(factory, &host, port)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let mut https_on = false;
    if !desktop {
        // Already-configured HTTPS installs start on their listener
        // plan (TLS, or loopback recovery — never public plaintext)
        // plus the port-80 challenge/redirect listener (startHttps).
        // Failures are warnings, as in the original, not aborts; a
        // failed TLS rebind leaves the plain listener serving and is
        // surfaced in the dashboard notifications.
        let https = parse_https_settings(&state.settings_snapshot());
        if https.mode != acme_rs::config::HttpsMode::Off {
            let plan = state.integration.https.listener_plan();
            let tls = state.integration.https.runtime_tls();
            match state.integration.listener.rebind(&plan, tls).await {
                Ok(()) => {
                    https_on = matches!(plan, acme_rs::config::ListenerPlan::Tls { .. });
                }
                Err(e) => {
                    eprintln!("[https] {e}");
                    state.notify("HTTPS listener unavailable", &e, "warning");
                }
            }
        }
        if https.mode == acme_rs::config::HttpsMode::Domain
            || https.mode == acme_rs::config::HttpsMode::Ip
        {
            if let Err(e) = state
                .integration
                .ensure_challenge_listener(https.http_port)
                .await
            {
                eprintln!("[https] {e}");
                state.notify(
                    "HTTPS redirect unavailable",
                    &format!("Could not listen on port {}: {e}", https.http_port),
                    "warning",
                );
            }
        }
    }
    let actual_port = state
        .integration
        .listener
        .current()
        .map(|(addr, _)| addr.port())
        .unwrap_or(actual.port());
    println!(
        "{}",
        json!({ "polygateReady": true, "port": actual_port, "host": host, "https": https_on, "backendRs": true })
    );
    let hub = state.integration.hub.clone();
    // Original main.ts: SIGINT + SIGTERM both run close().
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = shutdown_rx => {}
        _ = async {
            #[cfg(unix)]
            if let Some(sigterm) = sigterm.as_mut() {
                sigterm.recv().await;
            }
            #[cfg(not(unix))]
            std::future::pending::<()>().await;
        } => {}
    }
    // main.ts close(): QwenWork signup/autogen + Freebuff runtime
    // stop before the listener (idempotent when /admin/shutdown
    // already ran them).
    backend_rs::background::shutdown_background(&state);
    // Terminate the OpenCode engine tree before exit (bounded;
    // idempotent when /admin/shutdown's hook wrapper already did).
    // Without this, Ctrl-C orphaned opencode.exe.
    let integration = state.integration.clone();
    let stopped = tokio::task::spawn_blocking(move || {
        integration.terminate_sidecars_blocking(std::time::Duration::from_secs(5))
    })
    .await
    .unwrap_or(false);
    if !stopped {
        eprintln!("[shutdown] a sidecar did not stop within 5 s");
    }
    state.integration.listener.shutdown();
    state.integration.stop_challenge_listener();
    hub.stop();
    Ok(())
}
