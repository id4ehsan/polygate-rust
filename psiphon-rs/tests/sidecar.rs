//! Sidecar supervision lifecycle tests with a fake `psiphon-tunnel-core`
//! (a shell script emitting the real notice shapes). No network, no
//! real Psiphon client: readiness here proves spawn/config/notice/
//! shutdown wiring only, never a live tunnel.
#![cfg(unix)]

use psiphon_rs::sidecar::{default_folders, free_port, platform_supported};
use psiphon_rs::{
    InstanceState, PsiphonError, PsiphonSettings, RouteStatus, Scope, SettingsPatch, Supervisor,
    SupervisorConfig,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FAKE_CORE: &str = r#"#!/bin/sh
config=""
while [ $# -gt 0 ]; do
  case "$1" in
    -config) config="$2"; shift 2 ;;
    *) shift ;;
  esac
done
port=$(sed -n 's/.*"LocalSocksProxyPort":\([0-9]*\).*/\1/p' "$config")
region=$(sed -n 's/.*"EgressRegion":"\([A-Z]*\)".*/\1/p' "$config")
cp "$config" "$(dirname "$config")/seen.config"
echo '{"noticeType":"AvailableEgressRegions","data":{"regions":["DE","NL","FR"]}}'
echo "{\"noticeType\":\"ListeningSocksProxyPort\",\"data\":{\"port\":$port}}"
if [ "$region" = "XX" ]; then
  echo '{"noticeType":"Error","data":{"message":"boom"}}'
  exit 3
fi
echo '{"noticeType":"Tunnels","data":{"count":1}}'
while true; do sleep 1; done
"#;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "polygate-psiphon-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A bundled-client folder with the fake core for this platform.
fn fake_bundle(root: &std::path::Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let folder = root.join("psiphon");
    std::fs::create_dir_all(&folder).unwrap();
    let core = folder.join("psiphon-tunnel-core-linux-amd64");
    std::fs::write(&core, FAKE_CORE).unwrap();
    std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        folder.join("psiphon.json"),
        r#"{"ClientPlatform":"Windows","ClientVersion":"189","PropagationChannelId":"X","SponsorId":"Y","ServerEntrySignaturePublicKey":"Z"}"#,
    )
    .unwrap();
    std::fs::write(folder.join("server-list.dat"), "00\n").unwrap();
    folder
}

fn supervisor(root: &std::path::Path, regions: &[&str]) -> Arc<Supervisor> {
    let folder = fake_bundle(root);
    let mut config = SupervisorConfig::new(root.join("state"), vec![folder]);
    config.platform = "linux".into();
    config.arch = "x64".into();
    config.update_timeout = Duration::from_secs(10);
    config.update_connected_wait = Duration::from_millis(200);
    config.restart_base = Duration::from_millis(100);
    config.renew_delay = Duration::from_millis(50);
    let settings = PsiphonSettings {
        regions: regions.iter().map(|r| r.to_string()).collect(),
        ..Default::default()
    };
    Arc::new(Supervisor::new(config, settings, RouteStatus::default()))
}

fn wait_for(
    sup: &Arc<Supervisor>,
    what: &str,
    mut check: impl FnMut(&psiphon_rs::PsiphonStatus) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status = sup.status();
        if check(&status) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn lifecycle_connect_ready_pick_renew_disconnect() {
    let root = temp_dir("lifecycle");
    let sup = supervisor(&root, &["DE", "NL"]);
    assert!(sup.installed());
    let status = sup.connect().unwrap();
    assert!(status.installed && status.running && status.route.enabled);
    wait_for(&sup, "both regions ready", |s| s.live == 2);
    let status = sup.status();
    let ports: Vec<u16> = status.regions.iter().map(|r| r.port).collect();
    assert!(ports.iter().all(|p| *p >= 47100), "{ports:?}");
    assert_ne!(ports[0], ports[1]);
    assert!(
        status.available.contains(&"FR".to_string()),
        "{:?}",
        status.available
    );
    // Config emitted exactly like launch(): region, SOCKS port, no HTTP
    // proxy / remote list / upgrade / feedback.
    let seen = std::fs::read_to_string(root.join("state/psiphon/de/seen.config")).unwrap();
    let config: serde_json::Value = serde_json::from_str(&seen).unwrap();
    assert_eq!(config["EgressRegion"], "DE");
    assert_eq!(config["LocalSocksProxyPort"], ports[0]);
    assert_eq!(config["DisableLocalHTTPProxy"], true);
    assert_eq!(config["DisableRemoteServerListFetcher"], true);
    assert_eq!(config["EnableUpgradeDownload"], false);
    assert_eq!(config["EnableFeedbackUpload"], false);
    assert_eq!(config["EstablishTunnelTimeoutSeconds"], 0);
    assert!(config["DataRootDirectory"]
        .as_str()
        .unwrap()
        .ends_with("psiphon/de"));
    // Picking uses the ready regions' SOCKS ports.
    let pick = sup.pick(&HashSet::new(), Scope::Other).unwrap();
    assert!(ports.contains(&pick.port));
    assert_eq!(sup.ready(Scope::Other), 2);
    // Renew respawns fresh and becomes ready again.
    sup.renew("DE").unwrap();
    wait_for(&sup, "DE ready after renew", |s| {
        s.regions
            .iter()
            .any(|r| r.region == "DE" && r.state == InstanceState::Ready)
    });
    // Disconnect kills everything; nothing is pickable afterwards.
    let status = sup.disconnect().unwrap();
    assert!(!status.running && status.live == 0 && !status.route.enabled);
    assert!(sup.pick(&HashSet::new(), Scope::Other).is_none());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn missing_binary_and_unsupported_platform_fail_closed() {
    let root = temp_dir("missing");
    let mut config = SupervisorConfig::new(root.join("state"), vec![root.join("nowhere")]);
    config.platform = "linux".into();
    config.arch = "x64".into();
    let settings = PsiphonSettings {
        regions: vec!["DE".into()],
        ..Default::default()
    };
    let sup = Arc::new(Supervisor::new(
        config,
        settings.clone(),
        RouteStatus::default(),
    ));
    let status = sup.status();
    assert!(!status.installed);
    assert!(
        status.problem.contains("not in this build"),
        "{}",
        status.problem
    );
    let err = sup.connect().unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.code(), "psiphon_not_installed");
    assert!(!sup.status().running);

    // Linux arm64 has no official client, even with a folder present.
    let folder = fake_bundle(&root);
    let mut config = SupervisorConfig::new(root.join("state"), vec![folder]);
    config.platform = "linux".into();
    config.arch = "arm64".into();
    let sup = Arc::new(Supervisor::new(config, settings, RouteStatus::default()));
    assert!(!sup.installed());
    assert!(sup
        .missing_message()
        .contains("no official client for this platform (linux arm64)"));
    assert!(matches!(sup.connect(), Err(PsiphonError::NotInstalled(_))));
    assert!(platform_supported("win32", "x64"));
    assert!(platform_supported("linux", "x64"));
    assert!(!platform_supported("linux", "arm64"));
    assert!(!platform_supported("darwin", "arm64"));
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn crash_marks_failed_with_notice_error_and_restarts() {
    let root = temp_dir("crash");
    let sup = supervisor(&root, &["XX"]);
    sup.connect().unwrap();
    wait_for(&sup, "XX failed with boom", |s| {
        s.regions[0].state == InstanceState::Failed && s.regions[0].error == "boom"
    });
    assert_eq!(sup.live(), 0);
    assert!(sup.pick(&HashSet::new(), Scope::Other).is_none());
    // Restart backoff respawns it (it fails again); disconnect stops it.
    std::thread::sleep(Duration::from_millis(600));
    let status = sup.disconnect().unwrap();
    assert!(!status.running);
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn update_nodes_replaces_regions_and_stamps_time() {
    let root = temp_dir("update");
    let sup = supervisor(&root, &["DE"]);
    let status = sup.update_nodes().unwrap();
    assert_eq!(status.available, vec!["DE", "FR", "NL"]);
    assert!(status.updated_at > 0);
    assert!(!status.running, "update client must be stopped afterwards");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn settings_reconcile_starts_and_stops_regions() {
    let root = temp_dir("settings");
    let sup = supervisor(&root, &["DE"]);
    sup.connect().unwrap();
    wait_for(&sup, "DE ready", |s| s.live == 1);
    let patch: SettingsPatch =
        serde_json::from_value(serde_json::json!({"regions": ["DE", "NL"]})).unwrap();
    sup.set_settings(&patch).unwrap();
    wait_for(&sup, "NL started by settings", |s| s.live == 2);
    let patch: SettingsPatch = serde_json::from_value(serde_json::json!({"regions": []})).unwrap();
    let status = sup.set_settings(&patch).unwrap();
    assert!(!status.running && !status.route.enabled && !status.route.in_use);
    // Turning Psiphon off stops everything too.
    let patch: SettingsPatch =
        serde_json::from_value(serde_json::json!({"regions": ["DE"]})).unwrap();
    sup.set_settings(&patch).unwrap();
    sup.connect().unwrap();
    wait_for(&sup, "DE ready again", |s| s.live == 1);
    let patch: SettingsPatch =
        serde_json::from_value(serde_json::json!({"enabled": false})).unwrap();
    let status = sup.set_settings(&patch).unwrap();
    assert!(!status.running && !status.config.enabled);
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn folder_search_order_and_free_port() {
    let folders = default_folders(
        Some("/env/psiphon"),
        &PathBuf::from("/app"),
        Some(&PathBuf::from("/opt/Polygate")),
        Some(&PathBuf::from("/res")),
    );
    assert_eq!(folders[0], PathBuf::from("/env/psiphon"));
    assert_eq!(folders[1], PathBuf::from("/app/psiphon"));
    assert_eq!(folders[2], PathBuf::from("/app/resources/psiphon"));
    assert_eq!(folders[3], PathBuf::from("/opt/Polygate/psiphon"));
    assert!(folders.contains(&PathBuf::from("/res/psiphon")));
    assert!(folders.contains(&PathBuf::from("/opt/Polygate/resources/psiphon")));
    assert!(folders.contains(&PathBuf::from("/opt/lib/Polygate/psiphon")));
    let avoid: HashSet<u16> = [47100].into_iter().collect();
    let port = free_port(47100, &avoid).unwrap();
    assert!(port > 47100);
}
