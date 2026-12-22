use psiphon_rs::*;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000_000;

fn manager(regions: &[&str]) -> Manager {
    let settings = PsiphonSettings {
        regions: regions.iter().map(|s| s.to_string()).collect(),
        renew: false,
        ..Default::default()
    };
    Manager::new(
        settings,
        true,
        String::new(),
        "linux-x64".into(),
        RouteStatus {
            exists: true,
            enabled: true,
            in_use: true,
        },
    )
}

fn ready(manager: &mut Manager, region: &str, port: u16, exit_ip: &str) {
    let mut instance = Instance::new(region, port);
    instance.state = InstanceState::Ready;
    instance.exit_ip = exit_ip.to_string();
    instance.ready_at = NOW;
    manager.insert_instance(instance);
}

#[test]
fn settings_defaults_and_normalisation() {
    let settings = PsiphonSettings {
        regions: vec!["de".into(), "DE".into(), "germany".into(), "NL".into()],
        pinned: "xx1".into(),
        ..Default::default()
    }
    .normalized();
    assert!(settings.enabled && settings.skip && settings.renew && !settings.auto_start);
    assert_eq!(settings.regions, ["DE", "NL"]);
    assert_eq!(settings.pinned, "");
    assert_eq!(Mode::from_loose("single"), Mode::Single);
    assert_eq!(Mode::from_loose("fast"), Mode::Spread);
}

#[test]
fn settings_patch_validation_matches_original() {
    let current = PsiphonSettings::default();
    let patch: SettingsPatch =
        serde_json::from_value(json!({"regions": ["DE", "germany"]})).unwrap();
    assert_eq!(
        apply_settings_patch(&current, &patch)
            .unwrap_err()
            .to_string(),
        "\"GERMANY\" is not a region code"
    );
    let patch: SettingsPatch = serde_json::from_value(json!({"mode": "fast"})).unwrap();
    assert_eq!(
        apply_settings_patch(&current, &patch)
            .unwrap_err()
            .to_string(),
        "Mode must be spread or single"
    );
    let patch: SettingsPatch =
        serde_json::from_value(json!({"regions": ["jp", "us"], "mode": "single", "pinned": "DE"}))
            .unwrap();
    let next = apply_settings_patch(&current, &patch).unwrap();
    assert_eq!(next.regions, ["JP", "US"]);
    assert_eq!(next.pinned, "JP", "single mode always has a region in use");
}

#[test]
fn discovery_platforms_and_folders() {
    assert_eq!(
        core_name("win32", "x64"),
        "psiphon-tunnel-core-windows-i686.exe"
    );
    assert_eq!(core_name("linux", "x64"), "psiphon-tunnel-core-linux-amd64");
    assert_eq!(core_name("linux", "arm64"), "");
    assert_eq!(core_name("darwin", "arm64"), "");
    let folders = search_folders(
        Some("/opt/psi"),
        Path::new("/app"),
        Some(Path::new("/usr/bin")),
    );
    assert_eq!(
        folders,
        [
            PathBuf::from("/opt/psi"),
            PathBuf::from("/app/psiphon"),
            PathBuf::from("/app/resources/psiphon"),
            PathBuf::from("/usr/bin/psiphon"),
        ]
    );
    assert!(psiphon_missing("linux", "arm64", &folders)
        .contains("no official client for this platform (linux arm64)"));
    assert!(find_psiphon("linux", "arm64", &folders).is_none());
    assert!(find_psiphon("linux", "x64", &[PathBuf::from("/nonexistent-psi")]).is_none());
}

#[test]
fn client_config_overrides_match_launch() {
    let base = json!({
        "ClientPlatform": "test", "ClientVersion": "1",
        "PropagationChannelId": "x", "SponsorId": "y",
        "ServerEntrySignaturePublicKey": "z",
        "DisableLocalHTTPProxy": false
    });
    let config = client_config(&base, Path::new("/state/psiphon/de"), 47100, Some("DE")).unwrap();
    assert_eq!(config["DataRootDirectory"], "/state/psiphon/de");
    assert_eq!(config["LocalSocksProxyPort"], 47100);
    assert_eq!(config["DisableLocalHTTPProxy"], true);
    assert_eq!(config["DisableRemoteServerListFetcher"], true);
    assert_eq!(config["EnableUpgradeDownload"], false);
    assert_eq!(config["EnableFeedbackUpload"], false);
    assert_eq!(config["EstablishTunnelTimeoutSeconds"], 0);
    assert_eq!(config["EgressRegion"], "DE");
    assert_eq!(
        config["SponsorId"], "y",
        "base IDs are preserved, never invented"
    );
    let update = client_config(&base, Path::new("/state/psiphon/nodes"), 47190, None).unwrap();
    assert!(update.get("EgressRegion").is_none());
    assert_eq!(
        spawn_args(
            Path::new("/app/psiphon/core"),
            Path::new("/state/psiphon/de/polygate.config"),
            Path::new("/app/psiphon/server-list.dat")
        ),
        [
            "/app/psiphon/core",
            "-config",
            "/state/psiphon/de/polygate.config",
            "-serverList",
            "/app/psiphon/server-list.dat"
        ]
    );
}

#[test]
fn notices_and_region_merging() {
    assert_eq!(
        parse_notice_line(r#"{"noticeType":"Tunnels","data":{"count":1}}"#),
        Some(Notice::Tunnels(1))
    );
    assert_eq!(
        parse_notice_line(
            r#"{"noticeType":"AvailableEgressRegions","data":{"regions":["DE","NL"]}}"#
        ),
        Some(Notice::AvailableEgressRegions(vec![
            "DE".into(),
            "NL".into()
        ]))
    );
    assert_eq!(parse_notice_line("not json"), None);
    // A client reporting fewer regions does not shrink the list.
    let current = vec!["AT".to_string(), "DE".into(), "NL".into()];
    assert_eq!(
        merge_available_regions(Some(&current), &["DE".into(), "NL".into()], false),
        None
    );
    assert_eq!(
        merge_available_regions(Some(&current), &["BE".into()], false),
        Some(vec!["AT".into(), "BE".into(), "DE".into(), "NL".into()])
    );
    // Update servers replaces it.
    assert_eq!(
        merge_available_regions(Some(&current), &["DE".into(), "SE".into()], true),
        Some(vec!["DE".into(), "SE".into()])
    );
}

fn synthetic_entry(region: &str) -> String {
    // Synthetic only — never a real server entry (they carry credentials).
    let json = format!(
        r#"{{"ipAddress":"192.0.2.1","region":"{region}","capabilities":["SSH","OSSH"],"configurationVersion":1,"sshPassword":"synthetic","signature":"c2ln"}}"#
    );
    let plain = format!("0 0 0 0 {json}");
    plain.bytes().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn server_list_parse_encode_summary_redact() {
    let text = format!("{}\n{}\n", synthetic_entry("DE"), synthetic_entry("NL"));
    let entries = parse_server_list(&text).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].region(), Some("DE"));
    assert_eq!(entries[0].capabilities(), ["SSH", "OSSH"]);
    assert!(entries[0].has_signature());
    assert_eq!(entries[0].configuration_version(), Some(1));
    let summary = summarize_server_list(&entries);
    assert_eq!(summary.entries, 2);
    assert_eq!(summary.signed, 2);
    assert_eq!(summary.regions["DE"], 1);
    assert_eq!(summary.capabilities["OSSH"], 2);
    // Semantic round-trip.
    let reparsed = parse_server_list(&encode_server_list(&entries)).unwrap();
    assert_eq!(reparsed, entries);
    // Debug/summary never leak credential fields.
    let debug = format!("{:?}", entries[0]);
    assert!(
        !debug.contains("synthetic"),
        "debug leaked a secret: {debug}"
    );
    assert!(debug.contains("<redacted>"));
    assert!(!entries[0].summary().contains("192.0.2.1"));
    // Malformed input is an error, not a partial list.
    assert!(parse_server_list("zzzz\n").is_err());
    assert!(parse_server_list(&format!("{}\n00\n", synthetic_entry("DE"))).is_err());
    // Signature verification refuses rather than pretending.
    assert!(matches!(
        entries[0].verify_signature("AAAA"),
        Err(PsiphonError::Unsupported(_))
    ));
}

#[test]
fn connect_update_renew_are_explicitly_unsupported() {
    let mut m = manager(&["DE"]);
    let err = m.connect(NOW).unwrap_err();
    assert!(matches!(err, PsiphonError::Unsupported(_)));
    assert_eq!(err.http_status(), 501);
    assert_eq!(err.code(), "psiphon_unsupported");
    let status = m.status(NOW);
    assert!(!status.running && status.live == 0, "never a fake tunnel");
    assert_eq!(status.regions[0].state, InstanceState::Stopped);
    assert!(matches!(
        m.update_nodes(NOW),
        Err(PsiphonError::Unsupported(_))
    ));
    // Renew validation order matches the original.
    assert_eq!(
        m.renew("JP", NOW).unwrap_err().to_string(),
        "JP is not one of the chosen regions"
    );
    assert!(matches!(
        m.renew("DE", NOW),
        Err(PsiphonError::NotRunning(_))
    ));
    ready(&mut m, "DE", 47100, "203.0.113.1");
    assert!(matches!(
        m.renew("DE", NOW),
        Err(PsiphonError::Unsupported(_))
    ));
    // Disconnect is a real, successful stop.
    let status = m.disconnect(NOW).unwrap();
    assert!(!status.running && !status.route.enabled && !status.route.in_use);
}

#[test]
fn connect_validation_order() {
    let mut off = manager(&["DE"]);
    let patch: SettingsPatch = serde_json::from_value(json!({"enabled": false})).unwrap();
    off.set_settings(&patch, NOW).unwrap();
    assert_eq!(
        off.connect(NOW).unwrap_err().to_string(),
        "Psiphon is turned off. Turn it on first."
    );
    let mut none = manager(&[]);
    assert_eq!(
        none.connect(NOW).unwrap_err().to_string(),
        "Choose at least one region."
    );
    let mut missing = Manager::new(
        PsiphonSettings {
            regions: vec!["DE".into()],
            ..Default::default()
        },
        false,
        "The Psiphon client is not in this build.".into(),
        "linux-x64".into(),
        RouteStatus::default(),
    );
    let err = missing.connect(NOW).unwrap_err();
    assert_eq!(err.http_status(), 503);
    assert_eq!(err.code(), "psiphon_not_installed");
}

#[test]
fn picking_spread_single_spent_kilo() {
    let mut m = manager(&["DE", "NL", "FR"]);
    ready(&mut m, "DE", 47100, "203.0.113.1");
    ready(&mut m, "NL", 47101, "203.0.113.2");
    ready(&mut m, "FR", 47102, "203.0.113.3");
    let picks: Vec<String> = (0..6)
        .map(|_| m.pick(&HashSet::new(), Scope::Other, NOW).unwrap().region)
        .collect();
    assert_eq!(picks[..3], picks[3..], "round robin repeats in order");
    assert_eq!(
        m.pick(
            &HashSet::from(["DE".to_string(), "NL".into(), "FR".into()]),
            Scope::Other,
            NOW
        ),
        None
    );
    // Used up for OpenCode: skipped only for OpenCode.
    m.mark_spent("DE", NOW + 3_600_000, NOW);
    assert!(m.spent_until("203.0.113.1", NOW) > NOW);
    for _ in 0..6 {
        assert_ne!(
            m.pick(&HashSet::new(), Scope::OpenCode, NOW)
                .unwrap()
                .region,
            "DE"
        );
    }
    let kilo_picks: Vec<String> = (0..6)
        .map(|_| m.pick(&HashSet::new(), Scope::Kilo, NOW).unwrap().region)
        .collect();
    assert!(kilo_picks.contains(&"DE".to_string()));
    // Kilo limit is its own scope.
    m.mark_kilo_limited("NL", NOW + 1_800_000, NOW);
    for _ in 0..6 {
        assert_ne!(
            m.pick(&HashSet::new(), Scope::Kilo, NOW).unwrap().region,
            "NL"
        );
    }
    assert_eq!(m.ready(Scope::OpenCode, NOW), 2);
    // Expired marks no longer count.
    assert_eq!(m.spent_until("203.0.113.1", NOW + 7_200_000), 0);
    // Virtual route shape.
    let route = m.virtual_route("NL").unwrap();
    assert_eq!(route.id, "psiphon:NL");
    assert_eq!(route.url, "socks5://127.0.0.1:47101");
    assert!(m.virtual_route("XX").is_none());
}

#[test]
fn single_mode_and_unavailable_wording() {
    let mut m = manager(&["DE", "NL"]);
    ready(&mut m, "DE", 47100, "203.0.113.1");
    ready(&mut m, "NL", 47101, "203.0.113.2");
    let patch: SettingsPatch =
        serde_json::from_value(json!({"mode": "single", "pinned": "NL"})).unwrap();
    m.set_settings(&patch, NOW).unwrap();
    for _ in 0..4 {
        assert_eq!(
            m.pick(&HashSet::new(), Scope::OpenCode, NOW)
                .unwrap()
                .region,
            "NL"
        );
    }
    m.mark_spent("NL", NOW + 3_600_000, NOW);
    assert_eq!(m.pick(&HashSet::new(), Scope::OpenCode, NOW), None);
    assert!(m.unavailable(Scope::OpenCode, NOW).contains("NL"));
    let empty = manager(&["DE"]);
    assert!(empty
        .unavailable(Scope::Other, NOW)
        .contains("Psiphon is not connected"));
}

#[test]
fn renew_limit_and_recheck_scope() {
    let mut m = manager(&["DE", "NL"]);
    ready(&mut m, "DE", 47100, "203.0.113.1");
    ready(&mut m, "NL", 47101, "203.0.113.2");
    let patch: SettingsPatch = serde_json::from_value(json!({"renew": true})).unwrap();
    m.set_settings(&patch, NOW).unwrap();
    assert!(m.mark_spent("DE", NOW + 3_600_000, NOW));
    // While its new address is unchecked, DE is skipped for OpenCode only.
    assert_eq!(m.status(NOW).regions[0].checking, "opencode");
    for _ in 0..4 {
        assert_ne!(
            m.pick(&HashSet::new(), Scope::OpenCode, NOW)
                .unwrap()
                .region,
            "DE"
        );
    }
    assert!(m.note_renew_attempt("DE", Scope::OpenCode, NOW));
    assert!(m.note_renew_attempt("DE", Scope::OpenCode, NOW));
    assert!(
        !m.note_renew_attempt("DE", Scope::OpenCode, NOW),
        "3/hour cap"
    );
    // Turning renew off puts regions back in turn.
    let patch: SettingsPatch = serde_json::from_value(json!({"renew": false})).unwrap();
    m.set_settings(&patch, NOW).unwrap();
    assert_eq!(m.status(NOW).regions[0].checking, "");
}

#[test]
fn status_shape_matches_admin_json() {
    let mut m = manager(&["DE", "RS"]);
    ready(&mut m, "DE", 47100, "203.0.113.1");
    m.save_regions(&["DE".into(), "NL".into(), "SE".into()], true);
    let value: Value = serde_json::to_value(m.status(NOW)).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for key in [
        "installed",
        "problem",
        "platform",
        "busy",
        "lastError",
        "running",
        "live",
        "config",
        "available",
        "updatedAt",
        "regions",
        "spent",
        "route",
    ] {
        assert!(keys.contains(&key), "missing status key {key}");
    }
    assert_eq!(value["config"]["mode"], "spread");
    assert_eq!(value["available"], json!(["DE", "NL", "RS", "SE"]));
    assert_eq!(value["regions"][0]["state"], "ready");
    assert_eq!(value["regions"][1]["state"], "stopped");
    assert_eq!(value["regions"][0]["exitIp"], "203.0.113.1");
    assert_eq!(value["route"]["inUse"], true);
}

fn socks_connect(addr: SocketAddr, host: [u8; 4], port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&host);
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).unwrap();
    stream
}

#[test]
fn socks_front_end_refuses_without_transport() {
    let front =
        SocksFrontEnd::bind("127.0.0.1:0".parse().unwrap(), Arc::new(UnsupportedDialer)).unwrap();
    let addr = front.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = front.serve();
    });
    let mut client = socks_connect(addr, [192, 0, 2, 1], 443);
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 1, "general failure, never fake success");
}

struct DirectDialer;
impl Dialer for DirectDialer {
    fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        // Test-only dialer: proves the front-end pipes bytes. Not shipped
        // as a Psiphon transport and never used by the manager.
        TcpStream::connect((host, port)).map_err(PsiphonError::from)
    }
}

#[test]
fn socks_front_end_pipes_through_a_dialer() {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = echo.accept() {
            let mut buf = [0u8; 4];
            if stream.read_exact(&mut buf).is_ok() {
                let _ = stream.write_all(&buf);
            }
        }
    });
    let front =
        SocksFrontEnd::bind("127.0.0.1:0".parse().unwrap(), Arc::new(DirectDialer)).unwrap();
    let addr = front.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = front.serve();
    });
    let mut client = socks_connect(addr, [127, 0, 0, 1], echo_addr.port());
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0);
    client.write_all(b"ping").unwrap();
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"ping");
}

#[test]
fn aether_backend_selector_overlay_argv_and_log_parsing_2026_12_22() {
    // Selector: default official, patch validates.
    assert_eq!(PsiphonSettings::default().backend, Backend::Official);
    let patch: SettingsPatch = serde_json::from_value(json!({"backend": "aether"})).unwrap();
    assert_eq!(
        apply_settings_patch(&PsiphonSettings::default(), &patch)
            .unwrap()
            .backend,
        Backend::Aether
    );
    let bad: SettingsPatch = serde_json::from_value(json!({"backend": "tor"})).unwrap();
    assert!(apply_settings_patch(&PsiphonSettings::default(), &bad).is_err());
    // Persisted settings without backend (old vault) default official.
    let old: PsiphonSettings = serde_json::from_value(json!({"enabled": true})).unwrap();
    assert_eq!(old.backend, Backend::Official);

    // Overlay restores issued IDs + 189, kills remote fetcher.
    let base = json!({
        "ClientPlatform": "Windows", "ClientVersion": "189",
        "PropagationChannelId": "92AACC5BABE0944C",
        "SponsorId": "1BC527D3D09985CF",
        "ServerEntrySignaturePublicKey": "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA="
    });
    let overlay = aether_overlay_config(&base, "linux").unwrap();
    assert_eq!(overlay["SponsorId"], "1BC527D3D09985CF");
    assert_eq!(overlay["PropagationChannelId"], "92AACC5BABE0944C");
    assert_eq!(overlay["ClientVersion"], "189");
    assert_eq!(overlay["ClientPlatform"], "Linux");
    assert_eq!(overlay["DisableRemoteServerListFetcher"], true);
    assert_eq!(overlay["RemoteServerListURLs"], json!([]));

    // Argv shape.
    let args = aether_spawn_args(
        Path::new("/app/aether/linux-x86_64/aether"),
        47100,
        "DE",
        Path::new("/state/psiphon/de/aether"),
        Path::new("/state/psiphon/de/aether-overlay.json"),
        Path::new("/app/aether/linux-x86_64/pt/psiphon-tunnel-core"),
        Some(Path::new("/app/psiphon/server-list.dat")),
    );
    assert_eq!(args[1], "--psiphon-only");
    assert!(args.windows(2).any(|w| w == ["--bind", "127.0.0.1:47100"]));
    assert!(args.windows(2).any(|w| w == ["--psiphon-region", "DE"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--psiphon-server-entries", "/app/psiphon/server-list.dat"]));

    // Log parsing -> same notices as official JSON.
    assert_eq!(
        parse_aether_log_line("[*] psiphon can leave from: DE NL US"),
        Some(Notice::AvailableEgressRegions(vec![
            "DE".into(),
            "NL".into(),
            "US".into()
        ]))
    );
    assert_eq!(
        parse_aether_log_line("[+] psiphon is ready; 127.0.0.1:47100 leaves through psiphon"),
        Some(Notice::Tunnels(1))
    );
    assert_eq!(
        parse_aether_log_line("[-] psiphon lost its tunnel; it is reconnecting"),
        Some(Notice::Tunnels(0))
    );
    assert!(matches!(
        parse_aether_log_line("[-] psiphon: handshake failed"),
        Some(Notice::Error(_))
    ));
    assert_eq!(parse_aether_log_line("[*] starting psiphon"), None);

    // Pins exist for all three shipped platforms incl. arm64.
    for (platform, arch) in [("win32", "x64"), ("linux", "x64"), ("linux", "arm64")] {
        assert!(aether_pt_core_pin(platform, arch).is_some());
        assert!(aether_binary_pin(platform, arch).is_some());
        assert!(aether_platform_dir(platform, arch).is_some());
    }
}

#[test]
fn aether_warp_psiphon_exact_argv_2026_12_22() {
    let patch: SettingsPatch = serde_json::from_value(json!({"backend": "aether-warp"})).unwrap();
    let next = apply_settings_patch(&PsiphonSettings::default(), &patch).unwrap();
    assert_eq!(next.backend, Backend::AetherWarp);
    assert_eq!(next.regions, ["DK"]);
    assert_eq!(next.pinned, "DK");
    let args = aether_warp_psiphon_spawn_args(
        Path::new("/app/aether/windows-x86_64/aether.exe"),
        47123,
        47150,
        Path::new("/state/psiphon/dk/aether-warp.toml"),
        Path::new("/state/psiphon/dk/aether-warp-masque.toml"),
        Path::new("/state/psiphon/dk/aether-overlay.json"),
        Path::new("/app/aether/windows-x86_64/pt/psiphon-tunnel-core.exe"),
        Path::new("/state/psiphon/dk/aether"),
        Some(Path::new("/app/psiphon/server-list.dat")),
    );
    // Bob's set verbatim first (shipped-list -> bundled path).
    assert_eq!(args[1], "--protocol");
    assert!(args.windows(2).any(|w| w == ["--masque-sni", "www.chess.com"]));
    assert!(!args.iter().any(|a| a == "--tls-server-padding"));
    assert!(args.windows(2).any(|w| w == ["--psiphon-bind", "127.0.0.1:47123"]));
    assert!(!args.iter().any(|a| a.contains("10819")));
    assert!(args.windows(2).any(|w| w == ["--psiphon-region", "DK"]));
    assert!(args.windows(2).any(|w| w == ["--psiphon-mode", "auto"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["--psiphon-server-entries", "/app/psiphon/server-list.dat"]));
    // No duplicated Bob flags from supervisor appends.
    for flag in ["--psiphon", "--psiphon-bind", "--psiphon-region", "--protocol"] {
        assert_eq!(args.iter().filter(|a| *a == flag).count(), 1, "{flag}");
    }
}
