//! Offline tests for the scripts port: arg parsing, plans, report
//! shaping, wireproxy provisioning against a mock archive, resource
//! manifest verification, UI navigation logic. No network, no
//! docker, no webdriver.
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use xtask::*;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("polygate-xtask-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn arg_parsing() {
    assert_eq!(
        parse_args(&["build-desktop".into(), "--debug".into(), "--dry-run".into()]).unwrap(),
        Command::BuildDesktop {
            debug: true,
            no_bundle: false,
            dry_run: true
        }
    );
    assert_eq!(
        parse_args(&["build-linux".into(), "arm64".into()]).unwrap(),
        Command::BuildLinux {
            arch: "arm64".into(),
            dry_run: false
        }
    );
    assert!(parse_args(&["build-linux".into(), "sparc".into()]).is_err());
    assert!(parse_args(&["fetch-wireproxy".into(), "plan9".into()]).is_err());
    assert!(parse_args(&["nope".into()]).is_err());
    assert!(parse_args(&[]).is_err());
    match parse_args(&[
        "fetch-wireproxy".into(),
        "--offline".into(),
        "--from-dir".into(),
        "/tmp/x".into(),
    ])
    .unwrap()
    {
        Command::FetchWireproxy {
            target,
            offline,
            from_dir,
            ..
        } => {
            assert_eq!(target, "all");
            assert!(offline);
            assert_eq!(from_dir, Some(PathBuf::from("/tmp/x")));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn plans_name_the_rust_build() {
    let root = PathBuf::from("/port");
    let desktop = build_desktop_plan(&root, true, true);
    assert_eq!(desktop[0][..3], ["cargo", "tauri", "build"]);
    assert!(desktop[0].contains(&"--no-bundle".to_string()));
    let linux = build_linux_plan(&root, "arm64");
    assert!(linux[0].contains(&"aarch64-unknown-linux-gnu".to_string()));
    assert!(linux[1][1].ends_with("polygate-linux-arm64.tar.gz"));
    assert!(obsolete_reason("fetch-bun").contains("no Bun runtime"));
    assert!(obsolete_reason("build-warp-helper").contains("usque-rs"));
}

#[test]
fn windows_report_exactness() {
    let good: Vec<_> = EXPECTED_WINDOWS_NATIVE_TESTS
        .iter()
        .map(|name| json!({"name": name, "blocked": false}))
        .collect();
    assert_eq!(verify_windows_native_report(&json!(good)).unwrap(), 7);
    // Extra unrelated cases are ignored (filtered-out cases).
    let mut with_extra = good.clone();
    with_extra.push(json!({"name": "some other test", "blocked": true}));
    assert_eq!(verify_windows_native_report(&json!(with_extra)).unwrap(), 7);
    // Blocked, duplicate, missing, prefixed-renamed: all refused.
    let mut blocked = good.clone();
    blocked[0]["blocked"] = json!(true);
    assert!(verify_windows_native_report(&json!(blocked)).is_err());
    let mut dup = good.clone();
    dup.push(good[0].clone());
    assert!(verify_windows_native_report(&json!(dup)).is_err());
    assert!(verify_windows_native_report(&json!(good[..6])).is_err());
    let mut renamed = good.clone();
    renamed[0]["name"] = json!(format!("prefix {}", EXPECTED_WINDOWS_NATIVE_TESTS[0]));
    assert!(verify_windows_native_report(&json!(renamed)).is_err());
    assert!(verify_windows_native_report(&json!({})).is_err());
}

fn mock_pins(binary: &[u8], archive: &[u8], license: &[u8]) -> WireproxyPins {
    let mut archives = BTreeMap::new();
    archives.insert(
        "linux-amd64".to_string(),
        (
            "wireproxy_linux_amd64.tar.gz".to_string(),
            sha256_hex(archive),
        ),
    );
    let mut binary_hashes = BTreeMap::new();
    binary_hashes.insert("wireproxy-linux-amd64".to_string(), sha256_hex(binary));
    binary_hashes.insert("LICENSE".to_string(), sha256_hex(license));
    WireproxyPins {
        archives,
        binary_hashes,
    }
}

#[test]
fn fetch_wireproxy_mock_archive_checksum_verified() {
    let root = temp_dir("wireproxy");
    let surf = root.join("resources/surfshark");
    std::fs::create_dir_all(&surf).unwrap();
    let binary = b"mock-wireproxy-binary";
    let license = b"ISC mock license";
    let archive = build_mock_archive("wireproxy", binary).unwrap();
    let pins = mock_pins(binary, &archive, license);
    std::fs::write(surf.join("LICENSE"), license).unwrap();
    let manifest: String = pins
        .binary_hashes
        .iter()
        .map(|(name, hash)| format!("{hash}  {name}\n"))
        .collect();
    std::fs::write(surf.join("sha256.txt"), manifest).unwrap();
    let from = temp_dir("wireproxy-from");
    std::fs::write(from.join("wireproxy_linux_amd64.tar.gz"), &archive).unwrap();

    // Offline + local archive: provisions and verifies both pins.
    let out = provision_wireproxy(&root, "linux-amd64", true, Some(&from), &pins).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), binary);
    // Second run: existing binary verified in place.
    let out2 = provision_wireproxy(&root, "linux-amd64", true, None, &pins).unwrap();
    assert_eq!(out, out2);

    // Corrupt archive is rejected before anything is written.
    let root2 = temp_dir("wireproxy-bad");
    let surf2 = root2.join("resources/surfshark");
    std::fs::create_dir_all(&surf2).unwrap();
    std::fs::write(surf2.join("LICENSE"), license).unwrap();
    std::fs::write(
        surf2.join("sha256.txt"),
        pins.binary_hashes
            .iter()
            .map(|(n, h)| format!("{h}  {n}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let mut corrupt = archive.clone();
    corrupt.push(0);
    std::fs::write(from.join("wireproxy_linux_amd64.tar.gz"), &corrupt).unwrap();
    let err = provision_wireproxy(&root2, "linux-amd64", true, Some(&from), &pins).unwrap_err();
    assert!(err.contains("SHA256 mismatch"), "{err}");
    assert!(!surf2.join("wireproxy-linux-amd64").exists());
    // Offline cache miss is explicit.
    let err = provision_wireproxy(&root2, "linux-amd64", true, None, &pins).unwrap_err();
    assert!(err.contains("Offline cache miss"), "{err}");
    // Manifest drift is refused.
    std::fs::write(
        surf2.join("sha256.txt"),
        format!("{}  LICENSE\n", sha256_hex(license)),
    )
    .unwrap();
    assert!(provision_wireproxy(&root2, "linux-amd64", true, None, &pins).is_err());
}

#[test]
fn archive_member_rules() {
    let archive = build_mock_archive("wireproxy", b"bin").unwrap();
    assert_eq!(
        binary_from_archive(
            &archive,
            &sha256_hex(&archive),
            "wireproxy",
            &sha256_hex(b"bin")
        )
        .unwrap(),
        b"bin"
    );
    // Wrong member name / wrong binary pin refused.
    assert!(
        binary_from_archive(&archive, &sha256_hex(&archive), "evil", &sha256_hex(b"bin")).is_err()
    );
    assert!(binary_from_archive(
        &archive,
        &sha256_hex(&archive),
        "wireproxy",
        &sha256_hex(b"other")
    )
    .is_err());
}

#[test]
fn resource_manifest_and_verify() {
    let root = temp_dir("resources");
    std::fs::create_dir_all(root.join("res/sub")).unwrap();
    std::fs::write(root.join("res/a.txt"), b"a").unwrap();
    std::fs::write(root.join("res/sub/b.txt"), b"b").unwrap();
    std::fs::create_dir_all(root.join("res/.vercel")).unwrap();
    std::fs::write(root.join("res/.vercel/link.json"), b"{}").unwrap();
    let manifest = resource_manifest(&root, &[("res", "resources")]).unwrap();
    assert_eq!(manifest.len(), 2, ".vercel never ships: {manifest:?}");
    assert!(manifest.contains_key("resources/sub/b.txt"));
    // Packaged tree matching the manifest verifies; drift fails.
    let pkg = temp_dir("resources-pkg");
    std::fs::create_dir_all(pkg.join("resources/sub")).unwrap();
    std::fs::write(pkg.join("resources/a.txt"), b"a").unwrap();
    std::fs::write(pkg.join("resources/sub/b.txt"), b"b").unwrap();
    verify_resources(&pkg, &manifest).unwrap();
    std::fs::write(pkg.join("resources/a.txt"), b"tampered").unwrap();
    assert!(verify_resources(&pkg, &manifest).is_err());
    std::fs::write(pkg.join("resources/a.txt"), b"a").unwrap();
    std::fs::write(pkg.join("unexpected.txt"), b"x").unwrap();
    assert!(verify_resources(&pkg, &manifest).is_err());
    assert!(resource_manifest(&root, &[("../escape", "x")]).is_err());
}

#[test]
fn verify_report_shaping() {
    assert_eq!(
        acme_state(&json!({"job": {"running": true}, "active": false})),
        AcmeState::Wait
    );
    assert_eq!(
        acme_state(&json!({"job": {"running": false, "error": "boom"}, "active": false})),
        AcmeState::Error
    );
    assert_eq!(
        acme_state(&json!({"job": {"running": false}, "active": true})),
        AcmeState::Ok
    );
    assert_eq!(
        acme_state(&json!({"job": {"running": false}, "active": false})),
        AcmeState::Wait
    );
    assert!(pebble_config()
        .pointer("/pebble/profiles/shortlived/validityPeriod")
        .is_some());
    assert!(cert_validity_within_days(0, 6 * 86_400, 7));
    assert!(!cert_validity_within_days(0, 90 * 86_400, 7));

    let dir = temp_dir("installer");
    let archive = dir.join("polygate-linux-amd64.tar.gz");
    std::fs::write(&archive, b"release-bytes").unwrap();
    let checksum = dir.join("polygate-linux-amd64.tar.gz.sha256");
    std::fs::write(
        &checksum,
        format!(
            "{}  polygate-linux-amd64.tar.gz\n",
            sha256_hex(b"release-bytes")
        ),
    )
    .unwrap();
    assert!(
        verify_installer_archive(&archive, &checksum)
            .unwrap()
            .checksum_matches
    );
    std::fs::write(&archive, b"release-bytes-corrupt").unwrap();
    assert!(
        !verify_installer_archive(&archive, &checksum)
            .unwrap()
            .checksum_matches
    );

    let report = pool_report(&json!({
        "total": 2, "ready": 2,
        "entries": [{"health": {"deep": true}}, {"health": {"deep": true}}]
    }))
    .unwrap();
    assert_eq!(
        report,
        PoolReport {
            total: 2,
            ready: 2,
            deep_ready: 2
        }
    );
    assert!(pool_report(&json!({})).is_err());
}

#[test]
fn ui_navigation_logic() {
    // Routing children expand first; Settings is in the sidebar foot.
    assert_eq!(
        navigation_plan("Proxies", false, false),
        vec![
            UiStep::ExpandRouting,
            UiStep::ClickButton {
                scope: "navigation[Workspace]".into(),
                name: "Proxies".into()
            },
            UiStep::WaitHeading {
                name: "Proxies".into()
            },
        ]
    );
    // Already expanded + already current: no clicks (Routing would collapse).
    assert_eq!(
        navigation_plan("Routing", true, true),
        vec![UiStep::WaitHeading {
            name: "Routing".into()
        }]
    );
    match &navigation_plan("Settings", false, false)[0] {
        UiStep::ClickButton { scope, .. } => assert_eq!(scope, ".sidebar-bottom"),
        other => panic!("{other:?}"),
    }
    let plan = ui_plan_json(Some("WARP"));
    assert_eq!(plan["crawlPages"].as_array().unwrap().len(), 12);
    assert_eq!(plan["scenarioSteps"].as_array().unwrap().len(), 20);
    assert!(plan["execution"].as_str().unwrap().contains("webdriver"));
}
