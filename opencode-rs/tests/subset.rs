//! Offline fixture tests for the OpenCode subset interface.
//! Fixture shapes mirror `original/tests/fixtures/fake-opencode.ts`
//! (which itself mirrors the pinned engine's envelopes).

use opencode_rs::api::*;
use opencode_rs::config::*;
use opencode_rs::engine::*;
use opencode_rs::events::*;
use opencode_rs::install::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

struct FixtureTransport {
    responses: Vec<(u16, String)>,
    seen: Vec<Request>,
}
impl Transport for FixtureTransport {
    fn send(&mut self, request: &Request) -> Result<(u16, String), EngineError> {
        self.seen.push(request.clone());
        Ok(self.responses.remove(0))
    }
}

#[test]
fn request_shaping_matches_polygate() {
    let model = ModelRef::polygate("some-model", Some("high"));
    let create = requests::create_session("T", "polygate-ask", &model, "C:\\work\\my proj");
    assert_eq!(create.method, Method::Post);
    assert_eq!(create.path, "/api/session");
    assert_eq!(
        create.body.unwrap(),
        json!({
            "title": "T", "agent": "polygate-ask",
            "model": {"providerID": "polygate", "id": "some-model", "variant": "high"},
            "location": {"directory": "C:\\work\\my proj"}
        })
    );

    // No effort -> no variant key at all.
    let plain = ModelRef::polygate("m", Some(""));
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        json!({"providerID": "polygate", "id": "m"})
    );

    assert_eq!(
        requests::list_sessions("C:\\a b").path,
        "/api/session?directory=C%3A%5Ca%20b"
    );
    assert_eq!(
        requests::mcp("C:\\a").path,
        "/api/mcp?location[directory]=C%3A%5Ca"
    );
    assert_eq!(
        requests::event_stream("/x").path,
        "/api/event?directory=%2Fx"
    );
    assert_eq!(
        requests::messages("ses_1", None).path,
        "/api/session/ses_1/message?limit=200&order=asc"
    );
    assert_eq!(
        requests::messages("ses_1", Some("a/b")).path,
        "/api/session/ses_1/message?limit=200&cursor=a%2Fb"
    );
    assert!(requests::messages("ses_1", None).envelope);

    let prompt = requests::prompt(
        "ses_1",
        "hi",
        Delivery::Queue,
        &[EngineFile::inline("a.txt", "TEXT/Plain", "aGk=")],
        &[SkillRef {
            id: "s1".into(),
            name: "Skill".into(),
        }],
    );
    assert_eq!(
        prompt.body.unwrap(),
        json!({
            "text": "hi", "delivery": "queue",
            "files": [{"name": "a.txt", "uri": "data:text/plain;base64,aGk=", "source": {"type": "inline"}}],
            "skills": [{"id": "s1", "name": "Skill"}]
        })
    );
    // Empty files/skills are omitted, delivery defaults to steer.
    let bare = requests::prompt(
        "ses_1",
        "hi",
        Delivery::from_dashboard(Some("bogus")),
        &[],
        &[],
    );
    assert_eq!(
        bare.body.unwrap(),
        json!({"text": "hi", "delivery": "steer"})
    );

    // Permission replies: once/reject only, message only when present.
    assert_eq!(
        requests::permission_reply("s", "r", PermissionDecision::Once, None)
            .body
            .unwrap(),
        json!({"decision": "once"})
    );
    assert_eq!(
        requests::permission_reply("s", "r", PermissionDecision::Reject, Some("no"))
            .body
            .unwrap(),
        json!({"decision": "reject", "message": "no"})
    );

    // Undo stages history only.
    assert_eq!(
        requests::revert_stage("s", "msg_1").body.unwrap(),
        json!({"messageID": "msg_1", "files": false})
    );
    // Instruction entries: PUT text / DELETE empty.
    let put = requests::instruction_entry(
        "s",
        "polygate-global",
        Some(("be terse", "Polygate Agent system prompt")),
    );
    assert_eq!(put.method, Method::Put);
    assert_eq!(
        put.path,
        "/api/experimental/session/s/instructions/entries/polygate-global"
    );
    assert_eq!(
        requests::instruction_entry("s", "polygate-project", None).method,
        Method::Delete
    );

    // Headers: content-type only with a body.
    assert_eq!(requests::get_session("s").headers("Basic x").len(), 1);
    assert_eq!(requests::interrupt("s").headers("Basic x").len(), 1);
    assert_eq!(
        requests::rename_session("s", "t").headers("Basic x").len(),
        2
    );
    assert_eq!(basic_auth("pw"), "Basic b3BlbmNvZGU6cHc=");
}

#[test]
fn envelope_and_error_mapping() {
    let get = requests::get_session("ses_missing");
    assert_eq!(
        interpret_response(&get, 404, "{\"_tag\":\"SessionNotFound\"}"),
        Err(EngineError::SessionNotFound)
    );
    let other = requests::saved_permissions();
    assert!(matches!(
        interpret_response(&other, 404, ""),
        Err(EngineError::NotFound(_))
    ));
    assert!(matches!(
        interpret_response(&other, 500, "boom"),
        Err(EngineError::Engine { status: 500, .. })
    ));
    // {data} unwrapped normally, kept for envelope requests; 204 -> None.
    assert_eq!(
        interpret_response(&other, 200, "{\"data\":[1]}").unwrap(),
        Some(json!([1]))
    );
    let page = requests::messages("s", None);
    assert_eq!(
        interpret_response(&page, 200, "{\"data\":[],\"cursor\":{}}").unwrap(),
        Some(json!({"data": [], "cursor": {}}))
    );
    assert_eq!(interpret_response(&other, 204, "").unwrap(), None);
    // Bare payloads (info/config) pass through.
    assert_eq!(
        interpret_response(&requests::info(None), 200, "{\"version\":\"2.7.0\"}").unwrap(),
        Some(json!({"version": "2.7.0"}))
    );
}

#[test]
fn typed_client_over_fixtures() {
    let transport = FixtureTransport {
        responses: vec![
            (200, include_str!("fixtures/session.json").to_string()),
            (
                200,
                include_str!("fixtures/messages-page1.json").to_string(),
            ),
            (
                200,
                include_str!("fixtures/messages-page2.json").to_string(),
            ),
        ],
        seen: Vec::new(),
    };
    let mut client = Client::new(transport);
    let session = client.get_session("ses_abc").unwrap();
    assert_eq!(session.agent.as_deref(), Some("polygate-ask"));
    assert_eq!(session.model.unwrap().model_name(), Some("some-model"));
    assert_eq!(
        session.location.unwrap().directory.as_deref(),
        Some("C:\\work\\proj")
    );

    let history = client.history("ses_abc").unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].kind.as_deref(), Some("user"));
    assert_eq!(history[2].outcome.as_deref(), Some("succeeded"));
    // Second page request carries the cursor, not order=asc.
    assert_eq!(
        client.transport.seen[2].path,
        "/api/session/ses_abc/message?limit=200&cursor=2"
    );
}

#[test]
fn permission_event_fixture() {
    let event: EngineEvent =
        serde_json::from_str(include_str!("fixtures/permission-asked-event.json")).unwrap();
    assert_eq!(event.classify(), EventKind::PermissionAsked);
    assert_eq!(event.session_id(), Some("ses_abc"));
    assert_eq!(event.data["action"], "shell");
    // The suggested permanent rule is present in the payload; Polygate
    // strips it before display (modelled in PermissionRequest::save).
    assert!(event.data.get("save").is_some());
}

#[test]
fn engine_config_shape() {
    let models = vec![
        EngineModel {
            id: "m1".into(),
            name: "Model One".into(),
            context: 200_000,
            output: 0,
            reasoning: true,
        },
        EngineModel {
            id: "m2".into(),
            name: String::new(),
            context: 0,
            output: 4096,
            reasoning: false,
        },
    ];
    let protect = vec!["C:\\Users\\x\\Polygate\\".to_string()];
    let cfg = engine_config(&EngineConfigOptions {
        gateway_url: "http://127.0.0.1:4317/",
        models: &models,
        protect: &protect,
        shell: Some("pwsh.exe"),
        mcp: true,
        skills: Some("C:\\agent\\skills"),
    });
    assert_eq!(cfg["update"], "disable");
    assert_eq!(cfg["share"], "disabled");
    assert_eq!(cfg["snapshots"], true);
    assert_eq!(cfg["websearch"], json!({"provider": "exa"}));
    assert_eq!(cfg["plugins"], json!(["./polygate-scrub"]));
    let provider = &cfg["providers"]["polygate"];
    assert_eq!(provider["package"], "@ai-sdk/openai-compatible");
    assert_eq!(provider["settings"]["baseURL"], "http://127.0.0.1:4317/v1");
    assert_eq!(provider["settings"]["apiKey"], "{env:POLYGATE_AGENT_KEY}");
    // Unknown output -> min(32000, window/2); unknown window -> 32000.
    assert_eq!(
        provider["models"]["m1"]["limit"],
        json!({"context": 200000, "output": 32000})
    );
    assert_eq!(
        provider["models"]["m2"]["limit"],
        json!({"context": 32000, "output": 4096})
    );
    assert_eq!(provider["models"]["m2"]["name"], "m2");
    assert_eq!(
        provider["models"]["m1"]["variants"][1],
        json!({"id": "medium", "body": {"reasoning_effort": "medium"}})
    );
    assert_eq!(
        cfg["policies"],
        json!([
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "polygate", "effect": "allow"}
        ])
    );
    // Shared rules end with protected-folder denies; plan denies edits.
    let shared = cfg["permissions"].as_array().unwrap();
    assert_eq!(
        shared[0],
        json!({"action": "*", "resource": "*", "effect": "ask"})
    );
    assert_eq!(
        shared.last().unwrap(),
        &json!({"action": "edit", "resource": "C:/Users/x/Polygate/*", "effect": "deny"})
    );
    let plan = cfg["agents"]["polygate-plan"]["permissions"]
        .as_array()
        .unwrap();
    assert!(plan.contains(&json!({"action": "shell", "resource": "*", "effect": "deny"})));
    // Full access adds no allow rules of its own.
    let full = cfg["agents"]["polygate-full"]["permissions"]
        .as_array()
        .unwrap();
    assert!(full.iter().all(|r| r["effect"] != "allow"));
    assert_eq!(
        cfg["mcp"]["servers"]["polygate_shared"]["url"],
        "http://127.0.0.1:4317/mcp"
    );
    assert_eq!(cfg["mcp"]["servers"]["polygate_shared"]["codemode"], false);
}

#[test]
fn env_paths_and_free_identity() {
    let paths = EnginePaths::new(
        Path::new("/state/agent"),
        Some(Path::new("/local")),
        Path::new("/home/x"),
    );
    assert_eq!(
        paths.exe,
        PathBuf::from(format!(
            "/state/agent/engine/2.7.0/{}",
            exe_name_for_os(std::env::consts::OS)
        ))
    );
    assert_eq!(
        paths.config_dir,
        PathBuf::from("/state/agent/home/config/opencode")
    );

    let mut parent = BTreeMap::new();
    parent.insert("PATH".to_string(), "/bin".to_string());
    parent.insert("OPENCODE_FOO".to_string(), "x".to_string());
    parent.insert("polygate_bar".to_string(), "y".to_string());
    parent.insert("XDG_DATA_HOME".to_string(), "/old".to_string());
    let env = engine_env(&paths, "pw", "key", &parent);
    assert_eq!(env["PATH"], "/bin");
    assert!(!env.contains_key("OPENCODE_FOO"));
    assert!(!env.contains_key("polygate_bar"));
    assert_eq!(env["XDG_DATA_HOME"], "/state/agent/data");
    assert_eq!(env["OPENCODE_PASSWORD"], "pw");
    assert_eq!(env["POLYGATE_AGENT_KEY"], "key");
    assert_eq!(env["OPENCODE_DISABLE_PROJECT_CONFIG"], "1");
    assert_eq!(env["OPENCODE_DISABLE_MODELS_FETCH"], "1");

    assert_eq!(free_identity_problem("2.7.0", false), "");
    assert_eq!(free_identity_problem("", false), "");
    assert_eq!(free_identity_problem("2.2.6", true), "");
    assert!(free_identity_problem("2.2.6", false).contains("pinned to 2.7.0"));

    assert_eq!(
        choose_shell(|_| Some("C:\\pwsh.exe".into()), "C:\\Windows"),
        "C:\\pwsh.exe"
    );
    assert_eq!(
        choose_shell(|_| None, "C:\\Windows"),
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    );
}

#[test]
fn self_test_evaluation() {
    let paths = EnginePaths::new(Path::new("/state/agent"), None, Path::new("/home/x"));
    let cfg = engine_config(&EngineConfigOptions {
        gateway_url: "http://127.0.0.1:4317",
        models: &[],
        protect: &[],
        shell: None,
        mcp: false,
        skills: Some("/state/agent/skills"),
    });
    let shared: Vec<PermissionRule> = serde_json::from_value(cfg["permissions"].clone()).unwrap();
    let mut agents = vec![AgentInfo {
        id: "build".into(),
        permissions: [
            vec![PermissionRule {
                action: "*".into(),
                resource: "*".into(),
                effect: "allow".into(),
            }],
            shared.clone(),
            vec![PermissionRule {
                action: "browser".into(),
                resource: "*".into(),
                effect: "deny".into(),
            }],
        ]
        .concat(),
        extra: Default::default(),
    }];
    for mode in Mode::ALL {
        let own: Vec<PermissionRule> =
            serde_json::from_value(cfg["agents"][mode.agent_id()]["permissions"].clone()).unwrap();
        agents.push(AgentInfo {
            id: mode.agent_id().into(),
            permissions: [shared.clone(), own].concat(),
            extra: Default::default(),
        });
    }
    let docs = vec![ConfigDoc {
        kind: Some("document".into()),
        path: Some("/state/agent/home/config/opencode/opencode.json".into()),
        info: Some(json!({})),
        extra: Default::default(),
    }];
    let skills = vec![SkillInfo {
        id: "opencode".into(),
        name: None,
        description: None,
        path: Some("skill://opencode/SKILL.md".into()),
        content: None,
        autoinvoke: None,
        extra: Default::default(),
    }];
    let problems = self_test_problems("2.7.0", &docs, &skills, &[], &agents, &cfg, &paths, None);
    assert_eq!(problems, Vec::<String>::new());

    // Wrong version + foreign provider + loosened rules are all caught.
    let bad_models = vec![EngineModelInfo {
        id: "m".into(),
        provider_id: Some("evil".into()),
        extra: Default::default(),
    }];
    let mut loose = agents.clone();
    loose[0].permissions.push(PermissionRule {
        action: "shell".into(),
        resource: "*".into(),
        effect: "allow".into(),
    });
    let problems = self_test_problems(
        "1.19.5",
        &docs,
        &skills,
        &bad_models,
        &loose,
        &cfg,
        &paths,
        None,
    );
    assert_eq!(problems.len(), 3, "{problems:?}");
}

#[test]
fn install_verification() {
    assert_eq!(
        tarball_url("@opencode/cli-windows-x64", ENGINE_VERSION),
        "https://registry.npmjs.org/@opencode/cli-windows-x64/-/cli-windows-x64-2.7.0.tgz"
    );
    assert!(assert_registry("https://registry.npmjs.org/x.tgz").is_ok());
    assert!(assert_registry("https://evil.example/x.tgz").is_err());
    assert!(assert_registry("http://registry.npmjs.org/x.tgz").is_err());
    assert!(assert_registry("https://registry.npmjs.org:443/x.tgz").is_err());
    assert!(assert_registry("https://user@registry.npmjs.org/x.tgz").is_err());

    // All six desktop platforms are pinned with exe name + hash.
    assert_eq!(ENGINE_PACKAGES.len(), 6);
    for (os, arch, name, exe_name) in [
        (
            "windows",
            "x64",
            "@opencode/cli-windows-x64",
            "opencode.exe",
        ),
        (
            "windows",
            "arm64",
            "@opencode/cli-windows-arm64",
            "opencode.exe",
        ),
        ("linux", "x64", "@opencode/cli-linux-x64", "opencode"),
        ("linux", "arm64", "@opencode/cli-linux-arm64", "opencode"),
        ("macos", "arm64", "@opencode/cli-darwin-arm64", "opencode"),
        ("macos", "x64", "@opencode/cli-darwin-x64", "opencode"),
    ] {
        let pkg = package_for(os, arch).unwrap();
        assert_eq!(pkg.name, name);
        assert_eq!(pkg.exe_name, exe_name);
        assert!(pkg.integrity.starts_with("sha512-"));
        assert_eq!(pkg.exe_sha256.len(), 64);
        assert!(pkg.exe_sha256.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert!(package_for("linux", "ia32").is_none());
    assert!(package_for("freebsd", "x64").is_none());
    assert_eq!(npm_arch("x86_64"), Some("x64"));
    assert_eq!(npm_arch("aarch64"), Some("arm64"));
    assert_eq!(npm_arch("riscv64"), None);
    // Native magic per platform; a Windows program is not a Linux one.
    assert!(has_native_magic("windows", b"MZ-fake"));
    assert!(has_native_magic("linux", b"\x7fELF-fake"));
    assert!(has_native_magic("macos", b"\xcf\xfa\xed\xfe-fake"));
    assert!(has_native_magic("macos", b"\xca\xfe\xba\xbe-fake"));
    assert!(!has_native_magic("linux", b"MZ-fake"));
    assert!(!has_native_magic("windows", b"\x7fELF-fake"));
    assert!(!has_native_magic("macos", b"MZ-fake"));

    // Build tiny tarballs in-memory per platform: wanted entries
    // plus a hostile extra. The fake exe hash is pinned in the
    // package struct, as the real pins are.
    for (os, arch, exe_bytes) in [
        ("windows", "x64", &b"MZ-fake-exe"[..]),
        ("linux", "x64", &b"\x7fELF-fake-exe"[..]),
        ("macos", "arm64", &b"\xcf\xfa\xed\xfe-fake-exe"[..]),
    ] {
        let real = package_for(os, arch).unwrap();
        let tar = make_tar(&[
            (&format!("package/bin/{}", real.exe_name), exe_bytes),
            (
                "package/package.json",
                format!("{{\"name\":\"{}\",\"version\":\"2.7.0\"}}", real.name).as_bytes(),
            ),
            ("../../evil.txt", b"nope"),
        ]);
        let gz = gzip(&tar);
        let pkg = EnginePackage {
            integrity: Box::leak(sha512_integrity(&gz).into_boxed_str()),
            exe_sha256: Box::leak(sha256_hex(exe_bytes).into_boxed_str()),
            ..real
        };
        let (exe, manifest) = verify_tarball(&gz, &pkg, 123).unwrap();
        assert_eq!(exe, exe_bytes);
        assert_eq!(manifest.version, "2.7.0");
        assert_eq!(manifest.package, real.name);
        assert_eq!(manifest.exe_sha256, sha256_hex(exe_bytes));
        assert!(manifest.is_valid(true, &pkg));
        assert!(!manifest.is_valid(false, &pkg));
        // Against the real pin (different integrity/exe hash) the
        // same manifest is not a valid bundled engine.
        assert!(!manifest.is_valid(true, &real));
        // The real pin must not match our fake tarball.
        assert_eq!(
            verify_tarball(&gz, &real, 0),
            Err(InstallError::IntegrityMismatch)
        );
        // Wrong-platform magic is refused even with matching pins.
        let bad_tar = make_tar(&[
            (&format!("package/bin/{}", real.exe_name), b"NOPE-fake"),
            (
                "package/package.json",
                format!("{{\"name\":\"{}\",\"version\":\"2.7.0\"}}", real.name).as_bytes(),
            ),
        ]);
        let bad_gz = gzip(&bad_tar);
        let bad_pkg = EnginePackage {
            integrity: Box::leak(sha512_integrity(&bad_gz).into_boxed_str()),
            exe_sha256: Box::leak(sha256_hex(b"NOPE-fake").into_boxed_str()),
            ..real
        };
        assert_eq!(
            verify_tarball(&bad_gz, &bad_pkg, 0),
            Err(InstallError::NotNativeProgram)
        );
    }

    // Bundled candidate layouts: beside exe, deb/AppImage
    // lib/Polygate, macOS Resources, resource dir, cwd.
    let candidates = bundled_candidates(
        Path::new("/opt/Polygate.app/Contents/MacOS"),
        Path::new("/work"),
        Some(Path::new("/res")),
    );
    assert!(candidates.contains(&PathBuf::from(
        "/opt/Polygate.app/Contents/MacOS/agent/2.7.0"
    )));
    assert!(candidates.contains(&PathBuf::from(
        "/opt/Polygate.app/Contents/Resources/agent/2.7.0"
    )));
    assert!(candidates.contains(&PathBuf::from("/res/agent/2.7.0")));
    let deb = bundled_candidates(Path::new("/usr/bin"), Path::new("/work"), None);
    assert!(deb.contains(&PathBuf::from("/usr/lib/Polygate/agent/2.7.0")));
    assert!(deb.contains(&PathBuf::from("/usr/bin/agent/2.7.0")));

    // Unix shell choice: $SHELL, then bash/zsh/sh, then /bin/sh.
    assert_eq!(
        choose_unix_shell(Some("/bin/zsh"), |_| None, |p| p == "/bin/zsh"),
        "/bin/zsh"
    );
    assert_eq!(
        choose_unix_shell(
            Some("relative"),
            |n| (n == "bash").then(|| "/usr/bin/bash".into()),
            |_| true
        ),
        "/usr/bin/bash"
    );
    assert_eq!(choose_unix_shell(None, |_| None, |_| false), "/bin/sh");

    assert_eq!(
        prune_candidates(
            &[
                "2.7.0".into(),
                "2.2.5".into(),
                ".download-ab12".into(),
                "notes".into()
            ],
            false,
            false
        ),
        vec!["2.2.5".to_string(), ".download-ab12".to_string()]
    );
    // While installing, leftover staging dirs are kept.
    assert_eq!(
        prune_candidates(&[".download-ab12".into()], false, true),
        Vec::<String>::new()
    );
}

fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in entries {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:011o}\0", body.len());
        header[124..124 + size.len()].copy_from_slice(size.as_bytes());
        header[156] = b'0';
        header[257..262].copy_from_slice(b"ustar");
        out.extend_from_slice(&header);
        out.extend_from_slice(body);
        let pad = (512 - body.len() % 512) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[test]
fn supervisor_policy_and_config_tamper() {
    assert_eq!(
        serve_args(4096),
        vec!["serve", "--hostname", "127.0.0.1", "--port", "4096"]
    );
    assert_eq!(EngineState::Idle.presented(true), EngineState::Installed);
    assert_eq!(
        EngineState::Idle.presented(false),
        EngineState::NotInstalled
    );

    let mut policy = CrashPolicy::new();
    let delays: Vec<u64> = (0..5)
        .map(|i| match policy.on_crash(i * 1000) {
            RestartDecision::Restart { delay_ms, .. } => delay_ms,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(delays, vec![1000, 2000, 5000, 10000, 30000]);
    assert_eq!(
        policy.on_crash(6000),
        RestartDecision::GiveUp { crashes: 6 }
    );
    policy.reset();
    assert!(matches!(
        policy.on_crash(10 * 60_000),
        RestartDecision::Restart { delay_ms: 1000, .. }
    ));

    // Config write + tamper detection in a temp dir.
    let root = std::env::temp_dir().join(format!("opencode-rs-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let paths = EnginePaths::new(&root, None, Path::new("/home/x"));
    let prepared = prepare_config(
        &paths,
        &EngineConfigOptions {
            gateway_url: "http://127.0.0.1:4317",
            models: &[],
            protect: &[],
            shell: None,
            mcp: false,
            skills: None,
        },
    );
    for (file, text) in &prepared.files {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    }
    assert_eq!(
        config_changes(&paths, &prepared.hashes),
        Vec::<String>::new()
    );
    std::fs::write(paths.config_dir.join("planted.json"), "{}").unwrap();
    let changes = config_changes(&paths, &prepared.hashes);
    assert_eq!(changes.len(), 1);
    assert!(changes[0].ends_with("was added"));
    let _ = std::fs::remove_dir_all(&root);
}
