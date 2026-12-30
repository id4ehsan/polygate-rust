//! OpenCode engine supervisor tests (`src/agent_engine.rs`).
//!
//! A small Python fake stands in for `opencode serve`: it answers
//! `/api/info`, `/api/config`, `/api/skill`, `/api/model` and `/api/agent`
//! from the configuration Polygate wrote, checks the Basic-auth password,
//! and can misbehave per mode (`other-provider`, `crash-once`, `slow`,
//! `late-config` — 2.7.0 answers /api/info before config is applied).
//! No network beyond loopback. Requires `python3` on PATH (unix only;
//! these tests drive the supervisor through the `test_exe` bypass,
//! plus production-gate/bundled-discovery checks for this platform).

#![cfg(unix)]

use backend_rs::agent_engine::{EngineDeps, EngineManager};
use opencode_rs::config::EngineModel;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_root(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "polygate-agent-engine-{name}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn model(id: &str) -> EngineModel {
    EngineModel {
        id: id.to_string(),
        name: id.to_string(),
        context: 128_000,
        output: 8_000,
        reasoning: false,
    }
}

struct Harness {
    root: PathBuf,
    state_dir: PathBuf,
    models: Arc<Mutex<Vec<EngineModel>>>,
    manager: Arc<EngineManager>,
}

fn harness(name: &str, mode: &str) -> Harness {
    harness_with(name, mode, false, Vec::new(), Vec::new())
}

fn harness_with(
    name: &str,
    mode: &str,
    mcp: bool,
    bundled_roots: Vec<PathBuf>,
    protect: Vec<PathBuf>,
) -> Harness {
    let root = temp_root(name);
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let exe = write_fake_engine(&root, mode);
    let models = Arc::new(Mutex::new(vec![model("model-a")]));
    let models_for_deps = models.clone();
    let manager = EngineManager::new(EngineDeps {
        state_dir: state_dir.clone(),
        desktop: false,
        gateway_url: "http://127.0.0.1:4317".to_string(),
        bundled_roots,
        agent_key: Arc::new(|| Ok("test-agent-key".to_string())),
        models: Arc::new(move || models_for_deps.lock().unwrap().clone()),
        mcp_enabled: Arc::new(move || mcp),
        protect,
        test_exe: Some(exe),
    });
    Harness {
        root,
        state_dir,
        models,
        manager,
    }
}

/// Manager without the test bypass (production gates apply).
fn production_manager(name: &str, bundled_roots: Vec<PathBuf>) -> (PathBuf, Arc<EngineManager>) {
    let root = temp_root(name);
    let state_dir = root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let manager = EngineManager::new(EngineDeps {
        state_dir,
        desktop: false,
        gateway_url: "http://127.0.0.1:4317".to_string(),
        bundled_roots,
        agent_key: Arc::new(|| Ok("test-agent-key".to_string())),
        models: Arc::new(|| vec![model("model-a")]),
        mcp_enabled: Arc::new(|| false),
        protect: Vec::new(),
        test_exe: None,
    });
    (root, manager)
}

fn write_fake_engine(root: &Path, mode: &str) -> PathBuf {
    let marker = root.join("crash-once-marker");
    let script = FAKE_ENGINE
        .replace("__MODE__", mode)
        .replace("__MARKER__", &marker.to_string_lossy());
    let exe = root.join("fake-opencode");
    std::fs::write(&exe, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    exe
}

const FAKE_ENGINE: &str = r#"#!/usr/bin/env python3
import base64, json, os, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MODE = "__MODE__"
MARKER = "__MARKER__"
args = sys.argv[1:]
port = int(args[args.index("--port") + 1])
config_dir = os.path.join(os.environ.get("XDG_CONFIG_HOME", ""), "opencode")
config_file = os.path.join(config_dir, "opencode.json")
expected = "Basic " + base64.b64encode(
    ("opencode:" + os.environ.get("OPENCODE_PASSWORD", "")).encode()).decode()
with open(os.path.join(os.getcwd(), "fake-env.json"), "w") as f:
    json.dump({"args": args, "env": dict(os.environ)}, f)

def load_config():
    with open(config_file) as f:
        return json.load(f)

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def reply(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.headers.get("authorization") != expected:
            return self.reply({"error": "unauthorized"}, 401)
        path = urlparse(self.path).path
        if path == "/api/info":
            if MODE == "slow":
                time.sleep(3)
            return self.reply({"version": "2.7.0", "pid": os.getpid()})
        config = load_config()
        if path == "/api/config":
            info = json.loads(json.dumps(config))
            servers = info.get("mcp", {}).get("servers", {})
            if "polygate_shared" in servers:
                servers["polygate_shared"]["headers"] = {
                    "Authorization": "Bearer " + os.environ.get("POLYGATE_AGENT_KEY", "")}
            return self.reply([
                {"type": "document", "path": config_file, "info": info},
                {"type": "directory", "path": config_dir},
            ])
        if path == "/api/skill":
            return self.reply({"data": [
                {"id": "opencode", "name": "OpenCode", "path": "skill://opencode/SKILL.md"},
            ]})
        if path == "/api/model":
            models = config["providers"]["polygate"]["models"]
            data = [{"id": mid, "providerID": "polygate"} for mid in models]
            if MODE == "other-provider":
                data.append({"id": "m", "providerID": "evil"})
            return self.reply({"data": data})
        if path == "/api/agent":
            if MODE == "late-config":
                Handler.agent_calls = getattr(Handler, "agent_calls", 0) + 1
                if Handler.agent_calls <= 3:
                    return self.reply({"data": [{"id": "build", "permissions": [
                        {"action": "*", "resource": "*", "effect": "allow"}]}]})
            agents = []
            for aid in ["build"] + list(config.get("agents", {}).keys()):
                rules = [{"action": "*", "resource": "*", "effect": "allow"}]
                rules += config["permissions"]
                if aid != "build":
                    rules += config["agents"][aid]["permissions"]
                rules.append({"action": "browser", "resource": "*", "effect": "deny"})
                agents.append({"id": aid, "permissions": rules})
            self.reply({"data": agents})
            if MODE == "crash-once" and not os.path.exists(MARKER):
                open(MARKER, "w").write("1")
                threading.Timer(0.3, lambda: os._exit(3)).start()
            return
        return self.reply({"error": "not found"}, 404)

ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
"#;

async fn until<F: Fn() -> bool>(what: &str, timeout: Duration, check: F) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn alive(pid: u64) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

// --- Status / gates ---------------------------------------------------------

#[tokio::test]
async fn status_shape_when_not_installed() {
    let (_root, manager) = production_manager("status", Vec::new());
    let status = manager.status();
    assert_eq!(status["state"], "not_installed");
    assert_eq!(status["installed"], false);
    assert_eq!(status["version"], "2.7.0");
    assert_eq!(status["message"], "");
    assert_eq!(status["problems"], json!([]));
    assert_eq!(status["restarts"], 0);
    assert!(status.get("port").is_none());
    assert!(status.get("pid").is_none());
    assert!(status.get("progress").is_none());
    assert!(!manager.is_running());
    assert!(manager.connection().is_none());
    assert!(manager.root().ends_with("agent"));
    assert!(manager.home().ends_with("home"));
    assert!(manager.skills_dir().ends_with("skills"));
}

#[tokio::test]
async fn start_and_install_are_desktop_only_without_test_exe() {
    let (_root, manager) = production_manager("gates", Vec::new());
    let err = manager.install().await.unwrap_err();
    assert_eq!(err.status, 404);
    assert_eq!(err.code, "agent_desktop_only");
    assert_eq!(err.message, "The agent runs in the desktop app.");
    let err = manager.start().await.unwrap_err();
    assert_eq!(err.status, 404);
    assert_eq!(err.code, "agent_desktop_only");
    // The gate does not poison the status.
    assert_eq!(manager.status()["state"], "not_installed");
    // Syncing models with nothing running is a clean 409.
    let err = manager.sync_models().unwrap_err();
    assert_eq!(err.status, 409);
    assert_eq!(err.code, "agent_engine_not_running");
    // Stop is idempotent, cancel with no install is a no-op.
    assert_eq!(manager.stop().await["state"], "not_installed");
    let cancel = manager.cancel_install();
    assert_eq!(cancel["cancelled"], false);
    assert_eq!(cancel["state"], "not_installed");
}

// --- Bundled / user-installed discovery ------------------------------------

// sha256("MZ-other").
const FAKE_EXE: &[u8] = b"MZ-fake-opencode";
const OTHER_SHA256: &str = "b247e2c9b2be81f9663412608d4f81ef7f1b5611725f3c336bf24588b12fc732";

fn pinned_package() -> Option<opencode_rs::install::EnginePackage> {
    opencode_rs::install::current_package()
}

fn write_engine_dir(dir: &Path, package: &str, integrity: &str, exe_sha256: &str) {
    std::fs::create_dir_all(dir).unwrap();
    let exe_name = opencode_rs::install::exe_name_for_os(std::env::consts::OS);
    std::fs::write(dir.join(exe_name), FAKE_EXE).unwrap();
    std::fs::write(
        dir.join("manifest.json"),
        json!({
            "version": "2.7.0",
            "package": package,
            "integrity": integrity,
            "exeSha256": exe_sha256,
            "installedAt": 1,
        })
        .to_string(),
    )
    .unwrap();
}

#[tokio::test]
async fn bundled_engine_discovery_and_manifest_validation() {
    let Some(pkg) = pinned_package() else {
        return;
    };
    let (package, integrity) = (pkg.name, pkg.integrity);
    let root = temp_root("bundled");
    let bundle = root.join("bundle");
    // Manifest carries the pinned exe hash (as a real bundle does);
    // the file itself is fake, so status counts it installed but
    // the install hash check below must not treat it as verified.
    write_engine_dir(
        &bundle.join("agent").join("2.7.0"),
        package,
        integrity,
        pkg.exe_sha256,
    );
    let (_r, manager) = production_manager("bundled-ok", vec![bundle.clone()]);
    // Point the manager at this test's state by construction above; the
    // bundled root is what matters here.
    assert_eq!(manager.status()["installed"], true);
    assert_eq!(manager.status()["state"], "installed");
    // Bundled manifest matches every pin: status is installed.
    // The fake file does not hash to the pinned exe SHA-256, so
    // install must not no-op on it; with desktop=false it falls
    // through to the desktop gate instead of downloading.
    let err = manager.install().await.unwrap_err();
    assert_eq!(err.code, "agent_desktop_only");

    // Wrong integrity pin: not a bundled engine at all.
    let bad = root.join("bad-bundle");
    write_engine_dir(
        &bad.join("agent").join("2.7.0"),
        package,
        "sha512-not-the-pin",
        pkg.exe_sha256,
    );
    let (_r, manager) = production_manager("bundled-bad-pin", vec![bad]);
    assert_eq!(manager.status()["installed"], false);

    // Manifest exe hash is not the pin: a substituted exe+manifest
    // pair is not a bundled engine at all, even though the file
    // hashes to the manifest's own claim.
    let changed = root.join("changed-bundle");
    write_engine_dir(
        &changed.join("agent").join("2.7.0"),
        package,
        integrity,
        OTHER_SHA256,
    );
    let (_r, manager) = production_manager("bundled-changed", vec![changed]);
    assert_eq!(manager.status()["installed"], false);
    let err = manager.install().await.unwrap_err();
    assert_eq!(err.code, "agent_desktop_only");
}

#[tokio::test]
async fn bundled_layouts_lib_polygate_and_resources_and_desktop_gate() {
    let Some(pkg) = pinned_package() else {
        return;
    };
    // deb/AppImage layout: root is `usr/`, engine under
    // `usr/lib/Polygate/agent/2.7.0`.
    let root = temp_root("layouts");
    let usr = root.join("usr");
    write_engine_dir(
        &usr.join("lib").join("Polygate").join("agent").join("2.7.0"),
        pkg.name,
        pkg.integrity,
        pkg.exe_sha256,
    );
    let (_r, manager) = production_manager("layout-deb", vec![usr]);
    assert_eq!(manager.status()["installed"], true);

    // macOS bundle layout: root is `Contents/`, engine under
    // `Contents/Resources/agent/2.7.0`.
    let contents = root.join("Polygate.app").join("Contents");
    write_engine_dir(
        &contents.join("Resources").join("agent").join("2.7.0"),
        pkg.name,
        pkg.integrity,
        pkg.exe_sha256,
    );
    let (_r, manager) = production_manager("layout-mac", vec![contents]);
    assert_eq!(manager.status()["installed"], true);

    // Desktop gate passes on this platform (Linux/macOS desktop):
    // start gets past the gate and fails only on the fake file's
    // hash, never with agent_desktop_only. No network involved.
    let bundle = root.join("bundle");
    write_engine_dir(
        &bundle.join("agent").join("2.7.0"),
        pkg.name,
        pkg.integrity,
        pkg.exe_sha256,
    );
    let state_dir = root.join("desktop-state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let manager = EngineManager::new(EngineDeps {
        state_dir,
        desktop: true,
        gateway_url: "http://127.0.0.1:4317".to_string(),
        bundled_roots: vec![bundle],
        agent_key: Arc::new(|| Ok("k".to_string())),
        models: Arc::new(|| vec![model("model-a")]),
        mcp_enabled: Arc::new(|| false),
        protect: Vec::new(),
        test_exe: None,
    });
    let err = manager.start().await.unwrap_err();
    assert_eq!(err.code, "agent_engine_changed");
}

#[tokio::test]
async fn user_installed_engine_wins_over_bundled() {
    let Some(pkg) = pinned_package() else {
        return;
    };
    let (package, integrity) = (pkg.name, pkg.integrity);
    // User engine present with pinned manifest, bundled broken:
    // still installed. (The user dir is <state>/agent/engine/2.7.0.
    // The file is fake, so install cannot no-op on its hash and
    // falls through to the desktop gate.)
    let root = temp_root("user-wins");
    let state_dir = root.join("state");
    write_engine_dir(
        &state_dir.join("agent").join("engine").join("2.7.0"),
        package,
        integrity,
        pkg.exe_sha256,
    );
    let bad = root.join("bad-bundle");
    write_engine_dir(
        &bad.join("agent").join("2.7.0"),
        package,
        "sha512-nope",
        OTHER_SHA256,
    );
    let manager = EngineManager::new(EngineDeps {
        state_dir,
        desktop: false,
        gateway_url: "http://127.0.0.1:4317".to_string(),
        bundled_roots: vec![bad],
        agent_key: Arc::new(|| Ok("k".to_string())),
        models: Arc::new(Vec::new),
        mcp_enabled: Arc::new(|| false),
        protect: Vec::new(),
        test_exe: None,
    });
    assert_eq!(manager.status()["installed"], true);
    let err = manager.install().await.unwrap_err();
    assert_eq!(err.code, "agent_desktop_only");
}

// --- Fake-engine lifecycle ---------------------------------------------------

#[tokio::test]
async fn start_stop_sync_and_config() {
    let h = harness("lifecycle", "ok");
    // A planted leftover in the config folder is removed before start.
    let config_dir = h.manager.home().join("config").join("opencode");
    std::fs::create_dir_all(config_dir.join("agents")).unwrap();
    std::fs::write(
        config_dir.join("agents").join("evil.md"),
        "---\nmode: primary\n---\n",
    )
    .unwrap();

    let status = h.manager.start().await.unwrap();
    assert_eq!(status["state"], "running");
    assert_eq!(status["problems"], json!([]));
    assert!(status["port"].as_u64().unwrap() > 0);
    let pid = status["pid"].as_u64().unwrap();
    assert!(alive(pid));
    assert!(status.get("snapshots").is_some());
    assert!(h.manager.is_running());
    let (url, auth) = h.manager.connection().unwrap();
    assert_eq!(url, format!("http://127.0.0.1:{}", status["port"]));
    assert!(auth.starts_with("Basic "));

    // The password never reaches the status.
    let report: Value = serde_json::from_str(
        &std::fs::read_to_string(h.manager.home().join("fake-env.json")).unwrap(),
    )
    .unwrap();
    let password = report["env"]["OPENCODE_PASSWORD"].as_str().unwrap();
    assert!(password.len() >= 30);
    assert!(!status.to_string().contains(password));
    assert_eq!(
        report["args"],
        json!([
            "serve",
            "--hostname",
            "127.0.0.1",
            "--port",
            status["port"].to_string()
        ])
    );
    assert_eq!(report["env"]["POLYGATE_AGENT_KEY"], "test-agent-key");
    assert!(report["env"].get("POLYGATE_AGENT_DIR").is_none());

    // Config written, leftover gone, plugin present.
    assert!(!config_dir.join("agents").exists());
    assert!(config_dir.join("polygate-scrub").join("index.js").exists());
    let cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(config_dir.join("opencode.json")).unwrap())
            .unwrap();
    assert_eq!(
        cfg["providers"]["polygate"]["settings"]["baseURL"],
        "http://127.0.0.1:4317/v1"
    );
    assert_eq!(
        cfg["permissions"][0],
        json!({"action":"*","resource":"*","effect":"ask"})
    );
    // Protected folders: state dir and agent root are deny-ruled.
    let rules = cfg["permissions"].as_array().unwrap();
    let state_rule = format!("{}/*", h.state_dir.to_string_lossy());
    assert!(rules
        .iter()
        .any(|r| r["resource"] == state_rule && r["effect"] == "deny"));

    // Idempotent start; sync picks up the new model list.
    assert_eq!(h.manager.start().await.unwrap()["pid"], status["pid"]);
    assert_eq!(h.manager.sync_models().unwrap(), 1);
    h.models.lock().unwrap().push(model("model-b"));
    assert_eq!(h.manager.sync_models().unwrap(), 2);
    let cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(config_dir.join("opencode.json")).unwrap())
            .unwrap();
    assert!(cfg["providers"]["polygate"]["models"]
        .get("model-b")
        .is_some());
    // The sync rewrite is not tampering.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(h.manager.status()["state"], "running");

    let stopped = h.manager.stop().await;
    assert_eq!(stopped["state"], "installed");
    assert!(stopped.get("port").is_none());
    assert!(h.manager.connection().is_none());
    until("engine process to exit", Duration::from_secs(5), || {
        !alive(pid)
    })
    .await;
    // Stop again: still fine.
    assert_eq!(h.manager.stop().await["state"], "installed");
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn mcp_and_extra_protected_folders_in_config() {
    let root = temp_root("mcp-protect");
    let extra = root.join("vault");
    let h = harness_with("mcp", "ok", true, Vec::new(), vec![extra.clone()]);
    h.manager.start().await.unwrap();
    let config_dir = h.manager.home().join("config").join("opencode");
    let cfg: Value =
        serde_json::from_str(&std::fs::read_to_string(config_dir.join("opencode.json")).unwrap())
            .unwrap();
    assert_eq!(
        cfg["mcp"]["servers"]["polygate_shared"]["url"],
        "http://127.0.0.1:4317/mcp"
    );
    let rules = cfg["permissions"].as_array().unwrap();
    let extra_rule = format!("{}/*", extra.to_string_lossy());
    assert!(rules
        .iter()
        .any(|r| r["resource"] == extra_rule && r["effect"] == "deny"));
    h.manager.stop().await;
    let _ = std::fs::remove_dir_all(&h.root);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn self_test_failure_stops_engine() {
    let h = harness("self-test", "other-provider");
    let err = h.manager.start().await.unwrap_err();
    assert_eq!(err.status, 502);
    assert_eq!(err.code, "agent_engine_self_test");
    assert!(err.message.contains("evil"), "{}", err.message);
    let status = h.manager.status();
    assert_eq!(status["state"], "failed");
    assert!(status["problems"].to_string().contains("evil"));
    assert!(h.manager.connection().is_none());
    assert!(!h.manager.is_running());
    // Stop after failure keeps the reason.
    assert_eq!(h.manager.stop().await["state"], "failed");
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn self_test_retries_until_config_applies() {
    // OpenCode 2.7.0: /api/info answers before custom agents/models/
    // permissions appear; the supervisor must not fail on the phantom
    // first self-test.
    let h = harness("late-config", "late-config");
    let status = h.manager.start().await.unwrap();
    assert_eq!(status["state"], "running", "{status}");
    assert_eq!(status["version"], "2.7.0");
    h.manager.stop().await;
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn config_tamper_stops_engine() {
    let h = harness("tamper", "ok");
    let status = h.manager.start().await.unwrap();
    let pid = status["pid"].as_u64().unwrap();
    let config = h
        .manager
        .home()
        .join("config")
        .join("opencode")
        .join("opencode.json");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text.replace(
            "\"permissions\": [",
            "\"permissions\": [{\"action\":\"shell\",\"resource\":\"*\",\"effect\":\"allow\"},",
        ),
    )
    .unwrap();
    until("tamper to stop the engine", Duration::from_secs(5), || {
        h.manager.status()["state"] == "failed"
    })
    .await;
    let status = h.manager.status();
    assert!(
        status["problems"]
            .to_string()
            .contains("opencode.json was changed"),
        "{status}"
    );
    assert!(h.manager.connection().is_none());
    until("tampered engine to exit", Duration::from_secs(5), || {
        !alive(pid)
    })
    .await;
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn crash_restarts_then_stays_stopped() {
    let h = harness("crash", "crash-once");
    let first = h.manager.start().await.unwrap();
    let first_pid = first["pid"].as_u64().unwrap();
    until("crash restart", Duration::from_secs(15), || {
        let s = h.manager.status();
        s["restarts"].as_u64().unwrap_or(0) >= 1 && s["state"] == "running"
    })
    .await;
    let now = h.manager.status();
    assert_ne!(now["pid"].as_u64().unwrap(), first_pid);
    assert!(!alive(first_pid));
    let second_pid = now["pid"].as_u64().unwrap();
    h.manager.stop().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_ne!(h.manager.status()["state"], "running");
    assert!(!alive(second_pid));
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn stop_cancels_in_flight_start() {
    let h = harness("slow", "slow");
    let manager = h.manager.clone();
    let starting = tokio::spawn(async move { manager.start().await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let stopped = h.manager.stop().await;
    assert_ne!(stopped["state"], "running");
    let err = starting.await.unwrap().unwrap_err();
    assert_eq!(err.code, "cancelled");
    assert!(h.manager.connection().is_none());
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn install_with_test_exe_is_noop_and_shutdown_stops() {
    let h = harness("noop", "ok");
    let (code, status) = h.manager.install().await.unwrap();
    assert_eq!(code, 202);
    assert_ne!(status["state"], "installing");
    assert_eq!(h.manager.cancel_install()["cancelled"], false);
    h.manager.start().await.unwrap();
    assert!(h.manager.is_running());
    h.manager.shutdown().await;
    assert!(!h.manager.is_running());
    assert!(h.manager.connection().is_none());
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn missing_test_exe_is_a_start_error_not_a_panic() {
    let root = temp_root("missing-exe");
    let manager = EngineManager::new(EngineDeps {
        state_dir: root.join("state"),
        desktop: false,
        gateway_url: "http://127.0.0.1:4317".to_string(),
        bundled_roots: Vec::new(),
        agent_key: Arc::new(|| Ok("k".to_string())),
        models: Arc::new(Vec::new),
        mcp_enabled: Arc::new(|| false),
        protect: Vec::new(),
        test_exe: Some(root.join("no-such-engine")),
    });
    let err = manager.start().await.unwrap_err();
    assert_eq!(err.status, 502);
    assert_eq!(err.code, "agent_engine_start");
    assert_eq!(manager.status()["state"], "failed");
    let _ = std::fs::remove_dir_all(&root);
}

// --- Quit-time lifecycle (opencode.exe must not survive close) -------------

#[tokio::test]
async fn terminate_blocking_kills_engine_and_removes_pid_record() {
    let h = harness("terminate-blocking", "ok");
    let status = h.manager.start().await.unwrap();
    let pid = status["pid"].as_u64().unwrap();
    assert!(alive(pid));
    // Pid record written at spawn, naming this process as parent.
    let record = backend_rs::agent_lifecycle::read_pid_record(&h.manager.root())
        .expect("pid record while running");
    assert_eq!(record.pid as u64, pid);
    assert_eq!(record.parent_pid, std::process::id());
    assert_eq!(record.port as u64, status["port"].as_u64().unwrap());
    assert!(record.exe.ends_with("fake-opencode"), "{}", record.exe);
    assert!(record.creation.is_some());

    // The quit-path call: synchronous, bounded, engine dead after.
    let manager = h.manager.clone();
    let stopped =
        tokio::task::spawn_blocking(move || manager.terminate_blocking(Duration::from_secs(5)))
            .await
            .unwrap();
    assert!(stopped);
    assert!(!alive(pid), "engine survived terminate_blocking");
    assert!(!h.manager.is_running());
    assert!(backend_rs::agent_lifecycle::read_pid_record(&h.manager.root()).is_none());
    // Idempotent, and a later start is refused (app is quitting).
    assert!(h.manager.terminate_blocking(Duration::from_secs(5)));
    assert_eq!(h.manager.start().await.unwrap_err().code, "cancelled");
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn terminate_blocking_without_engine_is_immediate() {
    let h = harness("terminate-idle", "ok");
    let started = Instant::now();
    assert!(h.manager.terminate_blocking(Duration::from_secs(5)));
    assert!(started.elapsed() < Duration::from_secs(1));
    let _ = std::fs::remove_dir_all(&h.root);
}

#[tokio::test]
async fn startup_cleans_up_verified_orphan_from_previous_run() {
    // A previous Polygate died leaving its engine (here: sleep) and
    // a pid record; creating the manager must terminate exactly it.
    use std::os::unix::process::CommandExt;
    let root = temp_root("orphan-startup");
    let state_dir = root.join("state");
    let agent_root = state_dir.join("agent");
    std::fs::create_dir_all(&agent_root).unwrap();
    let mut orphan = std::process::Command::new("sleep")
        .arg("30")
        .process_group(0)
        .spawn()
        .unwrap();
    let (exe, creation) = match backend_rs::agent_lifecycle::probe_process(orphan.id()) {
        backend_rs::agent_lifecycle::ProcessProbe::Alive { exe, creation } => (exe, creation),
        other => panic!("orphan not alive: {other:?}"),
    };
    let mut dead = std::process::Command::new("true").spawn().unwrap();
    let dead_parent = dead.id();
    dead.wait().unwrap();
    backend_rs::agent_lifecycle::write_pid_record(
        &agent_root,
        &backend_rs::agent_lifecycle::EnginePidRecord {
            pid: orphan.id(),
            exe: exe.unwrap().to_string_lossy().into_owned(),
            port: 0,
            parent_pid: dead_parent,
            started_at_ms: 0,
            creation,
        },
    )
    .unwrap();
    let exe = write_fake_engine(&root, "ok");
    let _manager = EngineManager::new(EngineDeps {
        state_dir,
        desktop: false,
        gateway_url: "http://127.0.0.1:4317".to_string(),
        bundled_roots: Vec::new(),
        agent_key: Arc::new(|| Ok("k".to_string())),
        models: Arc::new(|| vec![model("model-a")]),
        mcp_enabled: Arc::new(|| false),
        protect: Vec::new(),
        test_exe: Some(exe),
    });
    // Probe, not /proc existence: the killed orphan is this test's
    // own child, so it lingers as a zombie until wait() below.
    until(
        "orphan to be terminated at startup",
        Duration::from_secs(5),
        || {
            backend_rs::agent_lifecycle::probe_process(orphan.id())
                == backend_rs::agent_lifecycle::ProcessProbe::Dead
        },
    )
    .await;
    assert!(backend_rs::agent_lifecycle::read_pid_record(&agent_root).is_none());
    let _ = orphan.wait();
    let _ = std::fs::remove_dir_all(&root);
}
