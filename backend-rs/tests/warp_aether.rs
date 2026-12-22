//! Aether WARP manager: argv/discovery/hash units plus a fake
//! sidecar lifecycle (register -> SOCKS5 tunnel -> trace
//! `warp=on` -> disconnect/rotate/supervision). No network: the
//! trace URL is overridden to a name the fake SOCKS5 server
//! answers itself.

use backend_rs::warp_aether::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Once;

fn init_env() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::env::set_var(
            "POLYGATE_WARP_TRACE_URL",
            "http://trace.invalid/cdn-cgi/trace",
        );
        std::env::set_var("POLYGATE_WARP_REGISTER_PACE_MS", "0");
        std::env::set_var("POLYGATE_WARP_RESTART_BASE_MS", "200");
        std::env::set_var("POLYGATE_WARP_TRACE_DEADLINE_MS", "20000");
    });
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "polygate-warp-aether-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_base_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

const FAKE: &str = r#"#!/usr/bin/env python3
import os, socket, sys, threading

args = sys.argv[1:]
def opt(name):
    return args[args.index(name) + 1] if name in args else ""

config = opt("--config")
masque = opt("--masque-config")
here = os.path.dirname(config)

if "--register" in args:
    with open(os.path.join(here, "register-count"), "a") as f:
        f.write("x\n")
    # Byte shape Aether v2.5.4 actually writes (toml 1.x
    # to_string_pretty): PEM fields are multi-line basic strings.
    body = ('device_id = "dev-1"\naccess_token = "tok"\n'
            'cert_pem = """\n-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n"""\n'
            'key_pem = """\n-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n"""\n'
            'cert_issued_at = 0\nipv4 = "172.16.0.2"\nipv6 = "2606:4700::2"\n')
    with open(config, "w") as f: f.write(body)
    with open(masque, "w") as f: f.write(body)
    print("2026-12-21T06:27:06.922Z INFO aether::provision] [+] masque identity ready: device=dev-1 ipv4=172.16.0.2 ipv6=2606:4700::2", file=sys.stderr)
    print("2026-12-21T06:27:06.922Z INFO aether::provision] [+] identities ready: masque", file=sys.stderr)
    sys.exit(0)

with open(os.path.join(here, "tunnel-args.log"), "a") as f:
    f.write(" ".join(args) + "\n")
stem = os.path.splitext(os.path.basename(config))[0]
with open(os.path.join(here, stem + ".pid"), "w") as f:
    f.write(str(os.getpid()))

host, port = opt("--bind").rsplit(":", 1)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, int(port)))
srv.listen(16)

TRACE = b"fl=1\nip=203.0.113.7\ncolo=TEST\nloc=XX\nwarp=on\n"

def handle(c):
    try:
        c.settimeout(10)
        greet = c.recv(262)
        if len(greet) < 2 or greet[0] != 5:
            return
        c.sendall(b"\x05\x00")
        req = c.recv(262)
        if len(req) < 4 or req[0] != 5:
            return
        atyp = req[3]
        if atyp == 1:
            rest = 4
        elif atyp == 3:
            rest = req[4] + 1
        elif atyp == 4:
            rest = 16
        else:
            return
        # Consume any address bytes not yet read, plus the port.
        have = len(req) - 4
        while have < rest + 2:
            chunk = c.recv(262)
            if not chunk:
                return
            have += len(chunk)
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
                  + str(len(TRACE)).encode() + b"\r\nConnection: close\r\n\r\n" + TRACE)
    except Exception:
        pass
    finally:
        try: c.close()
        except Exception: pass

while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;

fn write_fake(dir: &Path) -> PathBuf {
    let path = dir.join("fake-aether");
    std::fs::write(&path, FAKE).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    path
}

fn settings(helper: &Path, port: u16) -> Value {
    json!({
        "warpProxyPort": port,
        "warp": {
            "engine": "embedded", "autoStart": false, "pool": 1,
            "rotateMinutes": 0, "helperPath": helper.display().to_string(),
            "endpoint": "", "split": "off",
        },
    })
}

#[test]
fn argv_builders() {
    let cfg = Path::new("/state/warp/aether-1.toml");
    let masque = Path::new("/state/warp/aether-1-masque.toml");
    assert_eq!(
        register_args(cfg, masque),
        vec![
            "--register",
            "masque",
            "--config",
            "/state/warp/aether-1.toml",
            "--masque-config",
            "/state/warp/aether-1-masque.toml",
            "--tls-verify",
        ]
    );
    let plain = tunnel_args(40000, cfg, masque, "", false);
    assert_eq!(
        plain,
        vec![
            "--protocol",
            "masque",
            "--scan",
            "balanced",
            "--ip",
            "v4",
            "--masque-sni",
            "www.grok.com",
            "--tls-ciphers",
            "ALL:!aPSK:!ECDSA+SHA1:!3DES",
            "--tls-groups",
            "X25519MLKEM768:X25519:P-256:P-384",
            "--tls-sigalgs",
            "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
            "--tls-cert-compression",
            "brotli",
            "--tls-alps",
            "new",
            "--tls-trust-anchors",
            "44947.2.1:44947.2.6:44947.2.13:44947.2.14:44947.2.15:44947.2.18:44947.2.19:44947.2.20:52580.200109.1.7:52580.200109.1.8:52580.200109.1.9:52580.200109.1.10:52580.200109.1.11:52580.200109.1.12:52580.200109.1.13:52580.200109.1.18:52580.200109.1.19:11129.9.1:11129.9.4:11129.9.5:11129.9.6:11129.9.7:11129.9.8:11129.9.10:11129.9.11:11129.9.12:11129.9.13:11129.9.15",
            "--enable-grease-sigalgs",
            "--enable-ech-grease",
            "--opener",
            "stun",
            "--quick-reconnect",
            "--bind",
            "127.0.0.1:40000",
            "--config",
            "/state/warp/aether-1.toml",
            "--masque-config",
            "/state/warp/aether-1-masque.toml",
            "--dns",
            "8.8.8.8,9.9.9.9",
            "--tls-verify",
            "--log-level",
            "info",
        ]
    );
    let pinned = tunnel_args(40001, cfg, masque, "162.159.198.2", true);
    assert!(pinned
        .windows(2)
        .any(|w| w == ["--peer", "162.159.198.2:443"]));
    assert_eq!(pinned.last().unwrap(), "--fragment");
    assert_eq!(peer_arg(""), None);
    assert_eq!(
        peer_arg("162.159.198.2:8443").unwrap(),
        "162.159.198.2:8443"
    );
}

#[test]
fn split_order_matches_original() {
    assert_eq!(split_order("off", None), vec![false]);
    assert_eq!(split_order("on", Some(false)), vec![true]);
    assert_eq!(split_order("auto", None), vec![false, true]);
    assert_eq!(split_order("auto", Some(true)), vec![true, false]);
    assert_eq!(split_order("auto", Some(false)), vec![false, true]);
}

#[test]
fn discovery_order() {
    let roots = vec![PathBuf::from("/app"), PathBuf::from("/res")];
    let c = helper_candidates("/user/aether", "/env/aether", &roots);
    assert_eq!(
        c[0],
        (PathBuf::from("/user/aether"), HelperSource::UserPath)
    );
    assert_eq!(c[1], (PathBuf::from("/env/aether"), HelperSource::Env));
    if let Some(plat) = platform_dir() {
        let bin = binary_name();
        assert_eq!(
            c[2],
            (
                PathBuf::from(format!("/app/aether/{plat}/{bin}")),
                HelperSource::Bundled
            )
        );
        assert_eq!(
            c[3],
            (
                PathBuf::from(format!("/app/aether/{bin}")),
                HelperSource::Bundled
            )
        );
        assert_eq!(
            c[4],
            (
                PathBuf::from(format!("/app/resources/aether/{plat}/{bin}")),
                HelperSource::Bundled
            )
        );
        // Second root comes after all of the first root's forms.
        assert_eq!(c[6].0, PathBuf::from(format!("/res/aether/{plat}/{bin}")));
    }
    // Empty overrides are skipped.
    let c = helper_candidates("", "  ", &[]);
    assert!(c.is_empty());
}

#[test]
fn hash_verify_and_pinned_bundled() {
    let dir = temp_dir("hash");
    let f = dir.join("bin");
    std::fs::write(&f, b"hello").unwrap();
    // sha256("hello")
    let known = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    assert!(verify_bundled_hash(&f, known));
    assert!(!verify_bundled_hash(&f, PINNED_SHA256_LINUX_X86_64));
    assert!(!verify_bundled_hash(&dir.join("missing"), known));

    // The pinned constant must match the binary actually shipped
    // in rust/resources/aether for this platform.
    if let (Some(plat), Some(pinned)) = (platform_dir(), pinned_sha256()) {
        let shipped = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../resources/aether")
            .join(plat)
            .join(binary_name());
        if shipped.is_file() {
            assert!(
                verify_bundled_hash(&shipped, pinned),
                "pinned hash does not match {}",
                shipped.display()
            );
        }
    }
}

#[test]
fn trace_and_identity_parsing() {
    let e = parse_trace("fl=1\nip=203.0.113.7\ncolo=AMS\nloc=NL\nwarp=on\n").unwrap();
    assert_eq!(e.ip, "203.0.113.7");
    assert_eq!(e.colo, "AMS");
    assert_eq!(e.warp, "on");
    assert_eq!(e.loc, "NL");
    assert!(parse_trace("warp=off\n").is_none());
    assert!(parse_trace("").is_none());

    let dir = temp_dir("identity");
    let masque = dir.join("aether-1-masque.toml");
    assert!(!valid_identity(&masque));
    std::fs::write(
        &masque,
        "device_id = \"d\"\naccess_token = \"t\"\ncert_pem = \"c\"\nkey_pem = \"k\"\nipv4 = \"172.16.0.2\"\n",
    )
    .unwrap();
    assert!(valid_identity(&masque));
    std::fs::write(&masque, "device_id = \"\"\naccess_token = \"t\"\n").unwrap();
    assert!(!valid_identity(&masque));
    let problem = identity_problem(&masque).unwrap();
    assert!(problem.contains("device_id"), "{problem}");
    assert!(problem.contains("cert_pem"), "{problem}");
    assert!(problem.contains("key_pem"), "{problem}");
    assert!(problem.contains("ipv4"), "{problem}");
    assert!(!problem.contains("access_token"), "{problem}");
}

#[test]
fn identity_multiline_pem_regression_2026_12_21() {
    // Regression: Bob's fresh Aether v2.5.4 registration logged
    // "masque identity ready" + "identities ready: masque" yet
    // Polygate reported "without a usable identity". Cause:
    // toml 1.x serializes PEM values as multi-line basic
    // strings (cert_pem = """ … """), and the old first-line
    // check saw only `"""` -> empty. Synthetic values here.
    let dir = temp_dir("identity-multiline");
    let masque = dir.join("aether-1-masque.toml");
    std::fs::write(
        &masque,
        "device_id = \"00000000-0000-4000-8000-000000000001\"\n\
         access_token = \"synthetic-token\"\n\
         cert_pem = \"\"\"\n-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n\"\"\"\n\
         key_pem = \"\"\"\n-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----\n\"\"\"\n\
         cert_issued_at = 0\n\
         ipv4 = \"172.16.0.2\"\n\
         ipv6 = \"2606:4700::2\"\n",
    )
    .unwrap();
    assert!(valid_identity(&masque));
    assert_eq!(identity_problem(&masque), None);

    // Multi-line literal form and same-line content also parse.
    std::fs::write(
        &masque,
        "device_id = 'd'\naccess_token = 't'\ncert_pem = '''\nCERT\n'''\nkey_pem = \"\"\"KEY\"\"\"\nipv4 = \"172.16.0.2\"\n",
    )
    .unwrap();
    assert!(valid_identity(&masque));

    // Genuinely empty multi-line PEM is still rejected, by name.
    std::fs::write(
        &masque,
        "device_id = \"d\"\naccess_token = \"t\"\ncert_pem = \"\"\"\n\"\"\"\nkey_pem = \"k\"\nipv4 = \"172.16.0.2\"\n",
    )
    .unwrap();
    assert!(!valid_identity(&masque));
    assert!(identity_problem(&masque).unwrap().contains("cert_pem"));

    // Exact Aether ready markers (synthetic device/addresses).
    let log = "2026-12-21T06:27:06.922Z INFO aether::provision] [+] masque identity ready: device=00000000-0000-4000-8000-000000000001 ipv4=172.16.0.2 ipv6=2606:4700::2\n\
               2026-12-21T06:27:06.922Z INFO aether::provision] [+] identities ready: masque\n";
    assert!(registration_reported_ready(log));
    assert!(!registration_reported_ready(
        "[+] identities ready: wireguard\n"
    ));
    assert!(!registration_reported_ready("registration failed\n"));
}

#[tokio::test]
async fn missing_binary_status_install_connect() {
    init_env();
    let dir = temp_dir("missing");
    let manager = AetherManager::with_bundled_roots(dir.join("state"), vec![dir.join("empty")]);
    let s = json!({
        "warpProxyPort": 40000,
        "warp": {"engine": "embedded", "pool": 2, "helperPath": "", "endpoint": "", "split": "auto"},
    });
    // A user/env override in the runner environment would defeat
    // this; the bundled roots are pinned empty either way.
    let status = manager.status(&s, true);
    assert_eq!(status["helper"]["kind"], "aether");
    assert_eq!(status["install"]["kind"], "aether");
    assert_eq!(status["canSetHelper"], true);
    assert_eq!(status["connected"], false);
    assert_eq!(status["tunnels"], json!([]));
    assert_eq!(status["egress"], Value::Null);
    if status["helper"]["path"] == "" {
        assert_eq!(status["state"], "not_installed");
        assert_eq!(status["helper"]["installed"], false);
        let e = manager.install(&s).unwrap_err();
        assert_eq!(e.status, 503);
        assert_eq!(e.code, "warp_not_installed");
        let e = manager.connect(&s).await.unwrap_err();
        assert_eq!(e.status, 503);
        assert_eq!(e.code, "warp_not_installed");
    }
    // Disconnect is an idempotent no-op.
    let status = manager.disconnect(&s).await;
    assert_eq!(status["connected"], false);
    let status = manager.disconnect(&s).await;
    assert_eq!(status["connected"], false);
    assert!(manager.ready_ports().is_empty());
    assert!(!manager.is_connected());
}

#[tokio::test]
async fn bundled_hash_mismatch_fails_closed() {
    init_env();
    let Some(plat) = platform_dir() else { return };
    let dir = temp_dir("mismatch");
    let root = dir.join("root");
    let bin_dir = root.join("aether").join(plat);
    std::fs::create_dir_all(&bin_dir).unwrap();
    let fake = write_fake(&dir);
    let bundled = bin_dir.join(binary_name());
    std::fs::copy(&fake, &bundled).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let manager = AetherManager::with_bundled_roots(dir.join("state"), vec![root]);
    let s = json!({
        "warpProxyPort": free_base_port(),
        "warp": {"engine": "embedded", "pool": 1, "helperPath": "", "endpoint": "", "split": "off"},
    });
    let status = manager.status(&s, false);
    assert_eq!(status["state"], "error");
    assert_eq!(status["helper"]["installed"], false);
    assert!(status["lastError"]
        .as_str()
        .unwrap()
        .contains("pinned SHA-256"));
    let e = manager.install(&s).unwrap_err();
    assert_eq!(e.code, "warp_helper_changed");
    let e = manager.connect(&s).await.unwrap_err();
    assert_eq!(e.status, 503);
    assert_eq!(e.code, "warp_helper_changed");
    // The mismatched binary was never spawned.
    assert!(!dir.join("state/warp/register-count").exists());
}

#[tokio::test]
async fn fake_sidecar_lifecycle() {
    init_env();
    let dir = temp_dir("lifecycle");
    let fake = write_fake(&dir);
    let state = dir.join("state");
    let manager = AetherManager::with_bundled_roots(state.clone(), vec![dir.join("empty")]);
    let s = settings(&fake, free_base_port());
    let warp_dir = state.join("warp");
    let registrations = || {
        std::fs::read_to_string(warp_dir.join("register-count"))
            .map(|t| t.lines().count())
            .unwrap_or(0)
    };

    let status = manager.connect(&s).await.unwrap();
    assert_eq!(status["state"], "connected");
    assert_eq!(status["connected"], true);
    assert_eq!(status["helper"]["kind"], "aether");
    assert_eq!(status["egress"]["ip"], "203.0.113.7");
    assert_eq!(status["egress"]["warp"], "on");
    assert_eq!(status["tunnels"].as_array().unwrap().len(), 1);
    assert_eq!(status["tunnels"][0]["egressIp"], "203.0.113.7");
    assert_eq!(status["tunnels"][0]["split"], false);
    assert_eq!(manager.ready_ports().len(), 1);
    assert!(manager.is_connected());
    assert_eq!(registrations(), 1);
    assert!(warp_dir.join("aether-1.toml").is_file());
    assert!(warp_dir.join("aether-1-masque.toml").is_file());
    assert!(warp_dir.join("aether-1.log").is_file());
    let installed = manager.install(&s).unwrap();
    assert_eq!(installed["installed"], true);

    // Reconnect while connected: no re-registration, same tunnel.
    let status = manager.connect(&s).await.unwrap();
    assert_eq!(status["state"], "connected");
    assert_eq!(registrations(), 1);

    // Disconnect is idempotent; identity is reused on reconnect.
    let status = manager.disconnect(&s).await;
    assert_eq!(status["state"], "disconnected");
    assert!(manager.ready_ports().is_empty());
    assert!(!manager.is_connected());
    let status = manager.disconnect(&s).await;
    assert_eq!(status["state"], "disconnected");
    let status = manager.connect(&s).await.unwrap();
    assert_eq!(status["state"], "connected");
    assert_eq!(registrations(), 1);

    // Rotate creates a fresh identity.
    let status = manager.rotate(&s).await.unwrap();
    assert_eq!(status["state"], "connected");
    assert_eq!(registrations(), 2);

    // Supervision: killing the tunnel process restarts it.
    let pid_before: u32 = std::fs::read_to_string(warp_dir.join("aether-1.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let killed = std::process::Command::new("kill")
        .args(["-9", &pid_before.to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let mut restarted = false;
    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let status = manager.status(&s, false);
        let pid_now: u32 = std::fs::read_to_string(warp_dir.join("aether-1.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        if status["connected"] == true && pid_now != pid_before && !manager.ready_ports().is_empty()
        {
            restarted = true;
            break;
        }
    }
    assert!(restarted, "tunnel was not restarted after kill");

    manager.shutdown().await;
    assert!(!manager.is_connected());
    assert!(manager.ready_ports().is_empty());
}

#[tokio::test]
async fn endpoint_and_fragment_mapping() {
    init_env();
    let dir = temp_dir("endpoint");
    let fake = write_fake(&dir);
    let state = dir.join("state");
    let manager = AetherManager::with_bundled_roots(state.clone(), vec![dir.join("empty")]);
    let mut s = settings(&fake, free_base_port());
    s["warp"]["endpoint"] = json!("162.159.198.2");
    s["warp"]["split"] = json!("on");
    let status = manager.connect(&s).await.unwrap();
    assert_eq!(status["state"], "connected");
    assert_eq!(status["tunnels"][0]["endpoint"], "162.159.198.2");
    assert_eq!(status["tunnels"][0]["split"], true);
    let argv = std::fs::read_to_string(state.join("warp/tunnel-args.log")).unwrap();
    assert!(argv.contains("--peer 162.159.198.2:443"), "{argv}");
    assert!(argv.contains("--fragment"), "{argv}");
    manager.shutdown().await;
}

#[tokio::test]
async fn disabled_engine_refuses_connect() {
    init_env();
    let dir = temp_dir("disabled");
    let manager = AetherManager::with_bundled_roots(dir.join("state"), vec![]);
    let s = json!({
        "warpProxyPort": 40000,
        "warp": {"engine": "disabled", "pool": 1, "helperPath": "", "endpoint": "", "split": "auto"},
    });
    assert_eq!(manager.status(&s, false)["state"], "disabled");
    let e = manager.connect(&s).await.unwrap_err();
    assert_eq!(e.status, 400);
    let e = manager.rotate(&s).await.unwrap_err();
    assert_eq!(e.status, 400);
}

#[tokio::test]
async fn shutdown_blocking_kills_aether_and_orphan_cleanup_regression_2026_12_21() {
    // Bob: "you forgot to kill aether on exit". Quit paths call
    // shutdown_blocking; a crashed/pre-fix run is cleaned by the
    // per-slot pid record on next start.
    init_env();
    let dir = temp_dir("exit-kill");
    let fake = write_fake(&dir);
    let state = dir.join("state");
    let manager = AetherManager::with_bundled_roots(state.clone(), vec![dir.join("empty")]);
    let s = settings(&fake, free_base_port());
    let warp_dir = state.join("warp");
    let read_pid = || -> u32 {
        std::fs::read_to_string(warp_dir.join("aether-1.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    let alive = |pid: u32| {
        backend_rs::agent_lifecycle::probe_process(pid)
            != backend_rs::agent_lifecycle::ProcessProbe::Dead
    };

    manager.connect(&s).await.unwrap();
    let pid = read_pid();
    assert!(alive(pid));
    assert!(
        warp_dir.join("aether-1.pid.json").is_file(),
        "pid record written"
    );
    assert!(manager.shutdown_blocking(std::time::Duration::from_secs(5)));
    assert!(!alive(pid), "aether must die on exit");
    assert!(
        !warp_dir.join("aether-1.pid.json").exists(),
        "record removed"
    );
    assert!(!manager.is_connected());

    // Orphan: reconnect, then simulate a crashed Polygate by
    // rewriting the record's parent to a dead pid and forgetting
    // the manager without shutdown (child keeps running).
    manager.connect(&s).await.unwrap();
    let orphan_pid = read_pid();
    assert!(alive(orphan_pid));
    let record_path = warp_dir.join("aether-1.pid.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    record["parent_pid"] = json!(999_999_999u32);
    // Fake is a python script: OS exe is the interpreter, unlike
    // the real aether binary whose exe path is the record's.
    #[cfg(unix)]
    {
        let exe = std::fs::read_link(format!("/proc/{orphan_pid}/exe")).unwrap();
        record["exe"] = json!(exe.to_string_lossy());
    }
    std::fs::write(&record_path, record.to_string()).unwrap();
    std::mem::forget(manager);
    let manager2 = AetherManager::with_bundled_roots(state.clone(), vec![dir.join("empty")]);
    manager2.cleanup_orphans();
    assert!(!alive(orphan_pid), "verified orphan aether must be killed");
    assert!(!record_path.exists());
}

#[test]
fn cooling_slot_excluded_while_sibling_live_regression_2026_12_22() {
    // Bob: WARP connected (trace warp=on at connect) but route
    // test failed ~10 s — an idle-dead slot stayed selectable.
    // Cooling slots must be excluded while a sibling is live;
    // all-cooling keeps every slot eligible (original warpTarget).
    assert_eq!(
        select_ready_ports(&[(40000, 9_999), (40001, 0)], 1_000),
        vec![40001]
    );
    assert_eq!(
        select_ready_ports(&[(40000, 9_999), (40001, 8_888)], 1_000),
        vec![40000, 40001]
    );
    assert_eq!(
        select_ready_ports(&[(40001, 0), (40000, 0)], 1_000),
        vec![40000, 40001]
    );
    assert!(select_ready_ports(&[], 1_000).is_empty());
}
