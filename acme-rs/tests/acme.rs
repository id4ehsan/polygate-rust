//! Offline tests: challenge serving + redirect allow-list, cert-pair
//! journal atomicity, config parsing/validation, CSR shape, mock issuer
//! end-to-end apply/rollback, never-downgrade. No live ACME calls.

use acme_rs::certs::{
    build_server_config, inspect_pair, AxumServerReloader, CertStore, TlsReloader,
};
use acme_rs::challenge::{router, ChallengeState, ChallengeStore};
use acme_rs::config::{
    hostname_ok, listener_plan, local_target, plan_apply, private_v4, renewal_due, HttpsMode,
    HttpsSettings, Identifier, ListenerPlan,
};
use acme_rs::issuer::{build_csr, AcmeIssuer, LogFn};
use acme_rs::service::{HttpsDeps, HttpsService};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, RwLock};
use tower::ServiceExt;

fn self_signed(name: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "acme-rs-test-{tag}-{}-{}",
        std::process::id(),
        acme_rs::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn config_validation() {
    assert!(hostname_ok("panel.example.com"));
    assert!(!hostname_ok("*.example.com"));
    assert!(!hostname_ok("localhost"));
    assert!(!hostname_ok("-bad.example.com"));
    assert!(private_v4("192.168.1.1"));
    assert!(private_v4("100.64.0.1"));
    assert!(!private_v4("8.8.8.8"));

    let prev = HttpsSettings::default();
    let plan = plan_apply(
        &prev,
        &json!({"mode": "domain", "domain": "Panel.Example.COM", "port": 8443}),
        "",
    )
    .unwrap();
    assert_eq!(plan.next.domain.as_deref(), Some("panel.example.com"));
    assert_eq!(
        plan.identifier,
        Some(Identifier::Dns("panel.example.com".into()))
    );
    assert_eq!(plan.identifier.unwrap().profile(), None);

    let plan = plan_apply(&prev, &json!({"mode": "ip", "ip": "8.8.8.8"}), "").unwrap();
    assert_eq!(plan.identifier.unwrap().profile(), Some("shortlived"));
    assert!(plan_apply(&prev, &json!({"mode": "ip", "ip": "10.0.0.1"}), "").is_err());
    assert!(plan_apply(&prev, &json!({"mode": "ip"}), "").is_err());
    let plan = plan_apply(&prev, &json!({"mode": "ip"}), "8.8.4.4").unwrap();
    assert_eq!(plan.next.ip.as_deref(), Some("8.8.4.4"));
    assert!(plan_apply(
        &prev,
        &json!({"mode": "domain", "domain": "x", "port": 70000}),
        ""
    )
    .is_err());
    assert!(plan_apply(&prev, &json!({"mode": "custom", "certPem": "x"}), "").is_err());
    assert!(plan_apply(&prev, &json!({"mode": "off"}), "").is_err());
    assert!(plan_apply(
        &prev,
        &json!({"mode": "domain", "domain": "a.example.com", "email": "nope"}),
        ""
    )
    .is_err());
}

#[test]
fn never_downgrade_and_renewal() {
    let mut cfg = HttpsSettings {
        mode: HttpsMode::Domain,
        domain: Some("panel.example.com".into()),
        ..Default::default()
    };
    // Configured HTTPS, no usable files -> loopback recovery, never public.
    assert_eq!(
        listener_plan(&cfg, 4317, "127.0.0.1", false),
        ListenerPlan::LoopbackRecovery { port: 4317 }
    );
    assert_eq!(
        listener_plan(&cfg, 4317, "127.0.0.1", true),
        ListenerPlan::Tls {
            port: 443,
            host: "0.0.0.0".into()
        }
    );
    cfg.mode = HttpsMode::Off;
    assert_eq!(
        listener_plan(&cfg, 4317, "127.0.0.1", false),
        ListenerPlan::Plain {
            port: 4317,
            host: "127.0.0.1".into()
        }
    );
    assert_eq!(local_target(true, &cfg, 4317), (true, 443));
    assert_eq!(local_target(false, &cfg, 4317), (false, 4317));

    let day = 86_400_000i64;
    // 90-day cert: renew inside last 30 days.
    assert!(!renewal_due(0, Some(0), Some(90 * day)));
    assert!(renewal_due(61 * day, Some(0), Some(90 * day)));
    // Short-lived 160h cert: threshold max(1d, lifetime/3 ~2.2d).
    assert!(renewal_due(5 * day, Some(0), Some(160 * 3600 * 1000)));
    assert!(renewal_due(0, None, None));
}

#[tokio::test]
async fn challenge_and_redirect_allowlist() {
    let store = ChallengeStore::new();
    store.set("tok123", "tok123.thumbprint");
    let cfg = HttpsSettings {
        mode: HttpsMode::Domain,
        domain: Some("panel.example.com".into()),
        port: Some(8443),
        ..Default::default()
    };
    let app = router(ChallengeState {
        store,
        config: Arc::new(RwLock::new(cfg)),
    });
    let get = |uri: &str, host: &str| {
        Request::builder()
            .uri(uri)
            .header("host", host)
            .body(Body::empty())
            .unwrap()
    };
    let resp = app
        .clone()
        .oneshot(get("/.well-known/acme-challenge/tok123", "anything"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"tok123.thumbprint");

    // Known host redirects to itself with port + path + query.
    let resp = app
        .clone()
        .oneshot(get("/admin?x=1", "panel.example.com"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        resp.headers()["location"],
        "https://panel.example.com:8443/admin?x=1"
    );
    // Forged host: still redirects only to the configured name (no open redirect).
    let resp = app
        .clone()
        .oneshot(get("/admin", "evil.example.net"))
        .await
        .unwrap();
    assert_eq!(
        resp.headers()["location"],
        "https://panel.example.com:8443/admin"
    );
    // Unknown challenge token falls through to redirect (original behaviour).
    let resp = app
        .oneshot(get("/.well-known/acme-challenge/nope", "panel.example.com"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
}

#[test]
fn cert_journal_atomicity() {
    let dir = temp_dir("journal");
    let store = CertStore::new(&dir);
    let (cert1, key1) = self_signed("one.example.com");
    let (cert2, key2) = self_signed("two.example.com");

    store.write_cert("domain", &cert1, &key1).unwrap();
    let pair = store.read_pair("domain");
    assert_eq!(pair.cert.as_deref(), Some(cert1.as_str()));
    assert!(!dir.join("tls/domain-pair-before.json").exists());

    // Simulate crash mid-replace: journal holds previous pair, files are new.
    std::fs::write(
        dir.join("tls/domain-pair-before.json"),
        serde_json::to_string(&pair).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("tls/domain-fullchain.pem"), &cert2).unwrap();
    std::fs::write(dir.join("tls/domain-privkey.pem"), &key2).unwrap();
    let read = store.read_pair("domain");
    assert_eq!(
        read.cert.as_deref(),
        Some(cert1.as_str()),
        "journal must win"
    );

    // Restore removes journal and puts files back.
    assert!(store.restore_pair("domain", &pair));
    assert!(!dir.join("tls/domain-pair-before.json").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("tls/domain-fullchain.pem")).unwrap(),
        cert1
    );

    // Mismatched pair rejected; key perms 0600 on unix.
    assert!(store.write_cert("domain", &cert1, &key2).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("tls/domain-privkey.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let info = inspect_pair(&cert1, &key1).unwrap();
    assert_eq!(info.dns_names, vec!["one.example.com".to_string()]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn csr_and_server_config_and_reload() {
    let (csr, key_pem) = build_csr(&Identifier::Ip("8.8.8.8".into())).unwrap();
    assert!(!csr.is_empty());
    assert!(key_pem.contains("PRIVATE KEY"));
    let (csr_dns, _) = build_csr(&Identifier::Dns("panel.example.com".into())).unwrap();
    assert!(!csr_dns.is_empty());

    let (cert, key) = self_signed("panel.example.com");
    let config = build_server_config(&cert, &key).unwrap();
    assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    let reloader = AxumServerReloader::new(&cert, &key).unwrap();
    let (cert2, key2) = self_signed("other.example.com");
    reloader.reload(&cert2, &key2).unwrap();
    assert!(
        reloader.reload(&cert2, &key).is_err(),
        "mismatched reload refused"
    );
}

// ------------------------------------------------------------ mock issuer e2e

struct MockIssuer {
    cert: String,
    key: String,
    fail: bool,
}
#[async_trait]
impl AcmeIssuer for MockIssuer {
    async fn issue(
        &self,
        _cfg: &HttpsSettings,
        _identifier: &Identifier,
        challenges: &ChallengeStore,
        _log: &LogFn,
    ) -> Result<(String, String), String> {
        challenges.set("tok", "tok.thumb");
        if self.fail {
            return Err("Validation failed: mock".into());
        }
        Ok((self.cert.clone(), self.key.clone()))
    }
}

struct TestDeps {
    settings: Mutex<HttpsSettings>,
    rebinds: Mutex<Vec<String>>,
}
#[async_trait]
impl HttpsDeps for TestDeps {
    fn settings(&self) -> HttpsSettings {
        self.settings.lock().unwrap().clone()
    }
    fn save_settings(&self, settings: HttpsSettings) {
        *self.settings.lock().unwrap() = settings;
    }
    async fn rebind(
        &self,
        plan: &ListenerPlan,
        _tls: Option<(String, String)>,
    ) -> Result<(), String> {
        self.rebinds.lock().unwrap().push(format!("{plan:?}"));
        Ok(())
    }
    async fn resolve4(&self, _domain: &str) -> Vec<String> {
        vec!["8.8.8.8".into()]
    }
    async fn detect_public_ip(&self, _force: bool) -> String {
        "8.8.8.8".into()
    }
    fn notify(&self, _title: &str, _body: &str, _level: &str, _tag: &str) {}
}

async fn wait_job(service: &Arc<HttpsService>) -> Value {
    for _ in 0..100 {
        let status = service.status(true).await;
        if status["job"]["running"] == false && status["job"]["finishedAt"] != 0 {
            return status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("job did not finish");
}

#[tokio::test]
async fn apply_with_mock_issuer_and_rollback_on_failure() {
    let dir = temp_dir("apply");
    let (cert, key) = self_signed("panel.example.com");
    let deps = Arc::new(TestDeps {
        settings: Mutex::new(HttpsSettings::default()),
        rebinds: Mutex::new(Vec::new()),
    });
    let service = HttpsService::new(
        deps.clone(),
        Arc::new(MockIssuer {
            cert: cert.clone(),
            key: key.clone(),
            fail: false,
        }),
        CertStore::new(&dir),
    );
    service
        .apply(
            json!({"mode": "domain", "domain": "panel.example.com"}),
            true,
        )
        .await
        .unwrap();
    let status = wait_job(&service).await;
    assert_eq!(status["mode"], "domain");
    assert_eq!(status["active"], true);
    assert!(status["job"]["url"]
        .as_str()
        .unwrap()
        .starts_with("https://panel.example.com"));
    assert_eq!(deps.settings.lock().unwrap().mode, HttpsMode::Domain);
    assert!(deps.rebinds.lock().unwrap()[0].contains("Tls"));

    // Failing renewal: settings + cert pair roll back, error recorded.
    let service2 = HttpsService::new(
        deps.clone(),
        Arc::new(MockIssuer {
            cert,
            key,
            fail: true,
        }),
        CertStore::new(&dir),
    );
    service2.renew(true).await.unwrap();
    let status = wait_job(&service2).await;
    assert!(status["job"]["error"]
        .as_str()
        .unwrap()
        .contains("Validation failed"));
    assert_eq!(deps.settings.lock().unwrap().mode, HttpsMode::Domain);
    assert!(deps
        .settings
        .lock()
        .unwrap()
        .last_error
        .as_deref()
        .unwrap()
        .contains("Validation failed"));
    // Old cert still served (never downgrade).
    assert!(service2.runtime_tls().is_some());
    std::fs::remove_dir_all(&dir).ok();
}
