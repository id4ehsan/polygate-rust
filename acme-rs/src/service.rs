//! Orchestration (original `httpsApply`/`httpsDisable`/`httpsRenew`/
//! `httpsStatus`/`startHttps`): single-flight job with step log, rollback
//! on failure, renewal timer policy. Settings persistence, listener
//! rebinding, DNS/public-IP preflight and notifications are coordinator
//! seams ([`HttpsDeps`]).

use crate::certs::{covers, inspect_custom, CertStore};
use crate::challenge::ChallengeStore;
use crate::config::{
    listener_plan, local_target, plan_apply, renewal_due, ConfigError, HttpsMode, HttpsSettings,
    Identifier, ListenerPlan,
};
use crate::issuer::{AcmeIssuer, LogFn};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone, serde::Serialize)]
pub struct JobStep {
    pub t: i64,
    pub msg: String,
    pub level: String,
}
#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub running: bool,
    pub started_at: i64,
    pub finished_at: i64,
    pub steps: Vec<JobStep>,
    pub error: String,
    pub url: String,
}

/// Coordinator seams.
#[async_trait]
pub trait HttpsDeps: Send + Sync {
    fn settings(&self) -> HttpsSettings;
    fn save_settings(&self, settings: HttpsSettings);
    /// Rebind the gateway listener per plan; `tls` is (cert_pem, key_pem).
    async fn rebind(
        &self,
        plan: &ListenerPlan,
        tls: Option<(String, String)>,
    ) -> Result<(), String>;
    /// A records for a domain (original `dns.resolve4`).
    async fn resolve4(&self, domain: &str) -> Vec<String>;
    /// Public IP detection chain (original `detectPublicIp`); "" if unknown.
    async fn detect_public_ip(&self, force: bool) -> String;
    fn notify(&self, title: &str, body: &str, level: &str, tag: &str);
    fn dashboard_path(&self) -> String {
        String::new()
    }
    fn plain_listener(&self) -> (u16, String) {
        (4317, "127.0.0.1".into())
    }
}

pub struct HttpsService {
    deps: Arc<dyn HttpsDeps>,
    issuer: Arc<dyn AcmeIssuer>,
    certs: CertStore,
    pub challenges: ChallengeStore,
    /// Shared with the port-80 router so redirects follow live settings.
    pub live_config: Arc<RwLock<HttpsSettings>>,
    job: Mutex<Job>,
    applying: Mutex<bool>,
}

impl HttpsService {
    pub fn new(
        deps: Arc<dyn HttpsDeps>,
        issuer: Arc<dyn AcmeIssuer>,
        certs: CertStore,
    ) -> Arc<Self> {
        let live_config = Arc::new(RwLock::new(deps.settings()));
        Arc::new(Self {
            deps,
            issuer,
            certs,
            challenges: ChallengeStore::new(),
            live_config,
            job: Mutex::new(Job::default()),
            applying: Mutex::new(false),
        })
    }
    pub fn certs(&self) -> &CertStore {
        &self.certs
    }
    fn log(&self, msg: &str, level: &str) {
        let mut job = self.job.lock().unwrap();
        job.steps.push(JobStep {
            t: crate::now_ms(),
            msg: msg.to_string(),
            level: level.to_string(),
        });
        if job.steps.len() > 60 {
            job.steps.remove(0);
        }
    }
    fn log_fn(self: &Arc<Self>) -> LogFn {
        let service = self.clone();
        Arc::new(move |msg: &str, level: &str| service.log(msg, level))
    }

    /// Original `httpsRuntime` + `localTarget`.
    pub fn runtime_tls(&self) -> Option<(String, String)> {
        let cfg = self.deps.settings();
        let id = cfg.cert_id()?;
        self.certs.read_tls(id).map(|(cert, key, _)| (cert, key))
    }
    pub fn local_target(&self) -> (bool, u16) {
        let cfg = self.deps.settings();
        local_target(
            self.runtime_tls().is_some(),
            &cfg,
            self.deps.plain_listener().0,
        )
    }
    pub fn listener_plan(&self) -> ListenerPlan {
        let cfg = self.deps.settings();
        let (plain_port, plain_host) = self.deps.plain_listener();
        listener_plan(&cfg, plain_port, &plain_host, self.runtime_tls().is_some())
    }

    pub async fn status(&self, challenge_server_running: bool) -> Value {
        let cfg = self.deps.settings();
        let tls = cfg.cert_id().and_then(|id| self.certs.read_tls(id));
        let now = crate::now_ms();
        let (issued_at, expires_at, issuer) = match &tls {
            Some((_, _, info)) => (info.issued_at_ms, info.expires_at_ms, info.issuer.clone()),
            None => (0, 0, String::new()),
        };
        let host = cfg.host_name().unwrap_or_default();
        json!({
            "mode": serde_json::to_value(cfg.mode).unwrap_or_default(),
            "domain": cfg.domain.clone().unwrap_or_default(),
            "ip": cfg.ip.clone().unwrap_or_default(),
            "email": cfg.email.clone().unwrap_or_default(),
            "port": cfg.port(), "httpPort": cfg.http_port, "redirect": cfg.redirect,
            "staging": cfg.staging.unwrap_or(false),
            "active": tls.is_some() && expires_at > now,
            "issuedAt": issued_at, "expiresAt": expires_at,
            "daysLeft": if tls.is_some() { (expires_at - now) / crate::config::DAY_MS } else { 0 },
            "issuer": issuer,
            "lastError": cfg.last_error.clone().unwrap_or_default(),
            "challengeServer": challenge_server_running,
            "publicIp": self.deps.detect_public_ip(false).await,
            "job": serde_json::to_value(self.job.lock().unwrap().clone()).unwrap_or_default(),
            "url": if cfg.mode == HttpsMode::Off { String::new() } else {
                format!("https://{host}{}/{}/", if cfg.port() == 443 { String::new() } else { format!(":{}", cfg.port()) }, self.deps.dashboard_path().trim_matches('/'))
            },
            "httpUrl": format!("http://{}:{}/{}/",
                if host.is_empty() { self.deps.plain_listener().1 } else { host.to_string() },
                self.deps.plain_listener().0, self.deps.dashboard_path().trim_matches('/')),
        })
    }

    /// Original `httpsApply`: validates, then runs the job in background
    /// and returns status immediately. 409 if a job is already running.
    pub async fn apply(
        self: &Arc<Self>,
        body: Value,
        challenge_server_running: bool,
    ) -> Result<Value, ConfigError> {
        {
            let mut applying = self.applying.lock().unwrap();
            if *applying || self.job.lock().unwrap().running {
                return Err(ConfigError {
                    message: "A certificate request is already running".into(),
                    status: 409,
                });
            }
            *applying = true;
        }
        let result = self.apply_inner(body, challenge_server_running).await;
        *self.applying.lock().unwrap() = false;
        result
    }

    async fn apply_inner(
        self: &Arc<Self>,
        body: Value,
        challenge_server_running: bool,
    ) -> Result<Value, ConfigError> {
        let previous = self.deps.settings();
        let detected = if body.get("mode").and_then(Value::as_str) == Some("ip")
            && body
                .get("ip")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
        {
            self.deps.detect_public_ip(true).await
        } else {
            String::new()
        };
        let mut plan = plan_apply(&previous, &body, &detected)?;
        if let Some((cert, key)) = &plan.custom {
            let info = inspect_custom(cert, key).map_err(|message| ConfigError {
                message,
                status: 400,
            })?;
            plan.next.domain = info.dns_names.first().cloned().or(info.common_name.clone());
            plan.next.ip = info.ip_names.first().cloned();
        }
        if self.deps.settings() != previous {
            return Err(ConfigError {
                message: "HTTPS settings changed during the certificate request.".into(),
                status: 409,
            });
        }
        {
            let mut job = self.job.lock().unwrap();
            *job = Job {
                running: true,
                started_at: crate::now_ms(),
                ..Job::default()
            };
        }
        let service = self.clone();
        tokio::spawn(async move {
            service.run_apply(previous, plan).await;
        });
        Ok(self.status(challenge_server_running).await)
    }

    async fn run_apply(self: Arc<Self>, previous: HttpsSettings, plan: crate::config::ApplyPlan) {
        let crate::config::ApplyPlan {
            mut next,
            identifier,
            custom,
        } = plan;
        let mut pem_before: Option<(&'static str, crate::certs::PemPair)> = None;
        let mut owns_config = false;
        let outcome: Result<(), String> = async {
            let mut result = custom;
            if let Some(identifier) = &identifier {
                if let Identifier::Dns(domain) = identifier {
                    self.log(&format!("Checking DNS for {domain}…"), "info");
                    let ips = self.deps.resolve4(domain).await;
                    let mine = self.deps.detect_public_ip(false).await;
                    if ips.is_empty() {
                        return Err(format!(
                            "{domain} has no A record yet. Point it at {} and try again.",
                            if mine.is_empty() { "this server" } else { &mine }
                        ));
                    }
                    if !mine.is_empty() && !ips.contains(&mine) {
                        self.log(
                            &format!("{domain} points to {}, but this server's public IP looks like {mine}. Validation will fail unless that is the same machine.", ips.join(", ")),
                            "warn",
                        );
                    } else {
                        self.log("DNS points at this server.", "ok");
                    }
                }
                self.log(
                    &format!("Opening port {} for the validation request…", next.http_port),
                    "info",
                );
                // The port-80 listener itself is owned by the coordinator
                // (bind errors surface there with the original message);
                // challenges are answered from the shared store.
                result = Some(
                    self.issuer
                        .issue(&next, identifier, &self.challenges, &self.log_fn())
                        .await?,
                );
            }
            let (cert, key) = result.expect("custom or issued");
            if self.deps.settings() != previous {
                return Err("HTTPS settings changed during the certificate request.".into());
            }
            if let Some(identifier) = &identifier {
                let info = crate::certs::inspect_pair(&cert, &key)?;
                if !covers(&info, identifier) {
                    return Err("The certificate does not match the requested address.".into());
                }
            }
            let id = next.cert_id().expect("non-off mode");
            pem_before = Some((id, self.certs.read_pair(id)));
            let info = self.certs.write_cert(id, &cert, &key)?;
            next.issued_at = Some(info.issued_at_ms);
            next.expires_at = Some(info.expires_at_ms);
            self.log("Certificate installed. Switching the listener to HTTPS…", "ok");
            let (plain_port, plain_host) = self.deps.plain_listener();
            let plan = listener_plan(&next, plain_port, &plain_host, true);
            self.deps
                .rebind(&plan, Some((cert, key)))
                .await?;
            if self.deps.settings() != previous {
                return Err("HTTPS settings changed during the listener change.".into());
            }
            *self.live_config.write().unwrap() = next.clone();
            self.deps.save_settings(next.clone());
            owns_config = true;
            let url = format!(
                "https://{}{}/{}/",
                next.host_name().unwrap_or_default(),
                if next.port() == 443 {
                    String::new()
                } else {
                    format!(":{}", next.port())
                },
                self.deps.dashboard_path().trim_matches('/')
            );
            self.job.lock().unwrap().url = url.clone();
            self.log(&format!("HTTPS is active at {url}"), "ok");
            self.deps.notify(
                "HTTPS enabled",
                &format!("The dashboard is now served at {url}"),
                "success",
                "https-on",
            );
            Ok(())
        }
        .await;
        if let Err(error) = outcome {
            self.log(&error, "error");
            {
                let mut job = self.job.lock().unwrap();
                job.error = error.clone();
            }
            if identifier.is_some() {
                self.deps.notify(
                    "HTTPS certificate request failed",
                    &error,
                    "error",
                    "https-renew-fail",
                );
            }
            let current = self.deps.settings();
            if current
                == if owns_config {
                    next.clone()
                } else {
                    previous.clone()
                }
            {
                if let Some((id, before)) = &pem_before {
                    self.certs.restore_pair(id, before);
                }
                let mut restored = previous.clone();
                restored.last_error = Some(error);
                *self.live_config.write().unwrap() = restored.clone();
                self.deps.save_settings(restored);
            }
        }
        self.challenges.clear();
        let mut job = self.job.lock().unwrap();
        job.running = false;
        job.finished_at = crate::now_ms();
    }

    /// Original `httpsDisable`: listener first, settings after; rollback
    /// on failure. The secure panel is never left on public plaintext —
    /// disabling is an explicit user action to plain (loopback by default
    /// plain host) exactly as in the original.
    pub async fn disable(
        self: &Arc<Self>,
        challenge_server_running: bool,
    ) -> Result<Value, ConfigError> {
        {
            let mut applying = self.applying.lock().unwrap();
            if *applying || self.job.lock().unwrap().running {
                return Err(ConfigError {
                    message: "A certificate request or listener change is already running".into(),
                    status: 409,
                });
            }
            *applying = true;
        }
        let previous = self.deps.settings();
        let mut next = previous.clone();
        next.mode = HttpsMode::Off;
        next.last_error = Some(String::new());
        let (plain_port, plain_host) = self.deps.plain_listener();
        let plan = listener_plan(&next, plain_port, &plain_host, false);
        let result = self.deps.rebind(&plan, None).await;
        let out = match result {
            Ok(()) => {
                *self.live_config.write().unwrap() = next.clone();
                self.deps.save_settings(next);
                self.job.lock().unwrap().url = String::new();
                Ok(self.status(challenge_server_running).await)
            }
            Err(message) => Err(ConfigError {
                message,
                status: 500,
            }),
        };
        *self.applying.lock().unwrap() = false;
        out
    }

    /// Original `httpsRenew`.
    pub async fn renew(
        self: &Arc<Self>,
        challenge_server_running: bool,
    ) -> Result<Value, ConfigError> {
        let cfg = self.deps.settings();
        if cfg.mode != HttpsMode::Domain && cfg.mode != HttpsMode::Ip {
            return Err(ConfigError {
                message: "Only Let's Encrypt certificates can be renewed here".into(),
                status: 400,
            });
        }
        if self.job.lock().unwrap().running {
            return Err(ConfigError {
                message: "A certificate request is already running".into(),
                status: 409,
            });
        }
        self.apply(
            json!({
                "mode": serde_json::to_value(cfg.mode).unwrap_or_default(),
                "domain": cfg.domain, "ip": cfg.ip, "email": cfg.email,
                "port": cfg.port(), "httpPort": cfg.http_port,
                "redirect": cfg.redirect, "staging": cfg.staging.unwrap_or(false),
            }),
            challenge_server_running,
        )
        .await
    }

    /// Renewal check (original timer body): call every 6 h + 30 s after
    /// start from the coordinator's scheduler.
    pub async fn renewal_check(self: &Arc<Self>) {
        let cfg = self.deps.settings();
        if cfg.mode != HttpsMode::Domain && cfg.mode != HttpsMode::Ip {
            return;
        }
        if self.job.lock().unwrap().running || *self.applying.lock().unwrap() {
            return;
        }
        let info = cfg
            .cert_id()
            .and_then(|id| self.certs.read_tls(id))
            .map(|(_, _, info)| info);
        let due = renewal_due(
            crate::now_ms(),
            info.as_ref().map(|i| i.issued_at_ms),
            info.as_ref().map(|i| i.expires_at_ms),
        );
        if due {
            self.deps.notify(
                "Renewing the HTTPS certificate",
                &format!(
                    "Requesting a new certificate for {}.",
                    cfg.host_name().unwrap_or_default()
                ),
                "info",
                "https-renew",
            );
            if let Err(e) = self.renew(false).await {
                self.deps.notify(
                    "HTTPS renewal failed",
                    &e.message,
                    "error",
                    "https-renew-fail",
                );
            }
        }
    }
}
