//! ACME issuance behind a trait. [`InstantAcmeIssuer`] is the real
//! instant-acme 0.8.6 client (HTTP-01 only, `shortlived` profile for IP,
//! account-file migration from the original `{pem, directory, kid}` format).
//! Tests use a mock; NO live ACME calls are made by this crate's tests.
//!
//! CSR: generated here with rcgen (P-256, correct SAN type) and passed to
//! `Order::finalize_csr`, because instant-acme's `finalize()` uses a
//! P-384 key and puts every identifier in a DNS SAN — wrong for IP certs
//! and different from the original P-256 cert key.

use crate::challenge::ChallengeStore;
use crate::config::{HttpsSettings, Identifier};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

pub type LogFn = Arc<dyn Fn(&str, &str) + Send + Sync>; // (message, level)

#[async_trait]
pub trait AcmeIssuer: Send + Sync {
    /// Issue a cert for one identifier, answering HTTP-01 via `challenges`.
    /// Returns (cert_chain_pem, key_pem).
    async fn issue(
        &self,
        cfg: &HttpsSettings,
        identifier: &Identifier,
        challenges: &ChallengeStore,
        log: &LogFn,
    ) -> Result<(String, String), String>;
}

/// Build a P-256 CSR for the identifier; returns (csr_der, key_pem).
pub fn build_csr(identifier: &Identifier) -> Result<(Vec<u8>, String), String> {
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![match identifier {
        Identifier::Dns(d) => rcgen::SanType::DnsName(
            d.clone()
                .try_into()
                .map_err(|e| format!("Invalid domain for CSR: {e}"))?,
        ),
        Identifier::Ip(ip) => rcgen::SanType::IpAddress(
            ip.parse()
                .map_err(|_| format!("Invalid IP for CSR: {ip}"))?,
        ),
    }];
    if let Identifier::Dns(d) = identifier {
        // Original buildCsr sets CN=<domain> for dns, empty subject for ip.
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, d.clone());
    }
    let key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
    Ok((csr.der().to_vec(), key.serialize_pem()))
}

// ------------------------------------------------------------ account file

/// Original `tls/acme-account.json`: `{pem, directory, kid}` (mode 0600).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountFile {
    pub pem: String,
    pub directory: String,
    #[serde(default)]
    pub kid: String,
}

pub struct InstantAcmeIssuer {
    tls_dir: PathBuf,
    directory_override: Option<String>,
}

impl InstantAcmeIssuer {
    pub fn new(tls_dir: PathBuf, directory_override: Option<String>) -> Self {
        Self {
            tls_dir,
            directory_override,
        }
    }
    fn account_path(&self) -> PathBuf {
        self.tls_dir.join("acme-account.json")
    }
    fn load_account(&self) -> Option<AccountFile> {
        serde_json::from_str(&std::fs::read_to_string(self.account_path()).ok()?).ok()
    }
    fn save_account(&self, account: &AccountFile) -> Result<(), String> {
        std::fs::create_dir_all(&self.tls_dir).map_err(|e| e.to_string())?;
        let path = self.account_path();
        std::fs::write(
            &path,
            serde_json::to_string(account).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[async_trait]
impl AcmeIssuer for InstantAcmeIssuer {
    async fn issue(
        &self,
        cfg: &HttpsSettings,
        identifier: &Identifier,
        challenges: &ChallengeStore,
        log: &LogFn,
    ) -> Result<(String, String), String> {
        use instant_acme::{
            Account, AuthorizationStatus, ChallengeType, NewAccount, NewOrder, OrderStatus,
            RetryPolicy,
        };
        use rustls_pki_types::pem::PemObject;

        let directory = cfg.directory_url(self.directory_override.as_deref());
        log("Contacting the certificate authority…", "info");
        let stored = self.load_account().filter(|a| a.directory == directory);
        let contact: Vec<String> = cfg
            .email
            .as_ref()
            .map(|e| vec![format!("mailto:{e}")])
            .unwrap_or_default();
        let contact_refs: Vec<&str> = contact.iter().map(String::as_str).collect();
        let new_account = NewAccount {
            contact: &contact_refs,
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let account = match stored {
            Some(stored) if !stored.kid.is_empty() => {
                // Migrate the original account: same P-256 key + kid.
                let key_der =
                    rustls_pki_types::PrivatePkcs8KeyDer::from_pem_slice(stored.pem.as_bytes())
                        .map_err(|e| format!("Stored ACME account key is unreadable: {e}"))?;
                log("Creating the ACME account…", "info");
                Account::builder()
                    .map_err(|e| e.to_string())?
                    .from_parts(stored.kid.clone(), key_der, directory.clone())
                    .await
                    .map_err(|e| e.to_string())?
            }
            Some(stored) => {
                let key_der =
                    rustls_pki_types::PrivateKeyDer::from_pem_slice(stored.pem.as_bytes())
                        .map_err(|e| format!("Stored ACME account key is unreadable: {e}"))?;
                let key = instant_acme::Key::from_pkcs8_der(
                    rustls_pki_types::PrivatePkcs8KeyDer::from(key_der.secret_der().to_vec()),
                )
                .map_err(|e| e.to_string())?;
                log("Creating the ACME account…", "info");
                let (account, _credentials) = Account::builder()
                    .map_err(|e| e.to_string())?
                    .create_from_key(
                        (
                            key,
                            rustls_pki_types::PrivateKeyDer::Pkcs8(
                                rustls_pki_types::PrivatePkcs8KeyDer::from(
                                    key_der.secret_der().to_vec(),
                                ),
                            ),
                        ),
                        directory.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                self.save_account(&AccountFile {
                    pem: stored.pem,
                    directory: directory.clone(),
                    kid: account.id().to_string(),
                })?;
                account
            }
            None => {
                log("Creating the ACME account…", "info");
                // Generate the account key ourselves so it can be persisted
                // in the original {pem, directory, kid} format.
                let (key, key_pkcs8) =
                    instant_acme::Key::generate_pkcs8().map_err(|e| e.to_string())?;
                let pem = pem_encode("PRIVATE KEY", key_pkcs8.secret_pkcs8_der());
                let (account, _credentials) = Account::builder()
                    .map_err(|e| e.to_string())?
                    .create_from_key(
                        (key, rustls_pki_types::PrivateKeyDer::Pkcs8(key_pkcs8)),
                        directory.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = new_account; // contacts: see gap note in README
                self.save_account(&AccountFile {
                    pem,
                    directory: directory.clone(),
                    kid: account.id().to_string(),
                })?;
                account
            }
        };

        log(
            &format!(
                "Placing an order for {}{}…",
                identifier.value(),
                if matches!(identifier, Identifier::Ip(_)) {
                    " (short-lived IP certificate)"
                } else {
                    ""
                }
            ),
            "info",
        );
        let acme_identifier = match identifier {
            Identifier::Dns(d) => instant_acme::Identifier::Dns(d.clone()),
            Identifier::Ip(ip) => {
                instant_acme::Identifier::Ip(ip.parse().map_err(|_| format!("Invalid IP: {ip}"))?)
            }
        };
        let identifiers = [acme_identifier];
        let mut new_order = NewOrder::new(&identifiers);
        if let Some(profile) = identifier.profile() {
            new_order = new_order.profile(profile);
        }
        let mut order = account
            .new_order(&new_order)
            .await
            .map_err(|e| e.to_string())?;

        let mut tokens = Vec::new();
        {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authz = result.map_err(|e| e.to_string())?;
                match authz.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => {
                        return Err(format!(
                            "Authorization for {} is {other:?}",
                            identifier.value()
                        ))
                    }
                }
                let mut challenge = authz.challenge(ChallengeType::Http01).ok_or(
                    "The certificate authority offered no http-01 challenge for this address.",
                )?;
                let token = challenge.token.clone();
                challenges.set(&token, challenge.key_authorization().as_str());
                log(
                    &format!(
                        "Proving control of {} on port {}…",
                        identifier.value(),
                        cfg.http_port
                    ),
                    "info",
                );
                if let Err(e) = challenge.set_ready().await {
                    challenges.remove(&token);
                    return Err(e.to_string());
                }
                tokens.push(token);
            }
        }
        // Poll the order until ready/invalid (original polled each authz;
        // instant-acme's challenge handle borrows the authorization, so
        // order-level polling is the supported shape).
        let poll = order.poll_ready(&RetryPolicy::default()).await;
        for token in &tokens {
            challenges.remove(token);
        }
        match poll {
            Ok(OrderStatus::Ready) => {}
            Ok(OrderStatus::Invalid) => return Err("Validation failed.".into()),
            Ok(other) => return Err(format!("Certificate order is {other:?}")),
            Err(e) => return Err(e.to_string()),
        }

        log("Generating the certificate request…", "info");
        let (csr_der, key_pem) = build_csr(identifier)?;
        order
            .finalize_csr(&csr_der)
            .await
            .map_err(|e| e.to_string())?;
        let cert = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|e| match order.state().status {
                OrderStatus::Invalid => "The certificate order was rejected.".to_string(),
                _ => e.to_string(),
            })?;
        Ok((cert, key_pem))
    }
}

fn pem_encode(tag: &str, der: &[u8]) -> String {
    // Minimal base64 (no extra dep) for the account-key PEM.
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = format!("-----BEGIN {tag}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {tag}-----\n"));
    out
}
