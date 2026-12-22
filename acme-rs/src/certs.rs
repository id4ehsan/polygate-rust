//! Cert-pair storage with the original atomic journal, PEM inspection,
//! rustls `ServerConfig` building and the hot-reload seam.
//!
//! Journal protocol (original `writeCert`/`readPemPair`/`restorePemPair`):
//! before replacing a pair, the previous pair is written to
//! `<id>-pair-before.json`; while that journal exists it is the
//! authoritative pair, so a crash between the two renames keeps serving
//! the complete previous pair. Key `0600`, cert `0644`, dir `0700` (unix).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PemPair {
    pub cert: Option<String>,
    pub key: Option<String>,
}

#[derive(Clone)]
pub struct CertStore {
    tls_dir: PathBuf,
}

fn write_atomic(path: &Path, contents: &str, mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    // fsync before rename so the journal really is durable first.
    if let Ok(f) = std::fs::File::open(&tmp) {
        let _ = f.sync_all();
    }
    std::fs::rename(&tmp, path)
}

impl CertStore {
    pub fn new(state_dir: &Path) -> Self {
        Self {
            tls_dir: state_dir.join("tls"),
        }
    }
    pub fn tls_dir(&self) -> &Path {
        &self.tls_dir
    }
    fn cert_path(&self, id: &str) -> PathBuf {
        self.tls_dir.join(format!("{id}-fullchain.pem"))
    }
    fn key_path(&self, id: &str) -> PathBuf {
        self.tls_dir.join(format!("{id}-privkey.pem"))
    }
    fn journal_path(&self, id: &str) -> PathBuf {
        self.tls_dir.join(format!("{id}-pair-before.json"))
    }
    fn ensure_dir(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.tls_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.tls_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    /// Original `readPemPair`: journal wins while present.
    pub fn read_pair(&self, id: &str) -> PemPair {
        if let Ok(text) = std::fs::read_to_string(self.journal_path(id)) {
            if let Ok(pair) = serde_json::from_str::<PemPair>(&text) {
                return pair;
            }
            return PemPair {
                cert: None,
                key: None,
            };
        }
        PemPair {
            cert: std::fs::read_to_string(self.cert_path(id)).ok(),
            key: std::fs::read_to_string(self.key_path(id)).ok(),
        }
    }

    /// Original `writeCert`: validate pair + validity window, journal the
    /// previous pair, then replace both files.
    pub fn write_cert(&self, id: &str, cert: &str, key: &str) -> Result<CertInfo, String> {
        let info = inspect_pair(cert, key)?;
        let now = crate::now_ms();
        if info.expires_at_ms <= now || info.issued_at_ms > now {
            return Err("The certificate is not currently valid.".into());
        }
        self.ensure_dir().map_err(|e| e.to_string())?;
        let before = self.read_pair(id);
        write_atomic(
            &self.journal_path(id),
            &serde_json::to_string(&before).unwrap_or_default(),
            0o600,
        )
        .map_err(|e| e.to_string())?;
        write_atomic(&self.cert_path(id), cert, 0o644).map_err(|e| e.to_string())?;
        write_atomic(&self.key_path(id), key, 0o600).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_file(self.journal_path(id));
        Ok(info)
    }

    /// Original `restorePemPair`. Returns false if a file could not be
    /// restored (the journal then keeps the previous pair readable).
    pub fn restore_pair(&self, id: &str, before: &PemPair) -> bool {
        let mut restored = true;
        for (path, text, mode) in [
            (self.cert_path(id), &before.cert, 0o644),
            (self.key_path(id), &before.key, 0o600),
        ] {
            let result = match text {
                None => std::fs::remove_file(&path).or(Ok(())),
                Some(text) => write_atomic(&path, text, mode),
            };
            if result.is_err() {
                restored = false;
            }
        }
        if restored {
            let _ = std::fs::remove_file(self.journal_path(id));
        }
        restored
    }

    /// Original `readTls`: pair parses and cert/key belong together.
    /// An expired cert still counts as usable (never downgrade).
    pub fn read_tls(&self, id: &str) -> Option<(String, String, CertInfo)> {
        let pair = self.read_pair(id);
        let (cert, key) = (pair.cert?, pair.key?);
        let info = inspect_pair(&cert, &key).ok()?;
        Some((cert, key, info))
    }
}

// ------------------------------------------------------------ inspection

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub issuer: String,
    pub dns_names: Vec<String>,
    pub ip_names: Vec<String>,
    pub common_name: Option<String>,
}

fn pem_blocks(pem: &str, tag: &str) -> Vec<Vec<u8>> {
    use rustls_pki_types::pem::PemObject;
    match tag {
        "CERTIFICATE" => rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
            .filter_map(Result::ok)
            .map(|c| c.as_ref().to_vec())
            .collect(),
        _ => Vec::new(),
    }
}

/// Parse leaf cert + verify the key matches by building a rustls
/// ServerConfig (rustls rejects a mismatched pair — research §4).
pub fn inspect_pair(cert_pem: &str, key_pem: &str) -> Result<CertInfo, String> {
    let certs = pem_blocks(cert_pem, "CERTIFICATE");
    let leaf = certs.first().ok_or("No certificate found in the PEM")?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf)
        .map_err(|e| format!("Invalid certificate: {e}"))?;
    // Key match + parseability via rustls.
    build_server_config(cert_pem, key_pem)
        .map_err(|_| "The private key does not match the certificate.".to_string())?;
    let mut dns_names = Vec::new();
    let mut ip_names = Vec::new();
    if let Ok(Some(san)) = parsed.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(d) => dns_names.push(d.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        ip_names.push(format!(
                            "{}.{}.{}.{}",
                            bytes[0], bytes[1], bytes[2], bytes[3]
                        ));
                    } else if bytes.len() == 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        ip_names.push(std::net::Ipv6Addr::from(octets).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let issuer = parsed
        .issuer()
        .iter_organization()
        .next()
        .and_then(|o| o.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| parsed.issuer().to_string());
    let issued_at_ms = parsed.validity().not_before.timestamp() * 1000;
    let expires_at_ms = parsed.validity().not_after.timestamp() * 1000;
    let common_name = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .map(str::to_string);
    Ok(CertInfo {
        issued_at_ms,
        expires_at_ms,
        issuer,
        dns_names,
        ip_names,
        common_name,
    })
}

/// Custom-mode inspection (original): not expired, names for status/URL.
pub fn inspect_custom(cert_pem: &str, key_pem: &str) -> Result<CertInfo, String> {
    let info = inspect_pair(cert_pem, key_pem).map_err(|e| format!("Invalid certificate: {e}"))?;
    if info.expires_at_ms < crate::now_ms() {
        return Err("Invalid certificate: The certificate has expired.".into());
    }
    Ok(info)
}

/// Does the cert cover this identifier? (original `checkHost`/`checkIP`,
/// simplified to SAN exact match; wildcards are never issued here.)
pub fn covers(info: &CertInfo, identifier: &crate::config::Identifier) -> bool {
    match identifier {
        crate::config::Identifier::Dns(d) => {
            info.dns_names.iter().any(|n| n.eq_ignore_ascii_case(d))
                || info
                    .common_name
                    .as_deref()
                    .is_some_and(|cn| cn.eq_ignore_ascii_case(d))
        }
        crate::config::Identifier::Ip(ip) => info.ip_names.iter().any(|n| n == ip),
    }
}

// ------------------------------------------------------------ TLS serving

/// Build a rustls ServerConfig from PEM. ALPN is set explicitly to
/// `http/1.1` (today's Bun server negotiates HTTP/1.1; research §4 trap).
pub fn build_server_config(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls_pki_types::pem::PemObject;
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
    if certs.is_empty() {
        return Err("No certificate found in the PEM".into());
    }
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| e.to_string())?;
    // ring is the chosen single provider (see Cargo.toml); rustls
    // deprecates it only for lack of post-quantum support.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Hot-reload seam: renewal swaps the certificate without rebinding.
pub trait TlsReloader: Send + Sync {
    fn reload(&self, cert_pem: &str, key_pem: &str) -> Result<(), String>;
    fn current(&self) -> Arc<rustls::ServerConfig>;
}

/// axum-server `RustlsConfig` reloader (ArcSwap-backed upstream).
pub struct AxumServerReloader {
    config: axum_server::tls_rustls::RustlsConfig,
}
impl AxumServerReloader {
    pub fn new(cert_pem: &str, key_pem: &str) -> Result<Self, String> {
        Ok(Self {
            config: axum_server::tls_rustls::RustlsConfig::from_config(build_server_config(
                cert_pem, key_pem,
            )?),
        })
    }
    /// Hand to `axum_server::bind_rustls(addr, reloader.rustls_config())`.
    pub fn rustls_config(&self) -> axum_server::tls_rustls::RustlsConfig {
        self.config.clone()
    }
}
impl TlsReloader for AxumServerReloader {
    fn reload(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        self.config
            .reload_from_config(build_server_config(cert_pem, key_pem)?);
        Ok(())
    }
    fn current(&self) -> Arc<rustls::ServerConfig> {
        self.config.get_inner()
    }
}
