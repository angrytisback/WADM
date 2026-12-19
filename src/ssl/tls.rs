use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, RwLock};

use super::db::SslDatabase;
use super::normalize_domain;

pub fn load_certs(cert_path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let file = File::open(cert_path)
        .map_err(|e| format!("Failed to open certificate file at {:?}: {}", cert_path, e))?;
    let mut reader = BufReader::new(file);

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Failed to parse certificates at {:?}: {}", cert_path, e))?;

    if certs.is_empty() {
        return Err(format!("No certificates found in {:?}", cert_path));
    }

    Ok(certs)
}

pub fn load_private_key(key_path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let file = File::open(key_path)
        .map_err(|e| format!("Failed to open private key file at {:?}: {}", key_path, e))?;
    let mut reader = BufReader::new(file);

    let key_opt = rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("Failed to parse private key at {:?}: {}", key_path, e))?;

    key_opt.ok_or_else(|| format!("No private key found in {:?}", key_path))
}

pub fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert_chain = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| {
        format!(
            "Unsupported or invalid private key at {:?}: {}",
            key_path, e
        )
    })?;
    let certified_key = CertifiedKey::new(cert_chain, signing_key);
    certified_key
        .keys_match()
        .map_err(|e| format!("Certificate does not match private key: {}", e))?;
    Ok(Arc::new(certified_key))
}

#[derive(Debug, Default)]
struct SniCertState {
    default_cert: Option<Arc<CertifiedKey>>,
    by_domain: HashMap<String, Arc<CertifiedKey>>,
}

/// Hot-reloadable rustls SNI certificate resolver supporting exact matches,
/// single-label wildcards (`*.example.com`), and a default fallback certificate.
#[derive(Debug, Default)]
pub struct SniCertResolver {
    state: Arc<RwLock<SniCertState>>,
}

impl SniCertResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_state(
        &self,
        default_cert: Option<Arc<CertifiedKey>>,
        by_domain: HashMap<String, Arc<CertifiedKey>>,
    ) {
        let normalized: HashMap<String, Arc<CertifiedKey>> = by_domain
            .into_iter()
            .map(|(k, v)| (normalize_domain(&k), v))
            .collect();
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.default_cert = default_cert;
        state.by_domain = normalized;
    }

    /// Reloads the default panel certificate and all readable domain certificates
    /// from `ssl_db`. Missing or corrupt domain certificate files are skipped and
    /// logged so a single broken domain certificate cannot disable panel TLS.
    /// Returns the number of domain certificates loaded into the SNI table.
    pub fn reload_from_db(
        &self,
        ssl_db: &SslDatabase,
        default_cert: &Path,
        default_key: &Path,
    ) -> Result<usize, String> {
        let prev_default = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .default_cert
            .clone();

        let next_default = if default_cert.exists() && default_key.exists() {
            match load_certified_key(default_cert, default_key) {
                Ok(ck) => Some(ck),
                Err(e) => {
                    log::warn!(
                        "Failed to load default TLS certificate ({:?}): {}",
                        default_cert,
                        e
                    );
                    prev_default
                }
            }
        } else {
            None
        };

        let entries = ssl_db
            .list_certificates()
            .map_err(|e| format!("Failed to list domain certificates: {}", e))?;

        let mut by_domain = HashMap::new();
        for entry in entries {
            let cert_p = Path::new(&entry.cert_path);
            let key_p = Path::new(&entry.key_path);
            if !cert_p.exists() || !key_p.exists() {
                log::warn!(
                    "Skipping domain certificate for '{}': missing file(s) ({:?}, {:?})",
                    entry.domain,
                    cert_p,
                    key_p
                );
                continue;
            }
            match load_certified_key(cert_p, key_p) {
                Ok(ck) => {
                    by_domain.insert(normalize_domain(&entry.domain), ck);
                }
                Err(e) => {
                    log::warn!(
                        "Skipping invalid domain certificate for '{}': {}",
                        entry.domain,
                        e
                    );
                }
            }
        }

        let count = by_domain.len();
        self.set_state(next_default, by_domain);
        Ok(count)
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if let Some(raw_name) = client_hello.server_name() {
            let host = normalize_domain(raw_name);
            if !host.is_empty() {
                if let Some(cert) = state.by_domain.get(&host) {
                    return Some(Arc::clone(cert));
                }
                if let Some(dot) = host.find('.') {
                    let parent = &host[dot + 1..];
                    if !parent.is_empty() && parent.contains('.') {
                        let wildcard = format!("*.{}", parent);
                        if let Some(cert) = state.by_domain.get(&wildcard) {
                            return Some(Arc::clone(cert));
                        }
                    }
                }
            }
        }
        state.default_cert.clone()
    }
}

pub fn build_sni_server_config(
    resolver: Arc<SniCertResolver>,
) -> Result<rustls::ServerConfig, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver))
}

pub fn build_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<rustls::ServerConfig, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert_chain = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| format!("Invalid TLS certificate/key pair: {}", e))
}

pub fn validate_and_parse_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cert_reader = BufReader::new(cert_pem.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Invalid certificate PEM: {}", e))?;

    if certs.is_empty() {
        return Err("No certificates found in provided PEM data".to_string());
    }

    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("Invalid private key PEM: {}", e))?
        .ok_or_else(|| "No valid private key found in provided PEM data".to_string())?;

    // Verify key pairs with certificate by attempting to build ServerConfig
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key.clone_key())
        .map_err(|e| format!("Certificate does not match private key: {}", e))?;

    Ok((certs, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssl::generator::generate_self_signed_to_paths;

    #[test]
    fn test_build_server_config_from_generated_cert() {
        let dir = std::env::temp_dir().join(format!("wadm_test_tls_{}", uuid::Uuid::new_v4()));
        let cert_path = dir.join("tls_test.crt");
        let key_path = dir.join("tls_test.key");
        let generated =
            generate_self_signed_to_paths(Some("tls-test.local"), cert_path, key_path).unwrap();
        let config_res = build_server_config(&generated.cert_path, &generated.key_path);
        assert!(config_res.is_ok());

        let cert_content = std::fs::read_to_string(&generated.cert_path).unwrap();
        let key_content = std::fs::read_to_string(&generated.key_path).unwrap();

        let val_res = validate_and_parse_pem(&cert_content, &key_content);
        assert!(val_res.is_ok());

        let _ = std::fs::remove_dir_all(dir);
    }
}
