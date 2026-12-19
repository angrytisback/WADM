use actix_web::{web, HttpResponse, Responder};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::sync::Arc;

use crate::api::jobs::{JobManager, JobTaskPayload};
use crate::api::sites::SitesState;
use crate::audit::AuditLogger;
use crate::auth::RequireAdmin;
use crate::ssl::db::{CertMetaUpdate, DomainCertificate, SslConfig, SslDatabase};
use crate::ssl::generator::{generate_self_signed, generate_self_signed_to_paths};
use crate::ssl::tls::{validate_and_parse_pem, SniCertResolver};
use crate::ssl::AcmeChallengeKind;
use crate::ssl::{
    domain_matches_pattern, get_cert_paths, get_certs_dir, get_domain_cert_paths,
    is_valid_hostname_or_ip, normalize_domain, AcmeChallengeStore,
};

#[derive(Debug, Serialize, Deserialize)]
pub struct GenerateSelfSignedRequest {
    pub domain: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CustomCertRequest {
    pub cert_pem: String,
    pub key_pem: String,
    pub domain: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LetsEncryptRequest {
    pub domain: String,
    pub email: String,
    /// "http-01" (default) or "dns-01"; wildcard domains need "dns-01".
    #[serde(default)]
    pub challenge: Option<String>,
    #[serde(default)]
    pub per_domain: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ToggleSslRequest {
    pub enabled: bool,
    pub force_https: bool,
    pub auto_renew: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpsertDomainCertRequest {
    pub domain: String,
    pub mode: String, // "self_signed" | "custom_cert"
    #[serde(default)]
    pub cert_pem: Option<String>,
    #[serde(default)]
    pub key_pem: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub auto_renew: Option<bool>,
}

fn reload_sni_if_present(
    sni_resolver: &Option<web::Data<Arc<SniCertResolver>>>,
    ssl_db: &SslDatabase,
) {
    if let Some(resolver) = sni_resolver.as_ref() {
        let (default_cert, default_key) = get_cert_paths();
        if let Err(e) = resolver.reload_from_db(ssl_db, &default_cert, &default_key) {
            log::warn!("Failed to reload SNI certificate resolver: {}", e);
        }
    }
}

fn sync_sites_ssl_for_domain(
    sites_state: &Option<web::Data<SitesState>>,
    ssl_db: &SslDatabase,
    affected_domain: &str,
) {
    let Some(state) = sites_state.as_ref() else {
        return;
    };
    let Ok(sites) = state.db.list() else {
        return;
    };
    let cfg = ssl_db.get_config().ok();
    let domain_certs = ssl_db.list_certificates().unwrap_or_default();

    for site in sites {
        if !domain_matches_pattern(affected_domain, &site.domain) {
            continue;
        }
        let covered_by_panel = cfg.as_ref().is_some_and(|c| {
            c.enabled
                && c.domain
                    .as_deref()
                    .is_some_and(|d| domain_matches_pattern(d, &site.domain))
        });
        let covered_by_domain_cert = domain_certs
            .iter()
            .any(|c| domain_matches_pattern(&c.domain, &site.domain));
        let should_enable = covered_by_panel || covered_by_domain_cert;
        if site.ssl_enabled != should_enable {
            if let Err(e) = state.db.set_ssl_enabled(&site.id, should_enable) {
                log::warn!(
                    "Failed to sync ssl_enabled={} for site {} ({}): {}",
                    should_enable,
                    site.id,
                    site.domain,
                    e
                );
            }
        }
    }
}

fn write_pem_file(path: &std::path::Path, contents: &str, mode: u32) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        f.write_all(contents.as_bytes())?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let mut f = File::create(path)?;
        f.write_all(contents.as_bytes())
    }
}

#[derive(Debug, Serialize)]
pub struct SslStatusResponse {
    pub config: SslConfig,
    pub cert_exists: bool,
    pub days_left: Option<i64>,
    pub is_expired: bool,
}

pub async fn get_ssl_config(ssl_db: web::Data<Arc<SslDatabase>>) -> impl Responder {
    match ssl_db.get_config() {
        Ok(config) => {
            let (cert_path, _) = get_cert_paths();
            let cert_exists = cert_path.exists();

            let (days_left, is_expired) = if let Some(expires_at) = config.expires_at {
                let now = Utc::now().timestamp();
                let diff_sec = expires_at - now;
                let days = diff_sec / 86400;
                (Some(days), diff_sec <= 0)
            } else {
                (None, false)
            };

            HttpResponse::Ok().json(SslStatusResponse {
                config,
                cert_exists,
                days_left,
                is_expired,
            })
        }
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to read SSL configuration: {}", e)
        })),
    }
}

pub async fn generate_self_signed_cert(
    admin: RequireAdmin,
    ssl_db: web::Data<Arc<SslDatabase>>,
    audit: web::Data<Arc<AuditLogger>>,
    sni_resolver: Option<web::Data<Arc<SniCertResolver>>>,
    body: web::Json<GenerateSelfSignedRequest>,
) -> impl Responder {
    let domain = body
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    if let Some(d) = domain {
        if !crate::ssl::is_valid_hostname_or_ip(d, false) {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid hostname: use a DNS name or an IP address"
            }));
        }
    }

    match generate_self_signed(domain) {
        Ok(generated) => {
            let cert_str = generated.cert_path.to_string_lossy().to_string();
            let key_str = generated.key_path.to_string_lossy().to_string();

            if let Err(e) = ssl_db.update_certificate(&CertMetaUpdate {
                mode: "self_signed",
                domain,
                email: None,
                cert_path: &cert_str,
                key_path: &key_str,
                issuer: &generated.issuer,
                expires_at: Some(generated.expires_at),
            }) {
                return HttpResponse::InternalServerError().json(serde_json::json!({
                    "error": format!("Failed to update database: {}", e)
                }));
            }

            reload_sni_if_present(&sni_resolver, &ssl_db);

            audit.log(
                &admin.0.username,
                admin.0.role.as_str(),
                "SSL_GENERATE_SELF_SIGNED",
                domain,
                &admin.0.client_ip,
                "SUCCESS",
                Some("Generated 10-year self-signed SSL certificate"),
            );

            HttpResponse::Ok().json(serde_json::json!({
                "status": "success",
                "message": "Self-signed certificate generated. Use \"Enable HTTPS\" to switch the panel to TLS.",
                "expires_at": generated.expires_at,
                "issuer": generated.issuer,
            }))
        }
        Err(e) => {
            audit.log(
                &admin.0.username,
                admin.0.role.as_str(),
                "SSL_GENERATE_SELF_SIGNED",
                domain,
                &admin.0.client_ip,
                "FAILURE",
                Some(&e),
            );
            HttpResponse::BadRequest().json(serde_json::json!({
                "error": e
            }))
        }
    }
}

pub async fn upload_custom_cert(
    admin: RequireAdmin,
    ssl_db: web::Data<Arc<SslDatabase>>,
    audit: web::Data<Arc<AuditLogger>>,
    sni_resolver: Option<web::Data<Arc<SniCertResolver>>>,
    body: web::Json<CustomCertRequest>,
) -> impl Responder {
    if body.cert_pem.trim().is_empty() || body.key_pem.trim().is_empty() {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Certificate and Private Key PEM contents cannot be empty"
        }));
    }

    if let Some(d) = body
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        if !crate::ssl::is_valid_hostname_or_ip(d, true) {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": "Invalid domain: use a DNS name or an IP address"
            }));
        }
    }

    // Validate PEM format and ensure key matches certificate
    if let Err(e) = validate_and_parse_pem(&body.cert_pem, &body.key_pem) {
        audit.log(
            &admin.0.username,
            admin.0.role.as_str(),
            "SSL_UPLOAD_CUSTOM",
            body.domain.as_deref(),
            &admin.0.client_ip,
            "FAILURE",
            Some(&e),
        );
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": format!("Certificate validation failed: {}", e)
        }));
    }

    let certs_dir = get_certs_dir();
    let _ = std::fs::create_dir_all(&certs_dir);
    let (cert_path, key_path) = get_cert_paths();

    if let Err(e) = File::create(&cert_path).and_then(|mut f| f.write_all(body.cert_pem.as_bytes()))
    {
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to write certificate file: {}", e)
        }));
    }

    if let Err(e) = File::create(&key_path).and_then(|mut f| f.write_all(body.key_pem.as_bytes())) {
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to write private key file: {}", e)
        }));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o644));
    }

    let cert_str = cert_path.to_string_lossy().to_string();
    let key_str = key_path.to_string_lossy().to_string();

    if let Err(e) = ssl_db.update_certificate(&CertMetaUpdate {
        mode: "custom_cert",
        domain: body.domain.as_deref(),
        email: None,
        cert_path: &cert_str,
        key_path: &key_str,
        issuer: "Custom CA / Provided",
        expires_at: None,
    }) {
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to update database: {}", e)
        }));
    }

    reload_sni_if_present(&sni_resolver, &ssl_db);

    audit.log(
        &admin.0.username,
        admin.0.role.as_str(),
        "SSL_UPLOAD_CUSTOM",
        body.domain.as_deref(),
        &admin.0.client_ip,
        "SUCCESS",
        Some("Uploaded and validated custom SSL certificate"),
    );

    HttpResponse::Ok().json(serde_json::json!({
        "status": "success",
        "message": "Custom certificate and private key saved. Use \"Enable HTTPS\" to switch the panel to TLS."
    }))
}

pub async fn request_letsencrypt_cert(
    admin: RequireAdmin,
    job_manager: web::Data<Arc<JobManager>>,
    audit: web::Data<Arc<AuditLogger>>,
    dns: Option<web::Data<Arc<crate::dns::service::DnsService>>>,
    body: web::Json<LetsEncryptRequest>,
) -> impl Responder {
    let domain = body.domain.trim().to_string();
    let email = body.email.trim().to_string();

    let challenge = match body.challenge.as_deref() {
        None => AcmeChallengeKind::Http01,
        Some(name) => match AcmeChallengeKind::parse(name) {
            Some(kind) => kind,
            None => {
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": "Unknown challenge type",
                    "fix": "Use \"http-01\" or \"dns-01\"."
                }))
            }
        },
    };
    if domain.starts_with("*.") && challenge != AcmeChallengeKind::Dns01 {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Wildcard certificates need the DNS-01 challenge",
            "fix": "Connect Cloudflare on the DNS page and choose DNS-01."
        }));
    }

    if domain.is_empty() {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Domain name is required"
        }));
    }

    if !crate::ssl::is_valid_hostname_or_ip(&domain, challenge == AcmeChallengeKind::Dns01)
        || domain.parse::<std::net::IpAddr>().is_ok()
    {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid domain: Let's Encrypt needs a public DNS name (no IP addresses or wildcards)"
        }));
    }

    if email.is_empty() || !email.contains('@') {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "A valid email address is required for ACME registration"
        }));
    }

    // DNS-01 writes records through the connected provider: check that up front so
    // the admin hears about it now rather than from a failed background job.
    let dns_service = match challenge {
        AcmeChallengeKind::Http01 => None,
        AcmeChallengeKind::Dns01 => {
            let Some(service) = dns
                .map(|d| d.get_ref().clone())
                .filter(|d| d.is_connected())
            else {
                return HttpResponse::Conflict().json(serde_json::json!({
                    "error": "No DNS provider is connected",
                    "fix": "Connect Cloudflare on the DNS page first."
                }));
            };
            if let Err(e) = service.zone_for(&domain).await {
                return crate::api::dns::error_response(&e);
            }
            Some(service)
        }
    };

    match job_manager
        .enqueue_job(
            "acme_certificate_issue",
            JobTaskPayload::AcmeIssueCertificate {
                domain: domain.clone(),
                email: email.clone(),
                challenge,
                dns: dns_service,
                per_domain: body.per_domain,
            },
        )
        .await
    {
        Ok(job_id) => {
            audit.log(
                &admin.0.username,
                admin.0.role.as_str(),
                "SSL_REQUEST_LETSENCRYPT",
                Some(&domain),
                &admin.0.client_ip,
                "SUCCESS",
                Some(&format!("Enqueued Let's Encrypt issuance job {}", job_id)),
            );

            HttpResponse::Ok().json(serde_json::json!({
                "status": "pending",
                "job_id": job_id,
                "message": "Let's Encrypt certificate issuance queued. Monitor progress via Job Runner."
            }))
        }
        Err(e) => {
            audit.log(
                &admin.0.username,
                admin.0.role.as_str(),
                "SSL_REQUEST_LETSENCRYPT",
                Some(&domain),
                &admin.0.client_ip,
                "FAILURE",
                Some(&e),
            );

            HttpResponse::InternalServerError().json(serde_json::json!({
                "error": format!("Failed to queue job: {}", e)
            }))
        }
    }
}

pub async fn toggle_ssl(
    admin: RequireAdmin,
    ssl_db: web::Data<Arc<SslDatabase>>,
    audit: web::Data<Arc<AuditLogger>>,
    body: web::Json<ToggleSslRequest>,
) -> impl Responder {
    let (cert_path, key_path) = get_cert_paths();
    if body.enabled && (!cert_path.exists() || !key_path.exists()) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Cannot enable SSL: no certificates have been generated or uploaded yet"
        }));
    }

    if let Some(ar) = body.auto_renew {
        let _ = ssl_db.set_auto_renew(ar);
    }

    match ssl_db.set_enabled(body.enabled, body.force_https) {
        Ok(_) => {
            audit.log(
                &admin.0.username,
                admin.0.role.as_str(),
                "SSL_TOGGLE",
                None,
                &admin.0.client_ip,
                "SUCCESS",
                Some(&format!(
                    "SSL enabled: {}, Force HTTPS: {}, Auto Renew: {:?}",
                    body.enabled, body.force_https, body.auto_renew
                )),
            );

            HttpResponse::Ok().json(serde_json::json!({
                "status": "success",
                "enabled": body.enabled,
                "force_https": body.force_https,
                "message": if body.enabled {
                    "SSL enabled. Restart WADM to switch the panel to HTTPS."
                } else {
                    "SSL disabled. Restart WADM to switch the panel back to HTTP."
                }
            }))
        }
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to update SSL state: {}", e)
        })),
    }
}

pub async fn list_domain_certificates(ssl_db: web::Data<Arc<SslDatabase>>) -> impl Responder {
    match ssl_db.list_certificates() {
        Ok(certs) => HttpResponse::Ok().json(certs),
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to list domain certificates: {}", e)
        })),
    }
}

pub async fn upsert_domain_certificate(
    admin: RequireAdmin,
    ssl_db: web::Data<Arc<SslDatabase>>,
    audit: web::Data<Arc<AuditLogger>>,
    sites_state: Option<web::Data<SitesState>>,
    sni_resolver: Option<web::Data<Arc<SniCertResolver>>>,
    body: web::Json<UpsertDomainCertRequest>,
) -> impl Responder {
    let raw_domain = body.domain.trim();
    if raw_domain.is_empty() || !is_valid_hostname_or_ip(raw_domain, true) {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid domain: use a valid DNS hostname, wildcard (*.example.com), or IP address"
        }));
    }
    let domain = normalize_domain(raw_domain);
    let mode = body.mode.trim();
    if mode != "self_signed" && mode != "custom_cert" {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "Invalid mode: use \"self_signed\" or \"custom_cert\""
        }));
    }

    let (cert_path, key_path) = match get_domain_cert_paths(&domain) {
        Ok(paths) => paths,
        Err(e) => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": e
            }));
        }
    };

    let (issuer, expires_at) = match mode {
        "self_signed" => {
            match generate_self_signed_to_paths(Some(&domain), cert_path.clone(), key_path.clone())
            {
                Ok(generated) => (Some(generated.issuer), Some(generated.expires_at)),
                Err(e) => {
                    audit.log(
                        &admin.0.username,
                        admin.0.role.as_str(),
                        "SSL_DOMAIN_CERT_UPSERT",
                        Some(&domain),
                        &admin.0.client_ip,
                        "FAILURE",
                        Some(&e),
                    );
                    return HttpResponse::BadRequest().json(serde_json::json!({
                        "error": e
                    }));
                }
            }
        }
        "custom_cert" => {
            let cert_pem = body.cert_pem.as_deref().unwrap_or("").trim();
            let key_pem = body.key_pem.as_deref().unwrap_or("").trim();
            if cert_pem.is_empty() || key_pem.is_empty() {
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": "Certificate and Private Key PEM contents are required for custom_cert"
                }));
            }
            if let Err(e) = validate_and_parse_pem(cert_pem, key_pem) {
                audit.log(
                    &admin.0.username,
                    admin.0.role.as_str(),
                    "SSL_DOMAIN_CERT_UPSERT",
                    Some(&domain),
                    &admin.0.client_ip,
                    "FAILURE",
                    Some(&e),
                );
                return HttpResponse::BadRequest().json(serde_json::json!({
                    "error": format!("Certificate validation failed: {}", e)
                }));
            }
            if let Err(e) = write_pem_file(&cert_path, cert_pem, 0o644) {
                return HttpResponse::InternalServerError().json(serde_json::json!({
                    "error": format!("Failed to write certificate file: {}", e)
                }));
            }
            if let Err(e) = write_pem_file(&key_path, key_pem, 0o600) {
                return HttpResponse::InternalServerError().json(serde_json::json!({
                    "error": format!("Failed to write private key file: {}", e)
                }));
            }
            (Some("Custom CA / Provided".to_string()), None)
        }
        _ => unreachable!(),
    };

    let now = Utc::now().to_rfc3339();
    let existing = ssl_db.get_certificate_by_domain(&domain).ok().flatten();
    let record = DomainCertificate {
        id: existing
            .as_ref()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        domain: domain.clone(),
        mode: mode.to_string(),
        email: body
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        cert_path: cert_path.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
        issuer,
        expires_at,
        challenge: "http-01".to_string(),
        auto_renew: body.auto_renew.unwrap_or(mode != "custom_cert"),
        created_at: existing
            .as_ref()
            .map(|c| c.created_at.clone())
            .unwrap_or_else(|| now.clone()),
        updated_at: now,
    };

    if let Err(e) = ssl_db.upsert_certificate(&record) {
        return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": format!("Failed to save domain certificate: {}", e)
        }));
    }

    let stored = ssl_db
        .get_certificate_by_domain(&domain)
        .ok()
        .flatten()
        .unwrap_or(record);

    sync_sites_ssl_for_domain(&sites_state, &ssl_db, &stored.domain);
    reload_sni_if_present(&sni_resolver, &ssl_db);

    audit.log(
        &admin.0.username,
        admin.0.role.as_str(),
        "SSL_DOMAIN_CERT_UPSERT",
        Some(&stored.domain),
        &admin.0.client_ip,
        "SUCCESS",
        Some(&format!("Saved {} domain certificate", stored.mode)),
    );

    HttpResponse::Created().json(stored)
}

pub async fn delete_domain_certificate(
    admin: RequireAdmin,
    path: web::Path<String>,
    ssl_db: web::Data<Arc<SslDatabase>>,
    audit: web::Data<Arc<AuditLogger>>,
    sites_state: Option<web::Data<SitesState>>,
    sni_resolver: Option<web::Data<Arc<SniCertResolver>>>,
) -> impl Responder {
    let id = path.into_inner();
    let deleted = match ssl_db.delete_certificate(&id) {
        Ok(Some(cert)) => cert,
        Ok(None) => {
            return HttpResponse::NotFound().json(serde_json::json!({
                "error": "Domain certificate not found"
            }));
        }
        Err(e) => {
            return HttpResponse::InternalServerError().json(serde_json::json!({
                "error": format!("Failed to delete domain certificate: {}", e)
            }));
        }
    };

    // Only delete files located within <certs_dir>/domains to protect against tampered rows.
    let domains_root = get_certs_dir().join("domains");
    let domains_root_canon = std::fs::canonicalize(&domains_root).ok();
    for raw_path in [&deleted.cert_path, &deleted.key_path] {
        let p = std::path::Path::new(raw_path);
        let allowed = match (&domains_root_canon, std::fs::canonicalize(p).ok()) {
            (Some(root), Some(canon)) => canon.starts_with(root),
            _ => p.starts_with(&domains_root),
        };
        if allowed {
            if let Err(e) = std::fs::remove_file(p) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    log::warn!("Failed to remove certificate file {:?}: {}", p, e);
                }
            }
        }
    }
    if let Some(parent) = std::path::Path::new(&deleted.cert_path).parent() {
        let allowed = match (&domains_root_canon, std::fs::canonicalize(parent).ok()) {
            (Some(root), Some(canon)) => canon.starts_with(root) && canon != *root,
            _ => parent.starts_with(&domains_root) && parent != domains_root,
        };
        if allowed {
            let _ = std::fs::remove_dir(parent);
        }
    }

    sync_sites_ssl_for_domain(&sites_state, &ssl_db, &deleted.domain);
    reload_sni_if_present(&sni_resolver, &ssl_db);

    audit.log(
        &admin.0.username,
        admin.0.role.as_str(),
        "SSL_DOMAIN_CERT_DELETE",
        Some(&deleted.domain),
        &admin.0.client_ip,
        "SUCCESS",
        Some(&format!("Deleted domain certificate {}", deleted.id)),
    );

    HttpResponse::Ok().json(serde_json::json!({
        "status": "deleted",
        "id": deleted.id,
        "domain": deleted.domain,
    }))
}

pub async fn acme_challenge_handler(
    token: web::Path<String>,
    challenge_store: web::Data<AcmeChallengeStore>,
) -> impl Responder {
    let token_str = token.into_inner();
    let store = challenge_store.read().await;

    if let Some(key_auth) = store.get(&token_str) {
        HttpResponse::Ok()
            .content_type("text/plain")
            .body(key_auth.clone())
    } else {
        HttpResponse::NotFound().body("ACME challenge token not found")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test;

    #[actix_web::test]
    async fn test_acme_challenge_handler() {
        let store = crate::ssl::create_challenge_store();
        store.write().await.insert(
            "test-token-123".to_string(),
            "test-token-123.auth-key".to_string(),
        );

        let store_data = web::Data::new(store);

        // Found token
        let res = acme_challenge_handler(
            web::Path::from("test-token-123".to_string()),
            store_data.clone(),
        )
        .await
        .respond_to(&test::TestRequest::default().to_http_request());

        assert_eq!(res.status(), actix_web::http::StatusCode::OK);

        // Missing token
        let res_missing = acme_challenge_handler(
            web::Path::from("non-existent-token".to_string()),
            store_data,
        )
        .await
        .respond_to(&test::TestRequest::default().to_http_request());

        assert_eq!(res_missing.status(), actix_web::http::StatusCode::NOT_FOUND);
    }

    #[actix_web::test]
    async fn test_get_ssl_config_handler() {
        let db = Arc::new(SslDatabase::new_in_memory().unwrap());
        let db_data = web::Data::new(db);

        let res = get_ssl_config(db_data)
            .await
            .respond_to(&test::TestRequest::default().to_http_request());

        assert_eq!(res.status(), actix_web::http::StatusCode::OK);
    }
}
