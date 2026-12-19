use chrono::Utc;
use std::sync::Arc;
use tokio::time::{sleep, Duration};

use super::db::{DomainCertificate, SslConfig, SslDatabase};
use super::AcmeChallengeKind;
use crate::dns::service::DnsService;
use crate::jobs::{JobManager, JobTaskPayload};

/// What a renewal job must repeat from the original issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalRequest {
    pub domain: String,
    pub email: String,
    pub challenge: AcmeChallengeKind,
    pub per_domain: bool,
}

/// `Some` when the certificate should be renewed now.
pub fn renewal_request(config: &SslConfig, now: i64) -> Option<RenewalRequest> {
    if !(config.enabled && config.mode == "lets_encrypt" && config.auto_renew) {
        return None;
    }
    let expires_at = config.expires_at?;
    if expires_at - now >= 30 * 86400 {
        return None;
    }
    Some(RenewalRequest {
        domain: config.domain.clone()?,
        email: config.email.clone()?,
        challenge: AcmeChallengeKind::from_stored(&config.challenge),
        per_domain: false,
    })
}

/// Returns renewal requests for per-domain Let's Encrypt certificates that are due (< 30 days left).
pub fn domain_renewal_requests(certs: &[DomainCertificate], now: i64) -> Vec<RenewalRequest> {
    certs
        .iter()
        .filter_map(|cert| {
            if !(cert.mode == "lets_encrypt" && cert.auto_renew) {
                return None;
            }
            let expires_at = cert.expires_at?;
            if expires_at - now >= 30 * 86400 {
                return None;
            }
            let email = cert
                .email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())?;
            Some(RenewalRequest {
                domain: cert.domain.clone(),
                email: email.to_string(),
                challenge: AcmeChallengeKind::from_stored(&cert.challenge),
                per_domain: true,
            })
        })
        .collect()
}

pub fn start_renewal_daemon(
    ssl_db: Arc<SslDatabase>,
    job_manager: Arc<JobManager>,
    dns: Arc<DnsService>,
) {
    tokio::spawn(async move {
        // Initial grace period on startup
        sleep(Duration::from_secs(60)).await;

        loop {
            let now = Utc::now().timestamp();
            if let Ok(config) = ssl_db.get_config() {
                if let Some(request) = renewal_request(&config, now) {
                    log::info!(
                        "SSL certificate for domain {:?} is due for renewal ({}). Triggering auto-renewal...",
                        config.domain,
                        request.challenge.as_str()
                    );
                    match job_manager
                        .enqueue_job(
                            "acme_certificate_renew",
                            JobTaskPayload::AcmeIssueCertificate {
                                domain: request.domain,
                                email: request.email,
                                challenge: request.challenge,
                                dns: Some(dns.clone()),
                                per_domain: request.per_domain,
                            },
                        )
                        .await
                    {
                        Ok(job_id) => log::info!("Queued ACME auto-renewal job: {}", job_id),
                        Err(e) => log::error!("Failed to enqueue ACME renewal job: {}", e),
                    }
                } else if config.enabled
                    && config.mode == "lets_encrypt"
                    && config.auto_renew
                    && config.expires_at.is_some_and(|e| e - now < 30 * 86400)
                {
                    log::warn!("Cannot auto-renew ACME cert: domain or email missing in config");
                }
            }

            if let Ok(certs) = ssl_db.list_certificates() {
                for request in domain_renewal_requests(&certs, now) {
                    log::info!(
                        "SNI domain certificate for '{}' is due for renewal ({}). Triggering auto-renewal...",
                        request.domain,
                        request.challenge.as_str()
                    );
                    match job_manager
                        .enqueue_job(
                            "acme_certificate_renew",
                            JobTaskPayload::AcmeIssueCertificate {
                                domain: request.domain,
                                email: request.email,
                                challenge: request.challenge,
                                dns: Some(dns.clone()),
                                per_domain: true,
                            },
                        )
                        .await
                    {
                        Ok(job_id) => {
                            log::info!("Queued per-domain ACME auto-renewal job: {}", job_id)
                        }
                        Err(e) => {
                            log::error!("Failed to enqueue per-domain ACME renewal job: {}", e)
                        }
                    }
                }
            }

            // Check once every 24 hours
            sleep(Duration::from_secs(24 * 3600)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cert(
        id: &str,
        domain: &str,
        mode: &str,
        email: Option<&str>,
        challenge: &str,
        auto_renew: bool,
        expires_at: Option<i64>,
    ) -> DomainCertificate {
        DomainCertificate {
            id: id.into(),
            domain: domain.into(),
            mode: mode.into(),
            email: email.map(str::to_string),
            cert_path: "/tmp/cert.pem".into(),
            key_path: "/tmp/key.pem".into(),
            issuer: Some("Let's Encrypt".into()),
            expires_at,
            challenge: challenge.into(),
            auto_renew,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn domain_renewal_requests_filters_due_lets_encrypt_certs() {
        let now = 1_000_000;
        let certs = vec![
            // Due http-01 -> included
            sample_cert(
                "1",
                "app.example.com",
                "lets_encrypt",
                Some("ops@example.com"),
                "http-01",
                true,
                Some(now + 10 * 86400),
            ),
            // Due dns-01 wildcard -> included with dns-01 preserved
            sample_cert(
                "2",
                "*.example.com",
                "lets_encrypt",
                Some("  admin@example.com  "),
                "dns-01",
                true,
                Some(now + 5 * 86400),
            ),
            // Fresh (>= 30 days) -> ignored
            sample_cert(
                "3",
                "fresh.example.com",
                "lets_encrypt",
                Some("ops@example.com"),
                "http-01",
                true,
                Some(now + 45 * 86400),
            ),
            // Self-signed -> ignored
            sample_cert(
                "4",
                "self.example.com",
                "self_signed",
                Some("ops@example.com"),
                "http-01",
                true,
                Some(now + 5 * 86400),
            ),
            // auto_renew=false -> ignored
            sample_cert(
                "5",
                "manual.example.com",
                "lets_encrypt",
                Some("ops@example.com"),
                "http-01",
                false,
                Some(now + 5 * 86400),
            ),
            // Missing or blank email -> ignored
            sample_cert(
                "6",
                "noemail.example.com",
                "lets_encrypt",
                None,
                "http-01",
                true,
                Some(now + 5 * 86400),
            ),
            sample_cert(
                "7",
                "blankemail.example.com",
                "lets_encrypt",
                Some("   "),
                "http-01",
                true,
                Some(now + 5 * 86400),
            ),
        ];

        let reqs = domain_renewal_requests(&certs, now);
        assert_eq!(
            reqs,
            vec![
                RenewalRequest {
                    domain: "app.example.com".into(),
                    email: "ops@example.com".into(),
                    challenge: AcmeChallengeKind::Http01,
                    per_domain: true,
                },
                RenewalRequest {
                    domain: "*.example.com".into(),
                    email: "admin@example.com".into(),
                    challenge: AcmeChallengeKind::Dns01,
                    per_domain: true,
                },
            ]
        );
    }
}
