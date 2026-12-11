use chrono::Utc;
use std::sync::Arc;
use tokio::time::{sleep, Duration};

use super::db::{SslConfig, SslDatabase};
use super::AcmeChallengeKind;
use crate::dns::service::DnsService;
use crate::jobs::{JobManager, JobTaskPayload};

/// What a renewal job must repeat from the original issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalRequest {
    pub domain: String,
    pub email: String,
    pub challenge: AcmeChallengeKind,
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
    })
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
            if let Ok(config) = ssl_db.get_config() {
                if let Some(request) = renewal_request(&config, Utc::now().timestamp()) {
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
                    && config
                        .expires_at
                        .is_some_and(|e| e - Utc::now().timestamp() < 30 * 86400)
                {
                    log::warn!("Cannot auto-renew ACME cert: domain or email missing in config");
                }
            }

            // Check once every 24 hours
            sleep(Duration::from_secs(24 * 3600)).await;
        }
    });
}
