use chrono::{Duration, Utc};
use instant_acme::{
    Account, AccountCredentials, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    RetryPolicy,
};
use rcgen::{CertificateParams, KeyPair};
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

use super::{dns01, get_cert_paths, get_certs_dir, AcmeChallengeKind, AcmeChallengeStore};
use crate::dns::DnsProvider;
use std::sync::Arc;
use std::time::Duration as StdDuration;

pub struct AcmeIssueResult {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub domain: String,
    pub expires_at: i64,
}

/// ACME directory: `WADM_ACME_DIRECTORY_URL` (private CA / test server such as Pebble) wins, then
/// `WADM_ACME_STAGING=1`, otherwise Let's Encrypt production.
fn acme_directory_url() -> String {
    if let Ok(url) = std::env::var("WADM_ACME_DIRECTORY_URL") {
        let url = url.trim();
        if !url.is_empty() {
            return url.to_string();
        }
    }
    if std::env::var("WADM_ACME_STAGING").unwrap_or_default() == "1" {
        LetsEncrypt::Staging.url().to_string()
    } else {
        LetsEncrypt::Production.url().to_string()
    }
}

/// Account builder that trusts the extra root in `WADM_ACME_CA_FILE` (PEM) when set, for ACME
/// servers that use a private PKI.
fn acme_account_builder() -> Result<instant_acme::AccountBuilder, instant_acme::Error> {
    match std::env::var("WADM_ACME_CA_FILE") {
        Ok(path) if !path.trim().is_empty() => Account::builder_with_root(path.trim()),
        _ => Account::builder(),
    }
}

/// What DNS-01 needs: the provider and the zone the identifier lives in.
pub struct Dns01Context {
    pub provider: Arc<dyn DnsProvider>,
    pub zone_id: String,
    pub zone_name: String,
    /// Extra wait after the record is visible at the provider, for resolvers to catch up.
    pub grace: StdDuration,
}

/// Waits until the provider lists a TXT record with `content` under `name`.
async fn wait_until_visible(ctx: &Dns01Context, name: &str, content: &str) -> Result<(), String> {
    for _ in 0..30 {
        let records = ctx
            .provider
            .list_records(&ctx.zone_id)
            .await
            .map_err(|e| e.to_string())?;
        if records
            .iter()
            .any(|r| r.name == name && r.content.trim_matches('"') == content)
        {
            tokio::time::sleep(ctx.grace).await;
            return Ok(());
        }
        tokio::time::sleep(StdDuration::from_secs(2)).await;
    }
    Err("The DNS validation record did not appear at the DNS provider in time".to_string())
}

pub async fn issue_letsencrypt_certificate<F>(
    domain: &str,
    email: &str,
    challenge: AcmeChallengeKind,
    dns: Option<Dns01Context>,
    challenge_store: &AcmeChallengeStore,
    progress_cb: F,
) -> Result<AcmeIssueResult, String>
where
    F: Fn(i32, &str) + Send + Sync,
{
    let (cert_path, key_path) = get_cert_paths();
    issue_letsencrypt_certificate_to_paths(
        domain,
        email,
        challenge,
        challenge_store,
        dns.as_ref(),
        cert_path,
        key_path,
        progress_cb,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn issue_letsencrypt_certificate_to_paths<F>(
    domain: &str,
    email: &str,
    challenge: AcmeChallengeKind,
    challenge_store: &AcmeChallengeStore,
    dns: Option<&Dns01Context>,
    cert_path: PathBuf,
    key_path: PathBuf,
    log_fn: F,
) -> Result<AcmeIssueResult, String>
where
    F: Fn(i32, &str) + Send + Sync,
{
    let progress_cb = log_fn;
    let domain = domain.trim();
    if domain.is_empty() {
        return Err("Domain name cannot be empty".to_string());
    }

    let email = email.trim();
    if email.is_empty() {
        return Err("Email address cannot be empty".to_string());
    }

    let is_wildcard = domain.starts_with("*.");
    if is_wildcard && challenge != AcmeChallengeKind::Dns01 {
        return Err("Wildcard certificates require the DNS-01 challenge".to_string());
    }
    if challenge == AcmeChallengeKind::Dns01 && dns.is_none() {
        return Err("DNS-01 needs a connected DNS provider".to_string());
    }

    progress_cb(10, "Connecting to Let's Encrypt directory...");

    let directory_url = acme_directory_url();

    let certs_dir = get_certs_dir();
    let account_file = certs_dir.join("account.json");

    let account = if account_file.exists() {
        progress_cb(15, "Loading existing ACME account credentials...");
        match std::fs::read_to_string(&account_file) {
            Ok(content) => match serde_json::from_str::<AccountCredentials>(&content) {
                Ok(creds) => {
                    match acme_account_builder()
                        .map_err(|e| format!("Failed to create AccountBuilder: {}", e))?
                        .from_credentials(creds)
                        .await
                    {
                        Ok(acc) => Some(acc),
                        Err(e) => {
                            log::warn!("Failed to resume ACME account: {}. Creating new one.", e);
                            None
                        }
                    }
                }
                Err(_) => None,
            },
            Err(_) => None,
        }
    } else {
        None
    };

    let account = match account {
        Some(acc) => acc,
        None => {
            progress_cb(20, "Registering new ACME account with Let's Encrypt...");
            let mailto = format!("mailto:{}", email);
            let (new_account, credentials) = acme_account_builder()
                .map_err(|e| format!("Failed to create AccountBuilder: {}", e))?
                .create(
                    &NewAccount {
                        contact: &[&mailto],
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    directory_url,
                    None,
                )
                .await
                .map_err(|e| format!("Failed to register ACME account: {}", e))?;

            if let Ok(creds_json) = serde_json::to_string(&credentials) {
                let _ = std::fs::write(&account_file, creds_json);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &account_file,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
            new_account
        }
    };

    progress_cb(35, &format!("Creating ACME order for domain: {}", domain));
    let identifier = Identifier::Dns(domain.to_string());
    let new_order = NewOrder::new(std::slice::from_ref(&identifier));
    let mut order = account
        .new_order(&new_order)
        .await
        .map_err(|e| format!("Failed to create ACME order: {}", e))?;

    match challenge {
        AcmeChallengeKind::Http01 => {
            progress_cb(50, "Setting up HTTP-01 challenge authorizations...");
            let mut tokens_to_clean = Vec::new();

            {
                let mut authorizations = order.authorizations();
                while let Some(auth_res) = authorizations.next().await {
                    let mut auth =
                        auth_res.map_err(|e| format!("Failed to fetch authorization: {}", e))?;

                    if let Some(mut chal) = auth.challenge(ChallengeType::Http01) {
                        let token = chal.token.clone();
                        let key_auth = chal.key_authorization().as_str().to_string();

                        tokens_to_clean.push(token.clone());
                        challenge_store
                            .write()
                            .await
                            .insert(token.clone(), key_auth);

                        progress_cb(
                            60,
                            &format!(
                                "HTTP-01 challenge active on /.well-known/acme-challenge/{}",
                                token
                            ),
                        );

                        chal.set_ready()
                            .await
                            .map_err(|e| format!("Failed to signal challenge readiness: {}", e))?;
                    }
                }
            }

            progress_cb(70, "Awaiting challenge verification by Let's Encrypt...");
            let validation = order
                .poll_ready(&RetryPolicy::default())
                .await
                .map_err(|e| format!("ACME challenge validation failed: {}", e));

            // Cleanup challenge store, whatever the outcome
            {
                let mut store = challenge_store.write().await;
                for t in &tokens_to_clean {
                    store.remove(t);
                }
            }
            validation?;
        }
        AcmeChallengeKind::Dns01 => {
            let ctx = dns.ok_or("DNS-01 needs a connected DNS provider")?;
            progress_cb(50, "Setting up DNS-01 challenge records...");
            let order_ref = &mut order;
            let progress = &progress_cb;
            let ctx_ref = ctx;
            // The records are removed again whether validation succeeds or not.
            dns01::run_with_cleanup(ctx.provider.as_ref(), &ctx.zone_id, |ids| async move {
                {
                    let mut authorizations = order_ref.authorizations();
                    while let Some(auth_res) = authorizations.next().await {
                        let mut auth = auth_res
                            .map_err(|e| format!("Failed to fetch authorization: {}", e))?;
                        let Some(mut chal) = auth.challenge(ChallengeType::Dns01) else {
                            return Err(
                                "Let's Encrypt did not offer the DNS-01 challenge".to_string()
                            );
                        };
                        let identifier = chal.identifier().to_string();
                        let digest = chal.key_authorization().dns_value();
                        let record_id = dns01::present(
                            ctx_ref.provider.as_ref(),
                            &ctx_ref.zone_id,
                            &ctx_ref.zone_name,
                            &identifier,
                            &digest,
                        )
                        .await
                        .map_err(|e| format!("Could not create the DNS validation record: {e}"))?;
                        ids.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(record_id);

                        progress(
                            60,
                            &format!(
                                "DNS-01 record published at {}",
                                dns01::challenge_record_name(&identifier)
                            ),
                        );
                        wait_until_visible(
                            ctx_ref,
                            &dns01::challenge_record_name(&identifier),
                            &digest,
                        )
                        .await?;
                        chal.set_ready()
                            .await
                            .map_err(|e| format!("Failed to signal challenge readiness: {}", e))?;
                    }
                }
                progress(70, "Awaiting challenge verification by Let's Encrypt...");
                order_ref
                    .poll_ready(&RetryPolicy::default())
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("ACME challenge validation failed: {}", e))
            })
            .await?;
        }
    }

    progress_cb(
        80,
        "Validation successful! Generating CSR and private key...",
    );
    let key_pair = KeyPair::generate()
        .map_err(|e| format!("Failed to generate cryptographic key pair: {}", e))?;

    let params = CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| format!("Failed to configure CertificateParams: {}", e))?;

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("Failed to serialize CSR: {}", e))?;

    progress_cb(85, "Submitting CSR to finalize certificate order...");
    order
        .finalize_csr(csr.der())
        .await
        .map_err(|e| format!("Failed to finalize CSR with ACME server: {}", e))?;

    progress_cb(90, "Downloading issued certificate chain...");
    let cert_chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|e| format!("Failed to retrieve certificate chain: {}", e))?;

    let key_pem = key_pair.serialize_pem();

    {
        let mut f_cert = File::create(&cert_path)
            .map_err(|e| format!("Failed to write cert file at {:?}: {}", cert_path, e))?;
        f_cert
            .write_all(cert_chain_pem.as_bytes())
            .map_err(|e| format!("Failed to save certificate chain: {}", e))?;
    }

    {
        let mut f_key = File::create(&key_path)
            .map_err(|e| format!("Failed to write key file at {:?}: {}", key_path, e))?;
        f_key
            .write_all(key_pem.as_bytes())
            .map_err(|e| format!("Failed to save private key: {}", e))?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o644));
    }

    // Let's Encrypt certificates are valid for 90 days
    let expires_at = (Utc::now() + Duration::days(90)).timestamp();

    progress_cb(
        100,
        &format!(
            "Certificate for '{}' issued successfully! (Valid until: {})",
            domain,
            Utc::now() + Duration::days(90)
        ),
    );

    Ok(AcmeIssueResult {
        cert_path,
        key_path,
        domain: domain.to_string(),
        expires_at,
    })
}
