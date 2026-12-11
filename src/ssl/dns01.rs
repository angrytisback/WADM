//! DNS-01 validation: publish the ACME TXT record through the connected DNS
//! provider and always remove it again.

use crate::dns::{in_zone, normalize_name, DesiredRecord, DnsError, DnsProvider, RecordType};
use std::future::Future;
use std::sync::{Arc, Mutex};

/// TTL of the validation record; short so a retry sees fresh data.
pub const CHALLENGE_TTL: u32 = 60;

/// `_acme-challenge.<name>`; a wildcard identifier validates at its base name.
pub fn challenge_record_name(identifier: &str) -> String {
    let base = identifier.trim().trim_start_matches("*.");
    let base =
        normalize_name(base).unwrap_or_else(|_| base.trim_end_matches('.').to_ascii_lowercase());
    format!("_acme-challenge.{base}")
}

/// Creates the validation TXT record and returns its id. Refuses identifiers
/// outside `zone`, so a bad order can never write somewhere else.
pub async fn present(
    provider: &dyn DnsProvider,
    zone_id: &str,
    zone: &str,
    identifier: &str,
    key_authorization_digest: &str,
) -> Result<String, DnsError> {
    let name = challenge_record_name(identifier);
    if !in_zone(&name, zone) {
        return Err(DnsError::Invalid(format!(
            "'{identifier}' is not inside the DNS zone '{zone}'"
        )));
    }
    let record = DesiredRecord {
        rtype: RecordType::Txt,
        name,
        content: key_authorization_digest.to_string(),
        ttl: CHALLENGE_TTL,
        priority: None,
        proxied: false,
    };
    Ok(provider.create_record(zone_id, &record).await?.id)
}

/// Removes a validation record. Already gone counts as success; other failures
/// are logged because they must never mask the outcome of the issuance.
pub async fn cleanup(provider: &dyn DnsProvider, zone_id: &str, record_id: &str) {
    match provider.delete_record(zone_id, record_id).await {
        Ok(()) | Err(DnsError::NotFound(_)) => {}
        Err(e) => log::warn!("Could not remove ACME validation record {record_id}: {e}"),
    }
}

/// Runs `f` with a list that collects the ids of the records it presents, then
/// deletes every one of them whether `f` succeeded or failed.
pub async fn run_with_cleanup<T, F, Fut>(
    provider: &dyn DnsProvider,
    zone_id: &str,
    f: F,
) -> Result<T, String>
where
    F: FnOnce(Arc<Mutex<Vec<String>>>) -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let ids = Arc::new(Mutex::new(Vec::new()));
    let result = f(ids.clone()).await;
    let presented: Vec<String> = ids.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for id in presented {
        cleanup(provider, zone_id, &id).await;
    }
    result
}
