//! Cryptographic audit log chain integrity verification use case.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::application::error::AppError;
use crate::ports::repositories::AuditLogRepository;

/// Details of a broken cryptographic audit link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenAuditLink {
    /// Zero-based position in chronological chain.
    pub record_index: usize,
    /// Unique identifier of the corrupted audit log entry.
    pub log_id: String,
    /// Reason why verification failed.
    pub reason: String,
}

/// Outcome of the cryptographic audit chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditVerificationResult {
    /// Entire chain is mathematically verified.
    Valid {
        /// Number of verified records in the chain.
        verified_count: usize,
    },
    /// A broken link or tampered entry was detected.
    Corrupted(BrokenAuditLink),
}

/// Use case that sequentially traverses `audit_logs` and verifies hashes.
#[derive(Clone)]
pub struct VerifyAuditChainUseCase {
    audit_repo: Arc<dyn AuditLogRepository>,
}

impl std::fmt::Debug for VerifyAuditChainUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyAuditChainUseCase").finish()
    }
}

impl VerifyAuditChainUseCase {
    /// Creates a new [`VerifyAuditChainUseCase`].
    #[must_use]
    pub fn new(audit_repo: Arc<dyn AuditLogRepository>) -> Self {
        Self { audit_repo }
    }

    /// Verifies the cryptographic chain across all audit entries from genesis in bounded pages.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] if retrieving the audit log entries fails.
    pub async fn execute(&self) -> Result<AuditVerificationResult, AppError> {
        const PAGE_SIZE: u32 = 1_000;

        let mut expected_prev: Option<String> = None;
        let mut prev_created_at: Option<DateTime<Utc>> = None;
        let mut verified_count: usize = 0;
        let mut offset: u64 = 0;

        loop {
            let page = self
                .audit_repo
                .list_chronological_paginated(PAGE_SIZE, offset)
                .await?;
            let page_len = page.len();
            if page_len == 0 {
                break;
            }

            let state = tokio::task::spawn_blocking(move || {
                let mut prev = expected_prev;
                let mut prev_ts = prev_created_at;
                let mut count = verified_count;

                for entry in page {
                    if let Some(prev_time) = prev_ts
                        && entry.created_at < prev_time
                    {
                        return Err(BrokenAuditLink {
                            record_index: count,
                            log_id: entry.id.to_string(),
                            reason: format!(
                                "Monotonic timestamp violation at record index {count}: record timestamp {} is earlier than previous record timestamp {}",
                                entry.created_at, prev_time
                            ),
                        });
                    }

                    if !entry.verify_integrity(prev.as_deref()) {
                        return Err(BrokenAuditLink {
                            record_index: count,
                            log_id: entry.id.to_string(),
                            reason: format!(
                                "Hash mismatch or broken link at record index {count}: expected prev_hash {:?}, recorded prev_hash {:?}",
                                prev.as_deref(),
                                entry.prev_hash
                            ),
                        });
                    }

                    prev = entry.entry_hash;
                    prev_ts = Some(entry.created_at);
                    count += 1;
                }

                Ok((prev, prev_ts, count))
            })
            .await
            .map_err(|e| AppError::internal("audit chain verification task failed", e))?;

            match state {
                Ok((next_prev, next_ts, next_count)) => {
                    expected_prev = next_prev;
                    prev_created_at = next_ts;
                    verified_count = next_count;
                }
                Err(broken) => return Ok(AuditVerificationResult::Corrupted(broken)),
            }

            if page_len < usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX) {
                break;
            }
            offset = offset.saturating_add(u64::from(PAGE_SIZE));
        }

        // Prometheus gauges require f64; audit chains are well below 2^53 records.
        #[allow(clippy::cast_precision_loss)]
        metrics::gauge!("korgan_audit_chain_length").set(verified_count as f64);

        Ok(AuditVerificationResult::Valid { verified_count })
    }
}
