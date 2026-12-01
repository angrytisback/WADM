//! KVKK/GDPR user account lifecycle use cases:
//! - Self-service soft-deletion scheduling with grace period
//! - Cancellation of pending deletion within the grace period
//! - Machine-readable personal data export

use std::sync::Arc;

use chrono::Utc;

use crate::application::dto::{
    CancelDeletionCommand, DeletionScheduledResult, ExportUserDataCommand, ExportedAuditLog,
    ExportedOAuthAccount, ExportedPasskey, ExportedSession, ScheduleDeletionCommand,
    UserDataExportResult, UserProfileResult,
};
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{
    SESSION_BLACKLIST_TTL, blacklist_sessions_best_effort,
};
use crate::application::workers::EventBus;
use crate::domain::entities::{AccountStatus, AuditEventStatus, AuditLog, audit_events};
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{
    AuditLogRepository, OAuthAccountRepository, PasskeyRepository, SessionRepository,
    UserRepository,
};

/// Schedules an authenticated user's account for permanent deletion after a grace period.
#[derive(Clone)]
pub struct ScheduleDeletionUseCase {
    user_repo: Arc<dyn UserRepository>,
    session_repo: Arc<dyn SessionRepository>,
    token_store: Arc<dyn TokenStore>,
    event_bus: EventBus,
    grace_days: u32,
}

impl std::fmt::Debug for ScheduleDeletionUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScheduleDeletionUseCase")
            .field("grace_days", &self.grace_days)
            .finish_non_exhaustive()
    }
}

impl ScheduleDeletionUseCase {
    /// Creates a new [`ScheduleDeletionUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        session_repo: Arc<dyn SessionRepository>,
        token_store: Arc<dyn TokenStore>,
        event_bus: EventBus,
        grace_days: u32,
    ) -> Self {
        Self {
            user_repo,
            session_repo,
            token_store,
            event_bus,
            grace_days: grace_days.max(1),
        }
    }

    /// Transitions the account to `PendingDeletion`, revokes all other active sessions,
    /// and emits an `account_deletion_scheduled` audit log entry.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Conflict`] if the account is not currently `Active`, or
    /// [`AppError::Internal`] on storage/cache errors.
    pub async fn execute(
        &self,
        cmd: ScheduleDeletionCommand,
    ) -> Result<DeletionScheduledResult, AppError> {
        let now = Utc::now();
        let grace = crate::domain::time::try_days(i64::from(self.grace_days)).ok_or_else(|| {
            AppError::internal(
                "account deletion grace period is out of range",
                "grace_days exceeds the representable duration",
            )
        })?;
        let scheduled_at = crate::domain::time::saturating_add(now, grace);

        let audit = AuditLog::new(
            Some(cmd.user_id),
            cmd.ip_address,
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::ACCOUNT_DELETION_SCHEDULED,
            AuditEventStatus::Success,
            serde_json::json!({
                "deletion_scheduled_at": scheduled_at.to_rfc3339(),
                "grace_days": self.grace_days,
            }),
        );

        let revoked_ids = self
            .event_bus
            .audited(
                async {
                    let updated = self
                        .user_repo
                        .schedule_deletion(&cmd.user_id, scheduled_at, now)
                        .await?;
                    if !updated {
                        return Err(AppError::Conflict);
                    }
                    // Revoke all other sessions immediately; keep current session so the
                    // user may cancel deletion during the grace period if desired.
                    let ids = self
                        .session_repo
                        .revoke_all_user_sessions(
                            &cmd.user_id,
                            Some(&cmd.current_session_id),
                            "account_deletion_scheduled",
                        )
                        .await?;
                    Ok::<_, AppError>(ids)
                },
                audit,
            )
            .await?;

        if !revoked_ids.is_empty() {
            blacklist_sessions_best_effort(
                self.token_store.clone(),
                &revoked_ids,
                SESSION_BLACKLIST_TTL,
            )
            .await;
        }

        Ok(DeletionScheduledResult {
            status: AccountStatus::PendingDeletion,
            deletion_scheduled_at: scheduled_at,
            grace_days: self.grace_days,
        })
    }
}

/// Cancels a pending account deletion within the grace period and restores `Active` status.
#[derive(Clone)]
pub struct CancelDeletionUseCase {
    user_repo: Arc<dyn UserRepository>,
    event_bus: EventBus,
}

impl std::fmt::Debug for CancelDeletionUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancelDeletionUseCase")
            .finish_non_exhaustive()
    }
}

impl CancelDeletionUseCase {
    /// Creates a new [`CancelDeletionUseCase`].
    #[must_use]
    pub fn new(user_repo: Arc<dyn UserRepository>, event_bus: EventBus) -> Self {
        Self {
            user_repo,
            event_bus,
        }
    }

    /// Cancels scheduled deletion if the account is `PendingDeletion` and the
    /// grace period has not yet expired.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Conflict`] if the account is not pending deletion or
    /// the grace period has already elapsed.
    pub async fn execute(&self, cmd: CancelDeletionCommand) -> Result<UserProfileResult, AppError> {
        let now = Utc::now();
        let audit = AuditLog::new(
            Some(cmd.user_id),
            cmd.ip_address,
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::ACCOUNT_DELETION_CANCELLED,
            AuditEventStatus::Success,
            serde_json::json!({}),
        );

        self.event_bus
            .audited(
                async {
                    let cancelled = self.user_repo.cancel_deletion(&cmd.user_id, now).await?;
                    if !cancelled {
                        return Err(AppError::Conflict);
                    }
                    Ok::<(), AppError>(())
                },
                audit,
            )
            .await?;

        let user = self
            .user_repo
            .find_by_id(&cmd.user_id)
            .await?
            .ok_or(AppError::Unauthenticated)?;

        Ok(UserProfileResult {
            id: user.id,
            email: user.email.into_inner(),
            username: user
                .username
                .map(crate::domain::value_objects::Username::into_inner),
            status: user.status,
            mfa_enabled: user.mfa_enabled,
            created_at: user.created_at,
        })
    }
}

/// Exports all personal data held for an authenticated user in machine-readable JSON format.
#[derive(Clone)]
pub struct ExportUserDataUseCase {
    user_repo: Arc<dyn UserRepository>,
    session_repo: Arc<dyn SessionRepository>,
    passkey_repo: Arc<dyn PasskeyRepository>,
    oauth_repo: Arc<dyn OAuthAccountRepository>,
    audit_repo: Arc<dyn AuditLogRepository>,
    event_bus: EventBus,
}

/// Collects every page of a paginated listing, up to `max_records`.
///
/// Returns the records and whether the listing was cut at the cap (so the export can say so
/// instead of silently omitting data).
async fn collect_pages<T, F, Fut>(
    page_size: u32,
    max_records: usize,
    mut fetch: F,
) -> Result<(Vec<T>, bool), crate::ports::errors::PortError>
where
    F: FnMut(u32, u64) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<T>, crate::ports::errors::PortError>>,
{
    let mut out: Vec<T> = Vec::new();
    let mut offset: u64 = 0;
    loop {
        let page = fetch(page_size, offset).await?;
        let received = page.len();
        let remaining = max_records.saturating_sub(out.len());
        if received > remaining {
            out.extend(page.into_iter().take(remaining));
            return Ok((out, true));
        }
        out.extend(page);
        if received < usize::try_from(page_size).unwrap_or(usize::MAX) {
            return Ok((out, false));
        }
        if out.len() >= max_records {
            return Ok((out, true));
        }
        offset = offset.saturating_add(u64::try_from(received).unwrap_or(u64::MAX));
    }
}

impl std::fmt::Debug for ExportUserDataUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportUserDataUseCase")
            .finish_non_exhaustive()
    }
}

impl ExportUserDataUseCase {
    /// Page size used while collecting sessions / audit entries.
    const EXPORT_PAGE_SIZE: u32 = 1_000;
    /// Hard cap per record kind; beyond it the export is flagged `truncated` (never silent).
    const EXPORT_MAX_RECORDS: usize = 50_000;

    /// Creates a new [`ExportUserDataUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        session_repo: Arc<dyn SessionRepository>,
        passkey_repo: Arc<dyn PasskeyRepository>,
        oauth_repo: Arc<dyn OAuthAccountRepository>,
        audit_repo: Arc<dyn AuditLogRepository>,
        event_bus: EventBus,
    ) -> Self {
        Self {
            user_repo,
            session_repo,
            passkey_repo,
            oauth_repo,
            audit_repo,
            event_bus,
        }
    }

    /// Collects profile, sessions, passkeys, OAuth links, and audit trail for the caller.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Unauthenticated`] if the user does not exist, or
    /// [`AppError::Internal`] on storage failure.
    pub async fn execute(
        &self,
        cmd: ExportUserDataCommand,
    ) -> Result<UserDataExportResult, AppError> {
        let user = self
            .user_repo
            .find_by_id(&cmd.user_id)
            .await?
            .ok_or(AppError::Unauthenticated)?;

        let (sessions, sessions_truncated) = collect_pages(
            Self::EXPORT_PAGE_SIZE,
            Self::EXPORT_MAX_RECORDS,
            |limit, offset| {
                self.session_repo
                    .list_by_user_id(&cmd.user_id, limit, offset)
            },
        )
        .await?;
        let passkeys = self.passkey_repo.list_by_user_id(&cmd.user_id).await?;
        let oauth_accounts = self.oauth_repo.list_by_user_id(&cmd.user_id).await?;
        let (audit_logs, audit_truncated) = collect_pages(
            Self::EXPORT_PAGE_SIZE,
            Self::EXPORT_MAX_RECORDS,
            |limit, offset| self.audit_repo.list_by_user_id(&cmd.user_id, limit, offset),
        )
        .await?;
        let truncated = sessions_truncated || audit_truncated;

        self.event_bus
            .record_audit(AuditLog::new(
                Some(cmd.user_id),
                cmd.ip_address,
                cmd.user_agent,
                cmd.request_id,
                audit_events::ACCOUNT_DATA_EXPORTED,
                AuditEventStatus::Success,
                serde_json::json!({
                    "sessions_count": sessions.len(),
                    "passkeys_count": passkeys.len(),
                    "oauth_accounts_count": oauth_accounts.len(),
                    "audit_logs_count": audit_logs.len(),
                    "truncated": truncated,
                }),
            ))
            .await;

        Ok(UserDataExportResult {
            exported_at: Utc::now(),
            truncated,
            profile: UserProfileResult {
                id: user.id,
                email: user.email.into_inner(),
                username: user
                    .username
                    .map(crate::domain::value_objects::Username::into_inner),
                status: user.status,
                mfa_enabled: user.mfa_enabled,
                created_at: user.created_at,
            },
            sessions: sessions
                .into_iter()
                .map(|s| ExportedSession {
                    id: s.id.to_string(),
                    ip_address: s.ip_address.to_string(),
                    user_agent: s.user_agent,
                    device_name: s.device_name,
                    amr: s.amr.into_iter().map(|m| m.into_owned()).collect(),
                    created_at: s.created_at,
                    last_active_at: s.last_active_at,
                    expires_at: s.expires_at,
                    revoked_at: s.revoked_at,
                })
                .collect(),
            passkeys: passkeys
                .into_iter()
                .map(|p| ExportedPasskey {
                    id: p.id.to_string(),
                    name: p.name,
                    last_used_at: p.last_used_at,
                    created_at: p.created_at,
                })
                .collect(),
            oauth_accounts: oauth_accounts
                .into_iter()
                .map(|o| ExportedOAuthAccount {
                    id: o.id.to_string(),
                    provider: o.provider.as_str().to_owned(),
                    provider_user_id: o.provider_user_id,
                    created_at: o.created_at,
                })
                .collect(),
            audit_logs: audit_logs
                .into_iter()
                .map(|a| ExportedAuditLog {
                    id: a.id.to_string(),
                    event_type: a.event_type,
                    event_status: a.event_status.as_str().to_owned(),
                    actor_ip: a.actor_ip.map(|ip| ip.to_string()),
                    user_agent: a.user_agent,
                    metadata: a.metadata,
                    created_at: a.created_at,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::collect_pages;

    #[tokio::test]
    async fn collect_pages_returns_everything_across_pages()
    -> Result<(), Box<dyn std::error::Error>> {
        let all: Vec<u32> = (0..2_500).collect();
        let (got, truncated) = collect_pages(1_000, 50_000, |limit, offset| {
            let all = all.clone();
            async move {
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(all.len());
                let end = start
                    .saturating_add(usize::try_from(limit).unwrap_or(usize::MAX))
                    .min(all.len());
                Ok(all.get(start..end).unwrap_or_default().to_vec())
            }
        })
        .await?;
        assert_eq!(got, all);
        assert!(!truncated);
        Ok(())
    }

    #[tokio::test]
    async fn collect_pages_flags_truncation_instead_of_dropping_silently()
    -> Result<(), Box<dyn std::error::Error>> {
        let all: Vec<u32> = (0..5_000).collect();
        let (got, truncated) = collect_pages(1_000, 2_000, |limit, offset| {
            let all = all.clone();
            async move {
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(all.len());
                let end = start
                    .saturating_add(usize::try_from(limit).unwrap_or(usize::MAX))
                    .min(all.len());
                Ok(all.get(start..end).unwrap_or_default().to_vec())
            }
        })
        .await?;
        assert!(truncated, "hitting the cap must be reported");
        assert_eq!(got.len(), 2_000);
        Ok(())
    }
}
