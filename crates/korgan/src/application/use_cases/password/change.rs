//! Authenticated password change use case implementation.

use std::sync::Arc;

use validator::Validate;

use crate::application::dto::ChangePasswordCommand;
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{
    SESSION_BLACKLIST_TTL, blacklist_sessions_best_effort,
};
use crate::application::workers::EventBus;
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog};
use crate::domain::errors::FieldViolation;
use crate::domain::value_objects::RawPassword;
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{SessionRepository, UserRepository};
use crate::ports::services::{HibpClient, PasswordHasher};

/// Coordinates authenticated password changes.
#[derive(Clone)]
pub struct ChangePasswordUseCase {
    user_repo: Arc<dyn UserRepository>,
    session_repo: Arc<dyn SessionRepository>,
    password_hasher: Arc<dyn PasswordHasher>,
    token_store: Arc<dyn TokenStore>,
    hibp_client: Arc<dyn HibpClient>,
    event_bus: EventBus,
    history_depth: u16,
}

impl std::fmt::Debug for ChangePasswordUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangePasswordUseCase")
            .field("history_depth", &self.history_depth)
            .finish_non_exhaustive()
    }
}

impl ChangePasswordUseCase {
    /// Creates a new [`ChangePasswordUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        session_repo: Arc<dyn SessionRepository>,
        password_hasher: Arc<dyn PasswordHasher>,
        token_store: Arc<dyn TokenStore>,
        hibp_client: Arc<dyn HibpClient>,
        event_bus: EventBus,
        history_depth: u16,
    ) -> Self {
        Self {
            user_repo,
            session_repo,
            password_hasher,
            token_store,
            hibp_client,
            event_bus,
            history_depth,
        }
    }

    /// Changes the user's password after verifying their current password.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::InvalidCredentials`] if current password is wrong,
    /// [`AppError::Validation`] if new password was breached or recently used,
    /// or [`AppError::Unauthenticated`].
    pub async fn execute(&self, cmd: ChangePasswordCommand) -> Result<(), AppError> {
        cmd.validate()?;

        let user = self
            .user_repo
            .find_by_id(&cmd.user_id)
            .await?
            .ok_or(AppError::Unauthenticated)?;

        let raw_current = RawPassword::new(&cmd.current_password)?;
        let is_valid = if let Some(hash) = &user.password_hash {
            self.password_hasher
                .verify_password(&raw_current, hash)
                .await?
        } else {
            let _ = self
                .password_hasher
                .verify_against_dummy_hash(&raw_current)
                .await;
            false
        };

        if !is_valid {
            self.event_bus
                .record_audit(AuditLog::new(
                    Some(user.id),
                    cmd.ip_address,
                    cmd.user_agent.clone(),
                    cmd.request_id,
                    audit_events::PASSWORD_CHANGED,
                    AuditEventStatus::Failure,
                    serde_json::json!({ "reason": "invalid_current_password" }),
                ))
                .await;
            return Err(AppError::InvalidCredentials);
        }

        let raw_new = RawPassword::new(&cmd.new_password)?;

        if self.hibp_client.is_password_breached(&raw_new).await? {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "new_password",
                "this password has appeared in a known data breach and cannot be used",
            )]));
        }

        if let Some(ref current_hash) = user.password_hash
            && self
                .password_hasher
                .verify_password(&raw_new, current_hash)
                .await?
        {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "new_password",
                "new password cannot be the same as your current password",
            )]));
        }

        let history = self
            .user_repo
            .get_password_history(&user.id, u32::from(self.history_depth))
            .await?;

        let mut matched_history = false;
        for hist_hash in history {
            if self
                .password_hasher
                .verify_password(&raw_new, &hist_hash)
                .await?
            {
                matched_history = true;
            }
        }
        if matched_history {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "new_password",
                format!(
                    "cannot reuse any of your last {} passwords",
                    self.history_depth
                ),
            )]));
        }

        let new_hash = self.password_hasher.hash_password(&raw_new).await?;
        let audit = AuditLog::new(
            Some(user.id),
            cmd.ip_address,
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::PASSWORD_CHANGED,
            AuditEventStatus::Success,
            serde_json::json!({}),
        );

        // The password change, session revocation and audit entry commit in ONE
        // transaction; the Redis blacklist sync follows.
        let revoked_ids = self
            .event_bus
            .audited(
                async {
                    self.user_repo
                        .update_password(&user.id, &new_hash, self.history_depth)
                        .await?;

                    let ids = self
                        .session_repo
                        .revoke_all_user_sessions(
                            &user.id,
                            cmd.current_session_id.as_ref(),
                            "password_changed",
                        )
                        .await?;
                    Ok::<_, AppError>(ids)
                },
                audit,
            )
            .await?;

        blacklist_sessions_best_effort(
            self.token_store.clone(),
            &revoked_ids,
            SESSION_BLACKLIST_TTL,
        )
        .await;

        Ok(())
    }
}
