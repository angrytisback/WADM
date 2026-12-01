//! Password reset completion use case implementation.

use std::sync::Arc;

use validator::Validate;

use crate::application::dto::ResetPasswordCommand;
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{
    SESSION_BLACKLIST_TTL, blacklist_sessions_best_effort, hash_token,
};
use crate::application::workers::EventBus;
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog};
use crate::domain::errors::FieldViolation;
use crate::domain::value_objects::{RawPassword, UserId};
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{SessionRepository, UserRepository};
use crate::ports::services::{HibpClient, PasswordHasher};

/// Default number of previous passwords tracked to prevent reuse.
pub const DEFAULT_PASSWORD_HISTORY_DEPTH: u16 = 5;

/// Coordinates password reset via verified token with reuse checks.
#[derive(Clone)]
pub struct ResetPasswordUseCase {
    user_repo: Arc<dyn UserRepository>,
    session_repo: Arc<dyn SessionRepository>,
    password_hasher: Arc<dyn PasswordHasher>,
    token_store: Arc<dyn TokenStore>,
    hibp_client: Arc<dyn HibpClient>,
    event_bus: EventBus,
    history_depth: u16,
}

impl std::fmt::Debug for ResetPasswordUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetPasswordUseCase")
            .field("history_depth", &self.history_depth)
            .finish_non_exhaustive()
    }
}

impl ResetPasswordUseCase {
    /// Creates a new [`ResetPasswordUseCase`].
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

    /// Resets the user's password, invalidates active sessions, and records history.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::TokenInvalid`] if the token is invalid or expired,
    /// [`AppError::Validation`] if password was breached or recently used,
    /// or [`AppError::NotFound`].
    pub async fn execute(&self, cmd: ResetPasswordCommand) -> Result<(), AppError> {
        cmd.validate()?;

        let raw_password = RawPassword::new(&cmd.new_password)?;

        let token_hash = hash_token(&cmd.token);
        let key = format!("reset_password:{token_hash}");

        // Cheap, non-consuming existence check first: an unauthenticated caller with a bogus
        // token must not be able to trigger an outbound HIBP request (resource amplification
        // against the third party and our own connection budget). The token is only consumed
        // after the breach screening so a rejected password does not burn a valid link.
        if self.token_store.get_token(&key).await?.is_none() {
            return Err(AppError::TokenInvalid);
        }

        // Prevent a single valid reset token from amplifying concurrent HIBP requests.
        let inflight_key = format!("reset_inflight:{token_hash}");
        if !self
            .token_store
            .set_if_not_exists(&inflight_key, "1", std::time::Duration::from_secs(10))
            .await?
        {
            return Err(AppError::Conflict);
        }

        let hibp_res = self.hibp_client.is_password_breached(&raw_password).await;
        let _ = self.token_store.delete_token(&inflight_key).await;
        if hibp_res? {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "new_password",
                "this password has appeared in a known data breach and cannot be used",
            )]));
        }

        // Single-use: atomically retrieve and delete token (the authoritative check; a
        // concurrent redemption between the peek above and here still loses).
        let Some(user_id_str) = self.token_store.get_and_delete(&key).await? else {
            return Err(AppError::TokenInvalid);
        };

        let user_id: UserId = user_id_str
            .parse()
            .map_err(|e| AppError::internal("invalid user id in token store", e))?;

        // Ensure a concurrent forgot-password request did not supersede this token.
        let pointer_key = format!("reset_latest:{user_id}");
        if let Some(latest_hash) = self.token_store.get_token(&pointer_key).await?
            && latest_hash != token_hash
        {
            return Err(AppError::TokenInvalid);
        }

        let user = self
            .user_repo
            .find_by_id(&user_id)
            .await?
            .ok_or(AppError::NotFound)?;

        match user.status {
            crate::domain::entities::AccountStatus::Active => {}
            _ => return Err(AppError::Forbidden),
        }

        // Check if matching current password
        if let Some(ref current_hash) = user.password_hash
            && self
                .password_hasher
                .verify_password(&raw_password, current_hash)
                .await?
        {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "new_password",
                "new password cannot be the same as your current password",
            )]));
        }

        // Check historical passwords
        let history = self
            .user_repo
            .get_password_history(&user.id, u32::from(self.history_depth))
            .await?;

        let mut matched_history = false;
        for hist_hash in history {
            if self
                .password_hasher
                .verify_password(&raw_password, &hist_hash)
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

        // Hash and atomically update password + history
        let new_hash = self.password_hasher.hash_password(&raw_password).await?;
        let audit = AuditLog::new(
            Some(user.id),
            cmd.ip_address,
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::PASSWORD_RESET,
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
                        .revoke_all_user_sessions(&user.id, None, "password_reset")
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
