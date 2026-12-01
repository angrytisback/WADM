//! TOTP activation and backup code generation use case.

use std::borrow::Cow;
use std::sync::Arc;

use chrono::Utc;
use validator::Validate;
use zeroize::Zeroizing;

use crate::application::dto::{EnableTotpCommand, TotpEnabledResult};
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{
    SESSION_BLACKLIST_TTL, active_totp_aad, blacklist_sessions_best_effort, generate_backup_codes,
    open_pending_totp_secret,
};
use crate::application::workers::EventBus;
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog, UserMfa};
use crate::domain::errors::FieldViolation;
use crate::domain::value_objects::SessionId;
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{SessionRepository, UserRepository};
use crate::ports::services::{SecretCipher, TotpService};

/// Coordinates finalizing TOTP MFA enrollment.
#[derive(Clone)]
pub struct EnableTotpUseCase {
    user_repo: Arc<dyn UserRepository>,
    session_repo: Option<Arc<dyn SessionRepository>>,
    totp_service: Arc<dyn TotpService>,
    secret_cipher: Arc<dyn SecretCipher>,
    token_store: Arc<dyn TokenStore>,
    event_bus: EventBus,
}

impl std::fmt::Debug for EnableTotpUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnableTotpUseCase").finish()
    }
}

impl EnableTotpUseCase {
    /// Creates a new [`EnableTotpUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        totp_service: Arc<dyn TotpService>,
        secret_cipher: Arc<dyn SecretCipher>,
        token_store: Arc<dyn TokenStore>,
        event_bus: EventBus,
    ) -> Self {
        Self {
            user_repo,
            session_repo: None,
            totp_service,
            secret_cipher,
            token_store,
            event_bus,
        }
    }

    /// Attaches [`SessionRepository`] so enabling MFA atomically revokes all pre-existing
    /// password-only sessions on other devices and upgrades the caller's session `amr` to `"mfa"`.
    #[must_use]
    pub fn with_session_repo(mut self, session_repo: Arc<dyn SessionRepository>) -> Self {
        self.session_repo = Some(session_repo);
        self
    }

    /// Verifies the first 6-digit TOTP code, encrypts secret at rest with AES-256-GCM,
    /// generates 10 backup codes, and activates MFA.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::TokenExpired`] if setup was not initiated or timed out,
    /// [`AppError::Validation`] if code does not match, or [`AppError::Unauthenticated`].
    pub async fn execute(&self, cmd: EnableTotpCommand) -> Result<TotpEnabledResult, AppError> {
        self.execute_for_session(cmd, None).await
    }

    /// Same as [`Self::execute`], additionally exempting `current_session_id` while
    /// revoking all other active sessions and upgrading `current_session_id`'s `amr`.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::TokenExpired`], [`AppError::Validation`], [`AppError::Conflict`],
    /// or [`AppError::Unauthenticated`].
    pub async fn execute_for_session(
        &self,
        cmd: EnableTotpCommand,
        current_session_id: Option<SessionId>,
    ) -> Result<TotpEnabledResult, AppError> {
        cmd.validate()?;

        // Never overwrite an already verified factor (see `SetupTotpUseCase`).
        if self
            .user_repo
            .find_mfa(&cmd.user_id)
            .await?
            .is_some_and(|mfa| mfa.is_verified())
        {
            return Err(AppError::Conflict);
        }

        let pending_key = format!("pending_totp:{}", cmd.user_id);
        let maybe_secret_str = self.token_store.get_token(&pending_key).await?;

        let Some(sealed) = maybe_secret_str.map(Zeroizing::new) else {
            return Err(AppError::TokenExpired);
        };

        // The pending secret is cached AES-256-GCM sealed (user-bound AAD).
        let secret_bytes =
            open_pending_totp_secret(self.secret_cipher.as_ref(), &cmd.user_id, &sealed)?;
        drop(sealed);

        let now = Utc::now();
        let now_secs = u64::try_from(now.timestamp()).unwrap_or(0);
        let is_valid = self
            .totp_service
            .verify_code(&secret_bytes, &cmd.code, now_secs)?;

        if !is_valid {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "code",
                "invalid TOTP code",
            )]));
        }

        // Clean up pending ephemeral setup secret
        self.token_store.delete_token(&pending_key).await?;

        // Encrypt secret at rest via AES-256-GCM with fresh nonce and domain-separated AAD
        let aad = active_totp_aad(&cmd.user_id);
        let (ciphertext, nonce) = self.secret_cipher.encrypt_with_aad(&secret_bytes, &aad)?;

        // Zeroize and drop plaintext secret bytes immediately after encryption.
        drop(secret_bytes);

        // Generate 10 single-use backup codes
        let (plaintexts, hashes) = generate_backup_codes(10, self.secret_cipher.as_ref())?;

        let mut mfa = UserMfa::new(cmd.user_id, ciphertext, nonce, hashes);
        mfa.verify(now);
        let audit = AuditLog::new(
            Some(cmd.user_id),
            cmd.ip_address,
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::MFA_ENABLED,
            AuditEventStatus::Success,
            serde_json::json!({ "mfa_type": "totp" }),
        );

        // Enabling MFA, revoking weaker pre-MFA sessions on other devices, upgrading
        // the caller's session `amr`, and writing the audit entry commit together.
        let user_id = cmd.user_id;
        let revoked_ids = self
            .event_bus
            .audited(
                async {
                    self.user_repo.enable_mfa(&mfa).await.map_err(|e| match e {
                        crate::ports::errors::PortError::NotFound { .. } => {
                            AppError::Unauthenticated
                        }
                        other => AppError::from(other),
                    })?;

                    let mut revoked = Vec::new();
                    if let Some(ref session_repo) = self.session_repo {
                        revoked = session_repo
                            .revoke_all_user_sessions(
                                &user_id,
                                current_session_id.as_ref(),
                                "mfa_enabled",
                            )
                            .await?;

                        if let Some(ref curr_sid) = current_session_id
                            && let Some(mut session) = session_repo.find_by_id(curr_sid).await?
                            && !session.amr.iter().any(|m| m.as_ref() == "mfa")
                        {
                            session.amr.push(Cow::Borrowed("mfa"));
                            session_repo.update(&session).await?;
                        }
                    }

                    Ok::<Vec<SessionId>, AppError>(revoked)
                },
                audit,
            )
            .await?;

        // Mark this 6-digit enrollment code as used so it cannot be replayed on
        // login or disable within the same 30s/120s window.
        let replay_key = format!("totp_used:{user_id}:{}", cmd.code);
        let _ = self
            .token_store
            .set_if_not_exists(&replay_key, "1", std::time::Duration::from_secs(120))
            .await;

        if !revoked_ids.is_empty() {
            blacklist_sessions_best_effort(
                self.token_store.clone(),
                &revoked_ids,
                SESSION_BLACKLIST_TTL,
            )
            .await;
        }

        Ok(TotpEnabledResult {
            backup_codes: plaintexts,
        })
    }
}
