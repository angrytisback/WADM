//! MFA deactivation use case implementation.

use std::sync::Arc;

use chrono::Utc;
use validator::Validate;

use crate::application::dto::DisableTotpCommand;
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{
    SESSION_BLACKLIST_TTL, blacklist_sessions_best_effort, decrypt_active_totp_secret,
};
use crate::application::workers::EventBus;
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog};
use crate::domain::value_objects::{RawPassword, SessionId};
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{SessionRepository, UserRepository};
use crate::ports::services::{PasswordHasher, SecretCipher, TotpService};

/// Coordinates deactivating MFA on an account.
#[derive(Clone)]
pub struct DisableTotpUseCase {
    user_repo: Arc<dyn UserRepository>,
    session_repo: Option<Arc<dyn SessionRepository>>,
    token_store: Option<Arc<dyn TokenStore>>,
    totp_service: Option<Arc<dyn TotpService>>,
    secret_cipher: Option<Arc<dyn SecretCipher>>,
    password_hasher: Arc<dyn PasswordHasher>,
    event_bus: EventBus,
}

impl std::fmt::Debug for DisableTotpUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisableTotpUseCase").finish()
    }
}

impl DisableTotpUseCase {
    /// Creates a new [`DisableTotpUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        password_hasher: Arc<dyn PasswordHasher>,
        event_bus: EventBus,
    ) -> Self {
        Self {
            user_repo,
            session_repo: None,
            token_store: None,
            totp_service: None,
            secret_cipher: None,
            password_hasher,
            event_bus,
        }
    }

    /// Attaches session revocation dependencies so disabling MFA invalidates other active sessions.
    #[must_use]
    pub fn with_session_revocation(
        mut self,
        session_repo: Arc<dyn SessionRepository>,
        token_store: Arc<dyn TokenStore>,
    ) -> Self {
        self.session_repo = Some(session_repo);
        self.token_store = Some(token_store);
        self
    }

    /// Attaches TOTP verification services so passwordless (OAuth/Passkey-only) accounts
    /// that enabled MFA can disable MFA by supplying a valid 6-digit TOTP code.
    #[must_use]
    pub fn with_totp_fallback(
        mut self,
        totp_service: Arc<dyn TotpService>,
        secret_cipher: Arc<dyn SecretCipher>,
    ) -> Self {
        self.totp_service = Some(totp_service);
        self.secret_cipher = Some(secret_cipher);
        self
    }

    /// Disables MFA after verifying the user's password (or active TOTP code for passwordless accounts).
    ///
    /// # Errors
    ///
    /// Returns [`AppError::InvalidCredentials`] if verification fails,
    /// or [`AppError::Unauthenticated`] if user not found.
    pub async fn execute(&self, cmd: DisableTotpCommand) -> Result<(), AppError> {
        self.execute_for_session(cmd, None).await
    }

    /// Same as [`Self::execute`], additionally revoking all other active sessions
    /// except `current_session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::InvalidCredentials`] if verification fails,
    /// or [`AppError::Unauthenticated`] if user not found.
    pub async fn execute_for_session(
        &self,
        cmd: DisableTotpCommand,
        current_session_id: Option<SessionId>,
    ) -> Result<(), AppError> {
        cmd.validate()?;

        let user = self
            .user_repo
            .find_by_id(&cmd.user_id)
            .await?
            .ok_or(AppError::Unauthenticated)?;

        let is_valid = if let Some(hash) = &user.password_hash {
            let raw_password = RawPassword::new(&cmd.current_password)?;
            self.password_hasher
                .verify_password(&raw_password, hash)
                .await?
        } else {
            // Passwordless account (OAuth / Passkey): equalize timing via dummy hash,
            // then allow proof of possession of the enrolled TOTP authenticator (6-digit code).
            if let Ok(raw_password) = RawPassword::new(&cmd.current_password) {
                let _ = self
                    .password_hasher
                    .verify_against_dummy_hash(&raw_password)
                    .await;
            }
            let trimmed = cmd.current_password.trim();
            if trimmed.len() == 6
                && trimmed.bytes().all(|b| b.is_ascii_digit())
                && let (Some(totp_service), Some(cipher)) =
                    (&self.totp_service, &self.secret_cipher)
                && let Some(mfa) = self.user_repo.find_mfa(&user.id).await?
                && mfa.is_verified()
            {
                let decrypted = decrypt_active_totp_secret(
                    cipher.as_ref(),
                    &user.id,
                    &mfa.totp_secret_ciphertext,
                    &mfa.totp_secret_nonce,
                )?;
                let now_secs = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
                let code_valid =
                    totp_service.verify_code(decrypted.as_bytes(), trimmed, now_secs)?;
                if code_valid {
                    // Single use across every flow: the key is shared with MFA login, so a
                    // code that was just replayed (or intercepted) cannot also disable MFA.
                    // Without a token store the replay guard cannot exist: fail closed.
                    let store = self.token_store.as_ref().ok_or_else(|| {
                        AppError::internal(
                            "MFA disable TOTP fallback requires a token store",
                            "missing replay guard",
                        )
                    })?;
                    store
                        .set_if_not_exists(
                            &format!("totp_used:{}:{trimmed}", user.id),
                            "1",
                            std::time::Duration::from_secs(120),
                        )
                        .await?
                } else {
                    false
                }
            } else {
                false
            }
        };

        if !is_valid {
            self.event_bus
                .record_audit(AuditLog::new(
                    Some(user.id),
                    cmd.ip_address,
                    cmd.user_agent.clone(),
                    cmd.request_id,
                    audit_events::MFA_DISABLED,
                    AuditEventStatus::Failure,
                    serde_json::json!({ "reason": "invalid_credentials" }),
                ))
                .await;
            return Err(AppError::InvalidCredentials);
        }

        let user_id = user.id;
        let revoked_ids = self
            .event_bus
            .audited(
                async {
                    self.user_repo.delete_mfa(&user_id).await?;
                    let revoked = if let Some(ref session_repo) = self.session_repo {
                        session_repo
                            .revoke_all_user_sessions(
                                &user_id,
                                current_session_id.as_ref(),
                                "mfa_disabled",
                            )
                            .await?
                    } else {
                        Vec::new()
                    };
                    Ok::<Vec<SessionId>, AppError>(revoked)
                },
                AuditLog::new(
                    Some(user.id),
                    cmd.ip_address,
                    cmd.user_agent.clone(),
                    cmd.request_id,
                    audit_events::MFA_DISABLED,
                    AuditEventStatus::Success,
                    serde_json::json!({}),
                ),
            )
            .await?;

        if !revoked_ids.is_empty()
            && let Some(ref token_store) = self.token_store
        {
            blacklist_sessions_best_effort(
                token_store.clone(),
                &revoked_ids,
                SESSION_BLACKLIST_TTL,
            )
            .await;
        }

        Ok(())
    }
}
