//! Refresh token session rotation use case implementation.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use smallvec::smallvec;
use validator::Validate;

use crate::application::dto::{AuthTokensResult, RefreshTokenCommand};
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{
    blacklist_sessions_best_effort, discard_unissued_session, generate_opaque_token, hash_token,
};
use crate::application::workers::EventBus;
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog, Session};
use crate::ports::cache::TokenStore;
use crate::ports::repositories::{SessionRepository, UserRepository};
use crate::ports::services::{AccessTokenClaims, TokenSigner};

/// Coordinates token rotation with automatic replay attack detection.
#[derive(Clone)]
pub struct RefreshSessionUseCase {
    session_repo: Arc<dyn SessionRepository>,
    user_repo: Arc<dyn UserRepository>,
    token_signer: Arc<dyn TokenSigner>,
    token_store: Arc<dyn TokenStore>,
    event_bus: EventBus,
    access_token_ttl: Duration,
    refresh_token_ttl: Duration,
    rotation_grace_period: chrono::Duration,
    jwt_issuer: Cow<'static, str>,
    jwt_audience: Cow<'static, str>,
}

impl std::fmt::Debug for RefreshSessionUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshSessionUseCase")
            .field("access_token_ttl", &self.access_token_ttl)
            .field("refresh_token_ttl", &self.refresh_token_ttl)
            .field("rotation_grace_period", &self.rotation_grace_period)
            .finish_non_exhaustive()
    }
}

impl RefreshSessionUseCase {
    /// Creates a new [`RefreshSessionUseCase`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_repo: Arc<dyn SessionRepository>,
        user_repo: Arc<dyn UserRepository>,
        token_signer: Arc<dyn TokenSigner>,
        token_store: Arc<dyn TokenStore>,
        event_bus: EventBus,
        access_token_ttl: Duration,
        refresh_token_ttl: Duration,
        jwt_issuer: impl Into<Cow<'static, str>>,
        jwt_audience: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            session_repo,
            user_repo,
            token_signer,
            token_store,
            event_bus,
            access_token_ttl,
            refresh_token_ttl,
            rotation_grace_period: chrono::Duration::seconds(10),
            jwt_issuer: jwt_issuer.into(),
            jwt_audience: jwt_audience.into(),
        }
    }

    /// Overrides the default rotation grace period (10 seconds).
    #[must_use]
    pub const fn with_rotation_grace_period(mut self, period: chrono::Duration) -> Self {
        self.rotation_grace_period = period;
        self
    }

    async fn handle_token_replay(
        &self,
        session: &Session,
        cmd: &RefreshTokenCommand,
    ) -> Result<AuthTokensResult, AppError> {
        let audit = AuditLog::new(
            Some(session.user_id),
            Some(cmd.ip_address),
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::TOKEN_REUSE_DETECTED,
            AuditEventStatus::Blocked,
            serde_json::json!({
                "session_id": session.id.to_string(),
                "token_family_id": session.token_family_id.to_string(),
            }),
        );

        // Revoking the token family and its audit entry commit in ONE
        // transaction; the Redis blacklist sync follows.
        let mut revoked_ids = self
            .event_bus
            .audited(
                async {
                    let ids = self
                        .session_repo
                        .revoke_family(&session.token_family_id, "token_reuse_detected")
                        .await?;
                    Ok::<_, AppError>(ids)
                },
                audit,
            )
            .await?;

        if !revoked_ids.contains(&session.id) {
            revoked_ids.push(session.id);
        }
        blacklist_sessions_best_effort(
            self.token_store.clone(),
            &revoked_ids,
            self.refresh_token_ttl,
        )
        .await;

        metrics::counter!("korgan_token_reuse_events_total").increment(1);
        Err(AppError::TokenReuseDetected)
    }

    /// Executes token rotation, checking for replay attacks.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::TokenReuseDetected`] and revokes the whole family if a previously
    /// rotated token is reused, [`AppError::TokenExpired`] if expired, or [`AppError::TokenInvalid`].
    pub async fn execute(&self, cmd: RefreshTokenCommand) -> Result<AuthTokensResult, AppError> {
        cmd.validate()?;

        let token_hash = hash_token(&cmd.refresh_token);
        let now = Utc::now();

        // 1. Look up existing session
        let Some(existing) = self.session_repo.find_by_token_hash(&token_hash).await? else {
            return Err(AppError::TokenInvalid);
        };

        if existing.is_revoked() {
            return Err(AppError::TokenInvalid);
        }

        // Expired token check MUST happen before replay check to ensure expired tokens
        // never trigger false-positive family revocations.
        if existing.is_expired(now) {
            return Err(AppError::TokenExpired);
        }

        if existing.is_replaced {
            if existing.is_replaced_within_grace(now, self.rotation_grace_period) {
                return Err(AppError::concurrent_refresh(1));
            }
            return self.handle_token_replay(&existing, &cmd).await;
        }

        // 2. Verify account is still eligible to login
        let user = self
            .user_repo
            .find_by_id(&existing.user_id)
            .await?
            .ok_or(AppError::Unauthenticated)?;

        if let Err(domain_err) = user.can_login(now) {
            return Err(AppError::from(domain_err));
        }

        // 3. Prepare child session in token family
        let (new_raw_token, new_token_hash) = generate_opaque_token();
        let refresh_chrono = chrono::Duration::from_std(self.refresh_token_ttl)
            .map_err(|e| AppError::internal("invalid refresh token duration configuration", e))?;

        let user_id = existing.user_id;
        let mut session = existing;
        let new_session = session.rotate(
            new_token_hash,
            refresh_chrono,
            now,
            cmd.ip_address,
            cmd.user_agent.clone(),
        );

        // 4. Atomically mark old session replaced AND insert new session in single CTE/transaction
        let rotated = self
            .session_repo
            .rotate_atomic(&token_hash, &new_session)
            .await?;

        let Some(rotated_session) = rotated else {
            // Check if account status change or lockout caused rotate_atomic to reject session rotation
            let fresh_user = self.user_repo.find_by_id(&user_id).await?;
            if let Some(u) = fresh_user
                && let Err(domain_err) = u.can_login(now)
            {
                return Err(AppError::from(domain_err));
            }

            // Concurrent race detected: recheck session to trigger replay protection if replaced
            if let Some(recheck) = self.session_repo.find_by_token_hash(&token_hash).await? {
                if recheck.is_revoked() {
                    return Err(AppError::TokenInvalid);
                }
                if recheck.is_expired(now) {
                    return Err(AppError::TokenExpired);
                }
                if recheck.is_replaced {
                    if recheck.is_replaced_within_grace(now, self.rotation_grace_period) {
                        return Err(AppError::concurrent_refresh(1));
                    }
                    return self.handle_token_replay(&recheck, &cmd).await;
                }
            }
            return Err(AppError::TokenInvalid);
        };

        // Issue fresh access token
        let access_ttl_secs = i64::try_from(self.access_token_ttl.as_secs()).unwrap_or(i64::MAX);
        let iat = now.timestamp();
        let exp = iat.saturating_add(access_ttl_secs);
        let jti = uuid::Uuid::now_v7().to_string();

        // Preserve persisted AMR from the rotated session row (or in-memory session).
        // Never synthesize "mfa" from user.mfa_enabled on refresh: a session created
        // before MFA was enabled must never be escalated to MFA-verified on refresh.
        let amr = if !rotated_session.amr.is_empty() {
            rotated_session.amr
        } else if !new_session.amr.is_empty() {
            new_session.amr.clone()
        } else {
            smallvec![Cow::Borrowed("pwd")]
        };

        let claims = AccessTokenClaims {
            sub: user.id,
            sid: new_session.id,
            iss: self.jwt_issuer.clone(),
            aud: self.jwt_audience.clone(),
            exp,
            iat,
            jti,
            auth_time: new_session.created_at.timestamp(),
            amr,
        };

        let access_token = match self.token_signer.sign_access_token(&claims) {
            Ok(token) => token,
            Err(error) => {
                discard_unissued_session(self.session_repo.as_ref(), &new_session).await;
                return Err(error.into());
            }
        };

        Ok(AuthTokensResult {
            access_token,
            refresh_token: new_raw_token,
            token_type: "Bearer",
            expires_in: access_ttl_secs,
            session_id: new_session.id,
        })
    }
}
