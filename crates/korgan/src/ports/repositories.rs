//! Persistence repository port interfaces for Hexagonal Architecture.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::domain::entities::{
    AccountStatus, AuditLog, OAuthAccount, OAuthProvider, Passkey, Session, User, UserMfa,
};
use crate::domain::value_objects::{
    EmailAddress, PasskeyId, PasswordHash, SessionId, TokenFamilyId, UserId, Username,
};
pub use crate::ports::cache::{TokenStore, WsTicketPayload};
use crate::ports::errors::PortError;

/// Persistence operations for [`User`] accounts, password histories, and MFA.
#[async_trait]
pub trait UserRepository: Send + Sync + 'static {
    /// Retrieves a user by their unique [`UserId`].
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, PortError>;

    /// Retrieves a user by their unique canonical [`EmailAddress`].
    async fn find_by_email(&self, email: &EmailAddress) -> Result<Option<User>, PortError>;

    /// Retrieves a user by their unique [`Username`].
    async fn find_by_username(&self, username: &Username) -> Result<Option<User>, PortError>;

    /// Inserts a new user record.
    async fn create(&self, user: &User) -> Result<(), PortError>;

    /// Updates existing user attributes (status, verification, failed attempts, etc.).
    async fn update(&self, user: &User) -> Result<(), PortError>;

    /// Granularly updates a user's username attribute without mutating other user fields
    /// (such as account status, lockout timestamps, failed attempts, or roles).
    async fn update_username(
        &self,
        user_id: &UserId,
        new_username: Option<&Username>,
    ) -> Result<(), PortError> {
        let _ = (user_id, new_username);
        Err(PortError::not_found("update_username not implemented"))
    }

    /// Atomically updates a user's password and records the previous hash into
    /// `password_history`, pruning history older than `history_depth`.
    async fn update_password(
        &self,
        user_id: &UserId,
        new_hash: &PasswordHash,
        history_depth: u16,
    ) -> Result<(), PortError>;

    /// Replaces `expected_old` with `new_hash` only if the stored hash still equals
    /// `expected_old` (compare-and-set), without touching password history or any other
    /// column. Used to upgrade hashes created with outdated Argon2 parameters.
    ///
    /// Returns `true` when the row was updated, `false` when the stored hash had changed
    /// concurrently (the newer value is kept) or the backend does not support upgrades.
    async fn rehash_password(
        &self,
        _user_id: &UserId,
        _expected_old: &PasswordHash,
        _new_hash: &PasswordHash,
    ) -> Result<bool, PortError> {
        Ok(false)
    }

    /// Retrieves recent password hashes from history for password reuse checks.
    async fn get_password_history(
        &self,
        user_id: &UserId,
        limit: u32,
    ) -> Result<Vec<PasswordHash>, PortError>;

    /// Retrieves MFA configuration for a user.
    async fn find_mfa(&self, user_id: &UserId) -> Result<Option<UserMfa>, PortError>;

    /// Creates or updates an **unverified** (pending) MFA enrolment for a user.
    ///
    /// Implementations must never rewrite an already-verified factor: that case returns
    /// [`PortError::Conflict`] so a protected account's TOTP secret / backup codes can only
    /// change through an explicit disable followed by a fresh enrolment.
    async fn save_mfa(&self, mfa: &UserMfa) -> Result<(), PortError>;

    /// Atomically persists or updates MFA configuration in `user_mfa` and marks `users.mfa_enabled = true`
    /// within a single PostgreSQL transaction (`BEGIN ... COMMIT`).
    ///
    /// If either operation fails or the user does not exist, the entire transaction rolls back.
    async fn enable_mfa(&self, mfa: &UserMfa) -> Result<(), PortError> {
        self.save_mfa(mfa).await?;
        if let Some(mut user) = self.find_by_id(&mfa.user_id).await? {
            user.mfa_enabled = true;
            user.updated_at = Utc::now();
            self.update(&user).await?;
        }
        Ok(())
    }

    /// Atomically transitions `status` from `expected` to `new` without touching
    /// any other column (compare-and-set). Returns `false` when the row is
    /// missing or its status is no longer `expected`.
    ///
    /// Granular by design (project concurrency invariants): administrative status changes must
    /// not overwrite concurrent password, MFA or profile mutations.
    async fn set_status_if(
        &self,
        id: &UserId,
        expected: AccountStatus,
        new: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        match self.find_by_id(id).await? {
            Some(mut user) if user.status == expected => {
                user.status = new;
                user.updated_at = now;
                self.update(&user).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Granularly marks the e-mail as verified (activating an `Unverified`
    /// account) for an `Unverified` or `Active` user, touching only
    /// `email_verified_at`, `status` and `updated_at`. Returns `false` when the
    /// user is missing or in any other status (e.g. suspended meanwhile).
    async fn mark_email_verified(
        &self,
        id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        match self.find_by_id(id).await? {
            Some(mut user)
                if matches!(
                    user.status,
                    AccountStatus::Unverified | AccountStatus::Active
                ) =>
            {
                user.verify_email(now);
                self.update(&user).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Pre-account-takeover defence for OAuth linking: atomically, and only
    /// while the account is still `Unverified`, clears the password hash and
    /// lockout state, verifies the e-mail and activates the account. Returns
    /// `false` when the account is no longer `Unverified` (e.g. banned in the
    /// meantime), in which case nothing is changed.
    async fn activate_unverified_for_oauth(
        &self,
        id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        match self.find_by_id(id).await? {
            Some(mut user) if user.status == AccountStatus::Unverified => {
                user.password_hash = None;
                user.failed_login_attempts = 0;
                user.locked_until = None;
                user.verify_email(now);
                self.update(&user).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Removes MFA configuration and disables MFA on the user record.
    async fn delete_mfa(&self, user_id: &UserId) -> Result<(), PortError>;

    /// Atomically consumes a single-use backup code hash from the user's active backup code list.
    ///
    /// If `code_hash` is present in `backup_code_hashes`, removes it and returns `Ok(true)`.
    /// If not present, returns `Ok(false)`.
    async fn consume_backup_code(
        &self,
        user_id: &UserId,
        code_hash: &str,
    ) -> Result<bool, PortError>;

    /// Atomically increments the failed login attempt counter for a user in a single atomic SQL query,
    /// setting `locked_until` if the incremented counter reaches or exceeds `max_attempts`.
    ///
    /// Returns the updated `(failed_login_attempts, locked_until)`.
    async fn record_failed_login_atomic(
        &self,
        user_id: &UserId,
        max_attempts: u16,
        lockout_until: chrono::DateTime<chrono::Utc>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(u16, Option<chrono::DateTime<chrono::Utc>>), PortError>;

    /// Atomically resets failed login attempts and clears lockout for a user upon successful login,
    /// without mutating any other user fields (such as account status).
    async fn reset_failed_logins(
        &self,
        user_id: &UserId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), PortError>;

    /// Retrieves a paginated list of users ordered by creation time descending.
    async fn list_paginated(&self, limit: u32, offset: u64) -> Result<Vec<User>, PortError>;

    /// Counts the total number of registered users.
    async fn count_all(&self) -> Result<u64, PortError>;

    /// Purges unverified user accounts created before `created_before`, up to `max_purge` records.
    async fn purge_expired_unverified(
        &self,
        created_before: chrono::DateTime<chrono::Utc>,
        max_purge: u32,
    ) -> Result<u64, PortError> {
        let _ = (created_before, max_purge);
        Ok(0)
    }

    /// Atomically schedules an `Active` account for deletion after a grace period.
    ///
    /// Returns `Ok(true)` if the account transitioned from `Active` to
    /// `PendingDeletion`, or `Ok(false)` if missing or not `Active`.
    async fn schedule_deletion(
        &self,
        user_id: &UserId,
        scheduled_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        match self.find_by_id(user_id).await? {
            Some(mut user) if user.status == AccountStatus::Active => {
                user.status = AccountStatus::PendingDeletion;
                user.deletion_scheduled_at = Some(scheduled_at);
                user.updated_at = now;
                self.update(&user).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Atomically cancels a pending account deletion during the grace period.
    ///
    /// Returns `Ok(true)` if the account was `PendingDeletion` with
    /// `deletion_scheduled_at > now` and transitioned back to `Active`.
    async fn cancel_deletion(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        match self.find_by_id(user_id).await? {
            Some(mut user)
                if user.status == AccountStatus::PendingDeletion
                    && user.deletion_scheduled_at.is_some_and(|at| at > now) =>
            {
                user.cancel_deletion(now);
                self.update(&user).await?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Lists up to `limit` user IDs whose `status = 'pending_deletion'` and
    /// `deletion_scheduled_at <= now`.
    async fn find_due_for_deletion(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<UserId>, PortError> {
        let _ = (now, limit);
        Ok(Vec::new())
    }

    /// Permanently anonymizes PII and purges authentication factors and session
    /// records for a user whose deletion grace period has elapsed
    /// (`status = 'pending_deletion'` and `deletion_scheduled_at <= now`),
    /// preserving immutable audit log referential integrity.
    ///
    /// Returns `Ok(Some(purged_session_ids))` when the user was eligible and
    /// atomically anonymized, or `Ok(None)` if the user does not exist or deletion
    /// was cancelled / not yet due.
    async fn anonymize_and_purge_user(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<Option<Vec<SessionId>>, PortError> {
        match self.find_by_id(user_id).await? {
            Some(mut user)
                if user.status == AccountStatus::PendingDeletion
                    && user.deletion_scheduled_at.is_some_and(|at| at <= now) =>
            {
                let anon_email =
                    EmailAddress::parse(format!("deleted-{}@anonymized.invalid", user.id))
                        .map_err(|e| {
                            PortError::database(format!("failed to build anonymized email: {e}"))
                        })?;
                user.email = anon_email;
                user.username = None;
                user.password_hash = None;
                user.mfa_enabled = false;
                user.failed_login_attempts = 0;
                user.locked_until = None;
                user.status = AccountStatus::Deactivated;
                user.deletion_scheduled_at = None;
                user.updated_at = now;
                self.update(&user).await?;
                Ok(Some(Vec::new()))
            }
            _ => Ok(None),
        }
    }

    /// Checks whether an administrative user (`admin` or `superadmin`) already exists.
    async fn has_admin_user(&self) -> Result<bool, PortError> {
        Ok(false)
    }
}

/// Persistence operations for stateful rotating refresh token sessions.
#[async_trait]
pub trait SessionRepository: Send + Sync + 'static {
    /// Inserts a newly issued session.
    async fn create(&self, session: &Session) -> Result<(), PortError>;

    /// Retrieves a session by its unique [`SessionId`].
    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, PortError>;

    /// Retrieves a session by its refresh token SHA-256 hash.
    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, PortError>;

    /// Lists active sessions for a user, ordered by `last_active_at DESC`.
    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<Session>, PortError>;

    /// Atomically marks the old session as replaced AND inserts the new rotated session
    /// in a single atomic SQL CTE or transaction.
    ///
    /// Validates that the old session exists, is not replaced, is not revoked,
    /// and has not expired (`expires_at > NOW()`). If valid, marks the old session
    /// as replaced and inserts `new_session` in one atomic operation, returning the
    /// updated old [`Session`]. If invalid or expired, returns `None`.
    async fn rotate_atomic(
        &self,
        old_token_hash: &str,
        new_session: &Session,
    ) -> Result<Option<Session>, PortError>;

    /// Updates an existing session (e.g. `is_replaced`, `last_active_at`, revocation).
    async fn update(&self, session: &Session) -> Result<(), PortError>;

    /// Revokes a single session by its identifier and owner user ID (defense-in-depth against IDOR/BOLA).
    async fn revoke_by_id_and_user_id(
        &self,
        id: &SessionId,
        user_id: &UserId,
        reason: &str,
    ) -> Result<Option<SessionId>, PortError>;

    /// Revokes an entire family of rotated refresh tokens (used upon replay detection)
    /// and returns the revoked session identifiers.
    async fn revoke_family(
        &self,
        family_id: &TokenFamilyId,
        reason: &str,
    ) -> Result<Vec<SessionId>, PortError>;

    /// Revokes all sessions belonging to a user, optionally exempting one current session,
    /// and returns the revoked session identifiers.
    async fn revoke_all_user_sessions(
        &self,
        user_id: &UserId,
        except_session: Option<&SessionId>,
        reason: &str,
    ) -> Result<Vec<SessionId>, PortError>;

    /// Purges expired sessions older than the retention threshold.
    async fn purge_expired(&self, max_purge: u32) -> Result<u64, PortError>;

    /// Counts the current number of active (unrevoked, unreplaced, non-expired) sessions.
    async fn count_active(&self) -> Result<u64, PortError> {
        Ok(0)
    }
}

/// Persistence operations for immutable security audit logs.
#[async_trait]
pub trait AuditLogRepository: Send + Sync + 'static {
    /// Appends a new immutable audit record.
    async fn append(&self, entry: &AuditLog) -> Result<(), PortError>;

    /// Lists audit logs for a specific user, ordered by `created_at DESC`.
    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError>;

    /// Lists recent audit logs across all users, ordered by `created_at DESC`.
    async fn list_recent(&self, limit: u32, offset: u64) -> Result<Vec<AuditLog>, PortError>;

    /// Returns the latest audit log entry hash, if any, for cryptographic chaining.
    async fn find_latest_entry_hash(&self) -> Result<Option<String>, PortError> {
        Ok(None)
    }

    /// Atomically chains this audit log to the latest entry and persists it.
    ///
    /// Implementations backed by relational databases MUST serialize this operation
    /// (e.g. via an advisory transaction lock) to prevent concurrent chain forks.
    async fn append_and_chain(&self, entry: &mut AuditLog) -> Result<(), PortError> {
        let prev_hash = self.find_latest_entry_hash().await?;
        entry.chain_with_timestamp(prev_hash.as_deref(), Utc::now());
        self.append(entry).await
    }

    /// Lists all audit logs chronologically ordered by `created_at ASC, id ASC` for chain verification.
    async fn list_all_chronological(&self) -> Result<Vec<AuditLog>, PortError> {
        Ok(Vec::new())
    }

    /// Retrieves a page of audit log entries in strict chronological order (oldest first).
    async fn list_chronological_paginated(
        &self,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError> {
        let all = self.list_all_chronological().await?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let count = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(all.into_iter().skip(start).take(count).collect())
    }

    /// Counts the total number of audit log entries.
    async fn count_all(&self) -> Result<u64, PortError> {
        Ok(0)
    }
}

/// Durable hand-off queue for audit events (transactional outbox).
///
/// [`enqueue`](Self::enqueue) is a single cheap write performed on the request
/// path; [`drain`](Self::drain) later moves queued entries into the
/// hash-chained audit ledger. Together they guarantee that an accepted audit
/// event is never lost to a full in-memory queue or a crash, and is chained
/// exactly once.
#[async_trait]
pub trait AuditOutbox: Send + Sync + 'static {
    /// Durably queues an (unchained) audit entry.
    async fn enqueue(&self, entry: &AuditLog) -> Result<(), PortError>;

    /// Moves up to `limit` queued entries, oldest first, into the audit chain
    /// atomically and returns how many were moved.
    async fn drain(&self, limit: u32) -> Result<u32, PortError>;

    /// Number of entries still waiting to be chained.
    async fn pending(&self) -> Result<u64, PortError>;
}

/// Persistence operations for external [`OAuthAccount`] links.
#[async_trait]
pub trait OAuthAccountRepository: Send + Sync + 'static {
    /// Retrieves an OAuth account link by its external provider and provider-specific user ID.
    async fn find_by_provider_and_id(
        &self,
        provider: OAuthProvider,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, PortError>;

    /// Inserts a new OAuth account linkage.
    async fn create(&self, account: &OAuthAccount) -> Result<(), PortError>;

    /// Atomically links an OAuth account to a user, creating the user record if `user` is `Some`.
    /// Both operations execute within a single explicit PostgreSQL transaction (`BEGIN ... COMMIT`).
    async fn link_oauth_account(
        &self,
        user: Option<&User>,
        account: &OAuthAccount,
    ) -> Result<(), PortError> {
        let _ = user;
        self.create(account).await
    }

    /// Retrieves all OAuth accounts linked to a given [`UserId`].
    async fn list_by_user_id(&self, user_id: &UserId) -> Result<Vec<OAuthAccount>, PortError>;
}

/// Persistence operations for WebAuthn [`Passkey`] credentials.
#[async_trait]
pub trait PasskeyRepository: Send + Sync + 'static {
    /// Inserts or updates a passkey credential record.
    async fn save(&self, passkey: &Passkey) -> Result<(), PortError>;

    /// Retrieves a passkey by its raw credential ID.
    async fn find_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<Passkey>, PortError>;

    /// Retrieves a passkey by its unique [`PasskeyId`].
    async fn find_by_id(&self, id: &PasskeyId) -> Result<Option<Passkey>, PortError>;

    /// Retrieves all passkeys registered for a given [`UserId`].
    async fn list_by_user_id(&self, user_id: &UserId) -> Result<Vec<Passkey>, PortError>;

    /// Deletes a passkey credential ensuring strict user ownership (defense-in-depth against IDOR/BOLA).
    async fn delete_by_id_and_user_id(
        &self,
        id: &PasskeyId,
        user_id: &UserId,
    ) -> Result<bool, PortError>;

    /// Atomically updates the passkey's serialized credential state (`passkey_json` `counter`/`sign_count`)
    /// and `last_used_at` timestamp upon successful authentication ceremony to prevent hardware key cloning.
    async fn update_credential_state(
        &self,
        id: &PasskeyId,
        passkey_json: &serde_json::Value,
        last_used_at: DateTime<Utc>,
    ) -> Result<(), PortError> {
        if let Some(mut pk) = self.find_by_id(id).await? {
            let old_counter = pk
                .passkey_json
                .get("cred")
                .and_then(|c| c.get("counter"))
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                })
                .unwrap_or(0);
            let new_counter = passkey_json
                .get("cred")
                .and_then(|c| c.get("counter"))
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
                })
                .unwrap_or(0);

            let allowed = (old_counter == 0 && new_counter == 0) || (new_counter > old_counter);
            if !allowed {
                return Err(PortError::conflict(
                    "passkey counter state conflict or replay detected",
                ));
            }

            pk.passkey_json = passkey_json.clone();
            pk.last_used_at = Some(last_used_at);
            self.save(&pk).await
        } else {
            Err(PortError::not_found("Passkey"))
        }
    }
}
