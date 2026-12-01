//! SQLite implementation of [`UserRepository`] using dynamic `sqlx` queries.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::adapters::outbound::sqlite::db::{SqliteDb, map_sqlx_error};
use crate::adapters::outbound::sqlite::models::{
    SqliteUserMfaRow, SqliteUserRow, count_to_f64, encode_opt_ts, encode_ts, encode_uuid,
    parse_uuid,
};
use crate::domain::entities::{AccountStatus, User, UserMfa};
use crate::domain::value_objects::{EmailAddress, PasswordHash, SessionId, UserId, Username};
use crate::ports::errors::PortError;
use crate::ports::repositories::UserRepository;

/// SQLite user repository backed by [`SqliteDb`].
#[derive(Debug, Clone)]
pub struct SqliteUserRepository {
    db: SqliteDb,
}

impl SqliteUserRepository {
    /// Creates a new [`SqliteUserRepository`].
    #[must_use]
    pub const fn new(db: SqliteDb) -> Self {
        Self { db }
    }
}

#[async_trait]
impl UserRepository for SqliteUserRepository {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let user_id = encode_uuid(id.to_uuid());

        let row = sqlx::query_as::<_, SqliteUserRow>(
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status,
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            WHERE id = ?1
            "#,
        )
        .bind(user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_by_id"))?;
        drop(conn);

        row.map(User::try_from).transpose()
    }

    async fn find_by_email(&self, email: &EmailAddress) -> Result<Option<User>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let row = sqlx::query_as::<_, SqliteUserRow>(
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status,
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            WHERE email = ?1
            "#,
        )
        .bind(email.as_str())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_by_email"))?;
        drop(conn);

        row.map(User::try_from).transpose()
    }

    async fn find_by_username(&self, username: &Username) -> Result<Option<User>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let row = sqlx::query_as::<_, SqliteUserRow>(
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status,
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            WHERE username = ?1
            "#,
        )
        .bind(username.as_str())
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_by_username"))?;
        drop(conn);

        row.map(User::try_from).transpose()
    }

    async fn create(&self, user: &User) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id = encode_uuid(user.id.to_uuid());
        let username_str = user.username.as_ref().map(Username::as_str);
        let password_hash_str = user.password_hash.as_ref().map(PasswordHash::as_str);
        let failed_attempts = i64::from(user.failed_login_attempts);

        sqlx::query(
            r#"
            INSERT INTO users (
                id,
                email,
                username,
                password_hash,
                status,
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13
            )
            "#,
        )
        .bind(user_id)
        .bind(user.email.as_str())
        .bind(username_str)
        .bind(password_hash_str)
        .bind(user.status.as_str())
        .bind(user.role.as_str())
        .bind(encode_opt_ts(user.email_verified_at))
        .bind(i64::from(user.mfa_enabled))
        .bind(failed_attempts)
        .bind(encode_opt_ts(user.locked_until))
        .bind(encode_opt_ts(user.deletion_scheduled_at))
        .bind(encode_ts(user.created_at))
        .bind(encode_ts(user.updated_at))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "create user"))?;

        Ok(())
    }

    async fn update(&self, user: &User) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id = encode_uuid(user.id.to_uuid());
        let username_str = user.username.as_ref().map(Username::as_str);
        let password_hash_str = user.password_hash.as_ref().map(PasswordHash::as_str);
        let failed_attempts = i64::from(user.failed_login_attempts);

        sqlx::query(
            r#"
            UPDATE users SET
                email = ?2,
                username = ?3,
                password_hash = ?4,
                status = ?5,
                role = ?6,
                email_verified_at = ?7,
                mfa_enabled = ?8,
                failed_login_attempts = ?9,
                locked_until = ?10,
                deletion_scheduled_at = ?11,
                updated_at = ?12
            WHERE id = ?1
            "#,
        )
        .bind(user_id)
        .bind(user.email.as_str())
        .bind(username_str)
        .bind(password_hash_str)
        .bind(user.status.as_str())
        .bind(user.role.as_str())
        .bind(encode_opt_ts(user.email_verified_at))
        .bind(i64::from(user.mfa_enabled))
        .bind(failed_attempts)
        .bind(encode_opt_ts(user.locked_until))
        .bind(encode_opt_ts(user.deletion_scheduled_at))
        .bind(encode_ts(user.updated_at))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "update user"))?;

        Ok(())
    }

    async fn update_username(
        &self,
        user_id: &UserId,
        new_username: Option<&Username>,
    ) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let username_str = new_username.map(Username::as_str);
        let now = encode_ts(Utc::now());

        let result = sqlx::query(
            r#"
            UPDATE users SET
                username = ?2,
                updated_at = ?3
            WHERE id = ?1
            "#,
        )
        .bind(user_id_str)
        .bind(username_str)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "update_username"))?;

        if result.rows_affected() == 0 {
            return Err(PortError::not_found("user"));
        }
        Ok(())
    }

    async fn update_password(
        &self,
        user_id: &UserId,
        new_hash: &PasswordHash,
        history_depth: u16,
    ) -> Result<(), PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now = encode_ts(Utc::now());
        let history_id = encode_uuid(Uuid::now_v7());
        let depth_i64 = i64::from(history_depth);

        let mut tx = guard.begin_tx().await?;

        let updated = sqlx::query(
            r#"
            UPDATE users SET
                password_hash = ?2,
                updated_at = ?3
            WHERE id = ?1
            "#,
        )
        .bind(&user_id_str)
        .bind(new_hash.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "update password hash"))?;

        if updated.rows_affected() == 0 {
            return Err(PortError::not_found("user"));
        }

        sqlx::query(
            r#"
            INSERT INTO password_history (
                id,
                user_id,
                password_hash,
                created_at
            ) VALUES (?1, ?2, ?3, ?4)
            "#,
        )
        .bind(history_id)
        .bind(&user_id_str)
        .bind(new_hash.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "insert password history"))?;

        sqlx::query(
            r#"
            DELETE FROM password_history
            WHERE user_id = ?1
              AND id NOT IN (
                  SELECT id FROM password_history
                  WHERE user_id = ?1
                  ORDER BY created_at DESC, id DESC
                  LIMIT ?2
              )
            "#,
        )
        .bind(&user_id_str)
        .bind(depth_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "prune password history"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit update_password transaction"))?;

        Ok(())
    }

    async fn rehash_password(
        &self,
        user_id: &UserId,
        expected_old: &PasswordHash,
        new_hash: &PasswordHash,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now = encode_ts(Utc::now());

        let result = sqlx::query(
            r#"
            UPDATE users SET
                password_hash = ?3,
                updated_at = ?4
            WHERE id = ?1
              AND password_hash = ?2
            "#,
        )
        .bind(user_id_str)
        .bind(expected_old.as_str())
        .bind(new_hash.as_str())
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "rehash password"))?;

        Ok(result.rows_affected() == 1)
    }

    async fn get_password_history(
        &self,
        user_id: &UserId,
        limit: u32,
    ) -> Result<Vec<PasswordHash>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let limit_i64 = i64::from(limit);

        let rows: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT password_hash
            FROM password_history
            WHERE user_id = ?1
            ORDER BY created_at DESC, id DESC
            LIMIT ?2
            "#,
        )
        .bind(user_id_str)
        .bind(limit_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "get password history"))?;
        drop(conn);

        let mut hashes = Vec::with_capacity(rows.len());
        for raw in rows {
            let hash = PasswordHash::new(raw)
                .map_err(|e| PortError::database(format!("invalid history hash: {e}")))?;
            hashes.push(hash);
        }
        Ok(hashes)
    }

    async fn find_mfa(&self, user_id: &UserId) -> Result<Option<UserMfa>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());

        let row = sqlx::query_as::<_, SqliteUserMfaRow>(
            r#"
            SELECT
                user_id,
                key_id,
                totp_secret_ciphertext,
                totp_secret_nonce,
                backup_code_hashes,
                verified_at,
                updated_at
            FROM user_mfa
            WHERE user_id = ?1
            "#,
        )
        .bind(user_id_str)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_mfa"))?;
        drop(conn);

        row.map(UserMfa::try_from).transpose()
    }

    async fn save_mfa(&self, mfa: &UserMfa) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(mfa.user_id.to_uuid());
        let backup_json = serde_json::to_string(&mfa.backup_code_hashes).map_err(|e| {
            PortError::serialization(format!("failed to serialize backup codes: {e}"))
        })?;

        let result = sqlx::query(
            r#"
            INSERT INTO user_mfa (
                user_id,
                key_id,
                totp_secret_ciphertext,
                totp_secret_nonce,
                backup_code_hashes,
                verified_at,
                updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (user_id) DO UPDATE SET
                key_id = excluded.key_id,
                totp_secret_ciphertext = excluded.totp_secret_ciphertext,
                totp_secret_nonce = excluded.totp_secret_nonce,
                backup_code_hashes = excluded.backup_code_hashes,
                verified_at = excluded.verified_at,
                updated_at = excluded.updated_at
            WHERE user_mfa.verified_at IS NULL
            "#,
        )
        .bind(user_id_str)
        .bind(&mfa.key_id)
        .bind(&mfa.totp_secret_ciphertext)
        .bind(mfa.totp_secret_nonce.as_slice())
        .bind(backup_json)
        .bind(encode_opt_ts(mfa.verified_at))
        .bind(encode_ts(mfa.updated_at))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "save_mfa"))?;

        if result.rows_affected() == 0 {
            return Err(PortError::conflict(
                "an active MFA factor already exists; disable it before enrolling a new one",
            ));
        }
        Ok(())
    }

    async fn enable_mfa(&self, mfa: &UserMfa) -> Result<(), PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(mfa.user_id.to_uuid());
        let now = encode_ts(Utc::now());
        let backup_json = serde_json::to_string(&mfa.backup_code_hashes).map_err(|e| {
            PortError::serialization(format!("failed to serialize backup codes: {e}"))
        })?;

        let mut tx = guard.begin_tx().await?;

        let user_result = sqlx::query(
            r#"
            UPDATE users SET
                mfa_enabled = 1,
                updated_at = ?2
            WHERE id = ?1
              AND status = 'active'
            "#,
        )
        .bind(&user_id_str)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "enable_mfa: update users.mfa_enabled"))?;

        if user_result.rows_affected() == 0 {
            return Err(PortError::not_found("user"));
        }

        let mfa_result = sqlx::query(
            r#"
            INSERT INTO user_mfa (
                user_id,
                key_id,
                totp_secret_ciphertext,
                totp_secret_nonce,
                backup_code_hashes,
                verified_at,
                updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (user_id) DO UPDATE SET
                key_id = excluded.key_id,
                totp_secret_ciphertext = excluded.totp_secret_ciphertext,
                totp_secret_nonce = excluded.totp_secret_nonce,
                backup_code_hashes = excluded.backup_code_hashes,
                verified_at = excluded.verified_at,
                updated_at = excluded.updated_at
            WHERE user_mfa.verified_at IS NULL
            "#,
        )
        .bind(&user_id_str)
        .bind(&mfa.key_id)
        .bind(&mfa.totp_secret_ciphertext)
        .bind(mfa.totp_secret_nonce.as_slice())
        .bind(backup_json)
        .bind(encode_opt_ts(mfa.verified_at))
        .bind(encode_ts(mfa.updated_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "enable_mfa: upsert user_mfa"))?;

        if mfa_result.rows_affected() == 0 {
            return Err(PortError::conflict(
                "an active MFA factor already exists; disable it before enrolling a new one",
            ));
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit enable_mfa transaction"))?;

        Ok(())
    }

    async fn set_status_if(
        &self,
        id: &UserId,
        expected: AccountStatus,
        new: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(id.to_uuid());

        let result = sqlx::query(
            r#"
            UPDATE users SET
                status = ?3,
                updated_at = ?4
            WHERE id = ?1 AND status = ?2
            "#,
        )
        .bind(user_id_str)
        .bind(expected.as_str())
        .bind(new.as_str())
        .bind(encode_ts(now))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "set_status_if"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_email_verified(
        &self,
        id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(id.to_uuid());
        let now_micros = encode_ts(now);

        let result = sqlx::query(
            r#"
            UPDATE users SET
                email_verified_at = COALESCE(email_verified_at, ?2),
                status = CASE WHEN status = 'unverified' THEN 'active' ELSE status END,
                updated_at = ?2
            WHERE id = ?1 AND status IN ('unverified', 'active')
            "#,
        )
        .bind(user_id_str)
        .bind(now_micros)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "mark_email_verified"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn activate_unverified_for_oauth(
        &self,
        id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(id.to_uuid());
        let now_micros = encode_ts(now);

        let result = sqlx::query(
            r#"
            UPDATE users SET
                password_hash = NULL,
                failed_login_attempts = 0,
                locked_until = NULL,
                email_verified_at = COALESCE(email_verified_at, ?2),
                status = 'active',
                updated_at = ?2
            WHERE id = ?1 AND status = 'unverified'
            "#,
        )
        .bind(user_id_str)
        .bind(now_micros)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "activate_unverified_for_oauth"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn delete_mfa(&self, user_id: &UserId) -> Result<(), PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now = encode_ts(Utc::now());

        let mut tx = guard.begin_tx().await?;

        let updated = sqlx::query(
            r#"
            UPDATE users SET
                mfa_enabled = 0,
                updated_at = ?2
            WHERE id = ?1
            "#,
        )
        .bind(&user_id_str)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "disable user mfa_enabled flag"))?;

        if updated.rows_affected() == 0 {
            return Err(PortError::not_found("user"));
        }

        sqlx::query("DELETE FROM user_mfa WHERE user_id = ?1")
            .bind(&user_id_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "delete user_mfa record"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit delete_mfa transaction"))?;

        Ok(())
    }

    async fn consume_backup_code(
        &self,
        user_id: &UserId,
        code_hash: &str,
    ) -> Result<bool, PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now = encode_ts(Utc::now());

        let mut tx = guard.begin_tx().await?;

        let row: Option<String> = sqlx::query_scalar(
            r#"
            SELECT backup_code_hashes
            FROM user_mfa
            WHERE user_id = ?1
              AND verified_at IS NOT NULL
            "#,
        )
        .bind(&user_id_str)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "consume_backup_code select"))?;

        let Some(raw_json) = row else {
            return Ok(false);
        };

        let mut hashes: Vec<String> = serde_json::from_str(&raw_json).map_err(|e| {
            PortError::database(format!("invalid backup_code_hashes JSON in MFA: {e}"))
        })?;

        let mut matched_idx: Option<usize> = None;
        for (idx, stored) in hashes.iter().enumerate() {
            let eq: bool = stored.as_bytes().ct_eq(code_hash.as_bytes()).into();
            if eq && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }

        let Some(idx) = matched_idx else {
            return Ok(false);
        };

        hashes.remove(idx);
        let updated_json = serde_json::to_string(&hashes).map_err(|e| {
            PortError::serialization(format!("failed to serialize backup codes: {e}"))
        })?;

        let res = sqlx::query(
            r#"
            UPDATE user_mfa
            SET backup_code_hashes = ?2,
                updated_at = ?3
            WHERE user_id = ?1
              AND verified_at IS NOT NULL
            "#,
        )
        .bind(&user_id_str)
        .bind(updated_json)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "consume_backup_code update"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit consume_backup_code"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn record_failed_login_atomic(
        &self,
        user_id: &UserId,
        max_attempts: u16,
        lockout_until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(u16, Option<DateTime<Utc>>), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let max_attempts_i64 = i64::from(max_attempts);

        #[derive(sqlx::FromRow)]
        struct FailedLoginRow {
            failed_login_attempts: i64,
            locked_until: Option<i64>,
        }

        let row = sqlx::query_as::<_, FailedLoginRow>(
            r#"
            UPDATE users
            SET
                failed_login_attempts = MIN(failed_login_attempts + 1, 32767),
                locked_until = CASE
                    WHEN MIN(failed_login_attempts + 1, 32767) >= ?2 THEN ?3
                    ELSE locked_until
                END,
                updated_at = ?4
            WHERE id = ?1
            RETURNING failed_login_attempts, locked_until
            "#,
        )
        .bind(user_id_str)
        .bind(max_attempts_i64)
        .bind(encode_ts(lockout_until))
        .bind(encode_ts(now))
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "record_failed_login_atomic"))?;

        match row {
            Some(r) => {
                let attempts = u16::try_from(r.failed_login_attempts.max(0)).unwrap_or(u16::MAX);
                let locked = r
                    .locked_until
                    .map(crate::adapters::outbound::sqlite::models::decode_ts)
                    .transpose()?;
                Ok((attempts, locked))
            }
            None => Err(PortError::not_found("user")),
        }
    }

    async fn reset_failed_logins(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());

        sqlx::query(
            r#"
            UPDATE users
            SET
                failed_login_attempts = 0,
                locked_until = NULL,
                updated_at = ?2
            WHERE id = ?1
            "#,
        )
        .bind(user_id_str)
        .bind(encode_ts(now))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "reset_failed_logins"))?;

        Ok(())
    }

    async fn list_paginated(&self, limit: u32, offset: u64) -> Result<Vec<User>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, SqliteUserRow>(
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status,
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            ORDER BY created_at DESC
            LIMIT ?1 OFFSET ?2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list_paginated"))?;
        drop(conn);

        rows.into_iter().map(User::try_from).collect()
    }

    async fn count_all(&self) -> Result<u64, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(e, "count_all"))?;
        drop(conn);

        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn purge_expired_unverified(
        &self,
        created_before: DateTime<Utc>,
        max_purge: u32,
    ) -> Result<u64, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let max_purge_i64 = i64::from(max_purge);

        let result = sqlx::query(
            r#"
            DELETE FROM users
            WHERE id IN (
                SELECT id FROM users
                WHERE status = 'unverified' AND created_at < ?1
                ORDER BY created_at ASC
                LIMIT ?2
            )
              AND status = 'unverified'
            "#,
        )
        .bind(encode_ts(created_before))
        .bind(max_purge_i64)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "purge_expired_unverified"))?;

        Ok(result.rows_affected())
    }

    async fn schedule_deletion(
        &self,
        user_id: &UserId,
        scheduled_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());

        let result = sqlx::query(
            r#"
            UPDATE users
            SET status = 'pending_deletion',
                deletion_scheduled_at = ?2,
                updated_at = ?3
            WHERE id = ?1
              AND status = 'active'
            "#,
        )
        .bind(user_id_str)
        .bind(encode_ts(scheduled_at))
        .bind(encode_ts(now))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "schedule_deletion"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn cancel_deletion(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now_micros = encode_ts(now);

        let result = sqlx::query(
            r#"
            UPDATE users
            SET status = 'active',
                deletion_scheduled_at = NULL,
                updated_at = ?2
            WHERE id = ?1
              AND status = 'pending_deletion'
              AND deletion_scheduled_at IS NOT NULL
              AND deletion_scheduled_at > ?2
            "#,
        )
        .bind(user_id_str)
        .bind(now_micros)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "cancel_deletion"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn find_due_for_deletion(
        &self,
        now: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<UserId>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let limit_i64 = i64::from(limit);

        let ids: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT id
            FROM users
            WHERE status = 'pending_deletion'
              AND deletion_scheduled_at IS NOT NULL
              AND deletion_scheduled_at <= ?1
            ORDER BY deletion_scheduled_at ASC
            LIMIT ?2
            "#,
        )
        .bind(encode_ts(now))
        .bind(limit_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_due_for_deletion"))?;
        drop(conn);

        ids.into_iter()
            .map(|raw| {
                let uuid = parse_uuid(&raw)?;
                UserId::from_uuid(uuid).map_err(PortError::database)
            })
            .collect()
    }

    async fn anonymize_and_purge_user(
        &self,
        user_id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<Option<Vec<SessionId>>, PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let anon_email = format!("deleted-{user_id_str}@anonymized.invalid");
        let now_micros = encode_ts(now);

        let mut tx = guard.begin_tx().await?;

        let updated = sqlx::query(
            r#"
            UPDATE users
            SET email = ?2,
                username = NULL,
                password_hash = NULL,
                mfa_enabled = 0,
                failed_login_attempts = 0,
                locked_until = NULL,
                status = 'deactivated',
                deletion_scheduled_at = NULL,
                updated_at = ?3
            WHERE id = ?1
              AND status = 'pending_deletion'
              AND deletion_scheduled_at IS NOT NULL
              AND deletion_scheduled_at <= ?3
            "#,
        )
        .bind(&user_id_str)
        .bind(anon_email)
        .bind(now_micros)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "anonymize_and_purge_user update user"))?;

        if updated.rows_affected() == 0 {
            return Ok(None);
        }

        #[derive(sqlx::FromRow)]
        struct SessionPurgeRow {
            id: String,
            was_active: i64,
        }

        let sessions: Vec<SessionPurgeRow> = sqlx::query_as(
            r#"
            SELECT id, (revoked_at IS NULL AND is_replaced = 0) AS was_active
            FROM sessions
            WHERE user_id = ?1
            "#,
        )
        .bind(&user_id_str)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "anonymize_and_purge_user select sessions"))?;

        // Purge all PII / credential tables while leaving `audit_logs` untouched.
        for sql in [
            "DELETE FROM sessions WHERE user_id = ?1",
            "DELETE FROM user_mfa WHERE user_id = ?1",
            "DELETE FROM passkeys WHERE user_id = ?1",
            "DELETE FROM oauth_accounts WHERE user_id = ?1",
            "DELETE FROM password_history WHERE user_id = ?1",
        ] {
            sqlx::query(sql)
                .bind(&user_id_str)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "anonymize_and_purge_user purge child rows"))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit anonymize_and_purge_user"))?;

        let active_count = sessions.iter().filter(|s| s.was_active != 0).count();
        if active_count > 0 {
            metrics::gauge!("korgan_active_sessions_gauge").decrement(count_to_f64(active_count));
        }

        let purged_ids = sessions
            .into_iter()
            .map(|s| {
                let uuid = parse_uuid(&s.id)?;
                SessionId::from_uuid(uuid).map_err(PortError::database)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Some(purged_ids))
    }

    async fn has_admin_user(&self) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let exists: i64 = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM users WHERE role IN ('admin', 'superadmin')
            )
            "#,
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "has_admin_user"))?;
        drop(conn);

        Ok(exists != 0)
    }
}
