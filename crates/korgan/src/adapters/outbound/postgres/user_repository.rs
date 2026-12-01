//! PostgreSQL implementation of [`UserRepository`] with compile-time verified queries.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{Connection, PgPool};
use uuid::Uuid;

use crate::adapters::outbound::postgres::db::DbConn;
use crate::adapters::outbound::postgres::models::{PgAccountStatus, UserMfaRow, UserRow};
use crate::domain::entities::{AccountStatus, User, UserMfa};
use crate::domain::value_objects::{EmailAddress, PasswordHash, UserId, Username};
use crate::ports::errors::PortError;
use crate::ports::repositories::UserRepository;

/// PostgreSQL user repository backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresUserRepository {
    pool: PgPool,
}

impl PostgresUserRepository {
    /// Creates a new [`PostgresUserRepository`].
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Connection for one repository call (ambient transaction or pooled).
    async fn conn(&self) -> Result<DbConn, PortError> {
        DbConn::acquire(&self.pool)
            .await
            .map_err(|e| PortError::database(format!("failed to acquire connection: {e}")))
    }

    /// Maps sqlx database errors to standard [`PortError`] values without leaking internal info.
    fn map_sqlx_error(e: sqlx::Error, action: &'static str) -> PortError {
        if let Some(db_err) = e.as_database_error()
            && db_err.code().as_deref() == Some("23505")
        {
            return PortError::conflict(format!(
                "unique constraint violation during {action}: {}",
                db_err.message()
            ));
        }
        PortError::database(format!("{action} failed: {e}"))
    }
}

#[async_trait]
impl UserRepository for PostgresUserRepository {
    async fn find_by_id(&self, id: &UserId) -> Result<Option<User>, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = id.to_uuid();

        let row = sqlx::query_as!(
            UserRow,
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status as "status: PgAccountStatus",
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            WHERE id = $1
            "#,
            user_uuid
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "find_by_id"))?;
        drop(conn);

        row.map(User::try_from).transpose()
    }

    async fn find_by_email(&self, email: &EmailAddress) -> Result<Option<User>, PortError> {
        let mut conn = self.conn().await?;
        let email_str = email.as_str();

        let row = sqlx::query_as!(
            UserRow,
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status as "status: PgAccountStatus",
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            WHERE email = $1
            "#,
            email_str
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "find_by_email"))?;
        drop(conn);

        row.map(User::try_from).transpose()
    }

    async fn find_by_username(&self, username: &Username) -> Result<Option<User>, PortError> {
        let mut conn = self.conn().await?;
        let username_str = username.as_str();

        let row = sqlx::query_as!(
            UserRow,
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status as "status: PgAccountStatus",
                role,
                email_verified_at,
                mfa_enabled,
                failed_login_attempts,
                locked_until,
                deletion_scheduled_at,
                created_at,
                updated_at
            FROM users
            WHERE username = $1
            "#,
            username_str
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "find_by_username"))?;
        drop(conn);

        row.map(User::try_from).transpose()
    }

    async fn create(&self, user: &User) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let pg_status: PgAccountStatus = user.status.into();
        let user_uuid = user.id.to_uuid();
        let username_str = user.username.as_ref().map(|u| u.as_str());
        let failed_attempts = i16::try_from(user.failed_login_attempts).unwrap_or(i16::MAX);
        let password_hash_str = user.password_hash.as_ref().map(|p| p.as_str());

        sqlx::query!(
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
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
            )
            "#,
            user_uuid,
            user.email.as_str(),
            username_str,
            password_hash_str,
            pg_status as PgAccountStatus,
            user.role.as_str(),
            user.email_verified_at,
            user.mfa_enabled,
            failed_attempts,
            user.locked_until,
            user.deletion_scheduled_at,
            user.created_at,
            user.updated_at
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "create user"))?;

        Ok(())
    }

    async fn update(&self, user: &User) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let pg_status: PgAccountStatus = user.status.into();
        let user_uuid = user.id.to_uuid();
        let username_str = user.username.as_ref().map(|u| u.as_str());
        let failed_attempts = i16::try_from(user.failed_login_attempts).unwrap_or(i16::MAX);
        let password_hash_str = user.password_hash.as_ref().map(|p| p.as_str());

        sqlx::query!(
            r#"
            UPDATE users SET
                email = $2,
                username = $3,
                password_hash = $4,
                status = $5,
                role = $6,
                email_verified_at = $7,
                mfa_enabled = $8,
                failed_login_attempts = $9,
                locked_until = $10,
                deletion_scheduled_at = $11,
                updated_at = $12
            WHERE id = $1
            "#,
            user_uuid,
            user.email.as_str(),
            username_str,
            password_hash_str,
            pg_status as PgAccountStatus,
            user.role.as_str(),
            user.email_verified_at,
            user.mfa_enabled,
            failed_attempts,
            user.locked_until,
            user.deletion_scheduled_at,
            user.updated_at
        )
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "update user"))?;

        Ok(())
    }

    async fn update_username(
        &self,
        user_id: &UserId,
        new_username: Option<&Username>,
    ) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();
        let username_str = new_username.map(|u| u.as_str());
        let now = Utc::now();

        let result = sqlx::query(
            r#"
            UPDATE users SET
                username = $2,
                updated_at = $3
            WHERE id = $1
            "#,
        )
        .bind(user_uuid)
        .bind(username_str)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "update_username"))?;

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
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();
        let now = Utc::now();
        let history_id = Uuid::now_v7();
        let depth_i64 = i64::from(history_depth);

        let mut tx = conn
            .begin()
            .await
            .map_err(|e| PortError::database(format!("failed to begin transaction: {e}")))?;

        // 1. Update user password hash and verify user exists before writing history
        let updated = sqlx::query!(
            r#"
            UPDATE users SET
                password_hash = $2,
                updated_at = $3
            WHERE id = $1
            "#,
            user_uuid,
            new_hash.as_str(),
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "update password hash"))?;

        if updated.rows_affected() == 0 {
            return Err(PortError::not_found("user"));
        }

        // 2. Append new hash to password_history
        sqlx::query!(
            r#"
            INSERT INTO password_history (
                id,
                user_id,
                password_hash,
                created_at
            ) VALUES (
                $1, $2, $3, $4
            )
            "#,
            history_id,
            user_uuid,
            new_hash.as_str(),
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "insert password history"))?;

        // 3. Prune old history entries beyond configured retention depth (deterministic tie-break on UUIDv7 id)
        sqlx::query!(
            r#"
            DELETE FROM password_history
            WHERE user_id = $1
              AND id NOT IN (
                  SELECT id FROM password_history
                  WHERE user_id = $1
                  ORDER BY created_at DESC, id DESC
                  LIMIT $2
              )
            "#,
            user_uuid,
            depth_i64
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "prune password history"))?;

        tx.commit()
            .await
            .map_err(|e| PortError::database(format!("failed to commit transaction: {e}")))?;

        Ok(())
    }

    async fn rehash_password(
        &self,
        user_id: &UserId,
        expected_old: &PasswordHash,
        new_hash: &PasswordHash,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        // Compare-and-set on the old hash: a concurrent password change/reset wins and is
        // never overwritten by this opportunistic parameter upgrade. Only `password_hash`
        // and `updated_at` change; password history is intentionally untouched.
        let result = sqlx::query(
            r#"
            UPDATE users SET
                password_hash = $3,
                updated_at = $4
            WHERE id = $1
              AND password_hash = $2
            "#,
        )
        .bind(user_id.to_uuid())
        .bind(expected_old.as_str())
        .bind(new_hash.as_str())
        .bind(Utc::now())
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "rehash password"))?;

        Ok(result.rows_affected() == 1)
    }

    async fn get_password_history(
        &self,
        user_id: &UserId,
        limit: u32,
    ) -> Result<Vec<PasswordHash>, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();
        let limit_i64 = i64::from(limit);

        let rows = sqlx::query!(
            r#"
            SELECT password_hash
            FROM password_history
            WHERE user_id = $1
            ORDER BY created_at DESC
            LIMIT $2
            "#,
            user_uuid,
            limit_i64
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "get password history"))?;
        drop(conn);

        let mut hashes = Vec::with_capacity(rows.len());
        for row in rows {
            let hash = PasswordHash::new(row.password_hash)
                .map_err(|e| PortError::database(format!("invalid history hash: {e}")))?;
            hashes.push(hash);
        }

        Ok(hashes)
    }

    async fn find_mfa(&self, user_id: &UserId) -> Result<Option<UserMfa>, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();

        let row = sqlx::query_as::<_, UserMfaRow>(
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
            WHERE user_id = $1
            "#,
        )
        .bind(user_uuid)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "find_mfa"))?;
        drop(conn);

        row.map(UserMfa::try_from).transpose()
    }

    async fn save_mfa(&self, mfa: &UserMfa) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = mfa.user_id.to_uuid();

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
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7
            )
            ON CONFLICT (user_id) DO UPDATE SET
                key_id = EXCLUDED.key_id,
                totp_secret_ciphertext = EXCLUDED.totp_secret_ciphertext,
                totp_secret_nonce = EXCLUDED.totp_secret_nonce,
                backup_code_hashes = EXCLUDED.backup_code_hashes,
                verified_at = EXCLUDED.verified_at,
                updated_at = EXCLUDED.updated_at
            -- Only an unverified (pending) enrolment may be created or updated here; a
            -- verified factor is never rewritten by this method.
            WHERE user_mfa.verified_at IS NULL
            "#,
        )
        .bind(user_uuid)
        .bind(&mfa.key_id)
        .bind(&mfa.totp_secret_ciphertext)
        .bind(mfa.totp_secret_nonce)
        .bind(&mfa.backup_code_hashes)
        .bind(mfa.verified_at)
        .bind(mfa.updated_at)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "save_mfa"))?;

        if result.rows_affected() == 0 {
            return Err(PortError::conflict(
                "an active MFA factor already exists; disable it before enrolling a new one",
            ));
        }
        Ok(())
    }

    async fn set_status_if(
        &self,
        id: &UserId,
        expected: AccountStatus,
        new: AccountStatus,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let expected_pg: PgAccountStatus = expected.into();
        let new_pg: PgAccountStatus = new.into();

        let result = sqlx::query(
            r#"
            UPDATE users SET
                status = $3,
                updated_at = $4
            WHERE id = $1 AND status = $2
            "#,
        )
        .bind(id.to_uuid())
        .bind(expected_pg)
        .bind(new_pg)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "set_status_if"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn mark_email_verified(
        &self,
        id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let result = sqlx::query(
            r#"
            UPDATE users SET
                email_verified_at = COALESCE(email_verified_at, $2),
                status = CASE WHEN status = 'unverified' THEN 'active'::account_status ELSE status END,
                updated_at = $2
            WHERE id = $1 AND status IN ('unverified', 'active')
            "#,
        )
        .bind(id.to_uuid())
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "mark_email_verified"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn activate_unverified_for_oauth(
        &self,
        id: &UserId,
        now: DateTime<Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let result = sqlx::query(
            r#"
            UPDATE users SET
                password_hash = NULL,
                failed_login_attempts = 0,
                locked_until = NULL,
                email_verified_at = COALESCE(email_verified_at, $2),
                status = 'active'::account_status,
                updated_at = $2
            WHERE id = $1 AND status = 'unverified'
            "#,
        )
        .bind(id.to_uuid())
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "activate_unverified_for_oauth"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn enable_mfa(&self, mfa: &UserMfa) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = mfa.user_id.to_uuid();
        let now = Utc::now();

        let mut tx = conn.begin().await.map_err(|e| {
            PortError::database(format!("failed to begin enable_mfa transaction: {e}"))
        })?;

        // Lock parent `users` row FIRST (consistent `users -> user_mfa` lock ordering
        // prevents deadlocks with concurrent account lifecycle updates).
        let user_result = sqlx::query(
            r#"
            UPDATE users SET
                mfa_enabled = true,
                updated_at = $2
            WHERE id = $1
              AND status = 'active'
            "#,
        )
        .bind(user_uuid)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "enable_mfa: update users.mfa_enabled"))?;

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
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7
            )
            ON CONFLICT (user_id) DO UPDATE SET
                key_id = EXCLUDED.key_id,
                totp_secret_ciphertext = EXCLUDED.totp_secret_ciphertext,
                totp_secret_nonce = EXCLUDED.totp_secret_nonce,
                backup_code_hashes = EXCLUDED.backup_code_hashes,
                verified_at = EXCLUDED.verified_at,
                updated_at = EXCLUDED.updated_at
            -- Never replace an already-verified factor: two concurrent enrolments that both
            -- passed the use case's "no active factor" check must not let the later one
            -- silently swap the TOTP secret / backup codes of a protected account.
            WHERE user_mfa.verified_at IS NULL
            "#,
        )
        .bind(user_uuid)
        .bind(&mfa.key_id)
        .bind(&mfa.totp_secret_ciphertext)
        .bind(mfa.totp_secret_nonce)
        .bind(&mfa.backup_code_hashes)
        .bind(mfa.verified_at)
        .bind(mfa.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "enable_mfa: upsert user_mfa"))?;

        if mfa_result.rows_affected() == 0 {
            // Dropping `tx` rolls back the `users.mfa_enabled` update as well.
            return Err(PortError::conflict(
                "an active MFA factor already exists; disable it before enrolling a new one",
            ));
        }

        tx.commit().await.map_err(|e| {
            PortError::database(format!("failed to commit enable_mfa transaction: {e}"))
        })?;

        Ok(())
    }

    async fn delete_mfa(&self, user_id: &UserId) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();
        let now = Utc::now();

        let mut tx = conn.begin().await.map_err(|e| {
            PortError::database(format!("failed to begin delete_mfa transaction: {e}"))
        })?;

        // Lock parent `users` row FIRST to preserve canonical `users -> user_mfa` lock ordering.
        let updated = sqlx::query!(
            r#"
            UPDATE users SET
                mfa_enabled = false,
                updated_at = $2
            WHERE id = $1
            "#,
            user_uuid,
            now
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "disable user mfa_enabled flag"))?;

        if updated.rows_affected() == 0 {
            return Err(PortError::not_found("user"));
        }

        sqlx::query!(
            r#"
            DELETE FROM user_mfa
            WHERE user_id = $1
            "#,
            user_uuid
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "delete user_mfa record"))?;

        tx.commit().await.map_err(|e| {
            PortError::database(format!("failed to commit delete_mfa transaction: {e}"))
        })?;

        Ok(())
    }

    async fn consume_backup_code(
        &self,
        user_id: &UserId,
        code_hash: &str,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();

        let result = sqlx::query(
            r#"
            UPDATE user_mfa
            SET backup_code_hashes = array_remove(backup_code_hashes, $2),
                updated_at = NOW()
            WHERE user_id = $1
              AND verified_at IS NOT NULL
              AND $2 = ANY(backup_code_hashes)
            "#,
        )
        .bind(user_uuid)
        .bind(code_hash)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "consume_backup_code"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn record_failed_login_atomic(
        &self,
        user_id: &UserId,
        max_attempts: u16,
        lockout_until: chrono::DateTime<chrono::Utc>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(u16, Option<chrono::DateTime<chrono::Utc>>), PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();
        let max_attempts_i16 = i16::try_from(max_attempts).unwrap_or(i16::MAX);

        #[derive(sqlx::FromRow)]
        struct FailedLoginRow {
            failed_login_attempts: i16,
            locked_until: Option<chrono::DateTime<chrono::Utc>>,
        }

        let row = sqlx::query_as::<_, FailedLoginRow>(
            r#"
            UPDATE users
            SET
                failed_login_attempts = LEAST(failed_login_attempts + 1, 32767)::smallint,
                locked_until = CASE
                    WHEN LEAST(failed_login_attempts + 1, 32767) >= $2 THEN $3
                    ELSE locked_until
                END,
                updated_at = $4
            WHERE id = $1
            RETURNING failed_login_attempts, locked_until
            "#,
        )
        .bind(user_uuid)
        .bind(max_attempts_i16)
        .bind(lockout_until)
        .bind(now)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "record_failed_login_atomic"))?;

        match row {
            Some(r) => {
                let attempts = u16::try_from(r.failed_login_attempts).unwrap_or(u16::MAX);
                Ok((attempts, r.locked_until))
            }
            None => Err(PortError::not_found("user")),
        }
    }

    async fn reset_failed_logins(
        &self,
        user_id: &UserId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();

        sqlx::query(
            r#"
            UPDATE users
            SET
                failed_login_attempts = 0,
                locked_until = NULL,
                updated_at = $2
            WHERE id = $1
            "#,
        )
        .bind(user_uuid)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "reset_failed_logins"))?;

        Ok(())
    }

    async fn list_paginated(&self, limit: u32, offset: u64) -> Result<Vec<User>, PortError> {
        let mut conn = self.conn().await?;
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as!(
            UserRow,
            r#"
            SELECT
                id,
                email,
                username,
                password_hash,
                status as "status: PgAccountStatus",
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
            LIMIT $1 OFFSET $2
            "#,
            limit_i64,
            offset_i64
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "list_paginated"))?;
        drop(conn);

        rows.into_iter().map(User::try_from).collect()
    }

    async fn count_all(&self) -> Result<u64, PortError> {
        let mut conn = self.conn().await?;
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) as "count!" FROM users
            "#
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "count_all"))?;
        drop(conn);

        Ok(u64::try_from(row.count).unwrap_or(0))
    }

    async fn purge_expired_unverified(
        &self,
        created_before: chrono::DateTime<chrono::Utc>,
        max_purge: u32,
    ) -> Result<u64, PortError> {
        let mut conn = self.conn().await?;
        let max_purge_i64 = i64::from(max_purge);

        let row: (i64,) = sqlx::query_as(
            r#"
            WITH deleted AS (
                DELETE FROM users
                WHERE id IN (
                    SELECT id FROM users
                    WHERE status = 'unverified' AND created_at < $1
                    ORDER BY created_at ASC
                    LIMIT $2
                    FOR UPDATE SKIP LOCKED
                )
                  AND status = 'unverified'
                RETURNING id
            )
            SELECT count(*) FROM deleted
            "#,
        )
        .bind(created_before)
        .bind(max_purge_i64)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "purge_expired_unverified"))?;
        drop(conn);

        let count_u64 = u64::try_from(row.0).unwrap_or(0);
        Ok(count_u64)
    }

    async fn schedule_deletion(
        &self,
        user_id: &UserId,
        scheduled_at: chrono::DateTime<chrono::Utc>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();

        let res = sqlx::query(
            r#"
            UPDATE users
            SET status = 'pending_deletion',
                deletion_scheduled_at = $2,
                updated_at = $3
            WHERE id = $1
              AND status = 'active'
            "#,
        )
        .bind(user_uuid)
        .bind(scheduled_at)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "schedule_deletion"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn cancel_deletion(
        &self,
        user_id: &UserId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();

        let res = sqlx::query(
            r#"
            UPDATE users
            SET status = 'active',
                deletion_scheduled_at = NULL,
                updated_at = $2
            WHERE id = $1
              AND status = 'pending_deletion'
              AND deletion_scheduled_at IS NOT NULL
              AND deletion_scheduled_at > $2
            "#,
        )
        .bind(user_uuid)
        .bind(now)
        .execute(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "cancel_deletion"))?;

        Ok(res.rows_affected() > 0)
    }

    async fn find_due_for_deletion(
        &self,
        now: chrono::DateTime<chrono::Utc>,
        limit: u32,
    ) -> Result<Vec<UserId>, PortError> {
        let mut conn = self.conn().await?;
        let limit_i64 = i64::from(limit);

        let ids: Vec<uuid::Uuid> = sqlx::query_scalar(
            r#"
            SELECT id
            FROM users
            WHERE status = 'pending_deletion'
              AND deletion_scheduled_at IS NOT NULL
              AND deletion_scheduled_at <= $1
            ORDER BY deletion_scheduled_at ASC
            LIMIT $2
            "#,
        )
        .bind(now)
        .bind(limit_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "find_due_for_deletion"))?;

        ids.into_iter()
            .map(|id| UserId::from_uuid(id).map_err(PortError::database))
            .collect()
    }

    async fn anonymize_and_purge_user(
        &self,
        user_id: &UserId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Option<Vec<crate::domain::value_objects::SessionId>>, PortError> {
        let mut conn = self.conn().await?;
        let user_uuid = user_id.to_uuid();
        let anon_email = format!("deleted-{user_uuid}@anonymized.invalid");

        #[derive(sqlx::FromRow)]
        struct PurgeOutcomeRow {
            target_id: Option<uuid::Uuid>,
            session_ids: Vec<uuid::Uuid>,
            active_count: i64,
        }

        // Atomically verify due status, anonymize PII on `users`, and purge ALL
        // credential, link, AND `sessions` (IP/User-Agent/device PII) rows in a
        // single statement while preserving immutable `audit_logs`.
        let row = sqlx::query_as::<_, PurgeOutcomeRow>(
            r#"
            WITH target AS (
                UPDATE users
                SET email = $2,
                    username = NULL,
                    password_hash = NULL,
                    mfa_enabled = FALSE,
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    status = 'deactivated',
                    deletion_scheduled_at = NULL,
                    updated_at = $3
                WHERE id = $1
                  AND status = 'pending_deletion'
                  AND deletion_scheduled_at IS NOT NULL
                  AND deletion_scheduled_at <= $3
                RETURNING id
            ),
            del_sessions AS (
                DELETE FROM sessions
                WHERE user_id IN (SELECT id FROM target)
                RETURNING id, (revoked_at IS NULL AND is_replaced = false) AS was_active
            ),
            del_mfa AS (
                DELETE FROM user_mfa WHERE user_id IN (SELECT id FROM target)
            ),
            del_passkeys AS (
                DELETE FROM passkeys WHERE user_id IN (SELECT id FROM target)
            ),
            del_oauth AS (
                DELETE FROM oauth_accounts WHERE user_id IN (SELECT id FROM target)
            ),
            del_pw_history AS (
                DELETE FROM password_history WHERE user_id IN (SELECT id FROM target)
            )
            SELECT
                (SELECT id FROM target) AS target_id,
                ARRAY(SELECT id FROM del_sessions) AS session_ids,
                COALESCE((SELECT count(*) FROM del_sessions WHERE was_active), 0)::bigint AS active_count
            "#,
        )
        .bind(user_uuid)
        .bind(anon_email)
        .bind(now)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "anonymize_and_purge_user"))?;

        let Some(_target) = row.target_id else {
            return Ok(None);
        };

        let active_u64 = u64::try_from(row.active_count).unwrap_or(0);
        if active_u64 > 0 {
            #[allow(clippy::cast_precision_loss)]
            metrics::gauge!("korgan_active_sessions_gauge").decrement(active_u64 as f64);
        }

        let purged_ids = row
            .session_ids
            .into_iter()
            .map(|id| {
                crate::domain::value_objects::SessionId::from_uuid(id).map_err(PortError::database)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Some(purged_ids))
    }

    async fn has_admin_user(&self) -> Result<bool, PortError> {
        let mut conn = self.conn().await?;
        let exists: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM users WHERE role IN ('admin', 'superadmin')
            )
            "#,
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "has_admin_user"))?;
        drop(conn);

        Ok(exists)
    }
}
