//! SQLite implementation of [`OAuthAccountRepository`] using dynamic `sqlx` queries.

use async_trait::async_trait;

use crate::adapters::outbound::sqlite::db::{SqliteDb, map_sqlx_error};
use crate::adapters::outbound::sqlite::models::{
    SqliteOAuthAccountRow, encode_opt_ts, encode_ts, encode_uuid,
};
use crate::domain::entities::{OAuthAccount, OAuthProvider, User};
use crate::domain::value_objects::{PasswordHash, UserId, Username};
use crate::ports::errors::PortError;
use crate::ports::repositories::OAuthAccountRepository;

/// SQLite OAuth account repository backed by [`SqliteDb`].
#[derive(Debug, Clone)]
pub struct SqliteOAuthAccountRepository {
    db: SqliteDb,
}

impl SqliteOAuthAccountRepository {
    /// Creates a new [`SqliteOAuthAccountRepository`].
    #[must_use]
    pub const fn new(db: SqliteDb) -> Self {
        Self { db }
    }
}

#[async_trait]
impl OAuthAccountRepository for SqliteOAuthAccountRepository {
    async fn find_by_provider_and_id(
        &self,
        provider: OAuthProvider,
        provider_user_id: &str,
    ) -> Result<Option<OAuthAccount>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let row = sqlx::query_as::<_, SqliteOAuthAccountRow>(
            r#"
            SELECT
                id,
                user_id,
                provider,
                provider_user_id,
                created_at
            FROM oauth_accounts
            WHERE provider = ?1 AND provider_user_id = ?2
            "#,
        )
        .bind(provider.as_str())
        .bind(provider_user_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_by_provider_and_id"))?;
        drop(conn);

        row.map(OAuthAccount::try_from).transpose()
    }

    async fn create(&self, account: &OAuthAccount) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        sqlx::query(
            r#"
            INSERT INTO oauth_accounts (
                id,
                user_id,
                provider,
                provider_user_id,
                created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
        )
        .bind(encode_uuid(account.id.to_uuid()))
        .bind(encode_uuid(account.user_id.to_uuid()))
        .bind(account.provider.as_str())
        .bind(&account.provider_user_id)
        .bind(encode_ts(account.created_at))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "create oauth account"))?;

        Ok(())
    }

    async fn link_oauth_account(
        &self,
        user: Option<&User>,
        account: &OAuthAccount,
    ) -> Result<(), PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let mut tx = guard.begin_tx().await?;

        if let Some(user) = user {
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
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                "#,
            )
            .bind(encode_uuid(user.id.to_uuid()))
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
            .execute(&mut *tx)
            .await
            .map_err(|e| map_sqlx_error(e, "create user in link_oauth_account"))?;
        }

        sqlx::query(
            r#"
            INSERT INTO oauth_accounts (
                id,
                user_id,
                provider,
                provider_user_id,
                created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5)
            "#,
        )
        .bind(encode_uuid(account.id.to_uuid()))
        .bind(encode_uuid(account.user_id.to_uuid()))
        .bind(account.provider.as_str())
        .bind(&account.provider_user_id)
        .bind(encode_ts(account.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "create oauth account in link_oauth_account"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit link_oauth_account transaction"))?;

        Ok(())
    }

    async fn list_by_user_id(&self, user_id: &UserId) -> Result<Vec<OAuthAccount>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let rows = sqlx::query_as::<_, SqliteOAuthAccountRow>(
            r#"
            SELECT
                id,
                user_id,
                provider,
                provider_user_id,
                created_at
            FROM oauth_accounts
            WHERE user_id = ?1
            ORDER BY created_at ASC
            "#,
        )
        .bind(encode_uuid(user_id.to_uuid()))
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list_by_user_id"))?;
        drop(conn);

        rows.into_iter().map(OAuthAccount::try_from).collect()
    }
}
