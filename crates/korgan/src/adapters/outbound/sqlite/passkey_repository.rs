//! SQLite implementation of [`PasskeyRepository`] using dynamic `sqlx` queries.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::adapters::outbound::sqlite::db::{SqliteDb, map_sqlx_error};
use crate::adapters::outbound::sqlite::models::{
    SqlitePasskeyRow, encode_opt_ts, encode_ts, encode_uuid,
};
use crate::domain::entities::Passkey;
use crate::domain::value_objects::{PasskeyId, UserId};
use crate::ports::errors::PortError;
use crate::ports::repositories::PasskeyRepository;

fn extract_counter(json: &serde_json::Value) -> i64 {
    json.get("cred")
        .and_then(|c| c.get("counter"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(0)
}

/// SQLite passkey repository backed by [`SqliteDb`].
#[derive(Debug, Clone)]
pub struct SqlitePasskeyRepository {
    db: SqliteDb,
}

impl SqlitePasskeyRepository {
    /// Creates a new [`SqlitePasskeyRepository`].
    #[must_use]
    pub const fn new(db: SqliteDb) -> Self {
        Self { db }
    }
}

#[async_trait]
impl PasskeyRepository for SqlitePasskeyRepository {
    async fn save(&self, passkey: &Passkey) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let passkey_json_str = serde_json::to_string(&passkey.passkey_json).map_err(|e| {
            PortError::serialization(format!("failed to serialize passkey_json: {e}"))
        })?;

        sqlx::query(
            r#"
            INSERT INTO passkeys (
                id,
                user_id,
                credential_id,
                passkey_json,
                name,
                last_used_at,
                created_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (id) DO UPDATE SET
                passkey_json = excluded.passkey_json,
                name = excluded.name,
                last_used_at = excluded.last_used_at
            "#,
        )
        .bind(encode_uuid(passkey.id.as_uuid()))
        .bind(encode_uuid(passkey.user_id.to_uuid()))
        .bind(&passkey.credential_id)
        .bind(passkey_json_str)
        .bind(&passkey.name)
        .bind(encode_opt_ts(passkey.last_used_at))
        .bind(encode_ts(passkey.created_at))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "save passkey"))?;

        Ok(())
    }

    async fn find_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<Passkey>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let row = sqlx::query_as::<_, SqlitePasskeyRow>(
            r#"
            SELECT
                id,
                user_id,
                credential_id,
                passkey_json,
                name,
                last_used_at,
                created_at
            FROM passkeys
            WHERE credential_id = ?1
            "#,
        )
        .bind(credential_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find passkey by credential id"))?;
        drop(conn);

        row.map(Passkey::try_from).transpose()
    }

    async fn find_by_id(&self, id: &PasskeyId) -> Result<Option<Passkey>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let row = sqlx::query_as::<_, SqlitePasskeyRow>(
            r#"
            SELECT
                id,
                user_id,
                credential_id,
                passkey_json,
                name,
                last_used_at,
                created_at
            FROM passkeys
            WHERE id = ?1
            "#,
        )
        .bind(encode_uuid(id.as_uuid()))
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find passkey by id"))?;
        drop(conn);

        row.map(Passkey::try_from).transpose()
    }

    async fn list_by_user_id(&self, user_id: &UserId) -> Result<Vec<Passkey>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let rows = sqlx::query_as::<_, SqlitePasskeyRow>(
            r#"
            SELECT
                id,
                user_id,
                credential_id,
                passkey_json,
                name,
                last_used_at,
                created_at
            FROM passkeys
            WHERE user_id = ?1
            ORDER BY created_at DESC
            "#,
        )
        .bind(encode_uuid(user_id.to_uuid()))
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list passkeys by user id"))?;
        drop(conn);

        rows.into_iter().map(Passkey::try_from).collect()
    }

    async fn delete_by_id_and_user_id(
        &self,
        id: &PasskeyId,
        user_id: &UserId,
    ) -> Result<bool, PortError> {
        let mut conn = self.db.acquire_writer().await?;

        let result = sqlx::query("DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2")
            .bind(encode_uuid(id.as_uuid()))
            .bind(encode_uuid(user_id.to_uuid()))
            .execute(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(e, "delete passkey by id and user id"))?;

        Ok(result.rows_affected() > 0)
    }

    async fn update_credential_state(
        &self,
        id: &PasskeyId,
        passkey_json: &serde_json::Value,
        last_used_at: DateTime<Utc>,
    ) -> Result<(), PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let id_str = encode_uuid(id.as_uuid());

        let mut tx = guard.begin_tx().await?;

        let existing_raw: Option<String> =
            sqlx::query_scalar("SELECT passkey_json FROM passkeys WHERE id = ?1")
                .bind(&id_str)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "update passkey credential state select"))?;

        let Some(existing_str) = existing_raw else {
            return Err(PortError::not_found("Passkey"));
        };

        let existing_json: serde_json::Value = serde_json::from_str(&existing_str)
            .map_err(|e| PortError::database(format!("invalid passkey_json in database: {e}")))?;

        let old_counter = extract_counter(&existing_json);
        let new_counter = extract_counter(passkey_json);
        let allowed = (old_counter == 0 && new_counter == 0) || (new_counter > old_counter);
        if !allowed {
            return Err(PortError::conflict(
                "passkey counter state conflict or replay detected",
            ));
        }

        let updated_json_str = serde_json::to_string(passkey_json).map_err(|e| {
            PortError::serialization(format!("failed to serialize passkey_json: {e}"))
        })?;

        sqlx::query(
            r#"
            UPDATE passkeys
            SET passkey_json = ?2, last_used_at = ?3
            WHERE id = ?1
            "#,
        )
        .bind(&id_str)
        .bind(updated_json_str)
        .bind(encode_ts(last_used_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "update passkey credential state"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit update_credential_state"))?;

        Ok(())
    }
}
