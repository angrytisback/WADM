//! SQLite implementation of [`SessionRepository`] using dynamic `sqlx` queries.

use async_trait::async_trait;
use chrono::{Duration, Utc};
use sqlx::QueryBuilder;

use crate::adapters::outbound::sqlite::db::{SqliteDb, map_sqlx_error};
use crate::adapters::outbound::sqlite::models::{
    SqliteSessionRow, count_to_f64, encode_opt_ts, encode_ts, encode_uuid, parse_uuid,
};
use crate::domain::entities::Session;
use crate::domain::value_objects::{SessionId, TokenFamilyId, UserId};
use crate::ports::errors::PortError;
use crate::ports::repositories::SessionRepository;

/// SQLite session repository backed by [`SqliteDb`].
#[derive(Debug, Clone)]
pub struct SqliteSessionRepository {
    db: SqliteDb,
}

impl SqliteSessionRepository {
    /// Creates a new [`SqliteSessionRepository`].
    #[must_use]
    pub const fn new(db: SqliteDb) -> Self {
        Self { db }
    }
}

#[async_trait]
impl SessionRepository for SqliteSessionRepository {
    async fn create(&self, session: &Session) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let session_id = encode_uuid(session.id.to_uuid());
        let user_id = encode_uuid(session.user_id.to_uuid());
        let family_id = encode_uuid(session.token_family_id.to_uuid());
        let ip_str = session.ip_address.to_string();
        let now_micros = encode_ts(session.created_at);
        let amr_vec: Vec<&str> = session.amr.iter().map(AsRef::as_ref).collect();
        let amr_json = serde_json::to_string(&amr_vec).map_err(|e| {
            PortError::serialization(format!("failed to serialize session amr: {e}"))
        })?;

        let result = sqlx::query(
            r#"
            INSERT INTO sessions (
                id,
                user_id,
                token_family_id,
                refresh_token_hash,
                user_agent,
                device_name,
                ip_address,
                is_replaced,
                last_active_at,
                expires_at,
                revoked_at,
                revoke_reason,
                created_at,
                amr
            )
            SELECT
                ?1,
                users.id,
                ?2,
                ?3,
                ?4,
                ?5,
                ?6,
                ?7,
                ?8,
                ?9,
                ?10,
                ?11,
                ?12,
                ?14
            FROM users
            WHERE users.id = ?13
              AND users.status = 'active'
              AND (users.locked_until IS NULL OR users.locked_until <= ?12)
            "#,
        )
        .bind(session_id)
        .bind(family_id)
        .bind(&session.refresh_token_hash)
        .bind(session.user_agent.as_deref())
        .bind(session.device_name.as_deref())
        .bind(ip_str)
        .bind(i64::from(session.is_replaced))
        .bind(encode_ts(session.last_active_at))
        .bind(encode_ts(session.expires_at))
        .bind(encode_opt_ts(session.revoked_at))
        .bind(session.revoke_reason.as_deref())
        .bind(now_micros)
        .bind(user_id)
        .bind(amr_json)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "create session"))?;

        if result.rows_affected() == 0 {
            return Err(PortError::conflict(
                "user account is not active or is locked",
            ));
        }

        metrics::gauge!("korgan_active_sessions_gauge").increment(1.0);
        Ok(())
    }

    async fn find_by_id(&self, id: &SessionId) -> Result<Option<Session>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let session_id = encode_uuid(id.to_uuid());

        let row = sqlx::query_as::<_, SqliteSessionRow>(
            r#"
            SELECT
                id,
                user_id,
                token_family_id,
                refresh_token_hash,
                user_agent,
                device_name,
                ip_address,
                is_replaced,
                last_active_at,
                expires_at,
                revoked_at,
                revoke_reason,
                created_at,
                amr
            FROM sessions
            WHERE id = ?1
            "#,
        )
        .bind(session_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_by_id"))?;
        drop(conn);

        row.map(Session::try_from).transpose()
    }

    async fn find_by_token_hash(&self, token_hash: &str) -> Result<Option<Session>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let row = sqlx::query_as::<_, SqliteSessionRow>(
            r#"
            SELECT
                id,
                user_id,
                token_family_id,
                refresh_token_hash,
                user_agent,
                device_name,
                ip_address,
                is_replaced,
                last_active_at,
                expires_at,
                revoked_at,
                revoke_reason,
                created_at,
                amr
            FROM sessions
            WHERE refresh_token_hash = ?1
            "#,
        )
        .bind(token_hash)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_by_token_hash"))?;
        drop(conn);

        row.map(Session::try_from).transpose()
    }

    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<Session>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, SqliteSessionRow>(
            r#"
            SELECT
                id,
                user_id,
                token_family_id,
                refresh_token_hash,
                user_agent,
                device_name,
                ip_address,
                is_replaced,
                last_active_at,
                expires_at,
                revoked_at,
                revoke_reason,
                created_at,
                amr
            FROM sessions
            WHERE user_id = ?1
            ORDER BY last_active_at DESC
            LIMIT ?2 OFFSET ?3
            "#,
        )
        .bind(user_id_str)
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list_by_user_id"))?;
        drop(conn);

        rows.into_iter().map(Session::try_from).collect()
    }

    async fn rotate_atomic(
        &self,
        old_token_hash: &str,
        new_session: &Session,
    ) -> Result<Option<Session>, PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let last_active_micros = encode_ts(new_session.last_active_at);
        let now_micros = encode_ts(Utc::now());
        let new_session_id = encode_uuid(new_session.id.to_uuid());
        let ip_str = new_session.ip_address.to_string();
        let expires_micros = encode_ts(new_session.expires_at);
        let created_micros = encode_ts(new_session.created_at);

        let mut tx = guard.begin_tx().await?;

        let old_row = sqlx::query_as::<_, SqliteSessionRow>(
            r#"
            UPDATE sessions
            SET is_replaced = 1, last_active_at = ?1
            WHERE refresh_token_hash = ?2
              AND is_replaced = 0
              AND revoked_at IS NULL
              AND expires_at > ?3
              AND EXISTS (
                  SELECT 1 FROM users
                  WHERE users.id = sessions.user_id
                    AND users.status = 'active'
                    AND (users.locked_until IS NULL OR users.locked_until <= ?1)
              )
            RETURNING
                id,
                user_id,
                token_family_id,
                refresh_token_hash,
                user_agent,
                device_name,
                ip_address,
                is_replaced,
                last_active_at,
                expires_at,
                revoked_at,
                revoke_reason,
                created_at,
                amr
            "#,
        )
        .bind(last_active_micros)
        .bind(old_token_hash)
        .bind(now_micros)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "rotate_atomic update old"))?;

        let Some(old_row) = old_row else {
            return Ok(None);
        };

        let effective_device_name = new_session
            .device_name
            .as_deref()
            .or(old_row.device_name.as_deref())
            .map(ToOwned::to_owned);
        let old_user_id = old_row.user_id.clone();
        let old_family_id = old_row.token_family_id.clone();
        let old_amr = old_row.amr.clone();
        let old_session = Session::try_from(old_row)?;

        sqlx::query(
            r#"
            INSERT INTO sessions (
                id,
                user_id,
                token_family_id,
                refresh_token_hash,
                user_agent,
                device_name,
                ip_address,
                is_replaced,
                last_active_at,
                expires_at,
                revoked_at,
                revoke_reason,
                created_at,
                amr
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, NULL, NULL, ?10, ?11
            )
            "#,
        )
        .bind(new_session_id)
        .bind(old_user_id)
        .bind(old_family_id)
        .bind(&new_session.refresh_token_hash)
        .bind(new_session.user_agent.as_deref())
        .bind(effective_device_name)
        .bind(ip_str)
        .bind(last_active_micros)
        .bind(expires_micros)
        .bind(created_micros)
        .bind(old_amr)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "rotate_atomic insert new"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit rotate_atomic"))?;

        Ok(Some(old_session))
    }

    async fn update(&self, session: &Session) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let session_id = encode_uuid(session.id.to_uuid());
        let amr_vec: Vec<&str> = session.amr.iter().map(AsRef::as_ref).collect();
        let amr_json = serde_json::to_string(&amr_vec).map_err(|e| {
            PortError::serialization(format!("failed to serialize session amr: {e}"))
        })?;

        sqlx::query(
            r#"
            UPDATE sessions SET
                is_replaced = ?2,
                last_active_at = ?3,
                revoked_at = ?4,
                revoke_reason = ?5,
                amr = ?6
            WHERE id = ?1
            "#,
        )
        .bind(session_id)
        .bind(i64::from(session.is_replaced))
        .bind(encode_ts(session.last_active_at))
        .bind(encode_opt_ts(session.revoked_at))
        .bind(session.revoke_reason.as_deref())
        .bind(amr_json)
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "update session"))?;

        Ok(())
    }

    async fn revoke_by_id_and_user_id(
        &self,
        id: &SessionId,
        user_id: &UserId,
        reason: &str,
    ) -> Result<Option<SessionId>, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let session_id = encode_uuid(id.to_uuid());
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now_micros = encode_ts(Utc::now());

        let revoked_id: Option<String> = sqlx::query_scalar(
            r#"
            UPDATE sessions SET
                revoked_at = ?4,
                revoke_reason = ?3
            WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL
            RETURNING id
            "#,
        )
        .bind(session_id)
        .bind(user_id_str)
        .bind(reason)
        .bind(now_micros)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "revoke_by_id_and_user_id"))?;

        if let Some(raw_id) = revoked_id {
            metrics::gauge!("korgan_active_sessions_gauge").decrement(1.0);
            let uuid = parse_uuid(&raw_id)?;
            let sid = SessionId::from_uuid(uuid).map_err(PortError::database)?;
            Ok(Some(sid))
        } else {
            Ok(None)
        }
    }

    async fn revoke_family(
        &self,
        family_id: &TokenFamilyId,
        reason: &str,
    ) -> Result<Vec<SessionId>, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let family_id_str = encode_uuid(family_id.to_uuid());
        let now_micros = encode_ts(Utc::now());

        #[derive(sqlx::FromRow)]
        struct RevokedRow {
            id: String,
            is_replaced: i64,
        }

        // Serialized under `write_gate`, so one pass cannot race `rotate_atomic`.
        let rows: Vec<RevokedRow> = sqlx::query_as(
            r#"
            UPDATE sessions SET
                revoked_at = ?3,
                revoke_reason = ?2
            WHERE token_family_id = ?1 AND revoked_at IS NULL
            RETURNING id, is_replaced
            "#,
        )
        .bind(family_id_str)
        .bind(reason)
        .bind(now_micros)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "revoke_family"))?;

        let active_revoked = rows.iter().filter(|r| r.is_replaced == 0).count();
        if active_revoked > 0 {
            metrics::gauge!("korgan_active_sessions_gauge").decrement(count_to_f64(active_revoked));
        }

        rows.into_iter()
            .map(|r| {
                let uuid = parse_uuid(&r.id)?;
                SessionId::from_uuid(uuid).map_err(PortError::database)
            })
            .collect()
    }

    async fn revoke_all_user_sessions(
        &self,
        user_id: &UserId,
        except_session: Option<&SessionId>,
        reason: &str,
    ) -> Result<Vec<SessionId>, PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let now_micros = encode_ts(Utc::now());

        #[derive(sqlx::FromRow)]
        struct RevokedRow {
            id: String,
            is_replaced: i64,
        }

        let rows: Vec<RevokedRow> = match except_session {
            Some(except_id) => {
                let except_str = encode_uuid(except_id.to_uuid());
                sqlx::query_as(
                    r#"
                    UPDATE sessions SET
                        revoked_at = ?4,
                        revoke_reason = ?3
                    WHERE user_id = ?1
                      AND id != ?2
                      AND revoked_at IS NULL
                    RETURNING id, is_replaced
                    "#,
                )
                .bind(user_id_str)
                .bind(except_str)
                .bind(reason)
                .bind(now_micros)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| map_sqlx_error(e, "revoke_all_user_sessions"))?
            }
            None => sqlx::query_as(
                r#"
                UPDATE sessions SET
                    revoked_at = ?3,
                    revoke_reason = ?2
                WHERE user_id = ?1
                  AND revoked_at IS NULL
                RETURNING id, is_replaced
                "#,
            )
            .bind(user_id_str)
            .bind(reason)
            .bind(now_micros)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(e, "revoke_all_user_sessions"))?,
        };

        let active_revoked = rows.iter().filter(|r| r.is_replaced == 0).count();
        if active_revoked > 0 {
            metrics::gauge!("korgan_active_sessions_gauge").decrement(count_to_f64(active_revoked));
        }

        rows.into_iter()
            .map(|r| {
                let uuid = parse_uuid(&r.id)?;
                SessionId::from_uuid(uuid).map_err(PortError::database)
            })
            .collect()
    }

    async fn purge_expired(&self, max_purge: u32) -> Result<u64, PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let now = Utc::now();
        let now_micros = encode_ts(now);
        let revoked_cutoff = encode_ts(now - Duration::days(1));
        let max_purge_i64 = i64::from(max_purge);

        #[derive(sqlx::FromRow)]
        struct PurgeCandidate {
            id: String,
            was_active: i64,
        }

        let mut tx = guard.begin_tx().await?;

        let candidates: Vec<PurgeCandidate> = sqlx::query_as(
            r#"
            SELECT id, (revoked_at IS NULL AND is_replaced = 0) AS was_active
            FROM sessions
            WHERE expires_at < ?1
               OR (revoked_at IS NOT NULL AND revoked_at < ?2)
            LIMIT ?3
            "#,
        )
        .bind(now_micros)
        .bind(revoked_cutoff)
        .bind(max_purge_i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "purge_expired select"))?;

        if candidates.is_empty() {
            return Ok(0);
        }

        let active_count = candidates.iter().filter(|c| c.was_active != 0).count();
        let mut deleted_total: u64 = 0;

        for chunk in candidates.chunks(500) {
            let mut qb: QueryBuilder<sqlx::Sqlite> =
                QueryBuilder::new("DELETE FROM sessions WHERE id IN (");
            let mut separated = qb.separated(", ");
            for item in chunk {
                separated.push_bind(&item.id);
            }
            separated.push_unseparated(")");
            let res = qb
                .build()
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "purge_expired delete"))?;
            deleted_total = deleted_total.saturating_add(res.rows_affected());
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit purge_expired"))?;

        if active_count > 0 {
            metrics::gauge!("korgan_active_sessions_gauge").decrement(count_to_f64(active_count));
        }

        Ok(deleted_total)
    }

    async fn count_active(&self) -> Result<u64, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let now_micros = encode_ts(Utc::now());

        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM sessions
            WHERE revoked_at IS NULL AND is_replaced = 0 AND expires_at > ?1
            "#,
        )
        .bind(now_micros)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "count_active"))?;
        drop(conn);

        Ok(u64::try_from(count).unwrap_or(0))
    }
}
