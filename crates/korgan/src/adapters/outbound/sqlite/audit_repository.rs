//! SQLite implementation of [`AuditLogRepository`] and durable [`AuditOutbox`]
//! with SHA-256 hash chaining and microsecond-monotonic timestamps.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use sqlx::QueryBuilder;

use crate::adapters::outbound::sqlite::db::{SqliteDb, map_sqlx_error};
use crate::adapters::outbound::sqlite::models::{
    SqliteAuditLogRow, count_to_f64, decode_ts, encode_ts, encode_uuid,
};
use crate::domain::entities::AuditLog;
use crate::domain::value_objects::UserId;
use crate::ports::errors::PortError;
use crate::ports::repositories::{AuditLogRepository, AuditOutbox};

/// SQLite audit log and outbox repository backed by [`SqliteDb`].
#[derive(Debug, Clone)]
pub struct SqliteAuditLogRepository {
    db: SqliteDb,
}

impl SqliteAuditLogRepository {
    /// Creates a new [`SqliteAuditLogRepository`].
    #[must_use]
    pub const fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    fn next_monotonic_timestamp(prev_micros: Option<i64>) -> Result<DateTime<Utc>, PortError> {
        let now_micros = encode_ts(Utc::now());
        let now_aligned = decode_ts(now_micros)?;
        match prev_micros {
            Some(prev) => {
                let prev_dt = decode_ts(prev)?;
                if now_aligned <= prev_dt {
                    Ok(prev_dt + Duration::microseconds(1))
                } else {
                    Ok(now_aligned)
                }
            }
            None => Ok(now_aligned),
        }
    }
}

#[async_trait]
impl AuditLogRepository for SqliteAuditLogRepository {
    async fn append(&self, entry: &AuditLog) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let log_id = encode_uuid(entry.id.to_uuid());
        let user_id = entry.user_id.as_ref().map(|u| encode_uuid(u.to_uuid()));
        let actor_ip = entry.actor_ip.map(|ip| ip.to_string());
        let request_id = encode_uuid(entry.request_id.to_uuid());
        let metadata_json = serde_json::to_string(&entry.metadata).map_err(|e| {
            PortError::serialization(format!("failed to serialize audit metadata: {e}"))
        })?;

        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                id,
                user_id,
                actor_ip,
                user_agent,
                request_id,
                event_type,
                event_status,
                metadata,
                prev_hash,
                entry_hash,
                created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
        )
        .bind(log_id)
        .bind(user_id)
        .bind(actor_ip)
        .bind(entry.user_agent.as_deref())
        .bind(request_id)
        .bind(&entry.event_type)
        .bind(entry.event_status.as_str())
        .bind(metadata_json)
        .bind(entry.prev_hash.as_deref())
        .bind(entry.entry_hash.as_deref())
        .bind(encode_ts(entry.created_at))
        .execute(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "append audit log"))?;

        metrics::gauge!("korgan_audit_chain_length").increment(1.0);
        Ok(())
    }

    async fn append_and_chain(&self, entry: &mut AuditLog) -> Result<(), PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let mut tx = guard.begin_tx().await?;

        let latest_row: Option<(i64, Option<String>)> = sqlx::query_as(
            r#"
            SELECT created_at, entry_hash
            FROM audit_logs
            WHERE entry_hash IS NOT NULL
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "find_latest_entry_hash"))?;

        let (prev_micros, prev_hash) = match latest_row {
            Some((ts, hash)) => (Some(ts), hash),
            None => (None, None),
        };

        let monotonic_created_at = Self::next_monotonic_timestamp(prev_micros)?;
        entry.chain_with_timestamp(prev_hash.as_deref(), monotonic_created_at);

        let log_id = encode_uuid(entry.id.to_uuid());
        let user_id = entry.user_id.as_ref().map(|u| encode_uuid(u.to_uuid()));
        let actor_ip = entry.actor_ip.map(|ip| ip.to_string());
        let request_id = encode_uuid(entry.request_id.to_uuid());
        let metadata_json = serde_json::to_string(&entry.metadata).map_err(|e| {
            PortError::serialization(format!("failed to serialize audit metadata: {e}"))
        })?;

        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                id,
                user_id,
                actor_ip,
                user_agent,
                request_id,
                event_type,
                event_status,
                metadata,
                prev_hash,
                entry_hash,
                created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
        )
        .bind(log_id)
        .bind(user_id)
        .bind(actor_ip)
        .bind(entry.user_agent.as_deref())
        .bind(request_id)
        .bind(&entry.event_type)
        .bind(entry.event_status.as_str())
        .bind(metadata_json)
        .bind(entry.prev_hash.as_deref())
        .bind(entry.entry_hash.as_deref())
        .bind(encode_ts(entry.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "append_and_chain audit log"))?;

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit audit log"))?;

        metrics::gauge!("korgan_audit_chain_length").increment(1.0);
        Ok(())
    }

    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let user_id_str = encode_uuid(user_id.to_uuid());
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, SqliteAuditLogRow>(
            r#"
            SELECT
                id,
                user_id,
                actor_ip,
                user_agent,
                request_id,
                event_type,
                event_status,
                metadata,
                prev_hash,
                entry_hash,
                created_at
            FROM audit_logs
            WHERE user_id = ?1
            ORDER BY created_at DESC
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

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn list_recent(&self, limit: u32, offset: u64) -> Result<Vec<AuditLog>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, SqliteAuditLogRow>(
            r#"
            SELECT
                id,
                user_id,
                actor_ip,
                user_agent,
                request_id,
                event_type,
                event_status,
                metadata,
                prev_hash,
                entry_hash,
                created_at
            FROM audit_logs
            ORDER BY created_at DESC
            LIMIT ?1 OFFSET ?2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list_recent"))?;
        drop(conn);

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn find_latest_entry_hash(&self) -> Result<Option<String>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let row: Option<(Option<String>,)> = sqlx::query_as(
            r#"
            SELECT entry_hash
            FROM audit_logs
            WHERE entry_hash IS NOT NULL
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "find_latest_entry_hash"))?;
        drop(conn);

        Ok(row.and_then(|(hash,)| hash))
    }

    async fn list_all_chronological(&self) -> Result<Vec<AuditLog>, PortError> {
        let mut conn = self.db.acquire_reader().await?;

        let rows = sqlx::query_as::<_, SqliteAuditLogRow>(
            r#"
            SELECT
                id,
                user_id,
                actor_ip,
                user_agent,
                request_id,
                event_type,
                event_status,
                metadata,
                prev_hash,
                entry_hash,
                created_at
            FROM audit_logs
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list_all_chronological"))?;
        drop(conn);

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn list_chronological_paginated(
        &self,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, SqliteAuditLogRow>(
            r#"
            SELECT
                id,
                user_id,
                actor_ip,
                user_agent,
                request_id,
                event_type,
                event_status,
                metadata,
                prev_hash,
                entry_hash,
                created_at
            FROM audit_logs
            ORDER BY created_at ASC, id ASC
            LIMIT ?1 OFFSET ?2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| map_sqlx_error(e, "list_chronological_paginated"))?;
        drop(conn);

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn count_all(&self) -> Result<u64, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs")
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(e, "count_all"))?;
        drop(conn);

        Ok(u64::try_from(count).unwrap_or(0))
    }
}

#[async_trait]
impl AuditOutbox for SqliteAuditLogRepository {
    async fn enqueue(&self, entry: &AuditLog) -> Result<(), PortError> {
        let mut conn = self.db.acquire_writer().await?;
        let payload = serde_json::to_string(entry).map_err(|e| {
            PortError::serialization(format!("failed to serialize outbox entry: {e}"))
        })?;
        let now_micros = encode_ts(Utc::now());

        sqlx::query("INSERT INTO audit_outbox (payload, enqueued_at) VALUES (?1, ?2)")
            .bind(payload)
            .bind(now_micros)
            .execute(&mut *conn)
            .await
            .map_err(|e| map_sqlx_error(e, "enqueue audit entry"))?;

        Ok(())
    }

    async fn drain(&self, limit: u32) -> Result<u32, PortError> {
        let mut guard = self.db.acquire_writer().await?;
        let mut tx = guard.begin_tx().await?;

        let queued: Vec<(i64, String)> = sqlx::query_as(
            r#"
            SELECT seq, payload
            FROM audit_outbox
            WHERE quarantined_at IS NULL
            ORDER BY seq ASC
            LIMIT ?1
            "#,
        )
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "read audit outbox"))?;

        if queued.is_empty() {
            return Ok(0);
        }

        let latest_row: Option<(i64, Option<String>)> = sqlx::query_as(
            r#"
            SELECT created_at, entry_hash
            FROM audit_logs
            WHERE entry_hash IS NOT NULL
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_sqlx_error(e, "find_latest_entry_hash"))?;

        let (mut prev_micros, mut prev_hash) = match latest_row {
            Some((ts, hash)) => (Some(ts), hash),
            None => (None, None),
        };

        let mut done: Vec<i64> = Vec::with_capacity(queued.len());
        let mut poisoned: Vec<i64> = Vec::new();
        let mut chained_entries: Vec<(AuditLog, String)> = Vec::with_capacity(queued.len());

        for (seq, payload) in queued {
            let mut entry: AuditLog = match serde_json::from_str(&payload) {
                Ok(entry) => entry,
                Err(e) => {
                    tracing::error!(seq, error = %e, "audit outbox entry is malformed; quarantining");
                    poisoned.push(seq);
                    continue;
                }
            };

            let created_at = Self::next_monotonic_timestamp(prev_micros)?;
            entry.chain_with_timestamp(prev_hash.as_deref(), created_at);
            let metadata_json = serde_json::to_string(&entry.metadata).map_err(|e| {
                PortError::serialization(format!("failed to serialize audit metadata: {e}"))
            })?;

            prev_micros = Some(encode_ts(entry.created_at));
            prev_hash.clone_from(&entry.entry_hash);
            done.push(seq);
            chained_entries.push((entry, metadata_json));
        }

        // Chunks of 500 rows (5,500 bind params) stay well under SQLite's 32,766 variable limit.
        for chunk in chained_entries.chunks(500) {
            let mut qb: QueryBuilder<sqlx::Sqlite> = QueryBuilder::new(
                "INSERT INTO audit_logs (id, user_id, actor_ip, user_agent, request_id, event_type, event_status, metadata, prev_hash, entry_hash, created_at) ",
            );
            qb.push_values(chunk, |mut b, (entry, metadata_json)| {
                b.push_bind(encode_uuid(entry.id.to_uuid()))
                    .push_bind(entry.user_id.as_ref().map(|u| encode_uuid(u.to_uuid())))
                    .push_bind(entry.actor_ip.map(|ip| ip.to_string()))
                    .push_bind(entry.user_agent.as_deref())
                    .push_bind(encode_uuid(entry.request_id.to_uuid()))
                    .push_bind(&entry.event_type)
                    .push_bind(entry.event_status.as_str())
                    .push_bind(metadata_json)
                    .push_bind(entry.prev_hash.as_deref())
                    .push_bind(entry.entry_hash.as_deref())
                    .push_bind(encode_ts(entry.created_at));
            });

            qb.build()
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "batch chain audit entries"))?;
        }

        for chunk in done.chunks(500) {
            let mut qb: QueryBuilder<sqlx::Sqlite> =
                QueryBuilder::new("DELETE FROM audit_outbox WHERE seq IN (");
            let mut separated = qb.separated(", ");
            for &seq in chunk {
                separated.push_bind(seq);
            }
            separated.push_unseparated(")");
            qb.build()
                .execute(&mut *tx)
                .await
                .map_err(|e| map_sqlx_error(e, "delete drained audit entries"))?;
        }

        if !poisoned.is_empty() {
            let quarantine_ts = encode_ts(Utc::now());
            for chunk in poisoned.chunks(500) {
                let mut qb: QueryBuilder<sqlx::Sqlite> =
                    QueryBuilder::new("UPDATE audit_outbox SET quarantined_at = ");
                qb.push_bind(quarantine_ts);
                qb.push(" WHERE seq IN (");
                let mut separated = qb.separated(", ");
                for &seq in chunk {
                    separated.push_bind(seq);
                }
                separated.push_unseparated(")");
                qb.build()
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_sqlx_error(e, "quarantine audit entries"))?;
            }
            let poisoned_u64 = u64::try_from(poisoned.len()).unwrap_or(u64::MAX);
            metrics::counter!("korgan_audit_outbox_quarantined_total").increment(poisoned_u64);
        }

        tx.commit()
            .await
            .map_err(|e| map_sqlx_error(e, "commit audit outbox drain"))?;

        metrics::gauge!("korgan_audit_chain_length").increment(count_to_f64(done.len()));
        Ok(u32::try_from(done.len()).unwrap_or(u32::MAX))
    }

    async fn pending(&self) -> Result<u64, PortError> {
        let mut conn = self.db.acquire_reader().await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_outbox WHERE quarantined_at IS NULL")
                .fetch_one(&mut *conn)
                .await
                .map_err(|e| map_sqlx_error(e, "count audit outbox"))?;
        drop(conn);

        Ok(u64::try_from(count).unwrap_or(0))
    }
}
