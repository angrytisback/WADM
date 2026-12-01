//! PostgreSQL implementation of [`AuditLogRepository`] and durable [`AuditOutbox`].

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use ipnetwork::IpNetwork;
use sqlx::{PgPool, QueryBuilder};

use crate::adapters::outbound::postgres::db::DbConn;
use crate::adapters::outbound::postgres::models::AuditLogRow;
use crate::domain::entities::AuditLog;
use crate::domain::value_objects::UserId;
use crate::ports::errors::PortError;
use crate::ports::repositories::{AuditLogRepository, AuditOutbox};

/// Advisory transaction lock identifier for serializing audit log chain mutations.
const AUDIT_LOCK_ID: i64 = 75_798_247;

/// PostgreSQL audit log repository backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PostgresAuditLogRepository {
    pool: PgPool,
}

impl PostgresAuditLogRepository {
    /// Creates a new [`PostgresAuditLogRepository`].
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Maps sqlx database errors to standard [`PortError`] values.
    fn map_sqlx_error(e: sqlx::Error, action: &'static str) -> PortError {
        PortError::database(format!("{action} failed: {e}"))
    }
}

#[async_trait]
impl AuditLogRepository for PostgresAuditLogRepository {
    async fn append(&self, entry: &AuditLog) -> Result<(), PortError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Self::map_sqlx_error(e, "begin transaction"))?;

        sqlx::query("SELECT pg_advisory_xact_lock($1);")
            .bind(AUDIT_LOCK_ID)
            .execute(&mut *tx)
            .await
            .map_err(|e| Self::map_sqlx_error(e, "acquire advisory xact lock"))?;

        let log_id = entry.id.to_uuid();
        let user_uuid = entry.user_id.as_ref().map(|u| u.to_uuid());
        let request_uuid = entry.request_id.to_uuid();
        let actor_ip = entry.actor_ip.map(IpNetwork::from);
        let event_status_str = entry.event_status.as_str();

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
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
            )
            "#,
        )
        .bind(log_id)
        .bind(user_uuid)
        .bind(actor_ip)
        .bind(entry.user_agent.as_deref())
        .bind(request_uuid)
        .bind(&entry.event_type)
        .bind(event_status_str)
        .bind(&entry.metadata)
        .bind(entry.prev_hash.as_deref())
        .bind(entry.entry_hash.as_deref())
        .bind(entry.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "append audit log"))?;

        tx.commit()
            .await
            .map_err(|e| Self::map_sqlx_error(e, "commit audit log"))?;

        metrics::gauge!("korgan_audit_chain_length").increment(1.0);

        Ok(())
    }

    async fn append_and_chain(&self, entry: &mut AuditLog) -> Result<(), PortError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Self::map_sqlx_error(e, "begin transaction"))?;

        // Prevent concurrent chain forks across horizontal korgan instances
        sqlx::query("SELECT pg_advisory_xact_lock($1);")
            .bind(AUDIT_LOCK_ID)
            .execute(&mut *tx)
            .await
            .map_err(|e| Self::map_sqlx_error(e, "acquire advisory xact lock"))?;

        let latest_row: Option<(DateTime<Utc>, Option<String>)> = sqlx::query_as(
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
        .map_err(|e| Self::map_sqlx_error(e, "find_latest_entry_hash"))?;

        let prev_hash = latest_row.as_ref().and_then(|(_, hash)| hash.clone());

        // Strictly monotonic timestamping: ensure created_at is strictly greater than the previous entry
        let now = Utc::now();
        let monotonic_created_at = match &latest_row {
            Some((prev_created_at, _)) if now <= *prev_created_at => {
                *prev_created_at + Duration::microseconds(1)
            }
            _ => now,
        };

        entry.chain_with_timestamp(prev_hash.as_deref(), monotonic_created_at);

        let log_id = entry.id.to_uuid();
        let user_uuid = entry.user_id.as_ref().map(|u| u.to_uuid());
        let request_uuid = entry.request_id.to_uuid();
        let actor_ip = entry.actor_ip.map(IpNetwork::from);
        let event_status_str = entry.event_status.as_str();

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
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
            )
            "#,
        )
        .bind(log_id)
        .bind(user_uuid)
        .bind(actor_ip)
        .bind(entry.user_agent.as_deref())
        .bind(request_uuid)
        .bind(&entry.event_type)
        .bind(event_status_str)
        .bind(&entry.metadata)
        .bind(entry.prev_hash.as_deref())
        .bind(entry.entry_hash.as_deref())
        .bind(entry.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "append audit log"))?;

        tx.commit()
            .await
            .map_err(|e| Self::map_sqlx_error(e, "commit audit log"))?;

        metrics::gauge!("korgan_audit_chain_length").increment(1.0);

        Ok(())
    }

    async fn list_by_user_id(
        &self,
        user_id: &UserId,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError> {
        let user_uuid = user_id.to_uuid();
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, AuditLogRow>(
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
            WHERE user_id = $1
            ORDER BY created_at DESC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(user_uuid)
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "list_by_user_id"))?;

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn list_recent(&self, limit: u32, offset: u64) -> Result<Vec<AuditLog>, PortError> {
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, AuditLogRow>(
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
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "list_recent"))?;

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn find_latest_entry_hash(&self) -> Result<Option<String>, PortError> {
        let row: Option<(Option<String>,)> = sqlx::query_as(
            r#"
            SELECT entry_hash
            FROM audit_logs
            WHERE entry_hash IS NOT NULL
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "find_latest_entry_hash"))?;

        Ok(row.and_then(|(hash,)| hash))
    }

    async fn list_all_chronological(&self) -> Result<Vec<AuditLog>, PortError> {
        let rows = sqlx::query_as::<_, AuditLogRow>(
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
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "list_all_chronological"))?;

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn list_chronological_paginated(
        &self,
        limit: u32,
        offset: u64,
    ) -> Result<Vec<AuditLog>, PortError> {
        let limit_i64 = i64::from(limit);
        let offset_i64 = i64::try_from(offset).unwrap_or(i64::MAX);

        let rows = sqlx::query_as::<_, AuditLogRow>(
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
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit_i64)
        .bind(offset_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "list_chronological_paginated"))?;

        rows.into_iter().map(AuditLog::try_from).collect()
    }

    async fn count_all(&self) -> Result<u64, PortError> {
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM audit_logs
            "#,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "count_all"))?;

        Ok(u64::try_from(count).unwrap_or(0))
    }
}

#[async_trait]
impl AuditOutbox for PostgresAuditLogRepository {
    async fn enqueue(&self, entry: &AuditLog) -> Result<(), PortError> {
        // Joins the ambient unit-of-work transaction when there is one, so the
        // entry commits atomically with the state change it describes.
        let mut conn = DbConn::acquire(&self.pool)
            .await
            .map_err(|e| Self::map_sqlx_error(e, "acquire connection"))?;
        sqlx::query("INSERT INTO audit_outbox (payload) VALUES ($1)")
            .bind(sqlx::types::Json(entry))
            .execute(&mut *conn)
            .await
            .map_err(|e| Self::map_sqlx_error(e, "enqueue audit entry"))?;
        drop(conn);

        Ok(())
    }

    async fn drain(&self, limit: u32) -> Result<u32, PortError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| Self::map_sqlx_error(e, "begin transaction"))?;

        // Same lock as `append_and_chain`: one writer extends the chain at a time.
        sqlx::query("SELECT pg_advisory_xact_lock($1);")
            .bind(AUDIT_LOCK_ID)
            .execute(&mut *tx)
            .await
            .map_err(|e| Self::map_sqlx_error(e, "acquire advisory xact lock"))?;

        let queued: Vec<(i64, serde_json::Value)> = sqlx::query_as(
            r#"
            SELECT seq, payload
            FROM audit_outbox
            WHERE quarantined_at IS NULL
            ORDER BY seq
            LIMIT $1
            FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(i64::from(limit))
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| Self::map_sqlx_error(e, "read audit outbox"))?;

        if queued.is_empty() {
            return Ok(0);
        }

        let latest_row: Option<(DateTime<Utc>, Option<String>)> = sqlx::query_as(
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
        .map_err(|e| Self::map_sqlx_error(e, "find_latest_entry_hash"))?;

        let (mut prev_created_at, mut prev_hash) = match latest_row {
            Some((created_at, hash)) => (Some(created_at), hash),
            None => (None, None),
        };

        let mut done: Vec<i64> = Vec::with_capacity(queued.len());
        let mut poisoned: Vec<i64> = Vec::new();
        let mut chained_entries: Vec<AuditLog> = Vec::with_capacity(queued.len());

        for (seq, payload) in queued {
            let mut entry: AuditLog = match serde_json::from_value(payload) {
                Ok(entry) => entry,
                Err(e) => {
                    tracing::error!(seq, error = %e, "audit outbox entry is malformed; quarantining");
                    poisoned.push(seq);
                    continue;
                }
            };

            // Strictly monotonic timestamps, exactly like `append_and_chain`.
            let now = Utc::now();
            let created_at = match prev_created_at {
                Some(prev) if now <= prev => prev + Duration::microseconds(1),
                _ => now,
            };
            entry.chain_with_timestamp(prev_hash.as_deref(), created_at);

            prev_created_at = Some(entry.created_at);
            prev_hash = entry.entry_hash.clone();
            done.push(seq);
            chained_entries.push(entry);
        }

        // Chunk inserts into batches of at most 1,000 rows (11,000 bind parameters)
        // so large drain limits never exceed PostgreSQL's 65,535 bind-parameter ceiling.
        for chunk in chained_entries.chunks(1_000) {
            let mut query_builder: QueryBuilder<sqlx::Postgres> = QueryBuilder::new(
                "INSERT INTO audit_logs (id, user_id, actor_ip, user_agent, request_id, event_type, event_status, metadata, prev_hash, entry_hash, created_at) ",
            );
            query_builder.push_values(chunk, |mut b, entry| {
                b.push_bind(entry.id.to_uuid())
                    .push_bind(entry.user_id.as_ref().map(|u| u.to_uuid()))
                    .push_bind(entry.actor_ip.map(IpNetwork::from))
                    .push_bind(entry.user_agent.as_deref())
                    .push_bind(entry.request_id.to_uuid())
                    .push_bind(&entry.event_type)
                    .push_bind(entry.event_status.as_str())
                    .push_bind(&entry.metadata)
                    .push_bind(entry.prev_hash.as_deref())
                    .push_bind(entry.entry_hash.as_deref())
                    .push_bind(entry.created_at);
            });

            let query = query_builder.build();
            query
                .execute(&mut *tx)
                .await
                .map_err(|e| Self::map_sqlx_error(e, "batch chain audit entries"))?;
        }

        if !done.is_empty() {
            sqlx::query("DELETE FROM audit_outbox WHERE seq = ANY($1)")
                .bind(&done)
                .execute(&mut *tx)
                .await
                .map_err(|e| Self::map_sqlx_error(e, "delete drained audit entries"))?;
        }
        if !poisoned.is_empty() {
            sqlx::query("UPDATE audit_outbox SET quarantined_at = NOW() WHERE seq = ANY($1)")
                .bind(&poisoned)
                .execute(&mut *tx)
                .await
                .map_err(|e| Self::map_sqlx_error(e, "quarantine audit entries"))?;
            metrics::counter!("korgan_audit_outbox_quarantined_total")
                .increment(poisoned.len() as u64);
        }

        tx.commit()
            .await
            .map_err(|e| Self::map_sqlx_error(e, "commit audit outbox drain"))?;

        metrics::gauge!("korgan_audit_chain_length").increment(done.len() as f64);
        Ok(u32::try_from(done.len()).unwrap_or(u32::MAX))
    }

    async fn pending(&self) -> Result<u64, PortError> {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_outbox WHERE quarantined_at IS NULL")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| Self::map_sqlx_error(e, "count audit outbox"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
}
