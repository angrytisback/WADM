//! SQLite pool initialization, write-serialization gate, ambient transaction
//! management (`SqliteUnitOfWork`), and readiness probe.

use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::pool::PoolConnection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Connection as _, Sqlite, SqliteConnection, SqlitePool, Transaction};
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::application::error::AppError;
use crate::application::unit_of_work::{BoxFuture, UnitOfWork};
use crate::ports::cache::ReadinessProbe;
use crate::ports::errors::PortError;

/// Embedded SQLite migrations compiled offline into the binary.
pub static SQLITE_MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations_sqlite");

/// Applies all embedded SQLite migrations to `pool`.
///
/// # Errors
///
/// Returns [`sqlx::migrate::MigrateError`] if any migration fails.
pub async fn run_sqlite_migrations(pool: &SqlitePool) -> Result<(), sqlx::migrate::MigrateError> {
    SQLITE_MIGRATOR.run(pool).await
}

fn sqlite_connect_options(path: &Path, is_in_memory: bool) -> SqliteConnectOptions {
    let opts = if is_in_memory {
        SqliteConnectOptions::new()
            .filename(":memory:")
            .in_memory(true)
    } else {
        SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
    };

    opts.foreign_keys(true)
        .busy_timeout(Duration::from_millis(5000))
}

/// Builds and connects a SQLite pool configured with WAL, `foreign_keys = ON`,
/// and `busy_timeout = 5000ms`.
///
/// # Errors
///
/// Returns [`sqlx::Error`] if the database file cannot be opened or configured.
pub async fn build_sqlite_pool(
    path: &Path,
    max_connections: u32,
    acquire_timeout: Duration,
) -> Result<SqlitePool, sqlx::Error> {
    let is_in_memory = path == Path::new(":memory:");
    if !is_in_memory
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(sqlx::Error::Io)?;
    }

    let effective_max = if is_in_memory {
        1
    } else {
        max_connections.clamp(1, 16)
    };
    let options = sqlite_connect_options(path, is_in_memory);

    SqlitePoolOptions::new()
        .max_connections(effective_max)
        .acquire_timeout(acquire_timeout)
        .connect_with(options)
        .await
}

/// Builds a lazy SQLite pool (useful for synchronous bootstrap paths such as `build_state`).
#[must_use]
pub fn build_sqlite_lazy_pool(
    path: &Path,
    max_connections: u32,
    acquire_timeout: Duration,
) -> SqlitePool {
    let is_in_memory = path == Path::new(":memory:");
    if !is_in_memory
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let effective_max = if is_in_memory {
        1
    } else {
        max_connections.clamp(1, 16)
    };
    let options = sqlite_connect_options(path, is_in_memory);

    SqlitePoolOptions::new()
        .max_connections(effective_max)
        .acquire_timeout(acquire_timeout)
        .connect_lazy_with(options)
}

/// Holds the active task-local SQLite transaction together with the process-wide
/// SQLite write-gate permit so concurrent writers never contend on `SQLITE_BUSY`.
pub struct SqliteAmbientTx {
    tx: Transaction<'static, Sqlite>,
    _write_guard: OwnedMutexGuard<()>,
}

impl std::fmt::Debug for SqliteAmbientTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteAmbientTx").finish_non_exhaustive()
    }
}

type SharedSqliteTx = Arc<Mutex<SqliteAmbientTx>>;

tokio::task_local! {
    static AMBIENT_TX: SharedSqliteTx;
}

/// Shared SQLite database handle with a process-wide write serialization gate.
#[derive(Debug, Clone)]
pub struct SqliteDb {
    pool: SqlitePool,
    write_gate: Arc<Mutex<()>>,
}

impl SqliteDb {
    /// Creates a new [`SqliteDb`] wrapping `pool`.
    #[must_use]
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            write_gate: Arc::new(Mutex::new(())),
        }
    }

    /// Returns a reference to the underlying [`SqlitePool`].
    #[must_use]
    pub const fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Acquires a read connection: the ambient transaction if inside a unit of work
    /// (preserving read-your-own-writes), otherwise a concurrent WAL pool connection.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::Database`] if acquiring a pooled connection fails.
    pub async fn acquire_reader(&self) -> Result<SqliteDbConn, PortError> {
        match AMBIENT_TX.try_with(Arc::clone) {
            Ok(shared) => Ok(SqliteDbConn::Ambient(shared.lock_owned().await)),
            Err(_) => {
                let conn = self.pool.acquire().await.map_err(|e| {
                    PortError::database(format!("failed to acquire sqlite connection: {e}"))
                })?;
                Ok(SqliteDbConn::Pooled(conn))
            }
        }
    }

    /// Acquires a write-capable connection: the ambient transaction if inside a unit
    /// of work (which already holds the write gate), otherwise locks the write gate
    /// and acquires a pooled connection.
    ///
    /// # Errors
    ///
    /// Returns [`PortError::Database`] if acquiring a pooled connection fails.
    pub async fn acquire_writer(&self) -> Result<SqliteWriteGuard, PortError> {
        match AMBIENT_TX.try_with(Arc::clone) {
            Ok(shared) => Ok(SqliteWriteGuard::Ambient(shared.lock_owned().await)),
            Err(_) => {
                let gate = self.write_gate.clone().lock_owned().await;
                let conn = self.pool.acquire().await.map_err(|e| {
                    PortError::database(format!("failed to acquire sqlite connection: {e}"))
                })?;
                Ok(SqliteWriteGuard::Pooled { conn, _gate: gate })
            }
        }
    }
}

/// Connection guard for read queries (joins `AMBIENT_TX` when present).
pub enum SqliteDbConn {
    /// Standalone pooled connection.
    Pooled(PoolConnection<Sqlite>),
    /// Active task-local transaction.
    Ambient(OwnedMutexGuard<SqliteAmbientTx>),
}

impl std::fmt::Debug for SqliteDbConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pooled(_) => "SqliteDbConn::Pooled",
            Self::Ambient(_) => "SqliteDbConn::Ambient",
        })
    }
}

impl Deref for SqliteDbConn {
    type Target = SqliteConnection;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Pooled(conn) => conn,
            Self::Ambient(tx) => &tx.tx,
        }
    }
}

impl DerefMut for SqliteDbConn {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Pooled(conn) => conn,
            Self::Ambient(tx) => &mut tx.tx,
        }
    }
}

/// Connection guard for write operations (serialized via `write_gate`).
pub enum SqliteWriteGuard {
    /// Pooled connection paired with an owned `write_gate` permit.
    Pooled {
        conn: PoolConnection<Sqlite>,
        _gate: OwnedMutexGuard<()>,
    },
    /// Active task-local transaction (outer `SqliteUnitOfWork` already holds `write_gate`).
    Ambient(OwnedMutexGuard<SqliteAmbientTx>),
}

impl std::fmt::Debug for SqliteWriteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pooled { .. } => "SqliteWriteGuard::Pooled",
            Self::Ambient(_) => "SqliteWriteGuard::Ambient",
        })
    }
}

impl SqliteWriteGuard {
    /// Starts a transaction (`BEGIN IMMEDIATE` when standalone) or a nested `SAVEPOINT`
    /// when already executing inside an ambient [`SqliteUnitOfWork`].
    ///
    /// # Errors
    ///
    /// Returns [`PortError::Database`] if beginning the transaction/savepoint fails.
    pub async fn begin_tx(&mut self) -> Result<Transaction<'_, Sqlite>, PortError> {
        match self {
            Self::Pooled { conn, .. } => conn
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| PortError::database(format!("failed to begin sqlite write tx: {e}"))),
            Self::Ambient(ambient) => {
                ambient.tx.begin().await.map_err(|e| {
                    PortError::database(format!("failed to begin sqlite savepoint: {e}"))
                })
            }
        }
    }
}

impl Deref for SqliteWriteGuard {
    type Target = SqliteConnection;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Pooled { conn, .. } => conn,
            Self::Ambient(tx) => &tx.tx,
        }
    }
}

impl DerefMut for SqliteWriteGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Pooled { conn, .. } => conn,
            Self::Ambient(tx) => &mut tx.tx,
        }
    }
}

/// [`UnitOfWork`] backed by an immediate SQLite transaction (`BEGIN IMMEDIATE`)
/// published via `AMBIENT_TX`.
#[derive(Debug, Clone)]
pub struct SqliteUnitOfWork {
    db: SqliteDb,
}

impl SqliteUnitOfWork {
    /// Creates a new [`SqliteUnitOfWork`] using `db`.
    #[must_use]
    pub const fn new(db: SqliteDb) -> Self {
        Self { db }
    }
}

#[async_trait]
impl UnitOfWork for SqliteUnitOfWork {
    async fn run(&self, work: BoxFuture<'_, Result<(), AppError>>) -> Result<(), AppError> {
        if AMBIENT_TX.try_with(|_| ()).is_ok() {
            return work.await;
        }

        let write_guard = self.db.write_gate.clone().lock_owned().await;
        let tx = self
            .db
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(|e| AppError::internal("begin sqlite transaction failed", e))?;

        let shared: SharedSqliteTx = Arc::new(Mutex::new(SqliteAmbientTx {
            tx,
            _write_guard: write_guard,
        }));

        let outcome = AMBIENT_TX.scope(shared.clone(), work).await;

        let ambient = Arc::try_unwrap(shared)
            .map_err(|_| {
                AppError::internal(
                    "sqlite transaction still borrowed after unit of work",
                    std::io::Error::other("ambient sqlite transaction leaked"),
                )
            })?
            .into_inner();

        let SqliteAmbientTx { tx, _write_guard } = ambient;

        match outcome {
            Ok(()) => tx
                .commit()
                .await
                .map_err(|e| AppError::internal("commit sqlite transaction failed", e)),
            Err(error) => {
                if let Err(rollback_error) = tx.rollback().await {
                    tracing::warn!(error = %rollback_error, "sqlite rollback failed after unit of work error");
                }
                Err(error)
            }
        }
    }
}

/// Readiness probe for SQLite + in-memory cache mode.
#[derive(Debug, Clone)]
pub struct SqliteReadinessProbe {
    pool: SqlitePool,
}

impl SqliteReadinessProbe {
    /// Creates a new [`SqliteReadinessProbe`] backed by `pool`.
    #[must_use]
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ReadinessProbe for SqliteReadinessProbe {
    async fn check(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| format!("sqlite readiness probe failed: {e}"))?;
        Ok(())
    }
}

/// Maps `sqlx::Error` to [`PortError`], translating SQLite `UNIQUE` / `PRIMARY KEY`
/// constraint violations into [`PortError::Conflict`].
pub fn map_sqlx_error(e: sqlx::Error, action: &'static str) -> PortError {
    if let Some(db_err) = e.as_database_error()
        && db_err.is_unique_violation()
    {
        return PortError::conflict(format!(
            "unique constraint violation during {action}: {}",
            db_err.message()
        ));
    }
    PortError::database(format!("{action} failed: {e}"))
}
