//! SQLite (`sqlx`) repository implementations, connection management, and
//! transaction unit-of-work.

pub mod audit_repository;
pub mod db;
pub mod models;
pub mod oauth_repository;
pub mod passkey_repository;
pub mod session_repository;
pub mod user_repository;

pub use audit_repository::SqliteAuditLogRepository;
pub use db::{
    SQLITE_MIGRATOR, SqliteDb, SqliteDbConn, SqliteReadinessProbe, SqliteUnitOfWork,
    build_sqlite_lazy_pool, build_sqlite_pool, run_sqlite_migrations,
};
pub use oauth_repository::SqliteOAuthAccountRepository;
pub use passkey_repository::SqlitePasskeyRepository;
pub use session_repository::SqliteSessionRepository;
pub use user_repository::SqliteUserRepository;
