-- 0001_initial_schema.sql
-- SQLite schema for Korgan matching PostgreSQL migrations 0001..0011.
-- Connection PRAGMAs enforced by SqliteConnectOptions on every pooled connection:
--   PRAGMA journal_mode = WAL;
--   PRAGMA synchronous = NORMAL;
--   PRAGMA foreign_keys = ON;
--   PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    username TEXT UNIQUE COLLATE NOCASE,
    password_hash TEXT,
    status TEXT NOT NULL DEFAULT 'unverified'
        CHECK (status IN ('unverified', 'active', 'suspended', 'deactivated', 'pending_deletion')),
    role TEXT NOT NULL DEFAULT 'user'
        CHECK (role IN ('user', 'admin', 'superadmin')),
    email_verified_at INTEGER,
    mfa_enabled INTEGER NOT NULL DEFAULT 0
        CHECK (mfa_enabled IN (0, 1)),
    failed_login_attempts INTEGER NOT NULL DEFAULT 0
        CHECK (failed_login_attempts >= 0),
    locked_until INTEGER,
    deletion_scheduled_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER)),
    updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_users_status_deletion
    ON users (status, deletion_scheduled_at)
    WHERE status = 'pending_deletion';
CREATE INDEX IF NOT EXISTS idx_users_role
    ON users (role);
CREATE INDEX IF NOT EXISTS idx_users_unverified_created
    ON users (status, created_at)
    WHERE status = 'unverified';

CREATE TABLE IF NOT EXISTS password_history (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_password_history_user_created
    ON password_history (user_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_family_id TEXT NOT NULL,
    refresh_token_hash TEXT NOT NULL UNIQUE,
    user_agent TEXT,
    device_name TEXT,
    ip_address TEXT NOT NULL,
    is_replaced INTEGER NOT NULL DEFAULT 0
        CHECK (is_replaced IN (0, 1)),
    last_active_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER)),
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revoke_reason TEXT,
    amr TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_active
    ON sessions (user_id, last_active_at DESC)
    WHERE revoked_at IS NULL AND is_replaced = 0;
CREATE INDEX IF NOT EXISTS idx_sessions_family
    ON sessions (token_family_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_revoked
    ON sessions (expires_at, revoked_at);

CREATE TABLE IF NOT EXISTS user_mfa (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_id TEXT NOT NULL DEFAULT 'v1',
    totp_secret_ciphertext BLOB NOT NULL,
    totp_secret_nonce BLOB NOT NULL
        CHECK (length(totp_secret_nonce) = 12),
    backup_code_hashes TEXT NOT NULL DEFAULT '[]',
    verified_at INTEGER,
    updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

-- Deliberately NO foreign key to users(id): audit logs are immutable even when
-- a user is purged/anonymized (mirrors PostgreSQL migration 0008).
CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT,
    actor_ip TEXT,
    user_agent TEXT,
    request_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_status TEXT NOT NULL
        CHECK (event_status IN ('success', 'failure', 'blocked')),
    metadata TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT,
    entry_hash TEXT UNIQUE,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_user_time
    ON audit_logs (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_event_time
    ON audit_logs (event_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at_id
    ON audit_logs (created_at DESC, id DESC);

CREATE TRIGGER IF NOT EXISTS trg_prevent_audit_log_update
BEFORE UPDATE ON audit_logs
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_logs entries are immutable: UPDATE operations are strictly prohibited');
END;

CREATE TRIGGER IF NOT EXISTS trg_prevent_audit_log_delete
BEFORE DELETE ON audit_logs
FOR EACH ROW
BEGIN
    SELECT RAISE(ABORT, 'audit_logs entries are immutable: DELETE operations are strictly prohibited');
END;

CREATE TABLE IF NOT EXISTS oauth_accounts (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_oauth_accounts_provider_user
    ON oauth_accounts (provider, provider_user_id);
CREATE INDEX IF NOT EXISTS idx_oauth_accounts_user_id
    ON oauth_accounts (user_id);

CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    passkey_json TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT 'Passkey',
    last_used_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user_id
    ON passkeys (user_id);

CREATE TABLE IF NOT EXISTS audit_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    payload TEXT NOT NULL,
    enqueued_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000000 AS INTEGER)),
    quarantined_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_audit_outbox_pending
    ON audit_outbox (seq)
    WHERE quarantined_at IS NULL;
