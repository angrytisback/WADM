-- 0011_integrity_constraints.sql
-- Defence-in-depth constraints surfaced by the line-by-line audit. The
-- application already writes only these values; the database now refuses
-- anything else (manual SQL, a buggy deploy, a compromised app role).

-- 0008 declared `entry_hash` UNIQUE inline *and* created a second unique index
-- on the same column. The constraint's own index is sufficient; drop the
-- redundant one (halves write amplification on the append-only ledger).
DROP INDEX IF EXISTS idx_audit_logs_entry_hash;

-- RBAC roles are a closed set (mirrors `UserRole::as_str`). Without this a
-- stray 'Admin'/'ADMIN' string would silently deserialize-fail or, worse, be
-- compared case-insensitively somewhere.
ALTER TABLE users
    ADD CONSTRAINT users_role_check
    CHECK (role IN ('user', 'admin', 'superadmin')) NOT VALID;
ALTER TABLE users VALIDATE CONSTRAINT users_role_check;

-- AES-256-GCM nonces are exactly 96 bits.
ALTER TABLE user_mfa
    ADD CONSTRAINT user_mfa_totp_nonce_len_check
    CHECK (octet_length(totp_secret_nonce) = 12) NOT VALID;
ALTER TABLE user_mfa VALIDATE CONSTRAINT user_mfa_totp_nonce_len_check;

-- Closed set mirroring `AuditEventStatus::as_str`. NOT VALID on purpose: the
-- ledger is append-only and may be large, so enforce for new rows without a
-- full-table scan under lock.
ALTER TABLE audit_logs
    ADD CONSTRAINT audit_logs_event_status_check
    CHECK (event_status IN ('success', 'failure', 'blocked')) NOT VALID;
