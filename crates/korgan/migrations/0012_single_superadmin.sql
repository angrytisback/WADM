-- 0012_single_superadmin.sql
-- Enforce at most one superadmin row at the database level (closes multi-replica
-- PostgreSQL bootstrap races under READ COMMITTED isolation).
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_single_superadmin
    ON users (role)
    WHERE role = 'superadmin';
