-- 0002_single_superadmin.sql
-- Enforce at most one superadmin row at the database level (closes multi-process CLI
-- and concurrent write races while allowing multiple 'admin' and 'user' accounts).
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_single_superadmin
    ON users (role)
    WHERE role = 'superadmin';
