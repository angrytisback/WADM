-- 0010_session_amr.sql
-- Persist RFC 8176 Authentication Methods References (amr) per session so
-- refresh-token rotation preserves original authentication factors without
-- downgrade (e.g. passkey -> pwd) or privilege escalation (e.g. pwd -> mfa).
ALTER TABLE sessions
    ADD COLUMN amr TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
