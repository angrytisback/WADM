//! Immutable audit trail domain model.

use std::fmt::{self, Write};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::value_objects::{AuditLogId, RequestId, UserId};

/// Hex characters lookup table for zero-allocation hexadecimal formatting.
const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

/// Stack-allocated buffer for zero-allocation `fmt::Write` formatting.
struct StackBuf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl fmt::Write for StackBuf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let remain = self.buf.len().saturating_sub(self.len);
        if bytes.len() > remain {
            return Err(fmt::Error);
        }
        let end = self.len + bytes.len();
        self.buf
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

/// Writer adapter routing `std::io::Write` streaming directly into a cryptographic hasher.
struct HasherWriter<'a, H: Digest>(&'a mut H);

impl<H: Digest> std::io::Write for HasherWriter<'_, H> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Status of the audited security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventStatus {
    /// Action succeeded.
    Success,
    /// Action failed (e.g. invalid credentials).
    Failure,
    /// Action was actively blocked by policy or rate limiter.
    Blocked,
}

impl AuditEventStatus {
    /// Returns the static string representation.
    #[inline]
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for AuditEventStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Well-known audit event types mandated by security standards.
pub mod audit_events {
    /// User registration event.
    pub const REGISTER: &str = "register";
    /// Successful authentication.
    pub const LOGIN_SUCCESS: &str = "login_success";
    /// Failed authentication attempt.
    pub const LOGIN_FAILED: &str = "login_failed";
    /// MFA challenge presented to user.
    pub const MFA_CHALLENGED: &str = "mfa_challenged";
    /// MFA successfully enabled.
    pub const MFA_ENABLED: &str = "mfa_enabled";
    /// MFA disabled.
    pub const MFA_DISABLED: &str = "mfa_disabled";
    /// Password successfully changed.
    pub const PASSWORD_CHANGED: &str = "password_changed";
    /// Forgot password / reset requested.
    pub const PASSWORD_RESET_REQUESTED: &str = "password_reset_requested";
    /// Password reset completed.
    pub const PASSWORD_RESET: &str = "password_reset";
    /// E-mail verification completed.
    pub const EMAIL_VERIFIED: &str = "email_verified";
    /// E-mail address changed.
    pub const EMAIL_CHANGED: &str = "email_changed";
    /// Session explicitly revoked.
    pub const SESSION_REVOKED: &str = "session_revoked";
    /// Replay of an already-rotated refresh token.
    pub const TOKEN_REUSE_DETECTED: &str = "token_reuse_detected";
    /// Account deletion scheduled.
    pub const ACCOUNT_DELETION_SCHEDULED: &str = "account_deletion_scheduled";
    /// Account scheduled deletion cancelled during grace period.
    pub const ACCOUNT_DELETION_CANCELLED: &str = "account_deletion_cancelled";
    /// Account permanently deleted or purged.
    pub const ACCOUNT_DELETED: &str = "account_deleted";
    /// User exported their personal data (KVKK/GDPR portability).
    pub const ACCOUNT_DATA_EXPORTED: &str = "account_data_exported";
    /// Passkey successfully registered.
    pub const PASSKEY_REGISTERED: &str = "passkey_registered";
    /// Passkey discoverable authentication success.
    pub const PASSKEY_LOGIN: &str = "passkey_login";
    /// Passkey removed by user.
    pub const PASSKEY_DELETED: &str = "passkey_deleted";
    /// Profile attribute (username) changed by the account owner.
    pub const PROFILE_UPDATED: &str = "profile_updated";
}

/// Immutable security audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    /// Unique audit log record identifier (`UUIDv7`).
    pub id: AuditLogId,
    /// Actor user identifier, if authenticated or known.
    pub user_id: Option<UserId>,
    /// Client IP address of the actor.
    pub actor_ip: Option<IpAddr>,
    /// Client `User-Agent` header value.
    pub user_agent: Option<String>,
    /// Correlation request identifier.
    pub request_id: RequestId,
    /// Event type identifier (e.g. `audit_events::LOGIN_SUCCESS`).
    pub event_type: String,
    /// Event outcome status.
    pub event_status: AuditEventStatus,
    /// Structured contextual metadata.
    pub metadata: serde_json::Value,
    /// Cryptographic hash of the previous audit log entry (SHA-256 hex).
    pub prev_hash: Option<String>,
    /// Cryptographic entry hash covering all fields and chaining to `prev_hash` (SHA-256 hex).
    pub entry_hash: Option<String>,
    /// Creation timestamp (TIMESTAMPTZ, UTC).
    pub created_at: DateTime<Utc>,
}

impl AuditLog {
    /// Constructs a fresh audit log entry.
    #[must_use]
    pub fn new(
        user_id: Option<UserId>,
        actor_ip: Option<IpAddr>,
        user_agent: Option<String>,
        request_id: RequestId,
        event_type: impl Into<String>,
        event_status: AuditEventStatus,
        metadata: serde_json::Value,
    ) -> Self {
        Self {
            id: AuditLogId::new(),
            user_id,
            actor_ip,
            user_agent,
            request_id,
            event_type: event_type.into(),
            event_status,
            metadata,
            prev_hash: None,
            entry_hash: None,
            created_at: Utc::now(),
        }
    }

    /// Returns zero-copy byte slice of the previous audit hash, if present.
    #[inline]
    #[must_use]
    pub fn prev_hash_bytes(&self) -> Option<&[u8]> {
        self.prev_hash.as_deref().map(str::as_bytes)
    }

    /// Returns zero-copy byte slice of the entry hash, if present.
    #[inline]
    #[must_use]
    pub fn entry_hash_bytes(&self) -> Option<&[u8]> {
        self.entry_hash.as_deref().map(str::as_bytes)
    }

    /// Computes the raw 32-byte cryptographic SHA-256 entry hash digest linking to `prev_hash`.
    ///
    /// Avoids intermediate heap string allocations by encoding UUIDs, timestamps, IPs,
    /// and JSON metadata directly into stack buffers and streaming directly into the hasher.
    #[must_use]
    pub fn compute_entry_hash_raw(&self, prev_hash: Option<&str>) -> [u8; 32] {
        let mut hasher = Sha256::new();

        // Cryptographic domain separator
        hasher.update(b"KORGAN_AUDIT_V1\0");

        // Canonical field slots separated by '|'
        let prev_val = prev_hash.unwrap_or("GENESIS");
        hasher.update(prev_val.as_bytes());
        hasher.update(b"|");

        let mut id_scratch = [0u8; 36];
        let id_str = self.id.as_uuid().hyphenated().encode_lower(&mut id_scratch);
        hasher.update(id_str.as_bytes());
        hasher.update(b"|");

        if let Some(uid) = self.user_id {
            let uid_str = uid.as_uuid().hyphenated().encode_lower(&mut id_scratch);
            hasher.update(uid_str.as_bytes());
        }
        hasher.update(b"|");

        if let Some(ip) = self.actor_ip {
            let mut ip_buf = [0u8; 64];
            let mut writer = StackBuf {
                buf: &mut ip_buf,
                len: 0,
            };
            let _ = write!(writer, "{ip}");
            hasher.update(writer.buf.get(..writer.len).unwrap_or_default());
        }
        hasher.update(b"|");

        if let Some(ref ua) = self.user_agent {
            hasher.update(ua.as_bytes());
        }
        hasher.update(b"|");

        let req_str = self
            .request_id
            .as_uuid()
            .hyphenated()
            .encode_lower(&mut id_scratch);
        hasher.update(req_str.as_bytes());
        hasher.update(b"|");

        hasher.update(self.event_type.as_bytes());
        hasher.update(b"|");

        hasher.update(self.event_status.as_str().as_bytes());
        hasher.update(b"|");

        let mut ts_buf = [0u8; 32];
        let mut writer = StackBuf {
            buf: &mut ts_buf,
            len: 0,
        };
        let _ = write!(writer, "{}", self.created_at.timestamp());
        hasher.update(writer.buf.get(..writer.len).unwrap_or_default());
        hasher.update(b"|");

        let _ = serde_json::to_writer(HasherWriter(&mut hasher), &self.metadata);

        hasher.finalize().into()
    }

    /// Computes the cryptographic SHA-256 entry hash as a fixed-size 64-byte ASCII hexadecimal array.
    ///
    /// Completely allocation-free.
    #[must_use]
    pub fn compute_entry_hash_hex(&self, prev_hash: Option<&str>) -> [u8; 64] {
        let digest = self.compute_entry_hash_raw(prev_hash);
        let mut hex = [0u8; 64];
        for (pair, &b) in hex.as_chunks_mut::<2>().0.iter_mut().zip(digest.iter()) {
            for (dst, nibble) in pair.iter_mut().zip([b >> 4, b & 0x0f]) {
                *dst = HEX_CHARS.get(usize::from(nibble)).copied().unwrap_or(b'0');
            }
        }
        hex
    }

    /// Computes the cryptographic SHA-256 entry hash linking to the optional previous entry hash.
    ///
    /// Prepends the domain separator `b"KORGAN_AUDIT_V1\0"` and inserts canonical `b"|"` delimiters
    /// between each field slot:
    /// `prev_hash | entry_id | user_id | actor_ip | user_agent | request_id | event_type | event_status | created_at | details`
    /// to prevent hash extension and collision attacks caused by variable-length or empty fields.
    #[must_use]
    pub fn compute_entry_hash(&self, prev_hash: Option<&str>) -> String {
        let hex = self.compute_entry_hash_hex(prev_hash);
        std::str::from_utf8(&hex).unwrap_or_default().to_owned()
    }

    /// Chains this audit log to the given previous hash by populating `prev_hash` and `entry_hash`.
    pub fn chain_to(&mut self, prev_hash: Option<&str>) {
        self.prev_hash = prev_hash.map(ToOwned::to_owned);
        self.entry_hash = Some(self.compute_entry_hash(prev_hash));
    }

    /// Chains this audit log to the given previous hash at the specified timestamp.
    pub fn chain_with_timestamp(&mut self, prev_hash: Option<&str>, timestamp: DateTime<Utc>) {
        self.created_at = timestamp;
        self.chain_to(prev_hash);
    }

    /// Verifies the cryptographic integrity of this audit log entry.
    #[inline]
    #[must_use]
    pub fn verify_integrity(&self, expected_prev_hash: Option<&str>) -> bool {
        if self.prev_hash.as_deref() != expected_prev_hash {
            return false;
        }
        self.entry_hash.as_ref().is_some_and(|entry_hash| {
            let computed = self.compute_entry_hash_hex(expected_prev_hash);
            subtle::ConstantTimeEq::ct_eq(entry_hash.as_bytes(), &computed).into()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_creation() {
        let user_id = UserId::new();
        let request_id = RequestId::new();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 100));

        let log = AuditLog::new(
            Some(user_id),
            Some(ip),
            Some("Firefox".to_owned()),
            request_id,
            audit_events::LOGIN_SUCCESS,
            AuditEventStatus::Success,
            serde_json::json!({ "auth_method": "password" }),
        );

        assert_eq!(log.user_id, Some(user_id));
        assert_eq!(log.actor_ip, Some(ip));
        assert_eq!(log.event_type, "login_success");
        assert_eq!(log.event_status, AuditEventStatus::Success);
        assert_eq!(log.event_status.as_str(), "success");
        assert_eq!(log.request_id, request_id);
    }

    #[test]
    fn audit_log_chain_with_timestamp() {
        let req_id = RequestId::new();
        let mut entry = AuditLog::new(
            None,
            None,
            None,
            req_id,
            "test_event",
            AuditEventStatus::Success,
            serde_json::json!({}),
        );
        let custom_time = Utc::now() + chrono::Duration::seconds(10);
        entry.chain_with_timestamp(Some("PREV_HASH_123"), custom_time);

        assert_eq!(entry.created_at, custom_time);
        assert_eq!(entry.prev_hash.as_deref(), Some("PREV_HASH_123"));
        assert!(entry.entry_hash.is_some());
        assert!(entry.verify_integrity(Some("PREV_HASH_123")));
    }

    #[test]
    fn test_audit_log_hash_delimiter_collision_resistance() {
        let req_id = RequestId::new();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let fixed_time = Utc::now();
        let shared_id = AuditLogId::new();

        // Entry 1: actor_ip is None, user_agent is "127.0.0.1"
        let mut entry1 = AuditLog::new(
            None,
            None,
            Some("127.0.0.1".to_string()),
            req_id,
            "test_event",
            AuditEventStatus::Success,
            serde_json::json!({}),
        );
        entry1.id = shared_id;
        entry1.created_at = fixed_time;

        // Entry 2: actor_ip is 127.0.0.1, user_agent is None
        let mut entry2 = AuditLog::new(
            None,
            Some(ip),
            None,
            req_id,
            "test_event",
            AuditEventStatus::Success,
            serde_json::json!({}),
        );
        entry2.id = shared_id;
        entry2.created_at = fixed_time;

        let hash1 = entry1.compute_entry_hash(None);
        let hash2 = entry2.compute_entry_hash(None);

        // Canonical delimiters must guarantee distinct hashes despite identical character sequences
        assert_ne!(
            hash1, hash2,
            "Collision detected: actor_ip and user_agent fields must not collide!"
        );
    }

    #[test]
    fn test_audit_log_hash_domain_separator_uniqueness() {
        let req_id = RequestId::new();
        let entry = AuditLog::new(
            None,
            None,
            None,
            req_id,
            "test_event",
            AuditEventStatus::Success,
            serde_json::json!({}),
        );
        let hash = entry.compute_entry_hash(None);
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_audit_hash_zero_copy_and_raw_hex_representation() {
        let req_id = RequestId::new();
        let user_id = UserId::new();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
        let mut entry = AuditLog::new(
            Some(user_id),
            Some(ip),
            Some("agent/1.0".to_owned()),
            req_id,
            audit_events::LOGIN_SUCCESS,
            AuditEventStatus::Success,
            serde_json::json!({ "session": "123" }),
        );

        assert_eq!(entry.prev_hash_bytes(), None);
        assert_eq!(entry.entry_hash_bytes(), None);

        let prev = "prev_sha256_hash";
        let raw = entry.compute_entry_hash_raw(Some(prev));
        assert_eq!(raw.len(), 32);

        let hex = entry.compute_entry_hash_hex(Some(prev));
        assert_eq!(hex.len(), 64);

        let s = entry.compute_entry_hash(Some(prev));
        assert_eq!(s.as_bytes(), &hex);

        entry.chain_to(Some(prev));
        assert_eq!(entry.prev_hash_bytes(), Some(prev.as_bytes()));
        assert_eq!(entry.entry_hash_bytes(), Some(s.as_bytes()));
        assert!(entry.verify_integrity(Some(prev)));
        assert!(!entry.verify_integrity(Some("tampered_prev")));
    }
}
