//! SQLite database row mappings and microsecond/UUID encoding helpers.

use std::borrow::Cow;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use smallvec::SmallVec;
use uuid::Uuid;

use crate::domain::entities::{
    AccountStatus, AuditEventStatus, AuditLog, OAuthAccount, OAuthProvider, Passkey, Session, User,
    UserMfa, UserRole,
};
use crate::domain::value_objects::{
    AuditLogId, EmailAddress, OAuthAccountId, PasskeyId, PasswordHash, RequestId, SessionId,
    TokenFamilyId, UserId, Username,
};
use crate::ports::errors::PortError;

/// Encodes a [`DateTime<Utc>`] as integer UTC microseconds.
#[inline]
#[must_use]
pub const fn encode_ts(dt: DateTime<Utc>) -> i64 {
    dt.timestamp_micros()
}

/// Encodes an optional [`DateTime<Utc>`] as optional integer UTC microseconds.
#[inline]
#[must_use]
pub fn encode_opt_ts(dt: Option<DateTime<Utc>>) -> Option<i64> {
    dt.map(encode_ts)
}

/// Decodes integer UTC microseconds into a [`DateTime<Utc>`].
///
/// # Errors
///
/// Returns [`PortError::Database`] if `micros` is out of range for `DateTime<Utc>`.
#[inline]
pub fn decode_ts(micros: i64) -> Result<DateTime<Utc>, PortError> {
    DateTime::from_timestamp_micros(micros)
        .ok_or_else(|| PortError::database(format!("invalid UTC microsecond timestamp: {micros}")))
}

/// Decodes optional integer UTC microseconds into `Option<DateTime<Utc>>`.
///
/// # Errors
///
/// Returns [`PortError::Database`] if a present timestamp is out of range.
#[inline]
pub fn decode_opt_ts(micros: Option<i64>) -> Result<Option<DateTime<Utc>>, PortError> {
    micros.map(decode_ts).transpose()
}

/// Encodes a [`Uuid`] as lowercase hyphenated text.
#[inline]
#[must_use]
pub fn encode_uuid(id: Uuid) -> String {
    id.hyphenated().to_string()
}

/// Parses a hyphenated UUID string from SQLite text storage.
///
/// # Errors
///
/// Returns [`PortError::Database`] if the stored value is not a valid UUID.
#[inline]
pub fn parse_uuid(raw: &str) -> Result<Uuid, PortError> {
    Uuid::parse_str(raw).map_err(|e| PortError::database(format!("invalid UUID in database: {e}")))
}

/// Converts `count` into `f64` for Prometheus gauges without precision-loss clippy lints.
#[inline]
#[must_use]
pub fn count_to_f64(count: usize) -> f64 {
    u32::try_from(count).map_or_else(|_| f64::from(u32::MAX), f64::from)
}

/// Converts `u64` count into `f64` for Prometheus gauges.
#[inline]
#[must_use]
pub fn u64_to_f64(count: u64) -> f64 {
    u32::try_from(count).map_or_else(|_| f64::from(u32::MAX), f64::from)
}

/// Parses an [`AccountStatus`] stored as SQLite text.
///
/// # Errors
///
/// Returns [`PortError::Database`] if the status string is unknown.
pub fn parse_account_status(raw: &str) -> Result<AccountStatus, PortError> {
    match raw {
        "unverified" => Ok(AccountStatus::Unverified),
        "active" => Ok(AccountStatus::Active),
        "suspended" => Ok(AccountStatus::Suspended),
        "deactivated" => Ok(AccountStatus::Deactivated),
        "pending_deletion" => Ok(AccountStatus::PendingDeletion),
        other => Err(PortError::database(format!(
            "unknown account status in database: '{other}'"
        ))),
    }
}

/// Raw SQLite record from the `users` table.
#[derive(Debug, sqlx::FromRow)]
pub struct SqliteUserRow {
    pub id: String,
    pub email: String,
    pub username: Option<String>,
    pub password_hash: Option<String>,
    pub status: String,
    pub role: String,
    pub email_verified_at: Option<i64>,
    pub mfa_enabled: i64,
    pub failed_login_attempts: i64,
    pub locked_until: Option<i64>,
    pub deletion_scheduled_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl TryFrom<SqliteUserRow> for User {
    type Error = PortError;

    fn try_from(row: SqliteUserRow) -> Result<Self, Self::Error> {
        let id = UserId::from_uuid(parse_uuid(&row.id)?)
            .map_err(|e| PortError::database(format!("invalid user ID in database: {e}")))?;

        let email = EmailAddress::parse(&row.email)
            .map_err(|e| PortError::database(format!("invalid email address in database: {e}")))?;

        let username = row
            .username
            .map(|u| Username::new(&u))
            .transpose()
            .map_err(|e| PortError::database(format!("invalid username in database: {e}")))?;

        let password_hash = row
            .password_hash
            .map(PasswordHash::new)
            .transpose()
            .map_err(|e| PortError::database(format!("invalid password hash in database: {e}")))?;

        let status = parse_account_status(&row.status)?;

        let role = match row.role.as_str() {
            "superadmin" => UserRole::Superadmin,
            "admin" => UserRole::Admin,
            "user" => UserRole::User,
            other => {
                return Err(PortError::database(format!(
                    "unknown user role in database: '{other}'"
                )));
            }
        };

        let failed_login_attempts =
            u16::try_from(row.failed_login_attempts.max(0)).unwrap_or(u16::MAX);

        Ok(User {
            id,
            email,
            username,
            password_hash,
            role,
            status,
            email_verified_at: decode_opt_ts(row.email_verified_at)?,
            mfa_enabled: row.mfa_enabled != 0,
            failed_login_attempts,
            locked_until: decode_opt_ts(row.locked_until)?,
            deletion_scheduled_at: decode_opt_ts(row.deletion_scheduled_at)?,
            created_at: decode_ts(row.created_at)?,
            updated_at: decode_ts(row.updated_at)?,
        })
    }
}

/// Raw SQLite record from the `oauth_accounts` table.
#[derive(Debug, sqlx::FromRow)]
pub struct SqliteOAuthAccountRow {
    pub id: String,
    pub user_id: String,
    pub provider: String,
    pub provider_user_id: String,
    pub created_at: i64,
}

impl TryFrom<SqliteOAuthAccountRow> for OAuthAccount {
    type Error = PortError;

    fn try_from(row: SqliteOAuthAccountRow) -> Result<Self, Self::Error> {
        let id = OAuthAccountId::from_uuid(parse_uuid(&row.id)?).map_err(|e| {
            PortError::database(format!("invalid oauth account ID in database: {e}"))
        })?;
        let user_id = UserId::from_uuid(parse_uuid(&row.user_id)?)
            .map_err(|e| PortError::database(format!("invalid user ID in database: {e}")))?;
        let provider = OAuthProvider::parse(&row.provider)
            .map_err(|e| PortError::database(format!("invalid oauth provider in database: {e}")))?;

        Ok(OAuthAccount {
            id,
            user_id,
            provider,
            provider_user_id: row.provider_user_id,
            created_at: decode_ts(row.created_at)?,
        })
    }
}

/// Raw SQLite record from the `sessions` table.
#[derive(Debug, sqlx::FromRow)]
pub struct SqliteSessionRow {
    pub id: String,
    pub user_id: String,
    pub token_family_id: String,
    pub refresh_token_hash: String,
    pub user_agent: Option<String>,
    pub device_name: Option<String>,
    pub ip_address: String,
    pub is_replaced: i64,
    pub last_active_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub revoke_reason: Option<String>,
    pub created_at: i64,
    pub amr: String,
}

impl TryFrom<SqliteSessionRow> for Session {
    type Error = PortError;

    fn try_from(row: SqliteSessionRow) -> Result<Self, Self::Error> {
        let id = SessionId::from_uuid(parse_uuid(&row.id)?)
            .map_err(|e| PortError::database(format!("invalid session ID in database: {e}")))?;
        let user_id = UserId::from_uuid(parse_uuid(&row.user_id)?)
            .map_err(|e| PortError::database(format!("invalid user ID in session: {e}")))?;
        let token_family_id = TokenFamilyId::from_uuid(parse_uuid(&row.token_family_id)?)
            .map_err(|e| PortError::database(format!("invalid token family ID in session: {e}")))?;
        let ip_address = IpAddr::from_str(&row.ip_address)
            .map_err(|e| PortError::database(format!("invalid IP address in session: {e}")))?;
        let amr_vec: Vec<String> = serde_json::from_str(&row.amr)
            .map_err(|e| PortError::database(format!("invalid amr JSON in session: {e}")))?;
        let amr: SmallVec<[Cow<'static, str>; 2]> = amr_vec
            .into_iter()
            .map(|m| match m.as_str() {
                "pwd" => Cow::Borrowed("pwd"),
                "mfa" => Cow::Borrowed("mfa"),
                "passkey" => Cow::Borrowed("passkey"),
                "oauth" => Cow::Borrowed("oauth"),
                "otp" => Cow::Borrowed("otp"),
                "hwk" => Cow::Borrowed("hwk"),
                _ => Cow::Owned(m),
            })
            .collect();

        Ok(Session {
            id,
            user_id,
            token_family_id,
            refresh_token_hash: row.refresh_token_hash,
            user_agent: row.user_agent,
            device_name: row.device_name,
            ip_address,
            is_replaced: row.is_replaced != 0,
            last_active_at: decode_ts(row.last_active_at)?,
            expires_at: decode_ts(row.expires_at)?,
            revoked_at: decode_opt_ts(row.revoked_at)?,
            revoke_reason: row.revoke_reason,
            created_at: decode_ts(row.created_at)?,
            amr,
        })
    }
}

/// Raw SQLite record from the `user_mfa` table.
#[derive(Debug, sqlx::FromRow)]
pub struct SqliteUserMfaRow {
    pub user_id: String,
    pub key_id: String,
    pub totp_secret_ciphertext: Vec<u8>,
    pub totp_secret_nonce: Vec<u8>,
    pub backup_code_hashes: String,
    pub verified_at: Option<i64>,
    pub updated_at: i64,
}

impl TryFrom<SqliteUserMfaRow> for UserMfa {
    type Error = PortError;

    fn try_from(row: SqliteUserMfaRow) -> Result<Self, Self::Error> {
        let user_id = UserId::from_uuid(parse_uuid(&row.user_id)?)
            .map_err(|e| PortError::database(format!("invalid user ID in MFA: {e}")))?;
        let totp_secret_nonce: [u8; 12] = row.totp_secret_nonce.try_into().map_err(|_| {
            PortError::database("invalid totp_secret_nonce length: expected 12 bytes")
        })?;
        let backup_code_hashes: Vec<String> = serde_json::from_str(&row.backup_code_hashes)
            .map_err(|e| {
                PortError::database(format!("invalid backup_code_hashes JSON in MFA: {e}"))
            })?;

        Ok(UserMfa {
            user_id,
            key_id: row.key_id,
            totp_secret_ciphertext: row.totp_secret_ciphertext,
            totp_secret_nonce,
            backup_code_hashes,
            verified_at: decode_opt_ts(row.verified_at)?,
            updated_at: decode_ts(row.updated_at)?,
        })
    }
}

/// Raw SQLite record from the `audit_logs` table.
#[derive(Debug, sqlx::FromRow)]
pub struct SqliteAuditLogRow {
    pub id: String,
    pub user_id: Option<String>,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: String,
    pub event_type: String,
    pub event_status: String,
    pub metadata: String,
    pub prev_hash: Option<String>,
    pub entry_hash: Option<String>,
    pub created_at: i64,
}

impl TryFrom<SqliteAuditLogRow> for AuditLog {
    type Error = PortError;

    fn try_from(row: SqliteAuditLogRow) -> Result<Self, Self::Error> {
        let id = AuditLogId::from_uuid(parse_uuid(&row.id)?)
            .map_err(|e| PortError::database(format!("invalid audit log ID: {e}")))?;
        let user_id = row
            .user_id
            .as_deref()
            .map(parse_uuid)
            .transpose()?
            .map(UserId::from_uuid)
            .transpose()
            .map_err(|e| PortError::database(format!("invalid user ID in audit log: {e}")))?;
        let actor_ip = row
            .actor_ip
            .as_deref()
            .map(IpAddr::from_str)
            .transpose()
            .map_err(|e| PortError::database(format!("invalid actor IP in audit log: {e}")))?;
        let request_id = RequestId::from_uuid(parse_uuid(&row.request_id)?)
            .map_err(|e| PortError::database(format!("invalid request ID in audit log: {e}")))?;
        let event_status = match row.event_status.as_str() {
            "success" => AuditEventStatus::Success,
            "failure" => AuditEventStatus::Failure,
            "blocked" => AuditEventStatus::Blocked,
            other => {
                return Err(PortError::database(format!(
                    "unknown audit event status '{other}'"
                )));
            }
        };
        let metadata: serde_json::Value = serde_json::from_str(&row.metadata)
            .map_err(|e| PortError::database(format!("invalid metadata JSON in audit log: {e}")))?;

        Ok(AuditLog {
            id,
            user_id,
            actor_ip,
            user_agent: row.user_agent,
            request_id,
            event_type: row.event_type,
            event_status,
            metadata,
            prev_hash: row.prev_hash,
            entry_hash: row.entry_hash,
            created_at: decode_ts(row.created_at)?,
        })
    }
}

/// Raw SQLite record from the `passkeys` table.
#[derive(Debug, sqlx::FromRow)]
pub struct SqlitePasskeyRow {
    pub id: String,
    pub user_id: String,
    pub credential_id: Vec<u8>,
    pub passkey_json: String,
    pub name: String,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

impl TryFrom<SqlitePasskeyRow> for Passkey {
    type Error = PortError;

    fn try_from(row: SqlitePasskeyRow) -> Result<Self, Self::Error> {
        let id = PasskeyId::from_uuid(parse_uuid(&row.id)?)
            .map_err(|e| PortError::database(format!("invalid passkey ID in database: {e}")))?;
        let user_id = UserId::from_uuid(parse_uuid(&row.user_id)?)
            .map_err(|e| PortError::database(format!("invalid user ID in passkey: {e}")))?;
        let passkey_json: serde_json::Value = serde_json::from_str(&row.passkey_json)
            .map_err(|e| PortError::database(format!("invalid passkey_json in database: {e}")))?;

        Ok(Passkey {
            id,
            user_id,
            credential_id: row.credential_id,
            passkey_json,
            name: row.name,
            last_used_at: decode_opt_ts(row.last_used_at)?,
            created_at: decode_ts(row.created_at)?,
        })
    }
}
