//! User profile DTO queries, commands and results.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::domain::entities::AccountStatus;
use crate::domain::value_objects::{RequestId, SessionId, UserId};

/// Query to fetch profile information for the authenticated user.
#[derive(Debug, Clone, Validate)]
pub struct GetProfileQuery {
    /// Authenticated user identifier.
    pub user_id: UserId,
}

/// Profile information returned to client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfileResult {
    /// User identifier.
    pub id: UserId,

    /// Primary e-mail address.
    pub email: String,

    /// Alphanumeric username, if set.
    pub username: Option<String>,

    /// Account lifecycle status.
    pub status: AccountStatus,

    /// Whether Multi-Factor Authentication is currently enabled.
    pub mfa_enabled: bool,

    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Command to update profile attributes.
#[derive(Debug, Clone, Validate)]
pub struct UpdateProfileCommand {
    /// Authenticated user identifier.
    pub user_id: UserId,

    /// New alphanumeric username candidate, or None.
    #[validate(length(
        min = 3,
        max = 30,
        message = "username must be between 3 and 30 characters"
    ))]
    pub username: Option<String>,

    /// Client IP address (audit context).
    pub ip_address: Option<std::net::IpAddr>,

    /// Client User-Agent header (audit context).
    pub user_agent: Option<String>,

    /// Correlation request identifier.
    pub request_id: RequestId,
}

/// Command to schedule self-deletion of the authenticated user's account.
#[derive(Debug, Clone)]
pub struct ScheduleDeletionCommand {
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Current session identifier (retained so the user can cancel during the grace period).
    pub current_session_id: SessionId,
    /// Client IP address for audit trail.
    pub ip_address: Option<IpAddr>,
    /// Client User-Agent for audit trail.
    pub user_agent: Option<String>,
    /// Correlation request identifier.
    pub request_id: RequestId,
}

/// Result returned when account deletion has been scheduled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionScheduledResult {
    /// Account status (`pending_deletion`).
    pub status: AccountStatus,
    /// Timestamp after which the account will be permanently anonymized/purged.
    pub deletion_scheduled_at: DateTime<Utc>,
    /// Configured grace period in days.
    pub grace_days: u32,
}

/// Command to cancel a pending account deletion during the grace period.
#[derive(Debug, Clone)]
pub struct CancelDeletionCommand {
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Client IP address for audit trail.
    pub ip_address: Option<IpAddr>,
    /// Client User-Agent for audit trail.
    pub user_agent: Option<String>,
    /// Correlation request identifier.
    pub request_id: RequestId,
}

/// Command to export all personal data for the authenticated user (KVKK/GDPR).
#[derive(Debug, Clone)]
pub struct ExportUserDataCommand {
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Client IP address for audit trail.
    pub ip_address: Option<IpAddr>,
    /// Client User-Agent for audit trail.
    pub user_agent: Option<String>,
    /// Correlation request identifier.
    pub request_id: RequestId,
}

/// Exported session entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSession {
    pub id: String,
    pub ip_address: String,
    pub user_agent: Option<String>,
    pub device_name: Option<String>,
    pub amr: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Exported passkey metadata entry (public metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedPasskey {
    pub id: String,
    pub name: String,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Exported OAuth account link entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedOAuthAccount {
    pub id: String,
    pub provider: String,
    pub provider_user_id: String,
    pub created_at: DateTime<Utc>,
}

/// Exported audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedAuditLog {
    pub id: String,
    pub event_type: String,
    pub event_status: String,
    pub actor_ip: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Machine-readable KVKK/GDPR personal data export bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDataExportResult {
    /// Timestamp when the export was generated.
    pub exported_at: DateTime<Utc>,
    /// User profile summary.
    pub profile: UserProfileResult,
    /// User's sessions (active and recent).
    pub sessions: Vec<ExportedSession>,
    /// Registered WebAuthn passkeys.
    pub passkeys: Vec<ExportedPasskey>,
    /// Linked external OAuth2 accounts.
    pub oauth_accounts: Vec<ExportedOAuthAccount>,
    /// Security audit log entries associated with the user.
    pub audit_logs: Vec<ExportedAuditLog>,
    /// `true` when a listing was cut at the per-kind record cap, i.e. the bundle is
    /// incomplete. An export never drops data silently.
    pub truncated: bool,
}
